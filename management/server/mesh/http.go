// http.go|management/server/mesh/http.go|rev 5.0.0
package mesh

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

// Ready describes the control service only. Forwarding and service health
// are independent. An individual issuer outage need not take the cluster down.
func (s *Store) Ready(ctx context.Context) error {
	if e := s.Verify(ctx); e != nil {
		return e
	}
	rows, e := s.db.Query(ctx, `SELECT a.authority_id::text,a.trust_sha256::text FROM mesh.authority a
 JOIN mesh.stream m USING(authority_id) WHERE a.active AND a.valid_until>clock_timestamp()
 AND m.audience='netbranch-admin' AND NOT m.terminal AND NOT m.blocked AND m.cursor=m.acknowledged
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN m.issued_ms AND m.expires_ms-1`)
	if e != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id, pin string
		if rows.Scan(&id, &pin) != nil {
			return ErrUnavailable
		}
		if _, e := s.c.authority(id, pin); e == nil {
			return nil
		}
	}
	return ErrUnavailable
}

func problem(w http.ResponseWriter, e error) {
	status, reason := http.StatusServiceUnavailable, "unavailable"
	switch {
	case errors.Is(e, ErrInvalid):
		status, reason = http.StatusBadRequest, "invalid"
	case errors.Is(e, ErrDenied), errors.Is(e, exchange.ErrRefused):
		status, reason = http.StatusForbidden, "denied"
	case errors.Is(e, ErrConflict), errors.Is(e, exchange.ErrConflict):
		status, reason = http.StatusConflict, "conflict"
	case errors.Is(e, ErrUnknown):
		reason = "outcome_unknown"
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"error\":\""+reason+"\"}\n")
}
func (s *Store) Handler() http.Handler {
	origin, _ := url.Parse(s.c.Member)
	slots := make(chan struct{}, 128)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		if r.TLS == nil || r.Host != origin.Host || r.TLS.ServerName != origin.Hostname() || r.RequestURI != r.URL.Path || len(r.TransferEncoding) != 0 ||
			len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Cookie")) > 0 {
			problem(w, ErrInvalid)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			problem(w, ErrUnavailable)
			return
		}
		if r.Method == http.MethodGet && r.ContentLength == 0 {
			if s.siteManager(w, r) {
				return
			}
			switch r.URL.Path {
			case "/v5/live":
				_, _ = io.WriteString(w, "{\"live\":true}\n")
				return
			case "/v5/ready":
				ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
				defer cancel()
				if e := s.Ready(ctx); e != nil {
					problem(w, e)
					return
				}
				b, _ := Canonical(map[string]any{"cluster_id": s.c.ClusterID, "contract": network.Contract, "network_id": s.c.NetworkID, "ready": true, "schema_version": network.SchemaVersion})
				_, _ = w.Write(b)
				return
			}
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v5/admin/preview" {
			s.preview(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v5/station/credentials" {
			if len(r.Header.Values("Origin")) > 0 || len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Content-Type")) != 1 ||
				r.Header.Get("Content-Type") != "application/json" || r.ContentLength <= 0 || r.ContentLength > 4096 {
				problem(w, ErrInvalid)
				return
			}
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
			defer clear(raw)
			var request Credential
			if e != nil || exchange.Decode(raw, &request) != nil {
				problem(w, ErrInvalid)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			b, e := s.Credential(ctx, request)
			if e != nil {
				problem(w, e)
				return
			}
			_, _ = w.Write(b)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v5/admin/operations" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		h := r.Header
		if len(h.Values("Origin")) != 1 || h.Get("Origin") != s.c.Member || len(h.Values("Authorization")) != 1 || len(h.Values("X-WAVE-Join-Proof")) > 1 {
			problem(w, ErrDenied)
			return
		}
		token, ok := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
		if !ok || !digest(token) {
			problem(w, ErrDenied)
			return
		}
		if len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/json" || r.ContentLength <= 0 || r.ContentLength > 65536 {
			problem(w, ErrInvalid)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		defer clear(raw)
		var request Request
		if e != nil || exchange.Decode(raw, &request) != nil {
			problem(w, ErrInvalid)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		b, e := s.Operate(ctx, request, token, h.Get("X-WAVE-Join-Proof"))
		if e != nil {
			problem(w, e)
			return
		}
		_, _ = w.Write(b)
	})
}

func (s *Store) Serve(ctx context.Context) error {
	if e := s.Verify(ctx); e != nil {
		return e
	}
	tlsCfg, e := s.c.listenerTLS()
	if e != nil {
		return e
	}
	server := &http.Server{Addr: s.c.Listen, Handler: s.Handler(), TLSConfig: tlsCfg, MaxHeaderBytes: 8192,
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 10 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0)}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.Dispatch(ctx) }()
	exit := make(chan error, 1)
	go func() { exit <- server.ListenAndServeTLS("", "") }()
	select {
	case <-ctx.Done():
		end, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if server.Shutdown(end) != nil {
			_ = server.Close()
			e = ErrUnknown
		}
	case <-exit:
		e = ErrUnavailable
	}
	cancel()
	<-done
	return e
}
