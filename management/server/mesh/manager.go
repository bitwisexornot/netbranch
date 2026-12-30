// manager.go|management/server/mesh/manager.go|rev 5.1.0

package mesh

import (
	"embed"
	"html/template"
	"io"
	"net/http"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/third_party/adminlte"
)

// Site Manager retains the inspection and explicit confirmation workflow of
// nb-cert/portal.cpp. It never imports an issuer vault or a local operator list.
//
//go:embed site/*
var manager embed.FS

var landing = template.Must(template.ParseFS(manager, "site/index.html"))

func (s *Store) siteManager(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/v5/sites":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		_ = landing.Execute(w, struct{ Network, Member string }{s.c.NetworkID, s.c.Member})
	case "/v5/sites/manager.css", "/v5/sites/manager.js":
		asset, mime := "site/manager.css", "text/css; charset=utf-8"
		if r.URL.Path == "/v5/sites/manager.js" {
			asset, mime = "site/manager.js", "text/javascript; charset=utf-8"
		}
		b, e := manager.ReadFile(asset)
		if e != nil {
			problem(w, ErrUnavailable)
			return true
		}
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Type", mime)
		if asset == "site/manager.css" {
			_, _ = io.WriteString(w, adminlte.CSS)
		}
		_, _ = w.Write(b)
	default:
		return false
	}
	return true
}

// Preview is a public format validator. It does not query any actor, resource,
// public key or network state. Only Operate is permitted to do those reads.
func (s *Store) preview(w http.ResponseWriter, r *http.Request) {
	h := r.Header
	if len(h.Values("Origin")) != 1 || h.Get("Origin") != s.c.Member || len(h.Values("Authorization")) != 0 ||
		len(h.Values("X-WAVE-Join-Proof")) != 0 {
		problem(w, ErrDenied)
		return
	}
	if len(h.Values("Content-Type")) != 1 || h.Get("Content-Type") != "application/json" || r.ContentLength <= 0 || r.ContentLength > 32768 {
		problem(w, ErrInvalid)
		return
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
	defer clear(b)
	var i Intent
	if e != nil || exchange.Decode(b, &i) != nil || i.NetworkID != s.c.NetworkID || i.Action == "network.bootstrap" {
		problem(w, ErrInvalid)
		return
	}
	hash, e := i.Digest()
	if e != nil {
		problem(w, e)
		return
	}
	n, e := nonce()
	if e != nil {
		problem(w, e)
		return
	}
	values := map[string]any{"intent": i, "origin": s.c.Member, "request_sha256": hash, "nonce": n}
	if i.Action == "site.enroll" {
		j, e := nonce()
		if e != nil {
			problem(w, e)
			return
		}
		values["join_nonce"] = j
	}
	data, e := Canonical(values)
	if e != nil {
		problem(w, e)
		return
	}
	_, _ = w.Write(data)
}
