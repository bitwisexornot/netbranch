// submit.go|management/server/mesh/submit.go|rev 5.0.0
package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

type approvalFile struct {
	Proof Proof  `json:"proof"`
	Token string `json:"token"`
}

// Submit runs as a workstation client. No coordinator DSN or signing key
// is loaded here. A failed submission is never retried automatically.
func Submit(ctx context.Context, path string) ([]byte, error) {
	var cfg struct {
		Contract string `toml:"contract"`
		Version  int    `toml:"schema_version"`
		Origin   string `toml:"origin"`
		CA       string `toml:"ca_file"`
		CADigest string `toml:"ca_sha256"`
		Intent   string `toml:"intent_file"`
		Approval string `toml:"approval_file"`
		Joining  string `toml:"join_approval_file"`
	}
	if parse(path, &cfg) != nil || cfg.Contract != network.Contract || cfg.Version != network.SchemaVersion ||
		!network.ValidOrigin(cfg.Origin) || !digest(cfg.CADigest) {
		return nil, ErrInvalid
	}
	roots, e := roots(cfg.CA, cfg.CADigest)
	if e != nil {
		return nil, e
	}
	i, e := ReadIntent(cfg.Intent)
	var first, second approvalFile
	if e != nil || i.Action == "network.bootstrap" || readJSON(cfg.Approval, &first) != nil || !first.Proof.valid() || !digest(first.Token) ||
		(i.Action == "site.enroll") != (cfg.Joining != "") {
		return nil, ErrInvalid
	}
	req := Request{Intent: i, Proof: first.Proof}
	if cfg.Joining != "" {
		if readJSON(cfg.Joining, &second) != nil || !second.Proof.valid() || !digest(second.Token) || first.Token == second.Token {
			return nil, ErrInvalid
		}
		req.JoinProof = &second.Proof
	}
	body, e := Canonical(req)
	if e != nil || len(body) > 65536 {
		return nil, ErrInvalid
	}
	defer clear(body)
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Origin+"/v5/admin/operations", bytes.NewReader(body))
	if e != nil {
		return nil, ErrInvalid
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Origin", cfg.Origin)
	r.Header.Set("Authorization", "Bearer "+first.Token)
	if second.Token != "" {
		r.Header.Set("X-WAVE-Join-Proof", second.Token)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
		DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 3 * time.Second, MaxResponseHeaderBytes: 8192}
	c := http.Client{Transport: transport, Timeout: 16 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, e := c.Do(r)
	if e != nil {
		return nil, ErrUnknown
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusBadRequest:
		return nil, ErrInvalid
	case http.StatusForbidden:
		return nil, ErrDenied
	case http.StatusConflict:
		return nil, ErrConflict
	case http.StatusOK:
	default:
		return nil, ErrUnknown
	}
	if response.Header.Get("Content-Type") != "application/json" || len(response.Header.Values("Content-Encoding")) > 0 ||
		len(response.Header.Values("Set-Cookie")) > 0 {
		return nil, ErrUnknown
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, 4194305))
	if e != nil || len(raw) > 4194304 || len(raw) == 0 || raw[0] != '{' {
		return nil, ErrUnknown
	}
	return raw, nil
}
