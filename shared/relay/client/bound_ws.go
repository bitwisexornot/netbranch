// bound_ws.go|shared/relay/client/bound_ws.go|rev 6.0.1
//go:build !js

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"

	auth "github.com/bitwisexornot/netbranch/shared/relay/auth/hmac"
	"github.com/bitwisexornot/netbranch/shared/relay/client/dialer/ws"
)

// NewBoundWebSocket4 pins the v6 deployment's single HTTPS hostname, trust
// anchors and IPv4-only policy. No alternate port, redirect or environment
// proxy can take the token to another host. Proof keys stay in memory.
func NewBoundWebSocket4(host, peer string, key ed25519.PrivateKey, tokens *auth.TokenStore, roots *x509.CertPool) *Client {
	c := NewClient("rels://"+net.JoinHostPort(host, "443"), tokens, peer, 1380)
	c.authKey = key
	tcp := net.Dialer{Timeout: 8 * time.Second}
	c.websocket4 = ws.Dialer{HTTPClient: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:           func(ctx context.Context, _, addr string) (net.Conn, error) { return tcp.DialContext(ctx, "tcp4", addr) },
			TLSClientConfig:       &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
		},
	}}
	return c
}
