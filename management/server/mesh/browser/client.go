// client.go|management/server/mesh/browser/client.go|rev 4.1.0

// Package browser implements the confidential OAuth client for the v1 browser
// interface. It never handles passwords, renders a login form, or issues grants.
package browser

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	prefix       = "/netbranch/v1"
	CallbackPath = "/auth/wave/callback"
	maxReply     = 64 * 1024
)

var (
	ErrInvalid  = errors.New("invalid authorization input")
	ErrRemote   = errors.New("authorization service unavailable or invalid response")
	ErrInactive = errors.New("authorization inactive or mismatched")
	ErrCallback = errors.New("invalid, expired or already used callback")
	ErrDenied   = errors.New("authorization declined")
	// Registration is generated here. Directory and continuation identifiers
	// have independent owners and do not select a registration protocol.
	registrationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	dnsLabel       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	publicSuffix   = regexp.MustCompile(`^[a-z]{2,63}$`)
	opaque         = regexp.MustCompile(`^[!-~]+$`)
)

var encoding = base64.RawURLEncoding.Strict()

func random() string {
	var b [32]byte
	rand.Read(b[:])
	return encoding.EncodeToString(b[:])
}

func validRandom(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := encoding.DecodeString(s)
	return err == nil && len(b) == 32 && encoding.EncodeToString(b) == s
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	// The registration profile uses random UUIDv8 payloads with the RFC variant.
	b[6] = b[6]&0x0f | 0x80
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// Credentials must be durably saved before Register. Never regenerate them on
// an uncertain response. Query Connection using the original client identity.
type Credentials struct {
	ClientID, OperationID string
	ClientSecret          string `json:"-"`
}

func NewCredentials() Credentials {
	return Credentials{ClientID: uuid(), OperationID: uuid(), ClientSecret: random()}
}

type Client struct {
	issuer, origin, host string
	credentials          Credentials
	http                 *http.Client
	now                  func() time.Time
}

func validOpaque(value string) bool {
	return len(value) <= 1024 && opaque.MatchString(value)
}

func validOrigin(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || s != "https://"+u.Host ||
		len(u.Host) > 253 || u.Hostname() != u.Host {
		return false
	}
	labels := strings.Split(u.Host, ".")
	suffix := labels[len(labels)-1]
	if len(labels) < 2 || !publicSuffix.MatchString(suffix) {
		return false
	}
	switch suffix {
	case "lan", "local", "localhost", "invalid", "test":
		return false
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// New binds a client to two canonical public DNS HTTPS origins. A nil root
// pool selects system trust. No HTTP proxy, cookies, redirects or TLS bypass.
func New(issuer, origin string, cred Credentials, roots *x509.CertPool) (*Client, error) {
	if issuer == origin || !validOrigin(issuer) || !validOrigin(origin) ||
		!registrationID.MatchString(cred.ClientID) || !registrationID.MatchString(cred.OperationID) ||
		!validRandom(cred.ClientSecret) || cred.ClientID == cred.OperationID {
		return nil, ErrInvalid
	}
	if roots != nil {
		roots = roots.Clone()
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    10 * time.Second,
		IdleConnTimeout:        60 * time.Second,
		MaxResponseHeaderBytes: 32 * 1024,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", address)
		},
	}
	h := &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{issuer: issuer, origin: origin, host: strings.TrimPrefix(origin, "https://"),
		credentials: cred, http: h, now: time.Now}, nil
}

// request never returns headers, remote error text, callback parameters or
// secrets in an error. No explicit retries, especially for one-use codes.
func (c *Client) request(ctx context.Context, method, path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.issuer+prefix+path, body)
	if err != nil {
		return ErrInvalid
	}
	req.Header.Set("Accept", "application/json")
	if path == "/register" {
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.SetBasicAuth(c.credentials.ClientID, c.credentials.ClientSecret)
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return ErrRemote
	}
	defer resp.Body.Close()
	// A generic success response cannot substitute for a committed operation.
	expected := http.StatusOK
	switch path {
	case "/register":
		expected = http.StatusCreated
	case "/revoke":
		expected = http.StatusNoContent
	}
	if resp.StatusCode != expected {
		return ErrRemote
	}
	if expected == http.StatusNoContent {
		return nil
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return ErrRemote
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil || len(b) > maxReply {
		return ErrRemote
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		return ErrRemote
	}
	return nil
}

type Connection struct {
	ClientID       string `json:"client_id"`
	Issuer         string `json:"issuer"`
	Origin         string `json:"origin"`
	OrganizationID string `json:"organization_id"`
	AllowMachines  bool   `json:"allow_machines"`
	Enabled        bool   `json:"enabled"`
	Revision       int64  `json:"revision"`
}

func (c *Client) checkConnection(r Connection, lookup bool) (Connection, error) {
	if r.Issuer != c.issuer || r.ClientID != c.credentials.ClientID || r.Revision < 1 ||
		!uuidPattern.MatchString(r.OrganizationID) || (r.Origin != "" && r.Origin != c.origin) ||
		(lookup && r.Origin != c.origin) {
		return Connection{}, ErrInactive
	}
	return r, nil
}

// ValidPairing checks the one-line WAV1 origin binding before saving a pending
// registration. It does not redeem or authorize the request.
func ValidPairing(issuer, origin, pairing string) bool {
	expected := "WAV1." + encoding.EncodeToString([]byte(issuer)) + "."
	return issuer != origin && validOrigin(issuer) && validOrigin(origin) &&
		strings.HasPrefix(pairing, expected) && validRandom(strings.TrimPrefix(pairing, expected))
}

// Register redeems a single approved pairing. A registration response does
// not imply that the connection is currently enabled. Confirm via Connection.
func (c *Client) Register(ctx context.Context, pairing string) (Connection, error) {
	if !ValidPairing(c.issuer, c.origin, pairing) {
		return Connection{}, ErrInvalid
	}
	payload, err := json.Marshal(map[string]string{
		"pairing_token": pairing, "origin": c.origin, "redirect_uri": c.origin + CallbackPath,
		"client_id": c.credentials.ClientID, "client_secret": c.credentials.ClientSecret,
		"operation_id": c.credentials.OperationID,
	})
	if err != nil {
		return Connection{}, ErrInvalid
	}
	var r Connection
	if err = c.request(ctx, http.MethodPost, "/register", bytes.NewReader(payload), &r); err != nil {
		return Connection{}, err
	}
	return c.checkConnection(r, false)
}

// Connection authenticates with the registered credentials. A disabled record
// must not authorize sign-in or machine access.
func (c *Client) Connection(ctx context.Context) (Connection, error) {
	var r Connection
	if err := c.request(ctx, http.MethodGet, "/connection", nil, &r); err != nil {
		return Connection{}, err
	}
	return c.checkConnection(r, true)
}

func (c *Client) post(ctx context.Context, path string, form url.Values, out any) error {
	return c.request(ctx, http.MethodPost, path, strings.NewReader(form.Encode()), out)
}

type Claims struct {
	Active         bool   `json:"active"`
	Issuer         string `json:"iss"`
	ClientID       string `json:"client_id"`
	Subject        string `json:"sub"`
	OrganizationID string `json:"org_id"`
	Scope          string `json:"scope"`
	AuthTime       int64  `json:"auth_time"`
	MFATime        int64  `json:"mfa_time"`
	Expires        int64  `json:"exp"`
}

// Introspect checks a single exact scope. Call it again for every mutation.
// Keep the original subject and organization when refreshing an existing grant.
func (c *Client) Introspect(ctx context.Context, token, org, subject, scope string) (Claims, error) {
	if !validRandom(token) || !uuidPattern.MatchString(org) || !validScope(scope) {
		return Claims{}, ErrInvalid
	}
	var r Claims
	if err := c.post(ctx, "/introspect", url.Values{"token": {token}}, &r); err != nil {
		return Claims{}, err
	}
	now := c.now().Unix()
	if !r.Active || r.Issuer != c.issuer || r.ClientID != c.credentials.ClientID || r.OrganizationID != org ||
		!validOpaque(r.Subject) || (subject != "" && subject != r.Subject) || r.Scope != scope ||
		r.AuthTime <= 0 || r.AuthTime > now || r.MFATime < 0 || r.MFATime > now || r.Expires <= now {
		return Claims{}, ErrInactive
	}
	return r, nil
}

// Revoke is idempotent at the issuer. Invalidate the local session before the
// network call so an outage can never keep a browser session alive.
func (c *Client) Revoke(ctx context.Context, token string) error {
	if !validRandom(token) {
		return ErrInvalid
	}
	return c.post(ctx, "/revoke", url.Values{"token": {token}}, nil)
}
