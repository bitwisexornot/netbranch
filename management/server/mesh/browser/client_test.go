// client_test.go|management/server/mesh/browser/client_test.go|rev 4.1.1

package browser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const issuer = "https://login.example.com"
const origin = "https://connect.example.com"

// Distinct canonical base64url encodings of 32-byte synthetic values.
var testCode = encoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
var testGrant = encoding.EncodeToString(bytes.Repeat([]byte{2}, 32))

// Only the test binary has an in-memory store and a stand-in authority.
type pendingStore struct {
	mu  sync.Mutex
	row *Pending
}

func (s *pendingStore) Save(ctx context.Context, p Pending) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.row != nil {
		return ErrInvalid
	}
	s.row = &p
	return nil
}

func (s *pendingStore) Take(ctx context.Context, a, b [32]byte, now time.Time) (Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.row == nil || s.row.StateDigest != a || s.row.BindingDigest != b || !s.row.Expires.After(now) {
		return Pending{}, ErrCallback
	}
	p := *s.row
	s.row = nil
	return p, nil
}

type fixture struct {
	c              *Client
	conn           Connection
	db             pendingStore
	pairing        string
	claims         Claims
	verifier       string
	token, revoked atomic.Int32
}

func setup(t *testing.T, override http.HandlerFunc) *fixture {
	t.Helper()
	cred := NewCredentials()
	f := &fixture{
		conn: Connection{Origin: origin, Issuer: issuer, ClientID: cred.ClientID, OrganizationID: uuid(),
			Revision: 1, Enabled: true, AllowMachines: true},
		pairing: "WAV1." + encoding.EncodeToString([]byte(issuer)) + "." + random(),
	}
	now := time.Now().Truncate(time.Second)
	f.claims = Claims{Active: true, Issuer: issuer, ClientID: cred.ClientID, OrganizationID: f.conn.OrganizationID,
		Subject: uuid(), Scope: Manage, AuthTime: now.Unix() - 120, MFATime: now.Unix(), Expires: now.Unix() + 300}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "login.example.com" || r.TLS == nil || r.URL.RawQuery != "" {
			t.Error("request outside the issuer contract")
		}
		if !strings.HasPrefix(r.URL.Path, prefix+"/") {
			t.Error("unexpected endpoint")
		}
		path := strings.TrimPrefix(r.URL.Path, prefix)
		if path != "/register" {
			id, secret, ok := r.BasicAuth()
			if !ok || id != cred.ClientID || secret != cred.ClientSecret {
				t.Error("incorrect client authentication")
			}
		}
		if path != "/connection" && r.Method != "POST" {
			t.Error("non-POST request")
		}
		if override != nil {
			override(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		out := json.NewEncoder(w)
		switch path {
		case "/register":
			var in map[string]string
			if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" ||
				json.NewDecoder(r.Body).Decode(&in) != nil || len(in) != 6 || in["pairing_token"] != f.pairing ||
				in["client_id"] != cred.ClientID || in["client_secret"] != cred.ClientSecret ||
				in["operation_id"] != cred.OperationID || in["origin"] != origin || in["redirect_uri"] != origin+CallbackPath {
				t.Error("invalid registration")
			}
			w.WriteHeader(http.StatusCreated)
			_ = out.Encode(map[string]any{"issuer": issuer, "client_id": cred.ClientID, "organization_id": f.conn.OrganizationID, "revision": 1, "allow_machines": true})
		case "/connection":
			if r.Method != "GET" {
				t.Error("expected GET")
			}
			_ = out.Encode(f.conn)
		default:
			if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
				t.Error("expected form")
			}
			switch path {
			case "/token":
				f.token.Add(1)
				if len(r.PostForm) != 4 || r.PostForm.Get("code_verifier") != f.verifier ||
					r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != testCode ||
					r.PostForm.Get("redirect_uri") != origin+CallbackPath {
					t.Error("wrong code exchange")
				}
				_ = out.Encode(tokenReply{AccessToken: testGrant, TokenType: "Bearer", ExpiresIn: 3600, Scope: Manage})
			case "/introspect", "/revoke":
				if len(r.PostForm) != 1 || r.PostForm.Get("token") != testGrant {
					t.Error("wrong token form")
				}
				if path == "/revoke" {
					f.revoked.Add(1)
					w.WriteHeader(204)
					return
				}
				_ = out.Encode(f.claims)
			default:
				t.Error("unexpected route")
			}
		}
	}))
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	c, err := New(issuer, origin, cred, roots)
	if err != nil {
		t.Fatal(err)
	}
	f.c = c
	c.now = func() time.Time { return now }
	// Keep real HTTPS verification using the httptest example.com certificate.
	transport := c.http.Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(req context.Context, network, address string) (net.Conn, error) {
		if address != "login.example.com:443" {
			return nil, ErrInvalid
		}
		return dial(req, network, ts.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return f
}

func (f *fixture) begin(t *testing.T) *http.Request {
	t.Helper()
	cookie := NewCookie()
	if !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("unsafe browser cookie")
	}
	next := Login{Scope: Manage, ContinuationID: uuid(), StepUp: true, ExpectedSubject: f.claims.Subject}
	redirect, err := f.c.StartLogin(t.Context(), &f.db, f.conn, cookie.Value, next)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal("invalid redirect URL")
	}
	q := u.Query()
	f.verifier = f.db.row.Verifier
	challenge := sha256.Sum256([]byte(f.verifier))
	if u.Scheme+"://"+u.Host+u.Path != issuer+prefix+"/authorize" || q.Get("response_type") != "code" ||
		q.Get("client_id") != f.conn.ClientID || q.Get("scope") != Manage || q.Get("nb_step_up") != "1" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) ||
		q.Get("redirect_uri") != origin+CallbackPath || strings.Contains(redirect, f.verifier) ||
		strings.Contains(redirect, cookie.Value) || strings.Contains(redirect, f.c.credentials.ClientSecret) {
		t.Fatal("incorrect or unsafe authorization URL")
	}
	callback := url.Values{"state": {q.Get("state")}, "code": {testCode}, "iss": {issuer}}
	r := httptest.NewRequest("GET", origin+CallbackPath+"?"+callback.Encode(), nil)
	r.AddCookie(cookie)
	return r
}

func TestSingleUseAndRevocation(t *testing.T) {
	f := setup(t, nil)
	ctx := t.Context()
	if _, err := f.c.Register(ctx, "WAV1.invalid."+random()); !errors.Is(err, ErrInvalid) {
		t.Fatal("issuer mismatch accepted")
	}
	registration, err := f.c.Register(ctx, f.pairing)
	if err != nil || registration.OrganizationID != f.conn.OrganizationID {
		t.Fatal("registration failed")
	}
	connection, err := f.c.Connection(ctx)
	if err != nil || connection != f.conn {
		t.Fatal("recovery failed")
	}
	r := f.begin(t)
	id := f.db.row.ContinuationID
	var wg sync.WaitGroup
	outcomes := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			grant, err := f.c.CompleteLogin(ctx, &f.db, r.Clone(ctx))
			if err == nil {
				if grant.Claims != f.claims || grant.ContinuationID != id || grant.Expires.Unix() != f.claims.Expires {
					t.Error("grant mismatch")
				}
				out, _ := json.Marshal(grant)
				if strings.Contains(string(out), grant.AccessToken) {
					t.Error("token leaked")
				}
			}
			outcomes <- err
		})
	}
	wg.Wait()
	a, b := <-outcomes, <-outcomes
	if !(a == nil && b == ErrCallback || b == nil && a == ErrCallback) || f.token.Load() != 1 {
		t.Fatalf("expected one callback, got %v and %v", a, b)
	}
	if err := f.c.Revoke(ctx, testGrant); err != nil || f.revoked.Load() != 1 {
		t.Fatal("revoke failed")
	}
}

func TestCallbackBinding(t *testing.T) {
	for _, name := range []string{"issuer", "missing-state", "repeated-state", "short-code", "padded-code", "wrong-binding", "cookie-repeat", "expired", "method", "host", "path", "cancel"} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, nil)
			r := f.begin(t)
			q := r.URL.Query()
			want := ErrCallback
			switch name {
			case "issuer":
				q.Set("iss", issuer+"/")
			case "missing-state":
				q.Del("state")
			case "repeated-state":
				q.Add("state", q.Get("state"))
			case "short-code":
				q.Set("code", "short")
			case "padded-code":
				q.Set("code", testCode+"=")
			case "wrong-binding":
				r.Header.Del("Cookie")
				r.AddCookie(NewCookie())
			case "cookie-repeat":
				r.AddCookie(NewCookie())
			case "expired":
				f.c.now = func() time.Time { return f.db.row.Expires }
			case "method":
				r.Method = "POST"
			case "host":
				r.Host = "unrelated.example.com"
			case "path":
				r.URL.Path += "/"
			case "cancel":
				q.Del("code")
				q.Set("error", "access_denied")
				want = ErrDenied
			}
			r.URL.RawQuery = q.Encode()
			if _, err := f.c.CompleteLogin(t.Context(), &f.db, r); err != want || f.token.Load() != 0 {
				t.Fatal("unexpected redemption")
			}
		})
	}
}

func TestGrantBinding(t *testing.T) {
	for _, name := range []string{"issuer", "organization", "subject", "scope", "inactive", "expired", "stale-mfa", "previous-challenge", "client"} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, nil)
			r := f.begin(t)
			switch name {
			case "issuer":
				f.claims.Issuer = origin
			case "organization":
				f.claims.OrganizationID = uuid()
			case "subject":
				f.claims.Subject = uuid()
			case "scope":
				f.claims.Scope = Join
			case "inactive":
				f.claims.Active = false
			case "expired":
				f.claims.Expires = f.c.now().Unix()
			case "previous-challenge":
				f.claims.MFATime = f.c.now().Unix() - 60
			case "stale-mfa":
				f.claims.MFATime = f.c.now().Add(-2 * time.Hour).Unix()
			case "client":
				f.claims.ClientID = uuid()
			}
			if _, err := f.c.CompleteLogin(t.Context(), &f.db, r); err != ErrInactive || f.revoked.Load() != 1 {
				t.Fatal("unbound grant was not discarded and revoked")
			}
		})
	}
}

func TestNoRedirectOrRetry(t *testing.T) {
	var hits atomic.Int32
	f := setup(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, issuer+"/other", http.StatusTemporaryRedirect)
	})
	r := f.begin(t)
	if _, err := f.c.CompleteLogin(t.Context(), &f.db, r); err != ErrRemote {
		t.Fatal("unexpected token result")
	}
	if _, err := f.c.CompleteLogin(t.Context(), &f.db, r); err != ErrCallback || hits.Load() != 1 {
		t.Fatal("replayed a code")
	}
}

func TestCanonicalOrigins(t *testing.T) {
	for _, in := range []string{"http://login.example.com", issuer + "/", issuer + "?x=y", issuer + "#state", "https://u@login.example.com",
		issuer + ":443", "https://*", "https://[::1]", "https://1.2.3.4", "https://Login.example.com"} {
		if _, err := New(in, origin, NewCredentials(), nil); err != ErrInvalid {
			t.Fatal("accepted a noncanonical origin")
		}
	}
}

func TestRegistrationIdentifiers(t *testing.T) {
	cred := NewCredentials()
	if cred.ClientID == cred.OperationID {
		t.Fatal("duplicate IDs")
	}
	for _, id := range []string{cred.ClientID, cred.OperationID} {
		if !registrationID.MatchString(id) || id[14] != '8' || !strings.ContainsRune("89ab", rune(id[19])) {
			t.Fatal("registration ID layout")
		}
	}
	for _, bad := range []string{"01234567-89ab-4def-8123-456789abcdef", "01234567-89ab-8def-c123-456789abcdef", "01234567-89AB-8def-8123-456789abcdef"} {
		for _, v := range []Credentials{{bad, cred.OperationID, cred.ClientSecret}, {cred.ClientID, bad, cred.ClientSecret}} {
			if _, err := New(issuer, origin, v, nil); err != ErrInvalid {
				t.Fatal("accepted noncanonical registration identifier")
			}
		}
	}
}

func TestExactResponseStatus(t *testing.T) {
	var f *fixture
	f = setup(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(f.conn)
	})
	if _, err := f.c.Register(t.Context(), f.pairing); err != ErrRemote {
		t.Fatal("accepted registration without creation status")
	}
	if err := f.c.Revoke(t.Context(), testGrant); err != ErrRemote {
		t.Fatal("accepted revoke without no-content status")
	}
	if err := f.c.Revoke(t.Context(), "short"); err != ErrInvalid {
		t.Fatal("accepted malformed token")
	}
}
