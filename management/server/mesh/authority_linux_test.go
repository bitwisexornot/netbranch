// authority_linux_test.go|management/server/mesh/authority_linux_test.go|rev 5.0.1
//go:build linux && !android

package mesh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
)

var authorityGuest = flag.Bool("mesh-authority-guest", false, "run isolated issuer fixtures with keys-{a,b}.mesh.test on 127.0.0.1")

func testSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type testSigner struct {
	key    *ecdsa.PrivateKey
	public jwk
}

func newTestSigner(t *testing.T, kid string) testSigner {
	t.Helper()
	key := testSigningKey(t)
	raw, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	return testSigner{key, jwk{kid, "EC", "sig", "ES256", "P-256", encode(raw[1:33]), encode(raw[33:])}}
}

func (s testSigner) token(t *testing.T, issuer, peer string, overrides map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": issuer, "aud": "netbranch-cli", "sub": testID, "jti": "deee042f-8d75-477a-9005-5737d0f840b3",
		"iat": now - 5, "exp": now + 1200, "peer_sha256": peer, "preferred_username": "example",
		"email": "", "name": "Example User", "groups": []string{"one", "two"},
	}
	for name, value := range overrides {
		claims[name] = value
	}
	if _, ok := claims["groups"].(struct{}); ok {
		delete(claims, "groups")
	}
	part := func(v any) string {
		raw, err := Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	unsigned := part(map[string]string{"typ": "JWT", "alg": "ES256", "kid": s.public.KID}) + "." + part(claims)
	hash := sha256.Sum256([]byte(unsigned))
	r, v, err := ecdsa.Sign(rand.Reader, s.key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	v.FillBytes(sig[32:])
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type publishedKeys struct {
	epoch int64
	age   string
	raw   []byte
}

type fixtureOrigin struct {
	server *httptest.Server
	keys   atomic.Pointer[publishedKeys]
}

func (f *fixtureOrigin) publish(t *testing.T, epoch int64, age string, keys ...jwk) string {
	t.Helper()
	raw, err := Canonical(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	f.keys.Store(&publishedKeys{epoch, age, raw})
	return exchange.SHA256(raw)
}

// A fresh CA and server key per origin. Only the public CA enters the
// protected directory. DNS, SNI and certificate verification stay enabled.
func testOrigin(t *testing.T, host string, key jwk) (*fixtureOrigin, Authority) {
	t.Helper()
	addrs, err := net.LookupHost(host)
	if err != nil || len(addrs) != 1 || addrs[0] != "127.0.0.1" {
		t.Fatal("guest requires an isolated loopback hosts entry for", host)
	}
	dir, err := os.MkdirTemp("/run", "mesh-issuer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ca, server := testSigningKey(t), testSigningKey(t)
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{host},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err = x509.CreateCertificate(rand.Reader, leaf, root, &server.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixtureOrigin{}
	issuer := "https://" + host
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/.well-known/jwks.json" ||
			r.TLS == nil || r.TLS.ServerName != host || r.TLS.Version != tls.VersionTLS13 ||
			r.Header.Get("Cache-Control") != "no-cache" || r.Header.Get("Accept-Encoding") != "identity" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		current := f.keys.Load()
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Age", current.age)
		h.Set("X-WAVE-JWKS-Epoch", strconv.FormatInt(current.epoch, 10))
		h.Set("X-WAVE-JWKS-SHA256", exchange.SHA256(current.raw))
		h.Set("X-WAVE-JWKS-Issuer", issuer)
		h.Set("X-WAVE-JWKS-Purpose", "sig")
		h.Set("X-WAVE-JWKS-Version", "1")
		if _, err := w.Write(current.raw); err != nil {
			t.Errorf("write test key set: %v", err)
		}
	}))
	a := Authority{Issuer: issuer, CABundle: filepath.Join(dir, "root.pem"), CADigest: exchange.SHA256(cert),
		JWKSEpoch: 1, JWKSDigest: f.publish(t, 1, "0", key), ValidUntil: now.Add(time.Hour).UnixMilli()}
	if err := os.WriteFile(a.CABundle, cert, 0600); err != nil {
		t.Fatal(err)
	}
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: server}}}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	_, port, err := net.SplitHostPort(f.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a.JWKSURL = issuer + ":" + port + "/.well-known/jwks.json"
	return f, a
}

func TestAuthorityRotation(t *testing.T) {
	if !*authorityGuest {
		t.Skip("requires -mesh-authority-guest and private loopback hostnames")
	}
	old, next, other := newTestSigner(t, "a"), newTestSigner(t, "b"), newTestSigner(t, "a")
	first, a := testOrigin(t, "keys-a.mesh.test", old.public)
	_, b := testOrigin(t, "keys-b.mesh.test", other.public)
	peer := strings.Repeat("c", 64)
	prior := old.token(t, a.Issuer, peer, nil)
	successor := next.token(t, a.Issuer, peer, nil)
	independent := other.token(t, b.Issuer, peer, nil)
	fetch := func(authority Authority, want error) keySet {
		t.Helper()
		k, err := authority.fetch(t.Context())
		if err != want {
			t.Fatalf("publication for %s got %v, want %v", authority.Issuer, err, want)
		}
		return k
	}
	check := func(authority Authority, k keySet, token string, now time.Time, want error) {
		t.Helper()
		claims, err := verifyCLI(authority, k, token, peer, now)
		if err != want || err == nil && (claims.Issuer != authority.Issuer || claims.publication != k.Digest) {
			t.Fatalf("CLI verification at epoch %d got %v, want %v", k.Epoch, err, want)
		}
	}
	base := fetch(a, nil)
	otherKeys := fetch(b, nil)
	check(a, base, prior, time.Now(), nil)
	check(b, otherKeys, independent, time.Now(), nil)
	check(a, base, successor, time.Now(), ErrDenied)
	check(a, base, independent, time.Now(), ErrDenied)
	check(b, base, old.token(t, b.Issuer, peer, nil), time.Now(), ErrDenied)
	check(a, base, prior, base.Fetched.Add(300*time.Second-time.Nanosecond), nil)
	check(a, base, prior, base.Fetched.Add(300*time.Second), ErrDenied)
	check(a, base, prior, base.Fetched.Add(-time.Second), ErrDenied)
	expired := a
	expired.ValidUntil = time.Now().UnixMilli()
	check(expired, base, prior, time.Now(), ErrDenied)
	for name, fields := range map[string]map[string]any{
		"wrong-audience":    {"aud": "netbranch-admin"},
		"expired":           {"exp": time.Now().Unix()},
		"missing-groups":    {"groups": struct{}{}},
		"null-groups":       {"groups": nil},
		"null-group":        {"groups": []any{nil}},
		"duplicate-group":   {"groups": []string{"team", "team"}},
		"empty-group":       {"groups": []string{""}},
		"nul-group":         {"groups": []string{"x\x00y"}},
		"empty-name":        {"name": ""},
		"nul-username":      {"preferred_username": "x\x00"},
		"nul-email":         {"email": "x\x00"},
		"blank-previous":    {"previous_jti": ""},
		"zero-auth-time":    {"auth_time": 0},
		"missing-auth-time": {"previous_jti": testID},
	} {
		t.Run(name, func(t *testing.T) {
			token := old.token(t, a.Issuer, peer, fields)
			if _, err := verifyCLI(a, base, token, peer, time.Now()); err != ErrDenied {
				t.Fatal("accepted invalid claims")
			}
		})
	}
	first.publish(t, 2, "0", old.public, next.public)
	overlap := fetch(a, nil)
	check(a, overlap, prior, time.Now(), nil)
	check(a, overlap, successor, time.Now(), nil)
	// Raise the fixture's configured publication floor. These checks do
	// not rely on a database or claim to exercise the durable transaction.
	a.JWKSEpoch, a.JWKSDigest = overlap.Epoch, overlap.Digest
	check(a, base, prior, time.Now(), ErrDenied)
	first.publish(t, 2, "0", next.public)
	fetch(a, ErrDenied)
	first.publish(t, 1, "0", old.public)
	fetch(a, ErrDenied)
	first.publish(t, 3, "1", next.public)
	fetch(a, ErrDenied)
	bad := next.public
	bad.KID = "é"
	first.publish(t, 3, "0", bad)
	fetch(a, ErrDenied)
	first.publish(t, 3, "0", next.public)
	retired := fetch(a, nil)
	check(a, retired, prior, time.Now(), ErrDenied)
	check(a, retired, successor, time.Now(), nil)
	first.server.Close()
	fetch(a, ErrUnavailable)
	healthy := fetch(b, nil)
	check(b, healthy, independent, time.Now(), nil)
	t.Log("two TLS 1.3 issuers, epochs 1/2/3, overlap and retirement, stale/conflicting/aged publication refusal, independent fetch after outage")
}
