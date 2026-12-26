// proof_test.go|shared/machine/proof_test.go|rev 4.3.0
package machine

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testIdentity(t *testing.T, now time.Time) (*Credential, Grant) {
	t.Helper()
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rack"}, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, k)
	if err != nil {
		t.Fatal(err)
	}
	peer, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("urn:netbranch:machine:rack:edge")
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "edge"}, URIs: []*url.URL{uri}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca, peer, k)
	if e != nil {
		t.Fatal(e)
	}
	return &Credential{raw, p}, Grant{Site: "rack", Name: "edge", CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Generation: 4}
}

func TestMachine(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	c, g := testIdentity(t, now)
	body := []byte("encrypted request")
	verify := func(allow bool, grant Grant, method, key, srv, proof string, data []byte, ts time.Time) {
		t.Helper()
		_, e := grant.Verify(method, key, srv, data, proof, ts)
		if (e == nil) != allow {
			t.Fatalf("method %s, want %t, err %v", method, allow, e)
		}
	}
	proof := c.Sign(Login, "a", "b", body, 0, now)
	verify(true, g, Login, "a", "b", proof, body, now)
	verify(false, g, Login, "x", "b", proof, body, now)
	verify(false, g, Login, "a", "c", proof, body, now)
	verify(false, g, Login, "a", "b", proof, []byte("other"), now)
	verify(false, g, Login, "a", "b", proof, body, now.Add(31*time.Second))
	verify(false, g, Sync, "a", "b", proof, body, now)
	for _, bad := range []string{"", proof[:10], proof + "x", strings.Repeat("a", 8192)} {
		verify(false, g, Login, "a", "b", bad, body, now)
	}
	expired := now.Add(time.Hour)
	verify(false, g, Login, "a", "b", c.Sign(Login, "a", "b", body, 0, expired), body, expired)
	for _, bad := range []func(*Grant){func(v *Grant) { v.Site = "alien" }, func(v *Grant) { v.Name = "other" }, func(v *Grant) { v.SHA256 = "" }, func(v *Grant) { v.CA = "" }, func(v *Grant) { v.Generation = 0 }} {
		v := g
		bad(&v)
		verify(false, v, Login, "a", "b", proof, body, now)
	}
	g.LoginNS = now.UnixNano()
	verify(false, g, Login, "a", "b", proof, body, now)
	next := now.Add(time.Second)
	sync := c.Sign(Sync, "a", "b", body, g.LoginNS, next)
	verify(true, g, Sync, "a", "b", sync, body, next)
	meta := c.Sign(SyncMeta, "a", "b", body, g.LoginNS, expired)
	verify(true, g, SyncMeta, "a", "b", meta, body, expired)
	verify(false, g, Sync, "a", "b", meta, body, expired)
	g.LoginNS++
	verify(false, g, SyncMeta, "a", "b", meta, body, expired)
	verify(false, g, Sync, "a", "b", sync, body, next)
}

// The combined guest stages the real native issuer here. No test private
// key or certificate is checked into the repository.
func TestNativeIssuer(t *testing.T) {
	const binary = "/opt/nb-cert/build/nb-cert"
	if _, e := os.Stat(binary); os.IsNotExist(e) {
		t.Skip("stage nb-cert in the integrated guest")
	}
	d := t.TempDir()
	ca := filepath.Join(d, "ca")
	peer := filepath.Join(d, "peer")
	run := func(args ...string) string {
		t.Helper()
		b, e := exec.Command(binary, args...).Output()
		if e != nil {
			t.Fatal(args[0], e)
		}
		return strings.TrimSpace(string(b))
	}
	pin := run("init", ca, "rack")
	csr := run("request", peer, "edge")
	if run("sign", ca, "edge", filepath.Join(peer, "request.pem")) != csr {
		t.Fatal("CSR mismatch")
	}
	cafile := filepath.Join(ca, "ca.pem")
	fp := run("install", peer, cafile, pin, filepath.Join(ca, csr+".pem"))
	c, e := load(peer)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := os.ReadFile(cafile)
	if e != nil {
		t.Fatal(e)
	}
	g := Grant{Site: "rack", Name: "edge", CA: string(cert), SHA256: fp, Generation: 1}
	now := time.Now()
	msg := []byte("encrypted login")
	if _, e = g.Verify(Login, "a", "b", msg, c.Sign(Login, "a", "b", msg, 0, now), now); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(filepath.Join(peer, "machine.key"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = load(peer); e == nil {
		t.Fatal("insecure key accepted")
	}
}

func TestManagementOrigin(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "management.origin")
	const management = "https://console.example:443"
	if ok, err := checkOrigin(dir, management); ok || err == nil {
		t.Fatal("missing commissioning accepted")
	}
	if err := os.WriteFile(file, []byte(management+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if ok, err := checkOrigin(dir, management+"/"); !ok || err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"https://replacement.example", "http://console.example:443", management + "?extra", management + "/login", "https://user@console.example:443"} {
		if ok, err := checkOrigin(dir, wrong); ok || err == nil {
			t.Fatal("unapproved origin accepted")
		}
	}
	const bare = "https://console.example"
	if ok, e := checkOrigin(dir, bare); !ok || e != nil {
		t.Fatal("default port mismatch")
	}
	if err := os.WriteFile(file, []byte(bare+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if ok, e := checkOrigin(dir, management); !ok || e != nil {
		t.Fatal("profile port normalization refused")
	}
	if ok, e := checkOrigin(dir, bare+":8443"); ok || e == nil {
		t.Fatal("unapproved port accepted")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := checkOrigin(dir, management); ok || err == nil {
		t.Fatal("unprotected origin accepted")
	}
}
