// protocol_test.go|management/server/mesh/protocol_test.go|rev 5.0.0
package mesh

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

const (
	testID = "a2f20326-34f9-4067-bbf4-8a55d0a0b245"
	origin = "https://alpha.example.org"
)

func TestIntent(t *testing.T) {
	i := Intent{Contract: network.Contract, SchemaVersion: 5, AuthorityID: testID, OperationID: testID, NetworkID: testID, Resource: testID, Revision: 1, Action: "site.rename",
		Payload: json.RawMessage(`{"label":"Alpha","location_label":"R&D"}`)}
	first, e := i.Digest()
	if e != nil {
		t.Fatal(e)
	}
	i.Payload = json.RawMessage(`{"location_label": "R&D", "label":"Alpha"}`)
	second, e := i.Digest()
	if e != nil || first != second {
		t.Fatal("canonical digest changed")
	}
	for _, bad := range []string{
		`{"label":"a","location_label":"b","label":"c"}`, `{"LABEL":"X","location_label":"b"}`, `{"label":"X","location_label":null}`,
		`{"label":"X","location_label":""}`, `{"label":"X","location_label":"b","extra":true}`, `{"label":"X","location_label":"b"} {}`,
	} {
		i.Payload = json.RawMessage(bad)
		if _, e = i.Digest(); e == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	i.Payload = json.RawMessage(`{"label":"X","location_label":"b"}`)
	i.Contract = "netbranch-4.3"
	if _, e = i.Digest(); e == nil {
		t.Error("old profile")
	}
	i.Contract = network.Contract
	i.Revision = 0
	if _, e = i.Digest(); e == nil {
		t.Error("mutation without expected revision")
	}
}
func TestDecisionBinding(t *testing.T) {
	req := decisionRequest{Audience: "netbranch-admin", Contract: network.Contract, Params: parameters{Origin: origin, RequestDigest: strings.Repeat("a", 64)}}
	reply := decisionReply{req, true, testID, 1, 4001}
	b, e := Canonical(reply)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = checkDecision(b, req, 4000); e != nil {
		t.Fatal(e)
	}
	for _, n := range []int64{0, 4001, 4002} {
		if _, e = checkDecision(b, req, n); e == nil {
			t.Fatal("wrong time accepted")
		}
	}
	other := req
	other.Params.Origin = "https://beta.example.org"
	if _, e = checkDecision(b, other, 1); e == nil {
		t.Fatal("approval crossed origins")
	}
	reply.Approved = false
	b, _ = Canonical(reply)
	if _, e = checkDecision(b, req, 1); e == nil {
		t.Fatal("negative approval accepted")
	}
}
func TestBootstrapShape(t *testing.T) {
	plan := Bootstrap{SitePlan{"alpha", "One", "A", origin, "alpha.internal", "10.0.0.1", "10.0.0.2"},
		Enrollment{testID, strings.Repeat("a", 64)}, strings.Repeat("b", 64)}
	raw, e := Canonical(plan)
	var decoded Bootstrap
	if e != nil || exchange.Decode(raw, &decoded) != nil || decoded != plan || !plan.valid() {
		t.Fatal("bootstrap does not round trip")
	}
	if allows("reserved", "active") || allows("draining", "retired") || allows("retired", "active") || !allows("pending_isolation", "retired") {
		t.Fatal("transition table")
	}
	r := Reservation{"10.0.0.0/24", "10.1.0.0/24", []string{"10.1.0.0/25"}, []string{}}
	if _, e := r.ranges(); e == nil {
		t.Fatal("return/LAN overlap")
	}
	r.LAN = []string{"10.2.0.0/24"}
	if _, e := r.ranges(); e != nil {
		t.Fatal(e)
	}
}
func TestCLI(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(100, 0)
	pub, e := key.PublicKey.Bytes()
	if e != nil {
		t.Fatal(e)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	raw, _ := Canonical(map[string]any{"keys": []jwk{{"a", "EC", "sig", "ES256", "P-256", b64(pub[1:33]), b64(pub[33:])}}})
	a := Authority{Issuer: origin, JWKSEpoch: 1, JWKSDigest: exchange.SHA256(raw), ValidUntil: now.Add(time.Hour).UnixMilli()}
	h := make(http.Header)
	for k, v := range map[string]string{"Issuer": origin, "Purpose": "sig", "Version": "1", "Epoch": "1", "SHA256": a.JWKSDigest} {
		h.Set("X-WAVE-JWKS-"+k, v)
	}
	k, e := publication(a, h, raw)
	if e != nil {
		t.Fatal(e)
	}
	k.Fetched = now
	h.Add("X-WAVE-JWKS-Epoch", "1")
	if _, e = publication(a, h, raw); e == nil {
		t.Fatal("repeated epoch")
	}
	token := func(aud string) string {
		b, _ := Canonical(map[string]any{"iss": origin, "sub": testID, "jti": testID, "iat": 99, "exp": 110, "aud": aud,
			"preferred_username": "someone", "groups": []string{}, "peer_sha256": strings.Repeat("b", 64)})
		compact := b64([]byte(`{"typ":"JWT","alg":"ES256","kid":"a"}`)) + "." + b64(b)
		sum := sha256.Sum256([]byte(compact))
		r, s, e := ecdsa.Sign(rand.Reader, key, sum[:])
		if e != nil {
			t.Fatal(e)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return compact + "." + b64(sig)
	}
	peer := strings.Repeat("b", 64)
	good := token("netbranch-cli")
	if _, e = verifyCLI(a, k, good, peer, now); e != nil {
		t.Fatal(e)
	}
	if _, e = verifyCLI(a, k, good, strings.Repeat("c", 64), now); e == nil {
		t.Fatal("foreign peer")
	}
	if _, e = verifyCLI(a, k, good, peer, time.Unix(110, 0)); e == nil {
		t.Fatal("expired")
	}
	if _, e = verifyCLI(a, k, token("netbranch-admin"), peer, now); e == nil {
		t.Fatal("wrong audience")
	}
}
func TestAdmissionSurface(t *testing.T) {
	s := Store{c: Config{Member: origin}}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/v5/live", 200}, {"GET", "/v5/live?test", 400}, {"GET", "/dashboard", 404}, {"POST", "/v5/admin/operations", 403},
	} {
		r := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(nil))
		r.Host = "alpha.example.org"
		r.TLS = &tls.ConnectionState{ServerName: r.Host}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s returned %d", tc.path, w.Code)
		}
	}
}
