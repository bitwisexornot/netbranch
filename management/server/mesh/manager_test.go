// manager_test.go|management/server/mesh/manager_test.go|rev 5.1.0
package mesh

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

func TestSiteManager(t *testing.T) {
	s := Store{c: Config{NetworkID: testID, Member: origin}}
	service := s.Handler()
	call := func(method, path, source string, b []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Host = "alpha.example.org"
		r.TLS = &tls.ConnectionState{ServerName: r.Host}
		if source != "" {
			r.Header.Set("Origin", source)
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		service.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/v5/sites", "/v5/sites/manager.js", "/v5/sites/manager.css"} {
		w := call(http.MethodGet, path, "", nil)
		if w.Code != 200 || w.Body.Len() < 300 || w.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("bad page %s", path)
		}
		switch path {
		case "/v5/sites":
			if !strings.Contains(w.Body.String(), `data-bs-theme="dark"`) || !strings.Contains(w.Body.String(), `id="review" hidden`) {
				t.Fatal("expected the dark console and an initially hidden approval step")
			}
		case "/v5/sites/manager.css":
			if !strings.Contains(w.Body.String(), "@layer adminlte") || !strings.Contains(w.Body.String(), "#compose") {
				t.Fatal("missing bundled framework or local styles")
			}
		}
	}
	i := Intent{Contract: network.Contract, SchemaVersion: 5, Action: "site.list", AuthorityID: testID, NetworkID: testID,
		OperationID: testID, Resource: testID, Payload: json.RawMessage(`{"after":"","limit":100}`)}
	b, _ := Canonical(i)
	const preview = "/v5/admin/preview"
	w := call(http.MethodPost, preview, origin, b)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var resp struct {
		Intent Intent `json:"intent"`
		Nonce  string `json:"nonce"`
		Hash   string `json:"request_sha256"`
		Origin string `json:"origin"`
	}
	hash, _ := i.Digest()
	if exchange.Decode(w.Body.Bytes(), &resp) != nil || !digest(resp.Nonce) || resp.Origin != origin || resp.Hash != hash {
		t.Fatal("invalid intent preview")
	}
	for _, source := range []string{"", "null", "https://beta.example.org"} {
		if call(http.MethodPost, preview, source, b).Code != 403 {
			t.Fatal("accepted an unrelated origin")
		}
	}
	if call(http.MethodPost, preview, origin, bytes.Replace(b, []byte("100"), []byte("101"), 1)).Code != 400 {
		t.Fatal("accepted an unbounded page")
	}
}

func TestMachineBoundaries(t *testing.T) {
	c := Config{Member: origin, NetworkID: testID}
	now := time.Now().UnixMilli()
	p := Credential{Action: "machine_enroll", Contract: network.Contract, Origin: origin, NetworkID: testID, SiteID: testID,
		PeerID: testID, Subject: testID, AuthorityID: testID, OperationID: testID, CredentialID: testID, MachineID: testID,
		Revision: 1, Issued: now, Expires: now + 60000, Signature: strings.Repeat("A", 86)}
	if !p.valid(c, now) {
		t.Fatal("credential envelope shape")
	}
	if p.valid(c, now+60000) {
		t.Fatal("credential lifetime extended")
	}
	p.Origin = "https://beta.example.org"
	if p.valid(c, now) {
		t.Fatal("credential moved to another host")
	}
	p.Origin = origin
	p.Action = "network.bootstrap"
	if p.valid(c, now) {
		t.Fatal("credential gained admin scope")
	}
}
func TestOpenSSHRule(t *testing.T) {
	s := Service{Instance: testID, Type: "openssh", Destination: "10.0.0.5", Name: "node.example.internal", Port: 22, Protocol: "tcp", Direction: "ingress"}
	if !s.valid() {
		t.Fatal("ordinary OpenSSH unavailable")
	}
	s.Port = 22022
	if s.valid() {
		t.Fatal("legacy SSH proxy accepted")
	}
	s.Port = 22
	s.Certificate = testID
	if s.valid() {
		t.Fatal("TLS certificate treated as host identity")
	}
}
