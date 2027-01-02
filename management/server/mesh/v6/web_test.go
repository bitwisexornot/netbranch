// web_test.go|management/server/mesh/v6/web_test.go|rev 6.1.1
package v6

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
)

func TestAnonymousSiteManager(t *testing.T) {
	const origin = "https://connect.example.org"
	c := Coordinator{binding: browser.Connection{Origin: origin, Issuer: "https://login.example.org"}}
	mux := http.NewServeMux()
	c.RegisterWeb(mux)
	request := func(r *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	view := request(httptest.NewRequest(http.MethodGet, origin+"/", nil))
	const policy = "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://login.example.org"
	if view.Header().Get("Content-Security-Policy") != policy {
		t.Fatal("expected same-origin API access, blocked scripts and issuer-only external form destination")
	}
	if view.Code != http.StatusOK || view.Header().Get("Cache-Control") != "no-store" ||
		view.Header().Get("Referrer-Policy") != "strict-origin" || !strings.Contains(view.Body.String(), "Sign in with WAVE") ||
		strings.Contains(view.Body.String(), "/policy") || strings.Contains(view.Body.String(), "/invite") {
		t.Fatal("anonymous landing page or private cache controls")
	}
	cookies := view.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != browser.CookieName || !cookies[0].Secure || !cookies[0].HttpOnly ||
		!strings.Contains(view.Body.String(), csrf(cookies[0].Value, "manage")) {
		t.Fatal("browser-bound sign-in form")
	}
	for _, bad := range []string{"https://other.example.org/", origin + "/?unexpected=yes", origin + "/join/invalid", origin + browser.CallbackPath + "?code=unbound"} {
		if got := request(httptest.NewRequest(http.MethodGet, bad, nil)); got.Code != http.StatusForbidden || got.Header().Get("Location") != "" {
			t.Fatal("unexpected origin or unauthenticated callback accepted")
		}
	}
	for _, path := range []string{"/auth/wave/start", "/policy", "/auth/logout", "/withdraw", "/invite"} {
		r := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(url.Values{"csrf": {"incorrect"}}.Encode()))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookies[0])
		r.AddCookie(&http.Cookie{Name: adminCookie, Value: cookies[0].Value})
		if got := request(r); got.Code != http.StatusForbidden || got.Header().Get("Location") != "" {
			t.Fatal("incorrect CSRF token accepted", path)
		}
	}
	valid := url.Values{"csrf": {csrf(cookies[0].Value, "manage")}}
	r := httptest.NewRequest(http.MethodPost, origin+"/auth/wave/start", strings.NewReader(valid.Encode()))
	r.Header.Set("Origin", "https://other.example.org")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookies[0])
	if got := request(r); got.Code != http.StatusForbidden {
		t.Fatal("incorrect posting origin accepted")
	}
}

func TestSiteManagerViews(t *testing.T) {
	render := func(v webView, want, absent []string) {
		t.Helper()
		w := httptest.NewRecorder()
		page(w, v)
		body := w.Body.String()
		for _, s := range append(want, `data-bs-theme="dark"`, `@layer adminlte`, "</html>") {
			if !strings.Contains(body, s) {
				t.Errorf("%s missing %q", v.Title, s)
			}
		}
		for _, s := range append(absent, "<script", "<iframe", "<img ", "<link ", "<unsafe>", "ZgotmplZ") {
			if strings.Contains(body, s) {
				t.Errorf("%s included %q", v.Title, s)
			}
		}
		if strings.Count(body, "<form ") != strings.Count(body, `name="csrf" value="test-token"`) ||
			strings.Count(body, "<form ") != strings.Count(body, `method="post"`) {
			t.Error("all forms must retain the original CSRF value and POST")
		}
	}
	management := []string{`action="/invite"`, `action="/policy"`, `action="/withdraw"`, `action="/resume/draft"`, `action="/discard/draft"`}
	v := webView{Title: "Site Manager", Subject: "Example <unsafe>", CSRF: "test-token", Generation: 12, Operation: "policy-id", Invitation: "invite-id",
		Draft: webDraft{ID: "draft", Description: "request <unsafe>"}, All: true,
		Peers: []webPeer{{ID: "peer-a", Label: "desk <unsafe>", Address: "100.64.0.1", Operation: "op-a"}, {ID: "peer-b", Label: "gateway", Address: "100.64.0.2", Site: "0", Operation: "op-b"}}}
	if v.GatewayCount() != 1 {
		t.Fatal("site zero must count as a gateway")
	}
	render(v, append(management, `action="/auth/logout"`, "request &lt;unsafe&gt;", "desk &lt;unsafe&gt;", "Example &lt;unsafe&gt;", "Site 0", `name="peer" value="peer-a"`, `name="operation_id" value="op-a"`, `name="generation" value="12"`, `value="invite-id"`, `value="policy-id"`, `value="yes" checked`), nil)
	v.ReadOnly = true
	render(v, []string{"Inventory only", `action="/auth/logout"`, "100.64.0.1"}, append(management, "request &lt;unsafe&gt;", "Remove device", "op-a", "invite-id", "policy-id"))
	v.Peers = nil
	v.All = false
	render(v, []string{"No enrolled devices.", "Isolated"}, management)
	render(webView{Title: "Site Manager", CSRF: "test-token"}, []string{`action="/auth/wave/start"`, `action="/auth/wave/read"`}, append(management, "Enrolled devices"))
	render(webView{Title: "Join Private", CSRF: "test-token", Join: "demo", Label: "desk <unsafe>", Code: "ABCD-1234"}, []string{`action="/join/demo"`, "ABCD-1234", "desk &lt;unsafe&gt;"}, management)
	render(webView{Title: "Add a server", Invite: "NBI1.<unsafe>"}, []string{"NBI1.&lt;unsafe&gt;", "build.invite"}, []string{"<form "})
	render(webView{Title: "Device approved"}, []string{"Device approval is complete"}, []string{"<form "})
	render(webView{Title: "Restart sign-in", Notice: "Try again"}, []string{"Return to Site Manager", "Try again"}, []string{"<form "})
}

func TestSiteTemplateBoundary(t *testing.T) {
	const page = "<style>{{stylesheet}}</style><p>{{.}}</p>"
	for _, css := range []string{"{{.}}", "</StYlE>"} {
		if _, err := parseSite(page, css); err == nil {
			t.Fatal("unexpected executable template content in stylesheet")
		}
	}
	tmpl, err := parseSite(page, ".label{color:red}")
	if err != nil {
		t.Fatal(err)
	}
	var rendered strings.Builder
	if err := tmpl.Execute(&rendered, "<label>"); err != nil {
		t.Fatal(err)
	}
	if rendered.String() != "<style>.label{color:red}</style><p>&lt;label&gt;</p>" {
		t.Fatal("stylesheet or label escaped in the wrong context")
	}
}
