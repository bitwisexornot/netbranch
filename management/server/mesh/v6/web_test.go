// web_test.go|management/server/mesh/v6/web_test.go|rev 6.0.1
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
