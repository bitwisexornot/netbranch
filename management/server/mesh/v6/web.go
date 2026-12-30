// web.go|management/server/mesh/v6/web.go|rev 6.0.1
package v6

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	mesh "github.com/bitwisexornot/netbranch/shared/mesh"
)

const adminCookie = "__Host-nb-admin"

type webPeer struct {
	ID, Label, Address, Site, Operation string
}
type webView struct {
	Draft                                           webDraft
	Peers                                           []webPeer
	Title, Join, Code, Label, CSRF, Subject, Invite string
	Operation, Invitation, Notice                   string
	ReadOnly                                        bool
	Generation                                      int64
	All                                             bool
}

var webPage = template.Must(template.New("nb").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · NetBranch</title>
<style>body{background:#f2f5f9;color:#15243a;font:17px/1.55 system-ui;margin:8vh auto;max-width:36rem;padding:1.5rem}
main{background:white;padding:2rem;border-radius:1rem}small{color:#14685f;font-weight:700}button{padding:.7rem 1rem;background:#145750;color:white;border:0;border-radius:.4rem;font:inherit;cursor:pointer}form{margin:1rem 0}code{overflow-wrap:anywhere}strong{letter-spacing:.12em}</style>
<main><small>NETBRANCH / PRIVATE</small><h1>{{.Title}}</h1>
{{if .Notice}}<p>{{.Notice}}</p><a href="/">Return to Site Manager</a>{{else if .Invite}}<p>Copy this invitation once to the server’s private build.invite file. Close this page when finished.</p><code>{{.Invite}}</code><p><a href="/">Return to Site Manager</a></p>
{{else if .Subject}}
<p>Signed in as <code>{{.Subject}}</code></p>
<p>The default applies to enrolled peers in Private. LAN publication and administrative access are separate.</p>
{{if not .ReadOnly}}<form action="/policy" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="generation" value="{{.Generation}}">
<input type="hidden" name="operation_id" value="{{.Operation}}"><label><input type="checkbox" name="allow" value="yes" {{if .All}}checked{{end}}> Allow all peers to reach one another</label><p><button>Save</button></p></form>
<form action="/invite" method="post"><input type="hidden" name="operation_id" value="{{.Invitation}}"><input type="hidden" name="generation" value="{{.Generation}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Gateway site, if needed <input type="number" min="0" max="254" name="site"></label><p><button>Create server invitation</button></p></form>{{else}}<p>Inventory only. Sign out to use a management account.</p>{{end}}
{{if .Draft.ID}}<section><h2>Pending approval</h2>
<p>Review the saved change. Continuing opens a fresh sign-in for this action.</p>
<p><code>{{.Draft.Description}}</code></p>
<form action="/resume/{{.Draft.ID}}" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Resume approval</button></form>
<form action="/discard/{{.Draft.ID}}" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Discard change</button></form></section>{{end}}
<h2>Enrolled devices</h2>
{{range .Peers}}<article><b>{{.Label}}</b> · <code>{{.Address}}</code>{{if .Site}} · Site {{.Site}}{{end}}
{{if not $.ReadOnly}}<details><summary>Remove device</summary><form method="post" action="/withdraw">
<input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="operation_id" value="{{.Operation}}">
<input type="hidden" name="peer" value="{{.ID}}"><input type="hidden" name="generation" value="{{$.Generation}}">
<button>Confirm removal</button></form></details>{{end}}</article>{{else}}<p>No enrolled devices.</p>{{end}}
<form action="/auth/logout" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign out</button></form>
{{else if .Join}}<p>Confirm that <b>{{.Label}}</b> shows this code on the device in front of you.</p>
<p><strong>{{.Code}}</strong></p><p>Only approve a device you recognize.</p>
<form method="post" action="/join/{{.Join}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Codes match · Sign in with WAVE</button></form>
{{else if .CSRF}}<form method="post" action="/auth/wave/start"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign in with WAVE</button></form><form method="post" action="/auth/wave/read"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>View inventory only</button></form>
{{else}}<p>Device approval is complete. You may close this tab.</p>{{end}}</main></html>`))

func page(w http.ResponseWriter, v webView) {
	// Navigation POSTs under no-referrer carry Origin: null. Keep the
	// initiating origin available without sending a URL path or query.
	if v.CSRF != "" {
		w.Header().Set("Referrer-Policy", "strict-origin")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = webPage.Execute(w, v)
}
func browserToken(r *http.Request, name string) string {
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 {
		return ""
	}
	s := cookies[0].Value
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 || len(s) != 43 {
		return ""
	}
	return s
}
func csrf(value, path string) string {
	h := sha256.Sum256([]byte("netbranch/web/1:" + path + ":" + value))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, MaxAge: -1, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}
func mutation(w http.ResponseWriter, r *http.Request, origin, value, path string) bool {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" || value == "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin || r.URL.RawQuery != "" {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.ParseForm() != nil || len(r.PostForm["csrf"]) != 1 || subtle.ConstantTimeCompare([]byte(csrf(value, path)), []byte(r.PostForm.Get("csrf"))) != 1 {
		return false
	}
	for k, v := range r.PostForm {
		op := r.URL.Path == "/policy" || r.URL.Path == "/invite" || r.URL.Path == "/withdraw"
		if len(v) != 1 || !(k == "csrf" || op && (k == "operation_id" || k == "generation") || k == "site" && r.URL.Path == "/invite" || k == "peer" && r.URL.Path == "/withdraw" || k == "allow" && r.URL.Path == "/policy") {
			return false
		}
	}
	return true
}

// RegisterWeb mounts only the reviewed coordinator routes. TLS terminates at
// the local reverse proxy. The configured public host remains mandatory.
func (c *Coordinator) RegisterWeb(mux *http.ServeMux) {
	for _, pattern := range []string{"GET /{$}", "GET /join/{id}", "POST /join/{id}", "POST /auth/wave/start",
		"GET " + browser.CallbackPath, "GET /approved", "GET /cancelled", "GET /changed", "GET /restart", "GET /result/{id}", "POST /auth/wave/read",
		"POST /resume/{id}", "POST /discard/{id}", "GET /continue/{id}", "GET /api/v6/{collection}", "GET /api/v6/operations/{id}", "POST /api/v6/operations", "POST /auth/logout", "POST /policy", "POST /invite", "POST /withdraw"} {
		mux.HandleFunc(pattern, c.web)
	}
}

func (c *Coordinator) web(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Permit the documented same-origin JSON API. Scripts remain blocked by
	// default-src and only the sign-in form may navigate to the WAVE issuer.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' "+c.binding.Issuer)
	deny := func() {
		http.Error(w, "Request expired or not authorized. Return to the initiating device or sign in again.", 403)
	}
	unavailable := func() { http.Error(w, "Service unavailable. Retry from Site Manager.", 503) }
	if "https://"+r.Host != c.binding.Origin || r.URL.RawPath != "" || r.Method == "HEAD" || r.URL.Path != browser.CallbackPath && r.URL.RawQuery != "" {
		deny()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	admin := browserToken(r, adminCookie)
	attempt := browserToken(r, browser.CookieName)
	p := r.URL.Path
	if strings.HasPrefix(p, "/api/v6/") {
		c.api(ctx, w, r, admin)
		return
	}
	if strings.HasPrefix(p, "/continue/") || strings.HasPrefix(p, "/resume/") || strings.HasPrefix(p, "/discard/") {
		c.navigateDraft(w, r.WithContext(ctx), admin, attempt)
		return
	}
	switch p {
	case "/approved":
		page(w, webView{Title: "Device approved"})
	case "/cancelled":
		page(w, webView{Title: "Sign-in cancelled", Notice: "No change was made. You can return to the initiating device."})
	case "/changed":
		page(w, webView{Title: "Network changed", Notice: "Review the current network before submitting a new change."})
	case "/restart":
		page(w, webView{Title: "Restart sign-in", Notice: "Sign-in could not finish. Start again from Site Manager or from your device. Check existing receipts before repeating a change."})
	case browser.CallbackPath:
		if attempt == "" {
			deny()
			return
		}
		if check := c.current(ctx); check != nil {
			if errors.Is(check, ErrUnavailable) {
				unavailable()
			} else {
				deny()
			}
			return
		}
		g, err := c.auth.CompleteLogin(ctx, browser.PostgresPending{DB: c.db}, r)
		if err != nil {
			if errors.Is(err, browser.ErrDenied) {
				clearCookie(w, browser.CookieName)
				c.cancelStepUp(ctx, attempt, g.ContinuationID)
				http.Redirect(w, r, "/cancelled", 303)
				return
			}
			if errors.Is(err, browser.ErrCallback) {
				deny()
				return
			}
			clearCookie(w, browser.CookieName)
			http.Redirect(w, r, "/restart", 303)
			return
		}
		target := "/"
		switch g.Claims.Scope {
		case browser.Join:
			err = c.approve(ctx, g)
			target = "/approved"
		case browser.Manage, browser.Read:
			if g.StepUp {
				var o operation
				o, err = c.finishStepUp(ctx, w, admin, attempt, g)
				if o.Action == "invitation.create" {
					target = "/result/" + o.ID
				}
			} else {
				err = c.openAdmin(ctx, w, admin, g)
			}
		default:
			err = ErrDenied
		}
		clearCookie(w, browser.CookieName)
		if err != nil {
			c.cancelStepUp(ctx, attempt, g.ContinuationID)
			c.revoke(ctx, g.AccessToken)
			if errors.Is(err, ErrConflict) {
				http.Redirect(w, r, "/changed", 303)
				return
			}
			http.Redirect(w, r, "/restart", 303)
			return
		}
		http.Redirect(w, r, target, 303)
	case "/auth/logout", "/invite", "/policy", "/withdraw":
		if !mutation(w, r, c.binding.Origin, admin, "admin") {
			deny()
			return
		}
		if p == "/auth/logout" {
			if err := c.endSession(ctx, admin, attempt); err != nil {
				unavailable()
				return
			}
			clearCookie(w, adminCookie)
			clearCookie(w, browser.CookieName)
			http.Redirect(w, r, "/", 303)
			return
		}
		actor, err := c.inspectAdmin(ctx, admin, true, true)
		if errors.Is(err, ErrUnavailable) {
			unavailable()
			return
		}
		if err != nil {
			deny()
			return
		}
		gen, err := strconv.ParseInt(r.PostForm.Get("generation"), 10, 64)
		if err != nil || gen < 1 || r.PostForm.Has("allow") && r.PostForm.Get("allow") != "yes" {
			deny()
			return
		}
		o := operation{ID: r.PostForm.Get("operation_id"), Action: "invitation.create", Resource: c.networkID, Revision: gen}
		if p == "/withdraw" {
			o.Action = "peer.revoke"
			o.Resource = r.PostForm.Get("peer")
		} else if s := r.PostForm.Get("site"); p == "/invite" && s != "" {
			n, e := strconv.Atoi(s)
			if e != nil || strconv.Itoa(n) != s {
				deny()
				return
			}
			o.Payload.Site = &n
		} else if p == "/policy" {
			all := r.PostForm.Has("allow")
			o.Action = "policy.save"
			o.Payload.All = &all
		}
		if !o.valid(c.networkID) {
			deny()
			return
		}
		target := "/"
		if o.sensitive() && !actor.recent() {
			target, err = c.startStepUp(ctx, w, actor, o)
		} else {
			_, err = c.applyOperation(ctx, actor, o, nil)
			if p == "/invite" {
				target = "/result/" + o.ID
			}
		}
		if errors.Is(err, ErrConflict) {
			http.Error(w, "The network changed. Reload Site Manager and review the request.", 409)
			return
		}
		if errors.Is(err, ErrUnavailable) {
			unavailable()
			return
		}
		if err != nil {
			deny()
			return
		}
		http.Redirect(w, r, target, 303)

	case "/":
		actor, err := c.inspectAdmin(ctx, admin, false, true)
		if err == nil {
			op, e := mesh.NewID()
			invite, ie := mesh.NewID()
			if e != nil || ie != nil {
				unavailable()
				return
			}
			view := webView{Title: "Site Manager", Subject: actor.Subject, Operation: op, Invitation: invite, ReadOnly: actor.Scope != browser.Manage, CSRF: csrf(admin, "admin")}
			err = c.db.QueryRowContext(ctx, `SELECT n.generation,p.bidirectional_allow_all FROM netbranch_v6.network n
      JOIN netbranch_v6.policy p ON p.network=n.id WHERE n.id=$1 AND n.enabled`, c.networkID).Scan(&view.Generation, &view.All)
			if err != nil {
				unavailable()
				return
			}
			if !view.ReadOnly {
				view.Draft, err = c.selectDraft(ctx, actor, "", "")
				if err != nil && !errors.Is(err, ErrDenied) {
					unavailable()
					return
				}
			}
			if err = c.fillPeers(ctx, &view); err != nil {
				unavailable()
				return
			}
			page(w, view)
			return
		}
		if errors.Is(err, ErrUnavailable) {
			unavailable()
			return
		}
		if admin != "" {
			clearCookie(w, adminCookie)
		}
		ck := browser.NewCookie()
		http.SetCookie(w, ck)
		page(w, webView{Title: "Site Manager", CSRF: csrf(ck.Value, "manage")})
	default:
		id := r.PathValue("id")
		if strings.HasPrefix(p, "/result/") {
			actor, err := c.inspectAdmin(ctx, admin, false, true)
			if errors.Is(err, ErrUnavailable) {
				unavailable()
				return
			}
			if err != nil {
				deny()
				return
			}
			value, err := c.takeInvitation(ctx, actor, id)
			if errors.Is(err, ErrUnavailable) {
				unavailable()
				return
			}
			if err != nil {
				deny()
				return
			}
			page(w, webView{Title: "Add a server", Invite: value})
			return
		}
		if strings.HasPrefix(p, "/join/") {
			if !mesh.ValidID(id) {
				deny()
				return
			}
			if r.Method == "GET" {
				view := webView{Title: "Join Private", Join: id, Code: reviewCode(id)}
				err := c.db.QueryRowContext(ctx, `SELECT a.label FROM netbranch_v6.admission a JOIN netbranch_v6.network n
     ON a.network=n.id WHERE a.id=$1 AND a.network=$2 AND n.enabled AND NOT a.revoked AND a.subject IS NULL
     AND a.expires_at>clock_timestamp() AND NOT EXISTS(SELECT FROM netbranch_v6.machine m WHERE m.admission=a.id)`, id, c.networkID).Scan(&view.Label)
				if err != nil {
					deny()
					return
				}
				ck := browser.NewCookie()
				http.SetCookie(w, ck)
				view.CSRF = csrf(ck.Value, id)
				page(w, view)
				return
			}
		}
		action := "manage"
		if id != "" {
			action = id
		}
		if !mutation(w, r, c.binding.Origin, attempt, action) {
			deny()
			return
		}
		ck := browser.NewCookie()
		var next string
		var err error
		if id != "" {
			next, err = c.StartLogin(ctx, id, ck.Value)
		} else {
			if err = c.current(ctx); err == nil {
				var op string
				if op, err = mesh.NewID(); err == nil {
					scope := browser.Manage
					if p == "/auth/wave/read" {
						scope = browser.Read
					}
					next, err = c.auth.StartLogin(ctx, browser.PostgresPending{DB: c.db}, c.binding, ck.Value, browser.Login{ContinuationID: op, Scope: scope})
				}
			}
		}
		if err != nil {
			deny()
			return
		}
		http.SetCookie(w, ck)
		http.Redirect(w, r, next, 303)
	}
}

func (c *Coordinator) fillPeers(ctx context.Context, v *webView) error {
	rows, err := c.db.QueryContext(ctx, `SELECT p.id::text,p.label,host(p.address),coalesce(m.gateway_site::text,'')
    FROM netbranch_v6.peer p JOIN netbranch_v6.admission a ON p.admission=a.id LEFT JOIN netbranch_v6.machine m ON m.admission=a.id
    WHERE a.network=$1 AND NOT a.revoked ORDER BY p.address LIMIT 500`, c.networkID)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var p webPeer
		if rows.Scan(&p.ID, &p.Label, &p.Address, &p.Site) != nil {
			return ErrUnavailable
		}
		if p.Operation, err = mesh.NewID(); err != nil {
			return ErrUnavailable
		}
		v.Peers = append(v.Peers, p)
	}
	return rows.Err()
}
