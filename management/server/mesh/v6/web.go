// web.go|management/server/mesh/v6/web.go|rev 4.1.0
package v6

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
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

type webView struct {
	Title, Join, Code, Label, CSRF, Subject, Invite string
	Generation                                      int64
	All                                             bool
}

var webPage = template.Must(template.New("nb").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · NetBranch</title>
<style>body{background:#f2f5f9;color:#15243a;font:17px/1.55 system-ui;margin:8vh auto;max-width:36rem;padding:1.5rem}
main{background:white;padding:2rem;border-radius:1rem}small{color:#14685f;font-weight:700}button{padding:.7rem 1rem;background:#145750;color:white;border:0;border-radius:.4rem;font:inherit;cursor:pointer}form{margin:1rem 0}code{overflow-wrap:anywhere}strong{letter-spacing:.12em}</style>
<main><small>NETBRANCH / PRIVATE</small><h1>{{.Title}}</h1>
{{if .Invite}}<p>Copy this invitation once to the server’s private build.invite file. Close this page when finished.</p><code>{{.Invite}}</code><p><a href="/">Return to Site Manager</a></p>
{{else if .Subject}}
<p>Signed in as <code>{{.Subject}}</code></p>
<p>The default applies to enrolled peers in Private. LAN publication and administrative access are separate.</p>
<form action="/policy" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="generation" value="{{.Generation}}">
<label><input type="checkbox" name="allow" value="yes" {{if .All}}checked{{end}}> Allow all peers to reach one another</label><p><button>Save</button></p></form>
<form action="/invite" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Create server invitation</button></form>
<form action="/auth/logout" method="post"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign out</button></form>
{{else if .Join}}<p>Confirm that <b>{{.Label}}</b> shows this code on the device in front of you.</p>
<p><strong>{{.Code}}</strong></p><p>Only approve a device you recognize.</p>
<form method="post" action="/join/{{.Join}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Codes match · Sign in with WAVE</button></form>
{{else if .CSRF}}<form method="post" action="/auth/wave/start"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Sign in with WAVE</button></form>
{{else}}<p>Device approval is complete. You may close this tab.</p>{{end}}</main></html>`))

func page(w http.ResponseWriter, v webView) {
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
		if len(v) != 1 || (k != "csrf" && (r.URL.Path != "/policy" || (k != "generation" && k != "allow"))) {
			return false
		}
	}
	return true
}
func (c *Coordinator) openAdmin(ctx context.Context, w http.ResponseWriter, g browser.Grant) error {
	cl := g.Claims
	if cl.Scope != browser.Manage || cl.ClientID != c.binding.ClientID || cl.OrganizationID != c.binding.OrganizationID || cl.Issuer != c.binding.Issuer || !cl.Active || cl.Subject == "" || cl.MFATime <= 0 || time.Since(time.Unix(cl.MFATime, 0)) > browser.MaxMFAAge {
		return ErrDenied
	}
	ck := browser.NewCookie()
	ck.Name = adminCookie
	h := sha256.Sum256([]byte(ck.Value))
	ciphertext := c.wrap.Seal(nil, nil, []byte(g.AccessToken), h[:])
	_, err := c.db.ExecContext(ctx, `WITH expired AS (DELETE FROM netbranch_v6.web_session WHERE
 expires_at<=clock_timestamp() OR active_at<=clock_timestamp()-interval '2 hours')
 INSERT INTO netbranch_v6.web_session(digest,network,subject,encrypted_grant,expires_at)
 VALUES($1,$2,$3,$4,least($5,clock_timestamp()+interval '12 hours'))`, h[:], c.networkID, cl.Subject, ciphertext, g.Expires)
	if err != nil {
		return ErrUnavailable
	}
	http.SetCookie(w, ck)
	return nil
}
func (c *Coordinator) session(ctx context.Context, binding string, logout bool) (string, error) {
	if binding == "" {
		return "", ErrDenied
	}
	h := sha256.Sum256([]byte(binding))
	var subject string
	var enc []byte
	q := `UPDATE netbranch_v6.web_session SET active_at=clock_timestamp()
 WHERE digest=$1 AND network=$2 AND expires_at>clock_timestamp()
 AND active_at>clock_timestamp()-interval '2 hours' RETURNING subject,encrypted_grant`
	if logout {
		q = `DELETE FROM netbranch_v6.web_session WHERE digest=$1 AND network=$2 RETURNING subject,encrypted_grant`
	}
	if err := c.db.QueryRowContext(ctx, q, h[:], c.networkID).Scan(&subject, &enc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrDenied
		}
		return "", ErrUnavailable
	}
	secret, err := c.wrap.Open(nil, nil, enc, h[:])
	if err != nil {
		return "", ErrDenied
	}
	defer clear(secret)
	if logout {
		c.revoke(ctx, string(secret))
		return "", nil
	}
	if err := c.current(ctx); err != nil {
		return "", err
	}
	claims, err := c.auth.Introspect(ctx, string(secret), c.binding.OrganizationID, subject, browser.Manage)
	if err != nil {
		if !errors.Is(err, browser.ErrInactive) {
			return "", ErrUnavailable
		}
		return "", ErrDenied
	}
	if claims.MFATime <= 0 || time.Since(time.Unix(claims.MFATime, 0)) > browser.MaxMFAAge {
		return "", ErrDenied
	}
	return subject, nil
}

func (c *Coordinator) setPolicy(ctx context.Context, subject string, generation int64, value bool) error {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	var next int64
	err = tx.QueryRowContext(ctx, `UPDATE netbranch_v6.network SET generation=generation+1
 WHERE id=$1 AND generation=$2 AND enabled RETURNING generation`, c.networkID, generation).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	res, err := tx.ExecContext(ctx, `UPDATE netbranch_v6.policy SET bidirectional_allow_all=$1 WHERE network=$2`, value, c.networkID)
	if err != nil {
		return ErrUnavailable
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO netbranch_v6.policy_action(network,generation,subject,allow_all) VALUES ($1,$2,$3,$4)`, c.networkID, next, subject, value); err != nil {
		return ErrUnavailable
	}
	return tx.Commit()
}

// RegisterWeb mounts only the reviewed coordinator routes. TLS terminates at
// the local reverse proxy. The configured public host remains mandatory.
func (c *Coordinator) RegisterWeb(mux *http.ServeMux) {
	for _, pattern := range []string{"GET /{$}", "GET /join/{id}", "POST /join/{id}", "POST /auth/wave/start",
		"GET " + browser.CallbackPath, "GET /approved", "POST /auth/logout", "POST /policy", "POST /invite"} {
		mux.HandleFunc(pattern, c.web)
	}
}

func (c *Coordinator) web(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' "+c.binding.Issuer)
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
	switch p {
	case "/approved":
		page(w, webView{Title: "Device approved"})
	case browser.CallbackPath:
		if attempt == "" || c.current(ctx) != nil {
			deny()
			return
		}
		g, err := c.auth.CompleteLogin(ctx, browser.PostgresPending{DB: c.db}, r)
		if err != nil {
			deny()
			return
		}
		target := "/"
		switch g.Claims.Scope {
		case browser.Join:
			err = c.approve(ctx, g)
			target = "/approved"
		case browser.Manage:
			err = c.openAdmin(ctx, w, g)
		default:
			err = ErrDenied
		}
		clearCookie(w, browser.CookieName)
		if err != nil {
			c.revoke(ctx, g.AccessToken)
			deny()
			return
		}
		http.Redirect(w, r, target, 303)
	case "/auth/logout", "/invite", "/policy":
		if !mutation(w, r, c.binding.Origin, admin, "admin") {
			deny()
			return
		}
		if p == "/auth/logout" {
			if _, err := c.session(ctx, admin, true); errors.Is(err, ErrUnavailable) {
				unavailable()
				return
			}
			clearCookie(w, adminCookie)
			clearCookie(w, browser.CookieName)
			if attempt != "" {
				_ = (browser.PostgresPending{DB: c.db}).Cancel(ctx, sha256.Sum256([]byte(attempt)))
			}
			http.Redirect(w, r, "/", 303)
			return
		}
		subject, err := c.session(ctx, admin, false)
		if err != nil {
			deny()
			return
		}
		if p == "/invite" {
			value, err := c.Invite(ctx)
			if err != nil {
				deny()
				return
			}
			page(w, webView{Title: "Add a server", Invite: value})
			return
		}
		generation, err := strconv.ParseInt(r.PostForm.Get("generation"), 10, 64)
		if err != nil || generation < 1 || r.PostForm.Has("allow") && r.PostForm.Get("allow") != "yes" {
			deny()
			return
		}
		if err = c.setPolicy(ctx, subject, generation, r.PostForm.Has("allow")); errors.Is(err, ErrConflict) {
			http.Error(w, "The network changed. Reload Site Manager and review the policy.", 409)
			return
		} else if err != nil {
			unavailable()
			return
		}
		http.Redirect(w, r, "/", 303)
	case "/":
		subject, err := c.session(ctx, admin, false)
		if err == nil {
			view := webView{Title: "Site Manager", Subject: subject, CSRF: csrf(admin, "admin")}
			err = c.db.QueryRowContext(ctx, `SELECT n.generation,p.bidirectional_allow_all FROM netbranch_v6.network n
      JOIN netbranch_v6.policy p ON p.network=n.id WHERE n.id=$1 AND n.enabled`, c.networkID).Scan(&view.Generation, &view.All)
			if err != nil {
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
					next, err = c.auth.StartLogin(ctx, browser.PostgresPending{DB: c.db}, c.binding, ck.Value, browser.Login{ContinuationID: op, Scope: browser.Manage})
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
