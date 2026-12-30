// operation_test.go|management/server/mesh/v6/operation_test.go|rev 6.0.1
package v6

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
)

func TestTypedOperation(t *testing.T) {
	n := id(t)
	raw := `{"action":"policy.save","operation_id":"` + id(t) + `","resource_id":"` + n + `","expected_revision":1,"payload":{"allow_all":false}}`
	o, e := parseOperation([]byte(raw), n)
	if e != nil || o.sensitive() {
		t.Fatal("policy reduction", e)
	}
	for _, bad := range []string{
		raw + "{}", strings.Replace(raw, "false", "null", 1),
		strings.Replace(raw, "false", `true,"allow_all":false`, 1), strings.Replace(raw, "false", `true,"site":0`, 1),
		strings.Replace(raw, "expected_revision", "expected_Revision", 1), strings.Replace(raw, n, id(t), 1),
		strings.Replace(raw, "policy.save", "cluster.promote", 1), strings.Replace(raw, "false", `"false"`, 1),
	} {
		if _, e := parseOperation([]byte(bad), n); !errors.Is(e, errInput) {
			t.Fatal("invalid operation accepted")
		}
	}
	for _, i := range []int{-1, 0, 1, 254, 255} {
		o.Action = "invitation.create"
		o.Payload = mutationPayload{Site: &i}
		if o.valid(n) != (i >= 0 && i < 255) || !o.sensitive() {
			t.Fatal("site bounds")
		}
	}
}

type adminIssuer struct {
	authority
	claims          browser.Claims
	denied, offline bool
	pending         browser.Pending
	abortStart      bool
}

func (f *adminIssuer) StartLogin(ctx context.Context, db browser.PendingStore, conn browser.Connection, binding string, l browser.Login) (string, error) {
	// A fake issuer must still persist the real unique pending record. A
	// redirect alone cannot exercise abandoned authorization recovery.
	p := browser.Pending{Login: l, StateDigest: sha256.Sum256([]byte(browser.NewCookie().Value)),
		BindingDigest: sha256.Sum256([]byte(binding)), ClientID: conn.ClientID, OrganizationID: conn.OrganizationID,
		Issuer: conn.Issuer, RedirectURI: conn.Origin + browser.CallbackPath, Verifier: browser.NewCookie().Value,
		Expires: time.Now().Add(browser.LoginLifetime)}
	if err := db.Save(ctx, p); err != nil {
		return "", err
	}
	if f.abortStart {
		return "", browser.ErrRemote
	}
	f.pending = p
	return "https://login.example.org/authorize", nil
}
func (f *adminIssuer) Introspect(_ context.Context, token, org, subject, scope string) (browser.Claims, error) {
	if f.denied || token == "" || f.claims.Subject != subject || f.claims.OrganizationID != org || f.claims.Scope != scope {
		return browser.Claims{}, browser.ErrInactive
	}
	return f.claims, nil
}
func (f *adminIssuer) Revoke(context.Context, string) error {
	if f.offline {
		return browser.ErrRemote
	}
	return nil
}

// Runs under the same restricted management role and TLS writer as the live
// registration and concurrency tests. The owner only advances fixture clocks.
func exerciseOperations(t *testing.T, base, standby *Coordinator, db *sql.DB) {
	t.Helper()
	c, other := *base, *standby
	ctx := t.Context()
	cl := browser.Claims{Active: true, Issuer: c.binding.Issuer, OrganizationID: c.binding.OrganizationID,
		ClientID: c.binding.ClientID, Subject: "operator", Scope: browser.Manage, MFATime: time.Now().Add(-90 * time.Minute).Unix(), Expires: time.Now().Add(6 * time.Hour).Unix()}
	f := &adminIssuer{authority: c.auth, claims: cl}
	c.auth, other.auth = f, f
	grant := browser.Grant{AccessToken: id(t), Claims: cl, Expires: time.Unix(cl.Expires, 0)}
	w := httptest.NewRecorder()
	if err := c.openAdmin(ctx, w, "", grant); err != nil {
		t.Fatal("admin login", err)
	}
	binding := w.Result().Cookies()[0].Value
	a, e := other.inspectAdmin(ctx, binding, false, true)
	if e != nil || a.recent() {
		t.Fatal("ordinary reads with older MFA", e)
	}
	for name := range collections {
		req := httptest.NewRequest("GET", "https://connect.example.org/api/v6/"+name, nil)
		req.SetPathValue("collection", name)
		data, e := other.readAPI(ctx, req, a)
		if e != nil {
			t.Fatal(name, e)
		}
		raw, e := json.Marshal(data)
		if e != nil || !strings.Contains(string(raw), c.networkID) {
			t.Fatal("missing network", name)
		}
	}
	var gen int64
	if e = db.QueryRowContext(ctx, "SELECT generation FROM netbranch_v6.network").Scan(&gen); e != nil {
		t.Fatal(e)
	}
	off := false
	o := operation{ID: id(t), Action: "policy.save", Revision: gen, Resource: c.networkID, Payload: mutationPayload{All: &off}}
	result, e := c.applyOperation(ctx, a, o, nil)
	if e != nil || result.Generation != gen+1 {
		t.Fatal("save failed", e)
	}
	replay, e := other.applyOperation(ctx, a, o, nil)
	if e != nil || replay != result {
		t.Fatal("lost reply recovery", e)
	}
	o.Action = "policy.remove"
	o.Payload = mutationPayload{}
	if _, e = c.applyOperation(ctx, a, o, nil); e != ErrConflict {
		t.Fatal("changed body accepted", e)
	}
	o = operation{ID: id(t), Action: "invitation.create", Resource: c.networkID, Revision: result.Generation}
	if _, e = c.applyOperation(ctx, a, o, nil); e != ErrDenied {
		t.Fatal("stale invitation", e)
	}
	w = httptest.NewRecorder()
	local, e := c.startStepUp(ctx, w, a, o)
	if e != nil || !strings.HasPrefix(local, "/continue/") {
		t.Fatal("local continuation", e)
	}
	attempt := w.Result().Cookies()[0].Value
	stored, e := other.selectDraft(ctx, a, "", "")
	if e != nil || local != "/continue/"+stored.ID {
		t.Fatal("find draft on B", e)
	}
	if _, e = other.authorizationURL(ctx, a, stored.ID, "invalid"); e != ErrDenied {
		t.Fatal("unbound draft")
	}
	if _, e = other.authorizationURL(ctx, a, stored.ID, attempt); e != nil || !f.pending.StepUp || f.pending.ExpectedSubject != a.Subject {
		t.Fatal("authorize draft", e)
	}
	store := browser.PostgresPending{DB: c.db}
	previous := f.pending
	f.abortStart = true
	if _, e = c.authorizationURL(ctx, a, stored.ID, attempt); e != ErrUnavailable {
		t.Fatal("failed renewal not surfaced", e)
	}
	f.abortStart = false
	var kept bool
	if err := c.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM netbranch_browser.pending WHERE state_digest=$1)`, previous.StateDigest[:]).Scan(&kept); err != nil || !kept {
		t.Fatal("failed URL preparation must retain the previous challenge", err)
	}
	if _, e = c.authorizationURL(ctx, a, stored.ID, attempt); e != nil {
		t.Fatal("reload pending authorization", e)
	}
	if _, e = store.Take(ctx, previous.StateDigest, previous.BindingDigest, time.Now()); e != browser.ErrCallback {
		t.Fatal("reloaded page kept an old authorization", e)
	}
	// Close the tab before a callback. Resume must remove exactly the
	// abandoned state before the other coordinator starts a new login.
	abandoned := f.pending
	resume := httptest.NewRequest("POST", c.binding.Origin+"/resume/"+stored.ID, strings.NewReader("csrf="+csrf(binding, "admin")))
	resume.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resume.Header.Set("Origin", c.binding.Origin)
	resume.AddCookie(&http.Cookie{Name: adminCookie, Value: binding})
	mux := http.NewServeMux()
	other.RegisterWeb(mux)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, resume)
	if w.Code != 303 || w.Header().Get("Location") != local || len(w.Result().Cookies()) != 1 {
		t.Fatal("failed continuation recovery", w.Code)
	}
	if _, e = store.Take(ctx, abandoned.StateDigest, abandoned.BindingDigest, time.Now()); e != browser.ErrCallback {
		t.Fatal("resumed request retained the abandoned pending state", e)
	}
	if _, e = c.authorizationURL(ctx, a, stored.ID, attempt); e != ErrDenied {
		t.Fatal("replaced attempt survived")
	}
	attempt = w.Result().Cookies()[0].Value
	if _, e = c.authorizationURL(ctx, a, stored.ID, attempt); e != nil {
		t.Fatal("resume on original node", e)
	}
	current, err := store.Take(ctx, f.pending.StateDigest, f.pending.BindingDigest, time.Now())
	if err != nil || current.ContinuationID != stored.ID || !current.StepUp {
		t.Fatal("missing replacement challenge", err)
	}
	grant.ContinuationID = current.ContinuationID
	grant.AccessToken = id(t)
	grant.StepUp = true
	grant.Claims.MFATime = time.Now().Unix()
	grant.Claims.Subject = "another-operator"
	w = httptest.NewRecorder()
	if _, e = other.finishStepUp(ctx, w, binding, attempt, grant); e != ErrDenied {
		t.Fatal("different subject inherited request", e)
	}
	grant.Claims.Subject = a.Subject
	if _, e = other.finishStepUp(ctx, w, binding, attempt, grant); e != nil {
		t.Fatal("failover continuation", e)
	}
	if _, e = c.inspectAdmin(ctx, binding, false, false); e != ErrDenied {
		t.Fatal("old cookie survived rotation")
	}
	binding = w.Result().Cookies()[0].Value
	a, e = c.inspectAdmin(ctx, binding, false, false)
	if e != nil || !a.recent() {
		t.Fatal("fresh proof", e)
	}
	if invite, e := c.takeInvitation(ctx, a, o.ID); e != nil || !strings.HasPrefix(invite, "NBI1.") {
		t.Fatal("one-time delivery", e)
	}
	if _, e = c.takeInvitation(ctx, a, o.ID); e != ErrDenied {
		t.Fatal("repeated delivery", e)
	}

	o = operation{ID: id(t), Action: "invitation.cancel", Resource: o.ID, Revision: o.Revision + 1}
	if _, e = c.applyOperation(ctx, a, o, nil); e != nil {
		t.Fatal("cancel", e)
	}
	on := true
	o = operation{ID: id(t), Action: "policy.save", Resource: c.networkID, Payload: mutationPayload{All: &on}, Revision: o.Revision + 1}
	if _, e = other.applyOperation(ctx, a, o, nil); e != nil {
		t.Fatal("restore policy", e)
	}
	f.offline = true
	if e = c.endSession(ctx, binding, ""); e != nil {
		t.Fatal("local logout failed", e)
	}
	if _, e = other.inspectAdmin(ctx, binding, false, false); e != ErrDenied {
		t.Fatal("logged out session survived")
	}
	var queued int
	if e = db.QueryRowContext(ctx, "SELECT count(*) FROM netbranch_v6.revocation").Scan(&queued); e != nil || queued < 1 {
		t.Fatal("undelivered grant was lost")
	}
	if _, e = db.ExecContext(ctx, "UPDATE netbranch_v6.revocation SET retry_at=clock_timestamp()"); e != nil {
		t.Fatal(e)
	}
	f.offline = false
	other.retryRevocations(ctx)
	if e = db.QueryRowContext(ctx, "SELECT count(*) FROM netbranch_v6.revocation").Scan(&queued); e != nil || queued != 0 {
		t.Fatal("revocation queue did not drain")
	}
	w = httptest.NewRecorder()
	grant.StepUp = false
	if e = c.openAdmin(ctx, w, "", grant); e != nil {
		t.Fatal(e)
	}
	binding = w.Result().Cookies()[0].Value
	digest := sha256.Sum256([]byte(binding))
	if _, e = db.ExecContext(ctx, `UPDATE netbranch_v6.web_session SET active_at=clock_timestamp()-interval '121 minutes' WHERE digest=$1`, digest[:]); e != nil {
		t.Fatal(e)
	}
	if _, e = c.inspectAdmin(ctx, binding, false, true); e != ErrDenied {
		t.Fatal("idle session retained")
	}
	t.Log("PASS one-save idempotency, inventory, one-tab continuation across coordinators, account isolation, idle expiry, revocation recovery")
}
