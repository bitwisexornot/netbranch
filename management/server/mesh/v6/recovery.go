// recovery.go|management/server/mesh/v6/recovery.go|rev 6.0.3
package v6

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	mesh "github.com/bitwisexornot/netbranch/shared/mesh"
)

type webDraft struct{ ID, Description string }

// selectDraft never accepts a proposed operation from a redirect. The active
// administrator, current network generation and application session all have
// to match the saved operation. A load cannot renew its absolute deadline.
func (c *Coordinator) selectDraft(ctx context.Context, a adminSession, id, attempt string) (webDraft, error) {
	return c.readDraft(ctx, nil, a, id, attempt)
}

func (c *Coordinator) readDraft(ctx context.Context, tx *sql.Tx, a adminSession, id, attempt string) (webDraft, error) {
	if a.Scope != browser.Manage || (id != "" && !mesh.ValidID(id)) {
		return webDraft{}, ErrDenied
	}
	var d webDraft
	var raw []byte
	h := sha256.Sum256([]byte(attempt))
	query := `SELECT k.id::text,k.draft FROM netbranch_v6.continuation k
 JOIN netbranch_v6.web_session s ON s.digest=k.session_digest
 JOIN netbranch_v6.network n ON s.network=n.id
 WHERE k.session_digest=$1 AND k.subject=$2 AND s.subject=$2 AND n.id=$3 AND n.enabled
 AND n.revision=$4 AND s.grant_scope='network.manage' AND s.expires_at>clock_timestamp()
 AND s.active_at>clock_timestamp()-interval '2 hours' AND k.expires_at>clock_timestamp()
 AND k.draft->>'expected_revision'=n.generation::text AND ($5='' OR k.id::text=$5)
 AND (NOT $6 OR k.binding_digest=$7)
 AND NOT EXISTS (SELECT FROM netbranch_v6.operation o WHERE o.id::text=k.draft->>'operation_id')
 ORDER BY k.created_at DESC LIMIT 1`
	row := c.db.QueryRowContext
	if tx != nil {
		query += " FOR UPDATE OF k"
		row = tx.QueryRowContext
	}
	err := row(ctx, query, a.Digest[:], a.Subject, c.networkID, c.binding.Revision, id, attempt != "", h[:]).Scan(&d.ID, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return webDraft{}, ErrDenied
	}
	if err != nil {
		return webDraft{}, ErrUnavailable
	}
	var o operation
	if json.Unmarshal(raw, &o) != nil || !o.valid(c.networkID) || !o.sensitive() {
		return webDraft{}, ErrDenied
	}
	payload, _ := json.Marshal(o.Payload)
	d.Description = o.Action + " · " + o.Resource + " · " + string(payload)
	return d, nil
}

// Serialize issuing a challenge, replacing its browser binding and discarding
// the request on the same reviewed draft. A late navigation with the old cookie
// must never recreate its pending state after Resume. Older releases may have
// rotated the binding without clearing the previous challenge. Recover those
// too, but never remove a join, another subject or another client's attempt.
func (c *Coordinator) lockDraft(ctx context.Context, a adminSession, id, attempt string) (*sql.Tx, error) {
	if !mesh.ValidID(id) {
		return nil, ErrDenied
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err = c.readDraft(ctx, tx, a, id, attempt); err != nil {
		finishTransaction(tx, &err, ErrUnavailable)
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM netbranch_browser.pending
 WHERE client_id=$1 AND organization_id=$2 AND continuation_id=$3
 AND step_up AND scope='network.manage' AND expected_subject=$4`,
		c.binding.ClientID, c.binding.OrganizationID, id, a.Subject)
	if err != nil {
		err = ErrUnavailable
		finishTransaction(tx, &err, ErrUnavailable)
		return nil, err
	}
	return tx, nil
}

// The cookie binds this navigation to the original initiator. A failover can
// issue a fresh code and verifier. No code or token is replayed.
func (c *Coordinator) authorizationURL(ctx context.Context, a adminSession, id, attempt string) (location string, failure error) {
	if attempt == "" || !mesh.ValidID(id) {
		return "", ErrDenied
	}
	tx, err := c.lockDraft(ctx, a, id, attempt)
	if err != nil {
		return "", err
	}
	defer finishTransaction(tx, &failure, ErrUnavailable)
	next, err := c.auth.StartLogin(ctx, browser.PostgresPending{InsertTx: tx}, c.binding, attempt, browser.Login{
		Scope: browser.Manage, ExpectedSubject: a.Subject, StepUp: true, ContinuationID: id})
	if err != nil || tx.Commit() != nil {
		return "", ErrUnavailable
	}
	return next, nil
}

func (c *Coordinator) navigateDraft(w http.ResponseWriter, r *http.Request, admin, attempt string) {
	deny := func() { http.Error(w, "Return to Site Manager and review the pending request.", http.StatusForbidden) }
	if admin == "" || r.Method == "POST" && !mutation(w, r, c.binding.Origin, admin, "admin") {
		deny()
		return
	}
	ctx := r.Context()
	a, err := c.inspectAdmin(ctx, admin, false, true)
	id := r.PathValue("id")
	var next string
	if err == nil {
		if r.Method == "POST" {
			if !mesh.ValidID(id) {
				deny()
				return
			}
			var tx *sql.Tx
			if tx, err = c.lockDraft(ctx, a, id, ""); err == nil {
				var ck *http.Cookie
				if r.URL.Path == "/discard/"+id {
					err = changedOne(tx.ExecContext(ctx, `DELETE FROM netbranch_v6.continuation WHERE id=$1 AND session_digest=$2 AND subject=$3`, id, a.Digest[:], a.Subject))
					next = "/"
				} else {
					// Replace the old challenge binding while preserving the
					// same operation, generation, initiator and expiry.
					ck = browser.NewCookie()
					h := sha256.Sum256([]byte(ck.Value))
					err = changedOne(tx.ExecContext(ctx, `UPDATE netbranch_v6.continuation SET binding_digest=$1
                        WHERE id=$2 AND session_digest=$3 AND subject=$4 AND expires_at>clock_timestamp()`, h[:], id, a.Digest[:], a.Subject))
					next = "/continue/" + id
				}
				if err == nil {
					if tx.Commit() != nil {
						err = ErrUnavailable
					} else if ck != nil {
						http.SetCookie(w, ck)
					}
				}
				// Resolve cleanup errors before writing any denial response.
				finishTransaction(tx, &err, ErrUnavailable)
			}
		} else {
			next, err = c.authorizationURL(ctx, a, id, attempt)
		}
	}
	if errors.Is(err, ErrUnavailable) {
		http.Error(w, "Try again from Site Manager.", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		deny()
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
