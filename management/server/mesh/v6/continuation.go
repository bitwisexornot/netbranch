// continuation.go|management/server/mesh/v6/continuation.go|rev 6.0.0
package v6

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	mesh "github.com/bitwisexornot/netbranch/shared/mesh"
)

// A continuation ID identifies a particular MFA attempt. The operation ID
// remains stable if an interrupted attempt needs a new authorization code.
type stepUp struct {
	grant   browser.Grant
	binding [32]byte
	old     string
	cookie  *http.Cookie
}

func (c *Coordinator) startStepUp(ctx context.Context, w http.ResponseWriter, a adminSession, o operation) (string, error) {
	if a.Scope != browser.Manage || !o.sensitive() || !o.valid(c.networkID) {
		return "", ErrDenied
	}
	id, e := mesh.NewID()
	if e != nil {
		return "", ErrUnavailable
	}
	ck := browser.NewCookie()
	h := sha256.Sum256([]byte(ck.Value))
	raw, _ := json.Marshal(o)
	err := changedOne(c.db.ExecContext(ctx, `INSERT INTO netbranch_v6.continuation(id,session_digest,binding_digest,subject,draft)
 SELECT $1,s.digest,$3,s.subject,$5 FROM netbranch_v6.web_session s JOIN netbranch_v6.network n ON n.id=s.network
 WHERE s.digest=$2 AND s.subject=$4 AND s.grant_scope='network.manage' AND n.enabled AND n.id=$6
 AND n.generation=$7 AND s.expires_at>clock_timestamp() AND s.active_at>clock_timestamp()-interval '2 hours'
 AND NOT EXISTS (SELECT FROM netbranch_v6.operation WHERE id=$8)`, id, a.Digest[:], h[:], a.Subject, raw, c.networkID, o.Revision, o.ID))
	if err != nil {
		return "", err
	}
	next, err := c.auth.StartLogin(ctx, browser.PostgresPending{DB: c.db}, c.binding, ck.Value, browser.Login{
		Scope: browser.Manage, ExpectedSubject: a.Subject, StepUp: true, ContinuationID: id})
	if err != nil {
		c.cancelStepUp(ctx, ck.Value, id)
		return "", ErrUnavailable
	}
	http.SetCookie(w, ck)
	return next, nil
}

func (c *Coordinator) cancelStepUp(ctx context.Context, attempt, id string) {
	if !mesh.ValidID(id) || attempt == "" {
		return
	}
	h := sha256.Sum256([]byte(attempt))
	_, _ = c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.continuation WHERE id=$1 AND binding_digest=$2`, id, h[:])
}

func (c *Coordinator) finishStepUp(ctx context.Context, w http.ResponseWriter, admin, attempt string, g browser.Grant) (operation, error) {
	var o operation
	cl := g.Claims
	if !g.StepUp || admin == "" || attempt == "" || !cl.Active || cl.Scope != browser.Manage || cl.ClientID != c.binding.ClientID ||
		cl.Issuer != c.binding.Issuer || cl.OrganizationID != c.binding.OrganizationID || g.AccessToken == "" || !g.Expires.After(time.Now()) {
		return o, ErrDenied
	}
	a := adminSession{Digest: sha256.Sum256([]byte(admin)), Subject: cl.Subject, Scope: cl.Scope, MFA: cl.MFATime}
	if !a.recent() {
		return o, ErrDenied
	}
	st := &stepUp{grant: g, binding: sha256.Sum256([]byte(attempt)), old: admin, cookie: browser.NewCookie()}
	st.cookie.Name = adminCookie
	var raw []byte
	err := c.db.QueryRowContext(ctx, `SELECT draft FROM netbranch_v6.continuation
 WHERE id=$1 AND session_digest=$2 AND binding_digest=$3 AND subject=$4 AND expires_at>clock_timestamp()`,
		g.ContinuationID, a.Digest[:], st.binding[:], a.Subject).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrDenied
	}
	if err != nil {
		return o, ErrUnavailable
	}
	if json.Unmarshal(raw, &o) != nil || !o.sensitive() {
		return o, ErrDenied
	}
	if _, err = c.applyOperation(ctx, a, o, st); err != nil {
		return o, err
	}
	http.SetCookie(w, st.cookie)
	return o, nil
}

// Execute in the mutation transaction. Do not extend the original sign-in
// lifetime, even if the replacement management grant has a later expiry.
func (c *Coordinator) rotateOnStepUp(ctx context.Context, tx *sql.Tx, a *adminSession, ceiling time.Time, o operation, raw []byte, st *stepUp) error {
	g := st.grant
	if g.Claims.Subject != a.Subject || g.Claims.Scope != browser.Manage || !g.StepUp || !o.sensitive() {
		return ErrDenied
	}
	err := changedOne(tx.ExecContext(ctx, `DELETE FROM netbranch_v6.continuation
 WHERE id=$1 AND session_digest=$2 AND binding_digest=$3 AND subject=$4 AND draft=$5::jsonb
 AND expires_at>clock_timestamp() AND floor(extract(epoch FROM created_at))<=$6::bigint`,
		g.ContinuationID, a.Digest[:], st.binding[:], a.Subject, raw, a.MFA))
	if err != nil {
		return err
	}
	if err = c.removeSession(ctx, tx, st.old); err != nil {
		return err
	}
	if g.Expires.Before(ceiling) {
		ceiling = g.Expires
	}
	a.Digest = sha256.Sum256([]byte(st.cookie.Value))
	sealed := c.wrap.Seal(nil, nil, []byte(g.AccessToken), a.Digest[:])
	return changedOne(tx.ExecContext(ctx, `INSERT INTO netbranch_v6.web_session(digest,network,subject,encrypted_grant,expires_at,checked_at,last_mfa)
 SELECT $1,$2,$3,$4,$5::timestamptz,clock_timestamp(),$6 WHERE $5::timestamptz>clock_timestamp()`,
		a.Digest[:], c.networkID, a.Subject, sealed, ceiling, a.MFA))
}

// An invitation is visible only after redirect, once, to the bound session.
// A lost response must be cancelled and replaced, not downloaded again.
func (c *Coordinator) takeInvitation(ctx context.Context, a adminSession, id string) (string, error) {
	if a.Scope != browser.Manage || !mesh.ValidID(id) {
		return "", ErrDenied
	}
	var sealed []byte
	err := c.db.QueryRowContext(ctx, `DELETE FROM netbranch_v6.invite_delivery d USING netbranch_v6.invitation i
 WHERE d.operation_id=$1 AND d.digest=$2 AND d.expires_at>clock_timestamp()
 AND i.operation_id=d.operation_id AND i.network=$3 AND i.consumed_by IS NULL AND NOT i.cancelled AND i.expires_at>clock_timestamp()
 RETURNING d.ciphertext`, id, a.Digest[:], c.networkID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDenied
	}
	if err != nil {
		return "", ErrUnavailable
	}
	plain, err := c.wrap.Open(nil, nil, sealed, []byte("invite:"+id))
	if err != nil {
		return "", ErrDenied
	}
	defer clear(plain)
	return string(plain), nil
}
