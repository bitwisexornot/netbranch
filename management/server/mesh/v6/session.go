// session.go|management/server/mesh/v6/session.go|rev 6.0.1
package v6

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
)

type adminSession struct {
	Digest         [32]byte
	Subject, Scope string
	MFA            int64
}

func (a adminSession) recent() bool {
	elapsed := time.Since(time.Unix(a.MFA, 0))
	return a.MFA > 0 && elapsed >= 0 && elapsed <= browser.MaxMFAAge
}

// Issue a fresh cookie only after committing the new server-side session.
// The old session, if any, and its unfinished continuations are retired.
func (c *Coordinator) openAdmin(ctx context.Context, w http.ResponseWriter, old string, g browser.Grant) (failure error) {
	cl := g.Claims
	if (cl.Scope != browser.Manage && cl.Scope != browser.Read) || cl.ClientID != c.binding.ClientID || cl.OrganizationID != c.binding.OrganizationID ||
		cl.Issuer != c.binding.Issuer || !cl.Active || cl.Subject == "" || g.AccessToken == "" || !g.Expires.After(time.Now()) ||
		cl.MFATime <= 0 || cl.MFATime > time.Now().Unix() || g.StepUp {
		return ErrDenied
	}
	ck := browser.NewCookie()
	ck.Name = adminCookie
	h := sha256.Sum256([]byte(ck.Value))
	ciphertext := c.wrap.Seal(nil, nil, []byte(g.AccessToken), h[:])
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer finishTransaction(tx, &failure, ErrUnavailable)
	if old != "" {
		if err = c.removeSession(ctx, tx, old); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO netbranch_v6.web_session(digest,network,subject,encrypted_grant,expires_at,checked_at,last_mfa,grant_scope)
 SELECT $1,id,$3,$4,least($5::timestamptz,clock_timestamp()+interval '12 hours'),clock_timestamp(),$6,$7
 FROM netbranch_v6.network WHERE id=$2 AND enabled AND revision=$8 AND $5::timestamptz>clock_timestamp()`,
		h[:], c.networkID, cl.Subject, ciphertext, g.Expires, cl.MFATime, cl.Scope, c.binding.Revision)
	if err != nil {
		return ErrUnavailable
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrDenied
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	http.SetCookie(w, ck)
	return nil
}

// Reads may reuse a positive decision for 60 seconds. Writes always obtain
// a new WAVE decision. Status polling never extends an idle session.
func (c *Coordinator) inspectAdmin(ctx context.Context, binding string, write, interactive bool) (adminSession, error) {
	var a adminSession
	if binding == "" {
		return a, ErrDenied
	}
	a.Digest = sha256.Sum256([]byte(binding))
	var sealed []byte
	var fresh bool
	err := c.db.QueryRowContext(ctx, `SELECT s.subject,s.grant_scope,s.encrypted_grant,s.last_mfa,
 coalesce(s.checked_at>clock_timestamp()-interval '60 seconds',false)
 FROM netbranch_v6.web_session s JOIN netbranch_v6.network n ON n.id=s.network
 WHERE s.digest=$1 AND n.id=$2 AND n.enabled AND n.revision=$3 AND s.expires_at>clock_timestamp()
 AND s.active_at>clock_timestamp()-interval '2 hours'`, a.Digest[:], c.networkID, c.binding.Revision).Scan(&a.Subject, &a.Scope, &sealed, &a.MFA, &fresh)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrDenied
	}
	if err != nil {
		return a, ErrUnavailable
	}
	if write && a.Scope != browser.Manage {
		return a, ErrDenied
	}
	recheck := write || !fresh
	if recheck {
		if err = c.current(ctx); err != nil {
			return a, err
		}
		secret, e := c.wrap.Open(nil, nil, sealed, a.Digest[:])
		if e != nil {
			return a, ErrDenied
		}
		defer clear(secret)
		claims, e := c.auth.Introspect(ctx, string(secret), c.binding.OrganizationID, a.Subject, a.Scope)
		if e != nil {
			if !errors.Is(e, browser.ErrInactive) {
				return a, ErrUnavailable
			}
			if _, e = c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.web_session WHERE digest=$1 AND network=$2`, a.Digest[:], c.networkID); e != nil {
				return a, ErrUnavailable
			}
			return a, ErrDenied
		}
		a.MFA = claims.MFATime
	}
	if interactive || recheck {
		res, e := c.db.ExecContext(ctx, `UPDATE netbranch_v6.web_session SET
 active_at=CASE WHEN $3 THEN clock_timestamp() ELSE active_at END,
 checked_at=CASE WHEN $4 THEN clock_timestamp() ELSE checked_at END,
 last_mfa=CASE WHEN $4 THEN $5 ELSE last_mfa END
 WHERE digest=$1 AND network=$2 AND expires_at>clock_timestamp() AND active_at>clock_timestamp()-interval '2 hours'`,
			a.Digest[:], c.networkID, interactive, recheck, a.MFA)
		if e != nil {
			return a, ErrUnavailable
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return a, ErrDenied
		}
	}
	return a, nil
}
