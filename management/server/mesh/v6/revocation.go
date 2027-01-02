// revocation.go|management/server/mesh/v6/revocation.go|rev 6.0.1
package v6

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"
)

// The outbox contains the already encrypted value and its original binding.
// A grant leaves local use before a remote revocation can be attempted.
func (c *Coordinator) queueRevocation(ctx context.Context, tx *sql.Tx, ciphertext, associatedData []byte, expires time.Time) error {
	if len(ciphertext) == 0 || len(associatedData) == 0 || expires.IsZero() {
		return ErrDenied
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO netbranch_v6.revocation(network,ciphertext,associated_data,expires_at)
 VALUES($1,$2,$3,$4)`, c.networkID, ciphertext, associatedData, expires)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (c *Coordinator) removeSession(ctx context.Context, tx *sql.Tx, binding string) error {
	h := sha256.Sum256([]byte(binding))
	var sealed []byte
	err := tx.QueryRowContext(ctx, `DELETE FROM netbranch_v6.web_session WHERE digest=$1 AND network=$2
 RETURNING encrypted_grant`, h[:], c.networkID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	// A WAVE grant can outlive the 12h browser session. The grant maximum is 24h.
	return c.queueRevocation(ctx, tx, sealed, h[:], time.Now().Add(24*time.Hour))
}

func (c *Coordinator) endSession(ctx context.Context, admin, attempt string) (failure error) {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer finishTransaction(tx, &failure, ErrUnavailable)
	if attempt != "" {
		h := sha256.Sum256([]byte(attempt))
		if _, err = tx.ExecContext(ctx, `DELETE FROM netbranch_browser.pending WHERE binding_digest=$1`, h[:]); err != nil {
			return ErrUnavailable
		}
	}
	if err = c.removeSession(ctx, tx, admin); err != nil {
		return err
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	c.retryRevocations(bounded)
	return nil
}

func (c *Coordinator) retryRevocations(ctx context.Context) {
	// Claim without holding a transaction across HTTPS. Repeated revocation
	// is idempotent if a coordinator dies after delivery and before deletion.
	_, _ = c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.revocation WHERE network=$1 AND expires_at<=clock_timestamp()`, c.networkID)
	_, _ = c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.invite_delivery WHERE expires_at<=clock_timestamp()`)
	_, _ = c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.continuation WHERE expires_at<=clock_timestamp()`)
	_, _ = c.db.ExecContext(ctx, `WITH expired AS (
 DELETE FROM netbranch_v6.web_session WHERE digest IN
  (SELECT digest FROM netbranch_v6.web_session WHERE network=$1 AND (expires_at<=clock_timestamp() OR active_at<=clock_timestamp()-interval '2 hours')
   ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED)
 RETURNING network,digest,encrypted_grant)
 INSERT INTO netbranch_v6.revocation(network,ciphertext,associated_data,expires_at)
 SELECT network,encrypted_grant,digest,clock_timestamp()+interval '24 hours' FROM expired`, c.networkID)
	for i := 0; i < 32 && ctx.Err() == nil; i++ {
		var id int64
		var encrypted, aad []byte
		err := c.db.QueryRowContext(ctx, `UPDATE netbranch_v6.revocation SET retry_at=clock_timestamp()+interval '1 minute'
 WHERE id=(SELECT id FROM netbranch_v6.revocation WHERE network=$1 AND retry_at<=clock_timestamp() AND expires_at>clock_timestamp()
 ORDER BY retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id,ciphertext,associated_data`, c.networkID).Scan(&id, &encrypted, &aad)
		if err != nil {
			return
		}
		secret, err := c.wrap.Open(nil, nil, encrypted, aad)
		if err != nil {
			continue
		}
		err = c.auth.Revoke(ctx, string(secret))
		clear(secret)
		if err != nil {
			return
		}
		if _, err = c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.revocation WHERE id=$1 AND network=$2`, id, c.networkID); err != nil {
			return
		}
	}
}
