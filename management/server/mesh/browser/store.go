// store.go|management/server/mesh/browser/store.go|rev 4.0.1

package browser

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// PostgresPending uses the coordinator's writable PostgreSQL database. Apply
// 001_pending.sql once with a separate migration owner before using this type.
// InsertTx is exclusively for starting a login while holding an application
// row lock. Its caller commits before sending the redirect. Supply either DB
// or InsertTx. Callback consumption always requires an independent commit.
type PostgresPending struct {
	DB       *sql.DB
	InsertTx *sql.Tx
}

var _ PendingStore = PostgresPending{}

func (s PostgresPending) Save(ctx context.Context, p Pending) error {
	if (s.DB == nil) == (s.InsertTx == nil) || !validLogin(p.Login) || !validRandom(p.Verifier) ||
		p.StateDigest == ([32]byte{}) || p.BindingDigest == ([32]byte{}) {
		return ErrInvalid
	}
	var insert func(context.Context, string, ...any) (sql.Result, error)
	if s.InsertTx != nil {
		insert = s.InsertTx.ExecContext
	} else {
		insert = s.DB.ExecContext
	}
	_, err := insert(ctx, `INSERT INTO netbranch_browser.pending
(state_digest,binding_digest,client_id,organization_id,continuation_id,issuer,redirect_uri,
 scope,verifier,step_up,expected_subject,expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		p.StateDigest[:], p.BindingDigest[:], p.ClientID, p.OrganizationID, p.ContinuationID, p.Issuer,
		p.RedirectURI, p.Scope, p.Verifier, p.StepUp, p.ExpectedSubject, p.Expires)
	if err != nil {
		return ErrRemote
	}
	return nil
}

// Take commits the delete before token exchange, so two coordinators cannot
// submit the same code. Requiring both digests prevents an unrelated browser
// from cancelling another browser's pending authorization.
func (s PostgresPending) Take(ctx context.Context, state, binding [32]byte, now time.Time) (Pending, error) {
	if s.DB == nil {
		return Pending{}, ErrInvalid
	}
	p := Pending{StateDigest: state, BindingDigest: binding}
	err := s.DB.QueryRowContext(ctx, `DELETE FROM netbranch_browser.pending
 WHERE state_digest=$1 AND binding_digest=$2 AND expires_at>GREATEST($3::timestamptz,clock_timestamp())
 RETURNING client_id::text,organization_id::text,continuation_id::text,issuer,redirect_uri,
           scope,verifier,step_up,expected_subject,expires_at`, state[:], binding[:], now).Scan(
		&p.ClientID, &p.OrganizationID, &p.ContinuationID, &p.Issuer, &p.RedirectURI,
		&p.Scope, &p.Verifier, &p.StepUp, &p.ExpectedSubject, &p.Expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Pending{}, ErrCallback
	}
	if err != nil {
		return Pending{}, ErrRemote
	}
	return p, nil
}

// Cancel revokes all pending continuations for the browser during logout.
func (s PostgresPending) Cancel(ctx context.Context, binding [32]byte) error {
	if s.DB == nil {
		return ErrInvalid
	}
	_, err := s.DB.ExecContext(ctx, `DELETE FROM netbranch_browser.pending WHERE binding_digest=$1`, binding[:])
	if err != nil {
		return ErrRemote
	}
	return nil
}

// Sweep bounds each expiration pass on a busy coordinator.
func (s PostgresPending) Sweep(ctx context.Context) (int64, error) {
	if s.DB == nil {
		return 0, ErrInvalid
	}
	result, err := s.DB.ExecContext(ctx, `DELETE FROM netbranch_browser.pending WHERE state_digest IN (
 SELECT state_digest FROM netbranch_browser.pending WHERE expires_at <= clock_timestamp()
 ORDER BY expires_at LIMIT 500)`)
	if err != nil {
		return 0, ErrRemote
	}
	return result.RowsAffected()
}
