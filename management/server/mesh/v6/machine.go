// machine.go|management/server/mesh/v6/machine.go|rev 6.0.2

package v6

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func reviewCode(join string) string {
	digest := sha256.Sum256([]byte("join:" + join))
	return fmt.Sprintf("%X-%X", digest[:2], digest[2:4])
}

// Invite is for a preauthorized site administrator. Return the plaintext
// once only. The durable invitation names just this site's Private network.
func (c *Coordinator) Invite(ctx context.Context) (string, error) { return c.invite(ctx, nil) }

func (c *Coordinator) invite(ctx context.Context, site *int) (string, error) {
	if !wire.ValidSite(site) || !c.binding.AllowMachines {
		return "", ErrDenied
	}
	if err := c.current(ctx); err != nil {
		return "", err
	}
	var b [32]byte
	rand.Read(b[:])
	token := "NBI1." + base64.RawURLEncoding.EncodeToString([]byte(c.binding.Origin)) + "." + base64.RawURLEncoding.EncodeToString(b[:])
	hash := sha256.Sum256([]byte(token))
	r, err := c.db.ExecContext(ctx, `INSERT INTO netbranch_v6.invitation(digest,network,gateway_site)
        SELECT $1,id,$4 FROM netbranch_v6.network WHERE id=$2 AND enabled AND revision=$3
         AND NOT EXISTS (SELECT FROM netbranch_v6.machine WHERE gateway_site=$4)`, hash[:], c.networkID, c.binding.Revision, site)
	if err != nil {
		return "", ErrUnavailable
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return "", ErrDenied
	}
	return token, nil
}

// redeem locks the invitation, creates the machine admission, records the
// receipt and assigns the peer address as one transaction. Nothing consumes
// the invitation if the address pool or any constraint prevents issuance.
func (c *Coordinator) redeem(ctx context.Context, key wgtypes.Key, req Request) (joinID string, issued *Lease, result error) {
	if !wire.ValidInvitation(req.Invitation, c.binding.Origin) || !c.binding.AllowMachines {
		return "", nil, ErrDenied
	}
	if err := c.current(ctx); err != nil {
		return "", nil, err
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, ErrUnavailable
	}
	defer finishTransaction(tx, &result, ErrUnavailable)
	// Serialize at the network before inserting an admission. Otherwise
	// concurrent foreign-key checks obtain KEY SHARE first and deadlock
	// when each transaction promotes its lock for address allocation.
	var generation int64
	err = tx.QueryRowContext(ctx, `SELECT generation FROM netbranch_v6.network
        WHERE id=$1 AND enabled AND revision=$2 FOR NO KEY UPDATE`, c.networkID, c.binding.Revision).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrDenied
	}
	if err != nil {
		return "", nil, ErrUnavailable
	}
	hash := sha256.Sum256([]byte(req.Invitation))
	var usable bool
	if err = tx.QueryRowContext(ctx, `SELECT consumed_by IS NULL AND NOT cancelled AND expires_at>clock_timestamp()
        FROM netbranch_v6.invitation WHERE digest=$1 AND network=$2 AND gateway_site IS NOT DISTINCT FROM $3::smallint
        FOR UPDATE`, hash[:], c.networkID, req.GatewaySite).Scan(&usable); err != nil || !usable {
		return "", nil, ErrDenied
	}
	id, err := network.NewID()
	if err != nil {
		return "", nil, ErrUnavailable
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO netbranch_v6.admission(id,network,operation_id,installation_id,device_key,label,endpoint)
        VALUES($1,$2,$3,$4,$5,$6,$7)`, id, c.networkID, req.Operation, req.Installation, key[:], req.Label, req.Endpoint)
	if err != nil {
		return "", nil, ErrConflict
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO netbranch_v6.machine(admission,gateway_site) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, req.GatewaySite)
	if err != nil {
		return "", nil, ErrUnavailable
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return "", nil, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `UPDATE netbranch_v6.invitation SET consumed_by=$1 WHERE digest=$2`, id, hash[:]); err != nil {
		return "", nil, ErrUnavailable
	}
	req.Join = id
	req.Method = "FinishJoin"
	lease, err := c.issue(ctx, tx, key, req)
	if err != nil {
		return "", nil, err
	}
	return id, lease, nil
}

func (c *Coordinator) receipt(ctx context.Context, key wgtypes.Key, req Request) (string, error) {
	var id string
	err := c.db.QueryRowContext(ctx, `SELECT a.id::text FROM netbranch_v6.admission a JOIN netbranch_v6.network n ON n.id=a.network
        JOIN netbranch_v6.peer p ON p.admission=a.id WHERE a.operation_id=$1 AND a.device_key=$2 AND a.installation_id=$3
        AND n.id=$4 AND n.enabled AND NOT a.revoked`, req.Operation, key[:], req.Installation, c.networkID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDenied
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

// The last positive check belongs to the entire site entitlement. A
// failed refresh never writes a new timestamp or extends any machine.
func (c *Coordinator) refreshMachine(ctx context.Context, key wgtypes.Key, req Request) (bool, error) {
	var fresh bool
	err := c.db.QueryRowContext(ctx, `SELECT m.checked_at>clock_timestamp()-interval '60 seconds'
        FROM netbranch_v6.machine m JOIN netbranch_v6.admission a ON a.id=m.admission
        JOIN netbranch_v6.network n ON n.id=a.network WHERE a.id=$1 AND a.device_key=$2 AND a.installation_id=$3
        AND n.id=$4 AND n.enabled AND NOT a.revoked`, req.Join, key[:], req.Installation, c.networkID).Scan(&fresh)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	if !c.binding.AllowMachines {
		return true, ErrDenied
	}
	if fresh {
		return true, nil
	}
	if err = c.current(ctx); err != nil {
		return true, err
	}
	_, err = c.db.ExecContext(ctx, `UPDATE netbranch_v6.machine SET checked_at=statement_timestamp()
        WHERE admission IN (SELECT id FROM netbranch_v6.admission WHERE network=$1 AND NOT revoked)
        AND checked_at<=statement_timestamp()-interval '60 seconds'`, c.networkID)
	if err != nil {
		return true, ErrUnavailable
	}
	return true, nil
}

func (c *Coordinator) ack(ctx context.Context, key wgtypes.Key, req Request) error {
	r := req.Receipt
	if !network.ValidID(req.Join) || r == nil || r.Serial <= 0 || r.Generation <= 0 {
		return ErrDenied
	}
	result, err := c.db.ExecContext(ctx, `UPDATE netbranch_v6.delivery d SET applied=$4,reported_at=coalesce(d.reported_at,clock_timestamp())
        FROM netbranch_v6.admission a JOIN netbranch_v6.network n ON a.network=n.id
        WHERE d.admission=a.id AND a.id=$1 AND a.device_key=$2 AND a.installation_id=$3 AND n.id=$5 AND n.enabled AND NOT a.revoked
        AND d.serial=$6 AND d.generation=$7 AND (d.applied IS NULL OR d.applied=$4)`,
		req.Join, key[:], req.Installation, r.Applied, c.networkID, r.Serial, r.Generation)
	if err != nil {
		return ErrUnavailable
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrDenied
	}
	return nil
}

func (c *Coordinator) logout(ctx context.Context, key wgtypes.Key, req Request) (result error) {
	if !network.ValidID(req.Join) {
		return ErrDenied
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer finishTransaction(tx, &result, ErrUnavailable)
	var token []byte
	var expires sql.NullTime
	var revoked bool
	if err = tx.QueryRowContext(ctx, `SELECT a.encrypted_grant,a.revoked,a.grant_expires FROM netbranch_v6.network n
        JOIN netbranch_v6.admission a ON a.network=n.id WHERE a.id=$1 AND a.device_key=$2
        AND a.installation_id=$3 AND n.id=$4 FOR UPDATE OF n,a`, req.Join, key[:], req.Installation, c.networkID).Scan(&token, &revoked, &expires); errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if revoked {
		return nil
	}
	if len(token) > 0 && expires.Valid {
		if err = c.queueRevocation(ctx, tx, token, []byte("grant:"+req.Join), expires.Time); err != nil {
			return ErrUnavailable
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE netbranch_v6.admission SET revoked=true,encrypted_grant=NULL WHERE id=$1`, req.Join); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `UPDATE netbranch_v6.machine SET gateway_site=NULL WHERE admission=$1`, req.Join); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `UPDATE netbranch_v6.network SET generation=generation+1 WHERE id=$1`, c.networkID); err != nil {
		return ErrUnavailable
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	if len(token) > 0 {
		c.retryRevocations(ctx)
	}
	return nil
}
