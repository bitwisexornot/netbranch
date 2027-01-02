// operation.go|management/server/mesh/v6/operation.go|rev 6.0.1
package v6

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	mesh "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
)

var errInput = errors.New("invalid operation or payload")

var validGroup = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)

type mutationPayload struct {
	Group string `json:"group,omitempty"`
	All   *bool  `json:"allow_all,omitempty"`
	Site  *int   `json:"site,omitempty"`
}
type operation struct {
	ID       string          `json:"operation_id"`
	Action   string          `json:"action"`
	Resource string          `json:"resource_id"`
	Revision int64           `json:"expected_revision"`
	Payload  mutationPayload `json:"payload"`
}
type operationResult struct {
	ID         string `json:"operation_id"`
	Revision   int64  `json:"revision"`
	Generation int64  `json:"generation"`
	Status     string `json:"status"`
}

func (o operation) sensitive() bool {
	return o.Action == "cluster.promote" || o.Action == "invitation.create" || o.Action == "route.share" ||
		(o.Action == "policy.save" && o.Payload.All != nil && *o.Payload.All)
}
func (o operation) valid(network string) bool {
	if !mesh.ValidID(o.ID) || o.Revision < 1 || !wire.ValidSite(o.Payload.Site) {
		return false
	}
	if o.Action == "group.assign" {
		return mesh.ValidID(o.Resource) && o.Payload.All == nil && o.Payload.Site == nil && validGroup.MatchString(o.Payload.Group) && o.Payload.Group != "all"
	}
	if o.Payload.Group != "" {
		return false
	}
	switch o.Action {
	case "cluster.promote":
		return o.Resource == network && o.Payload.Site != nil && *o.Payload.Site < 2 && o.Payload.All == nil
	case "policy.save":
		return o.Resource == network && o.Payload.All != nil && o.Payload.Site == nil
	case "policy.remove":
		return o.Resource == network && o.Payload == (mutationPayload{})
	case "invitation.create":
		return o.Resource == network && o.Payload.All == nil
	case "route.share":
		return mesh.ValidID(o.Resource) && o.Payload.Site != nil && o.Payload.All == nil
	case "invitation.cancel", "peer.revoke", "route.withdraw", "gateway.isolate":
		return mesh.ValidID(o.Resource) && o.Payload == (mutationPayload{})
	}
	return false
}

func changedOne(result sql.Result, err error) error {
	if err != nil {
		return ErrUnavailable
	}
	if count, e := result.RowsAffected(); e != nil || count != 1 {
		return ErrConflict
	}
	return nil
}

// Lock the writer row first, in the same order as admissions and delivery.
// No remote calls run while PostgreSQL holds these locks.
func (c *Coordinator) applyOperation(ctx context.Context, a adminSession, o operation, resumed *stepUp) (result operationResult, failure error) {
	if !o.valid(c.networkID) {
		return result, errInput
	}
	if a.Scope != browser.Manage || a.Subject == "" || (o.sensitive() && !a.recent()) {
		return result, ErrDenied
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return result, ErrUnavailable
	}
	defer finishTransaction(tx, &failure, ErrUnavailable)
	var gen int64
	err = tx.QueryRowContext(ctx, `SELECT generation FROM netbranch_v6.network
 WHERE id=$1 AND enabled AND revision=$2 FOR NO KEY UPDATE`, c.networkID, c.binding.Revision).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrDenied
	}
	if err != nil {
		return result, ErrUnavailable
	}
	var ceiling time.Time
	err = tx.QueryRowContext(ctx, `SELECT expires_at FROM netbranch_v6.web_session
 WHERE network=$1 AND digest=$2 AND subject=$3 AND grant_scope='network.manage'
 AND active_at>clock_timestamp()-interval '2 hours' AND expires_at>clock_timestamp() FOR UPDATE`,
		c.networkID, a.Digest[:], a.Subject).Scan(&ceiling)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrDenied
	}
	if err != nil {
		return result, ErrUnavailable
	}
	raw, _ := json.Marshal(o)
	var matches bool
	var previous int64
	err = tx.QueryRowContext(ctx, `SELECT subject=$2 AND network=$3 AND draft=$4::jsonb,generation
 FROM netbranch_v6.operation WHERE id=$1`, o.ID, a.Subject, c.networkID, raw).Scan(&matches, &previous)
	if err == nil {
		if !matches || resumed != nil {
			return result, ErrConflict
		}
		return c.operationResult(ctx, tx, o, previous)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return result, ErrUnavailable
	}
	if o.Revision != gen {
		return result, ErrConflict
	}
	if resumed != nil {
		if err = c.rotateOnStepUp(ctx, tx, &a, ceiling, o, raw, resumed); err != nil {
			return result, err
		}
	}
	gen++
	var invite string
	switch o.Action {
	case "group.assign":
		var member bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM netbranch_v6.peer p JOIN netbranch_v6.admission a ON a.id=p.admission
   WHERE p.id=$1 AND a.network=$2 AND NOT a.revoked)`, o.Resource, c.networkID).Scan(&member)
		if err == nil && !member {
			return result, ErrConflict
		}
	case "cluster.promote":
		// The database owner must establish fencing independently. This receipt
		// records intent only. A web process never receives pg_promote rights.
		var waiting bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM netbranch_v6.promotion WHERE network=$1 AND resolved_at IS NULL)`, c.networkID).Scan(&waiting)
		if err == nil && waiting {
			return result, ErrConflict
		}
	case "policy.save", "policy.remove":
		allow := o.Payload.All != nil && *o.Payload.All
		err = changedOne(tx.ExecContext(ctx, `UPDATE netbranch_v6.policy SET bidirectional_allow_all=$1 WHERE network=$2`, allow, c.networkID))
		if err == nil {
			err = changedOne(tx.ExecContext(ctx, `INSERT INTO netbranch_v6.policy_action(network,generation,subject,allow_all)
 VALUES($1,$2,$3,$4)`, c.networkID, gen, a.Subject, allow))
		}
	case "invitation.create":
		if !c.binding.AllowMachines {
			return result, ErrDenied
		}
		var b [32]byte
		rand.Read(b[:])
		invite = "NBI1." + base64.RawURLEncoding.EncodeToString([]byte(c.binding.Origin)) + "." + base64.RawURLEncoding.EncodeToString(b[:])
		digest := sha256.Sum256([]byte(invite))
		err = changedOne(tx.ExecContext(ctx, `INSERT INTO netbranch_v6.invitation(digest,network,gateway_site,operation_id)
 SELECT $1,$2,$3::smallint,$4 WHERE NOT EXISTS(SELECT FROM netbranch_v6.machine WHERE gateway_site=$3::smallint)`,
			digest[:], c.networkID, o.Payload.Site, o.ID))
	case "invitation.cancel":
		err = changedOne(tx.ExecContext(ctx, `UPDATE netbranch_v6.invitation SET cancelled=true
 WHERE network=$1 AND operation_id=$2 AND NOT cancelled AND consumed_by IS NULL`, c.networkID, o.Resource))
		if err == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM netbranch_v6.invite_delivery WHERE operation_id=$1`, o.Resource)
		}
	case "peer.revoke", "gateway.isolate":
		err = c.withdrawPeer(ctx, tx, o)
	case "route.share", "route.withdraw":
		// Only the gateway and site approved during invitation redemption can
		// restore that route. No workstation can become a gateway by mutation.
		err = changedOne(tx.ExecContext(ctx, `UPDATE netbranch_v6.machine m SET gateway_site=$1::smallint
 FROM netbranch_v6.peer p JOIN netbranch_v6.admission a ON a.id=p.admission
 JOIN netbranch_v6.invitation i ON i.consumed_by=a.id
 WHERE p.id=$2 AND a.network=$3 AND m.admission=a.id AND NOT a.revoked
 AND (($1::smallint IS NULL AND m.gateway_site IS NOT NULL)
 OR ($1::smallint IS NOT NULL AND i.gateway_site=$1 AND m.gateway_site IS NULL
 AND NOT EXISTS (SELECT FROM netbranch_v6.machine WHERE gateway_site=$1)))`, o.Payload.Site, o.Resource, c.networkID))
	}
	if err != nil {
		if errors.Is(err, ErrConflict) {
			return result, ErrConflict
		}
		return result, ErrUnavailable
	}
	if err = changedOne(tx.ExecContext(ctx, `UPDATE netbranch_v6.network SET generation=$1 WHERE id=$2`, gen, c.networkID)); err != nil {
		return result, err
	}
	if err = changedOne(tx.ExecContext(ctx, `INSERT INTO netbranch_v6.operation(id,network,subject,draft,generation)
 VALUES($1,$2,$3,$4,$5)`, o.ID, c.networkID, a.Subject, raw, gen)); err != nil {
		return result, err
	}
	if o.Action == "cluster.promote" {
		if err = changedOne(tx.ExecContext(ctx, `INSERT INTO netbranch_v6.promotion(operation_id,network,site) VALUES($1,$2,$3)`, o.ID, c.networkID, o.Payload.Site)); err != nil {
			return result, err
		}
	}
	if invite != "" {
		sealed := c.wrap.Seal(nil, nil, []byte(invite), []byte("invite:"+o.ID))
		if err = changedOne(tx.ExecContext(ctx, `INSERT INTO netbranch_v6.invite_delivery(operation_id,digest,ciphertext)
 VALUES($1,$2,$3)`, o.ID, a.Digest[:], sealed)); err != nil {
			return result, err
		}
	}
	if tx.Commit() != nil {
		return result, ErrUnavailable
	}
	status := "committed"
	if o.Action == "cluster.promote" {
		status = "awaiting_fence"
	}
	return operationResult{o.ID, gen, gen, status}, nil
}

func (c *Coordinator) withdrawPeer(ctx context.Context, tx *sql.Tx, o operation) error {
	var admission string
	var sealed []byte
	var expiry sql.NullTime
	err := tx.QueryRowContext(ctx, `UPDATE netbranch_v6.admission a SET revoked=true FROM netbranch_v6.peer p
 WHERE p.id=$1 AND p.admission=a.id AND a.network=$2 AND NOT a.revoked
 AND (NOT $3::boolean OR EXISTS(SELECT FROM netbranch_v6.machine WHERE admission=a.id AND gateway_site IS NOT NULL))
 RETURNING a.id::text,a.encrypted_grant,a.grant_expires`, o.Resource, c.networkID, o.Action == "gateway.isolate").Scan(&admission, &sealed, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if len(sealed) > 0 {
		if err = c.queueRevocation(ctx, tx, sealed, []byte("grant:"+admission), expiry.Time); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE netbranch_v6.admission SET encrypted_grant=NULL WHERE id=$1`, admission); err != nil {
			return ErrUnavailable
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE netbranch_v6.machine SET gateway_site=NULL WHERE admission=$1`, admission)
	return err
}

func (c *Coordinator) operationResult(ctx context.Context, tx *sql.Tx, o operation, generation int64) (operationResult, error) {
	result := operationResult{o.ID, generation, generation, "committed"}
	if o.Action == "cluster.promote" {
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(disposition,'awaiting_fence') FROM netbranch_v6.promotion WHERE operation_id=$1 AND network=$2`, o.ID, c.networkID).Scan(&result.Status); err != nil {
			return operationResult{}, ErrUnavailable
		}
	}
	return result, nil
}
