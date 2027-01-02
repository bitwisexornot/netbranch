// lease.go|management/server/mesh/v6/lease.go|rev 6.0.3
package v6

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strings"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Peer = wire.Peer
type Lease = wire.Lease

// A valid admission can outlive its cached authorization while waiting for
// the network lock. Never treat that boundary as a revocation.
var errRefreshRequired = errors.New("authorization freshness check required")

func (c *Coordinator) lease(ctx context.Context, key wgtypes.Key, req Request) (*Lease, error) {
	for range 2 {
		if err := c.refresh(ctx, key, req); err != nil {
			return nil, err
		}
		lease, err := c.issueAttempt(ctx, key, req)
		if err != errRefreshRequired {
			return lease, err
		}
		// The transaction has released its locks before any issuer call.
		// Retry once, with the same identity, grant and original deadline.
	}
	return nil, ErrUnavailable
}

func (c *Coordinator) issueAttempt(ctx context.Context, key wgtypes.Key, req Request) (issued *Lease, result error) {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer finishTransaction(tx, &result, ErrUnavailable)
	return c.issue(ctx, tx, key, req)
}

func (c *Coordinator) issue(ctx context.Context, tx *sql.Tx, key wgtypes.Key, req Request) (*Lease, error) {
	var err error
	// Serialize issuance and membership changes at one network row. Preserve
	// the original actor, address, peer ID and label when a reply was lost.
	lease := Lease{Network: c.networkID, Session: req.Operation, MTU: 1380, RefreshSeconds: 120, Peers: []Peer{}}
	var suffix, label string
	var all bool
	err = tx.QueryRowContext(ctx, `SELECT n.generation,n.suffix,p.bidirectional_allow_all FROM netbranch_v6.network n
        JOIN netbranch_v6.policy p ON p.network=n.id WHERE n.id=$1 AND n.enabled AND n.revision=$2 FOR NO KEY UPDATE OF n`,
		c.networkID, c.binding.Revision).Scan(&lease.Generation, &suffix, &all)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDenied
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	var enrolled string
	var fresh bool
	err = tx.QueryRowContext(ctx, `SELECT a.label,coalesce(p.id::text,''),
        coalesce(m.checked_at,a.checked_at)>clock_timestamp()-interval '60 seconds'
        FROM netbranch_v6.admission a
        LEFT JOIN netbranch_v6.peer p ON p.admission=a.id LEFT JOIN netbranch_v6.machine m ON m.admission=a.id
        WHERE a.id=$1 AND a.network=$2 AND a.installation_id=$3 AND a.device_key=$4
        AND (a.expires_at>clock_timestamp() OR p.id IS NOT NULL)
        AND NOT a.revoked AND (m.admission IS NOT NULL OR a.grant_expires>clock_timestamp())
        AND coalesce(m.checked_at,a.checked_at) IS NOT NULL FOR UPDATE OF a`,
		req.Join, c.networkID, req.Installation, key[:]).Scan(&label, &enrolled, &fresh)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDenied
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if !fresh {
		return nil, errRefreshRequired
	}
	if enrolled == "" {
		if req.Method != "FinishJoin" {
			return nil, ErrDenied
		}
		peerID, err := network.NewID()
		if err != nil {
			return nil, ErrUnavailable
		}
		var address string
		err = tx.QueryRowContext(ctx, `UPDATE netbranch_v6.network SET next_address=next_address+1,generation=generation+1
          WHERE id=$1 AND next_address<=4194301
          RETURNING host(inet '100.64.0.0'+(next_address-1)::bigint),generation`, c.networkID).Scan(&address, &lease.Generation)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConflict
		}
		if err != nil {
			return nil, ErrUnavailable
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO netbranch_v6.peer(id,admission,installation_id,device_key,address,label)
        VALUES($1,$2,$3,$4,$5,CASE WHEN EXISTS(SELECT FROM netbranch_v6.peer WHERE label=$6::text)
          THEN left($6::text,54)||'-'||left($3::uuid::text,8) ELSE $6::text END)`, peerID, req.Join, req.Installation, key[:], address, label)
		if err != nil {
			return nil, ErrConflict
		}
	}
	err = tx.QueryRowContext(ctx, `UPDATE netbranch_v6.peer SET serial=serial+1 WHERE admission=$1
        RETURNING serial,clock_timestamp()`, req.Join).Scan(&lease.Serial, &lease.Issued)
	if err != nil {
		return nil, ErrUnavailable
	}
	lease.Expires = lease.Issued.Add(600 * time.Second)
	rows, err := tx.QueryContext(ctx, `SELECT p.id::text,host(p.address),p.label,a.endpoint,p.device_key,p.admission=$1,m.gateway_site,
        least(a.grant_expires,coalesce(m.checked_at,a.checked_at)+interval '600 seconds')
        FROM netbranch_v6.peer p JOIN netbranch_v6.admission a ON p.admission=a.id LEFT JOIN netbranch_v6.machine m ON m.admission=a.id
        WHERE a.network=$2 AND NOT a.revoked AND ($3::boolean OR p.admission=$1)
        AND least(a.grant_expires,coalesce(m.checked_at,a.checked_at)+interval '600 seconds')>$4::timestamptz+interval '3 seconds' ORDER BY p.address`,
		req.Join, c.networkID, all, lease.Issued)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var p Peer
		var raw []byte
		var self bool
		var limit time.Time
		if rows.Scan(&p.ID, &p.Address, &p.Name, &p.Endpoint, &raw, &self, &p.GatewaySite, &limit) != nil || len(raw) != len(p.Key) {
			return nil, ErrUnavailable
		}
		copy(p.Key[:], raw)
		p.Name += "." + suffix
		if self {
			lease.Self = p
		} else {
			lease.Peers = append(lease.Peers, p)
		}
		if limit.Before(lease.Expires) {
			lease.Expires = limit
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if lease.Self.Key != key || !lease.Expires.After(lease.Issued) {
		return nil, ErrDenied
	}
	// Short grants require a shorter refresh schedule than the normal 120 s.
	if seconds := int(lease.Expires.Sub(lease.Issued) / (3 * time.Second)); seconds < lease.RefreshSeconds {
		if seconds < 1 {
			return nil, ErrDenied
		}
		lease.RefreshSeconds = seconds
	}
	// Keep direct-only older v6 clients working during a rolling upgrade.
	// An opted-in Sync must receive its own authenticated transport ticket
	// on every frame. A signing failure rolls back the serial and receipt.
	if len(req.TransportKey) != 0 {
		if err := c.authorizeTransport(req, &lease); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO netbranch_v6.delivery (admission,generation,serial) VALUES($1,$2,$3)
        ON CONFLICT(admission) DO UPDATE SET generation=excluded.generation,serial=excluded.serial,applied=NULL,reported_at=NULL`,
		req.Join, lease.Generation, lease.Serial); err != nil {
		return nil, ErrUnavailable
	}
	if tx.Commit() != nil {
		return nil, ErrUnavailable
	}
	return &lease, nil
}

// Only the authenticated device on its active Sync session can request a
// ticket. Both services verify the existing hostname-specific peer proof.
// Renewing a map rotates the ticket, never extending it beyond the map.
func (c *Coordinator) authorizeTransport(req Request, l *Lease) error {
	if req.Method != "Sync" || len(req.TransportKey) != ed25519.PublicKeySize || len(c.transport) != ed25519.PrivateKeySize {
		return ErrDenied
	}
	ticket, err := peerauth.IssueEd25519Token(c.transport, peerauth.Token{
		WGPub: l.Self.Key, AuthPub: ed25519.PublicKey(req.TransportKey), Expiry: l.Expires,
	})
	if err != nil {
		return ErrUnavailable
	}
	host := strings.TrimPrefix(c.binding.Origin, "https://")
	l.Transport = &wire.Transport{Signal: c.binding.Origin, Relay: "wss://" + host + "/relay", STUN: "stun:" + host + ":3478", VerificationKey: c.transport.Public().(ed25519.PublicKey), Ticket: ticket}
	return nil
}
