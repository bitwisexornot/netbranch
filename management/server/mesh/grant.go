// grant.go|management/server/mesh/grant.go|rev 5.0.1

package mesh

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// peerSession is supplied by an authenticated Management transport. WireGuard
// key possession and session expiry must come from that transport, never from
// client-supplied JSON or the WAVE token's peer_sha256 field.
type peerSession struct {
	WireGuard, Signal [32]byte
	Until             time.Time
}
type Login struct {
	AuthorityID, SiteID, InstallationID, OperationID, JWT string
}
type Grant = network.PeerGrant

func allocateHuman(ctx context.Context, tx pgx.Tx, l Login, wg, signal string) (string, string, error) {
	var id, ip string
	e := tx.QueryRow(ctx, `SELECT peer_id::text,host(overlay_address) FROM mesh.peer
 WHERE installation_id=$1::text::uuid AND wireguard_key=$2 AND signal_key=$3 AND site_id=$4::text::uuid
 AND NOT revoked AND kind='human'`, l.InstallationID, wg, signal, l.SiteID).Scan(&id, &ip)
	if e == nil {
		return id, ip, nil
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return "", "", dbError(e)
	}
	var pool netip.Prefix
	e = tx.QueryRow(ctx, `SELECT network FROM mesh.prefix WHERE site_id=$1::text::uuid AND purpose='return' AND NOT retired`, l.SiteID).Scan(&pool)
	if e != nil {
		return "", "", dbError(e)
	}
	rows, e := tx.Query(ctx, `SELECT overlay_address FROM mesh.peer WHERE site_id=$1::text::uuid AND kind<>'gateway' ORDER BY overlay_address`, l.SiteID)
	if e != nil {
		return "", "", dbError(e)
	}
	defer rows.Close()
	// Reserve network and broadcast. Stale installations also retain their /32.
	taken := []netip.Prefix{netip.PrefixFrom(pool.Addr(), 32)}
	for rows.Next() {
		var p netip.Prefix
		if e := rows.Scan(&p); e != nil {
			return "", "", dbError(e)
		}
		taken = append(taken, p)
	}
	if rows.Err() != nil {
		return "", "", dbError(rows.Err())
	}
	block, e := network.Allocate(pool, 32, taken)
	if e != nil || !pool.Contains(block.Addr().Next()) {
		return "", "", ErrConflict
	}
	ip = block.Addr().String()
	id, e = network.NewID()
	if e != nil {
		return "", "", ErrUnavailable
	}
	_, e = tx.Exec(ctx, `INSERT INTO mesh.peer(peer_id,site_id,installation_id,kind,overlay_address,wireguard_key,signal_key)
 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'human',$4::text::inet,$5,$6)`, id, l.SiteID, l.InstallationID, ip, wg, signal)
	return id, ip, dbError(e)
}

// awaitIssuance allows a freshly signed login to meet its feed update
// without holding a database connection or network row lock between samples.
// Only a verified JWT reaches this point. The write transaction independently
// repeats the full trust, actor, issuance and withdrawal checks.
func (s *Store) awaitIssuance(ctx context.Context, authority string, p CLIClaims, until time.Time) error {
	// A new signature may just miss a 1.9–2.1 second reader poll.
	// Cover a full cycle plus delivery, bounded by the original clocks.
	deadline := time.Now().Add(3 * time.Second)
	if until.Before(deadline) {
		deadline = until
	}
	if expiry := time.Unix(p.Expires, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	wait, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	delay := 75 * time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		now := time.Now()
		if !now.Before(deadline) || wait.Err() != nil {
			return ErrDenied
		}
		var current bool
		e := s.db.QueryRow(wait, `SELECT st.acknowledged=st.cursor AND EXISTS(
 SELECT FROM mesh.grant_event i WHERE i.authority_id=st.authority_id AND i.audience=st.audience
 AND i.scope='generation' AND i.reason='issued' AND i.target=$2 AND i.cursor<=st.acknowledged)
 FROM mesh.stream st WHERE st.authority_id=$1::text::uuid AND st.audience='netbranch-cli'
 AND NOT st.blocked AND NOT st.terminal`, authority, p.Generation).Scan(&current)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrDenied
		}
		if e != nil {
			return ErrUnavailable
		}
		if wait.Err() != nil || !time.Now().Before(deadline) {
			return ErrDenied
		}
		if current {
			return nil
		}
		select {
		case <-wait.Done():
			return ErrDenied
		case <-timer.C:
			delay = min(2*delay, 350*time.Millisecond)
			timer.Reset(delay)
		}
	}
}

// admitCLI requires an acknowledged issuance event for this exact principal
// and token. The user's entry station is independent of the issuing Authority.
// The transaction also consumes a predecessor exactly once on renewal.
func (s *Store) admitCLI(ctx context.Context, l Login, session peerSession) (Grant, error) {
	var empty Grant
	if !network.ValidID(l.SiteID) || !network.ValidID(l.InstallationID) || !network.ValidID(l.OperationID) ||
		session.WireGuard == [32]byte{} || session.Signal == [32]byte{} || session.WireGuard == session.Signal || !time.Now().Before(session.Until) {
		return empty, ErrInvalid
	}
	if e := s.Verify(ctx); e != nil {
		return empty, e
	}
	p, e := s.VerifyCLI(ctx, l.AuthorityID, l.JWT, session.WireGuard[:])
	if e != nil {
		return empty, e
	}
	if e = s.awaitIssuance(ctx, l.AuthorityID, p, session.Until); e != nil {
		return empty, e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return empty, ErrUnavailable
	}
	defer txguard.Rollback(ctx, tx)
	var generation int64
	e = tx.QueryRow(ctx, `SELECT generation FROM mesh.network WHERE singleton FOR UPDATE`).Scan(&generation)
	if e != nil {
		return empty, dbError(e)
	}
	var org, head, jwks string
	var feedLimit, trustLimit int64
	e = tx.QueryRow(ctx, `SELECT a.org_id::text,st.digest::text,a.jwks_sha256::text,st.expires_ms,
 floor(extract(epoch FROM a.valid_until)*1000)::bigint FROM mesh.authority a JOIN mesh.stream st USING(authority_id)
 WHERE a.authority_id=$1::text::uuid AND a.active AND a.valid_until>clock_timestamp() AND a.issuer=$2
 AND st.audience='netbranch-cli' AND NOT st.blocked AND NOT st.terminal AND st.acknowledged=st.cursor
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN st.issued_ms AND st.expires_ms-1
 AND EXISTS(SELECT FROM mesh.site WHERE site_id=$3::text::uuid AND status='active')
 FOR SHARE OF a,st`, l.AuthorityID, p.Issuer, l.SiteID).Scan(&org, &head, &jwks, &feedLimit, &trustLimit)
	if e != nil || jwks != p.publication {
		return empty, ErrDenied
	}
	actor := exchange.Hash(l.AuthorityID, org, p.Subject)
	var horizon int64
	e = tx.QueryRow(ctx, `SELECT i.horizon_ms FROM mesh.grant_event i
 WHERE i.authority_id=$1::text::uuid AND i.audience='netbranch-cli' AND i.scope='generation'
 AND i.reason='issued' AND i.actor_ref=$2 AND i.target=$3
 AND NOT EXISTS(SELECT FROM mesh.grant_event x WHERE x.authority_id=i.authority_id AND x.audience=i.audience
 AND x.reason NOT IN ('issued','commissioned') AND
 ((x.scope='generation' AND x.target=i.target) OR (x.scope='peer' AND x.target=$4)
 OR (x.cursor>i.cursor AND (x.scope='application' OR x.scope='subject' AND x.actor_ref=i.actor_ref))))
 ORDER BY i.cursor LIMIT 1`, l.AuthorityID, actor, p.Generation, p.Peer).Scan(&horizon)
	if e != nil {
		return empty, ErrDenied
	}
	wg := hex.EncodeToString(session.WireGuard[:])
	peer, ip, e := allocateHuman(ctx, tx, l, wg, hex.EncodeToString(session.Signal[:]))
	if e != nil {
		return empty, e
	}
	auth := p.Issued
	if p.Predecessor != "" {
		auth = p.AuthTime
		row, e := tx.Exec(ctx, `UPDATE mesh.network_grant SET terminal=true
  WHERE authority_id=$1::text::uuid AND generation=$2::text::uuid AND peer_id=$3::text::uuid AND actor_ref=$4
  AND authenticated_at=$5 AND issued_at<=$6 AND cutoff>$6 AND EXISTS(
   SELECT FROM mesh.grant_event WHERE authority_id=$1::text::uuid AND audience='netbranch-cli'
   AND actor_ref=$4 AND target=$2 AND reason='rotated')`, l.AuthorityID, p.Predecessor, peer, actor, time.Unix(auth, 0), time.Unix(p.Issued, 0))
		if e != nil {
			return empty, dbError(e)
		}
		if row.RowsAffected() != 1 {
			return empty, ErrDenied
		}
	} else {
		if _, e = tx.Exec(ctx, `UPDATE mesh.network_grant SET terminal=true WHERE peer_id=$1::text::uuid AND cutoff<=clock_timestamp() AND NOT terminal`, peer); e != nil {
			return empty, dbError(e)
		}
	}
	now := time.Now().UnixMilli()
	cutoff := min(horizon, trustLimit, p.Expires*1000, (auth+28800)*1000, session.Until.UnixMilli())
	if cutoff <= now || feedLimit <= now {
		return empty, ErrDenied
	}
	_, e = tx.Exec(ctx, `INSERT INTO mesh.network_grant(authority_id,org_id,actor_ref,generation,peer_id,wireguard_key,issued_at,authenticated_at,cutoff,operation_id,predecessor)
 VALUES($1::text::uuid,$2::text::uuid,$3,$4::text::uuid,$5::text::uuid,$6,$7,$8,$9,$10::text::uuid,NULLIF($11::text,'')::uuid)`,
		l.AuthorityID, org, actor, p.Generation, peer, wg, time.Unix(p.Issued, 0), time.Unix(auth, 0), time.UnixMilli(cutoff), l.OperationID, p.Predecessor)
	if e != nil {
		return empty, dbError(e)
	}
	// The grant horizon is independent of individual 15-second map leases.
	// Each map must revalidate and cap itself at the current stream checkpoint.
	grant := Grant{PeerID: peer, Generation: p.Generation, Address: ip, Cutoff: cutoff}
	b, _ := Canonical(grant)
	intent := Intent{Action: "human.login", AuthorityID: l.AuthorityID, OperationID: l.OperationID, Resource: peer}
	if p.Predecessor != "" {
		intent.Action = "human.renew"
	}
	a := approval{Actor: actor, Evidence: exchange.Hash(head, jwks, p.Generation, p.Peer)}
	a.Issued = now
	a.Expires = min(cutoff, feedLimit, now+4000)
	a.DecisionID = p.Generation
	a.Params.ProofDigest = exchange.SHA256([]byte(l.JWT))
	a.Params.RequestDigest = exchange.Hash(network.Contract, l.AuthorityID, l.OperationID, l.SiteID, l.InstallationID, p.Peer, a.Params.ProofDigest)
	if e = receipt(ctx, tx, intent, a, nil, generation, b); e != nil {
		return empty, e
	}
	if e = commit(ctx, tx); e != nil {
		return empty, e
	}
	return grant, nil
}
