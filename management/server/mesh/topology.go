// topology.go|management/server/mesh/topology.go|rev 5.0.2

package mesh

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// routeRequest is constructed after the TLS-bound WireGuard proof. The
// database supplies role, site, peer address, deadlines and map serial.
type routeRequest struct {
	PeerID, AuthorityID, GrantGeneration, WireGuardKey string
	Session                                            network.PlanSession
}

// Keep the writer, session and selected stream locked while publishing the
// challenge. A receipt advances only the delivered serial, never a grant.
func (s *Store) readRoutedPlan(ctx context.Context, r routeRequest) (network.SignedTopology, error) {
	var empty network.SignedTopology
	if !network.ValidID(r.PeerID) || !network.ValidID(r.AuthorityID) || !waveID(r.GrantGeneration) || !r.Session.Valid() {
		return empty, ErrInvalid
	}
	if err := s.Verify(ctx); err != nil {
		return empty, err
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return empty, ErrUnavailable
	}
	defer txguard.Rollback(ctx, tx)
	if err = s.matches(ctx, tx, false); err != nil {
		return empty, err
	}
	in := network.Inventory{NetworkID: s.c.NetworkID, CentralSiteID: s.c.BootstrapSite, SingleCentral: !s.c.HA}
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT generation,overlay,transaction_timestamp() FROM mesh.network WHERE singleton FOR SHARE`).Scan(&in.Generation, &in.Overlay, &now)
	if err != nil {
		return empty, dbError(err)
	}
	subject, clients, epoch, cursor, err := readAssignments(ctx, tx, r)
	if err != nil {
		return empty, err
	}
	addresses := make(map[string]string)
	if err = readInventory(ctx, tx, &in, addresses); err != nil {
		return empty, err
	}
	n, err := network.Compile(in)
	if err != nil {
		return empty, ErrUnavailable
	}
	var serial uint64
	if err = tx.QueryRow(ctx, `SELECT nextval('mesh.plan_serial')`).Scan(&serial); err != nil {
		return empty, dbError(err)
	}
	plan, err := n.Plan(now, serial, r.Session.MTU, subject.GrantUntil, subject, nil)
	if err != nil {
		return empty, ErrUnavailable
	}
	if plan.Forwarding() && len(clients) > 0 {
		plan, err = n.Plan(now, serial, r.Session.MTU, subject.GrantUntil, subject, clients)
		if err != nil {
			return empty, ErrUnavailable
		}
	}
	// Read in the same generation snapshot as the routes. Serialize only
	// the elected station's own live service destinations, never host keys.
	if plan.Forwarding() {
		if e := readOpenSSH(ctx, tx, &plan); e != nil {
			return empty, e
		}
	}
	challenge, err := nonce()
	if err != nil {
		return empty, err
	}
	result := network.SignedTopology{Plan: plan, ClusterID: s.c.ClusterID, Origin: s.c.Member, AuthorityID: r.AuthorityID, PeerID: r.PeerID,
		GrantGeneration: r.GrantGeneration, Session: r.Session, Epoch: epoch, Cursor: cursor, Challenge: challenge}
	table, err := plan.Table()
	if err != nil {
		return empty, ErrUnavailable
	}
	for _, peer := range table.Neighbors {
		if address, ok := addresses[peer.ID]; ok {
			result.Gateways = append(result.Gateways, network.GatewayEndpoint{ID: peer.ID, Address: address})
		}
	}
	if result.CheckEndpoints(time.Now()) != nil {
		return empty, ErrUnavailable
	}
	receipt, err := result.Receipt()
	if err != nil {
		return empty, ErrUnavailable
	}
	row, err := tx.Exec(ctx, `INSERT INTO mesh.plan_delivery AS old(peer_id,authority_id,grant_generation,network_generation,serial,epoch,cursor,
 origin,boot_id,session_id,digest,challenge,deadline)
 SELECT $1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6,$7,$8,$9::text::uuid,$10::text::uuid,$11,$12,$13::timestamptz
 WHERE $13::timestamptz>clock_timestamp()
 ON CONFLICT(peer_id) DO UPDATE SET authority_id=excluded.authority_id,grant_generation=excluded.grant_generation,
 network_generation=excluded.network_generation,serial=excluded.serial,epoch=excluded.epoch,cursor=excluded.cursor,
 origin=excluded.origin,boot_id=excluded.boot_id,session_id=excluded.session_id,digest=excluded.digest,
 challenge=excluded.challenge,deadline=excluded.deadline
 WHERE old.serial<excluded.serial AND old.network_generation<=excluded.network_generation`,
		r.PeerID, r.AuthorityID, r.GrantGeneration, plan.Generation, serial, epoch, cursor, s.c.Member, r.Session.BootID, r.Session.SessionID,
		receipt.Digest, challenge, time.Unix(plan.Deadline, 0))
	if err != nil {
		return empty, dbError(err)
	}
	if row.RowsAffected() != 1 {
		return empty, ErrUnavailable
	}
	if err = s.checkRedis(ctx, false); err != nil {
		return empty, err
	}
	if err = commit(ctx, tx); err != nil {
		return empty, err
	}
	if time.Now().Unix() >= plan.Deadline {
		return empty, ErrUnavailable
	}
	return result, nil
}

func (s *Store) ackPlan(ctx context.Context, r network.PeerRequest, wg string) error {
	ack := r.Receipt
	if !digest(ack.Digest) || !digest(ack.Challenge) || ack.Serial == 0 || ack.Serial > 1<<63-1 {
		return ErrInvalid
	}
	if err := s.Verify(ctx); err != nil {
		return err
	}
	var accepted bool
	err := s.db.QueryRow(ctx, `SELECT mesh.apply_plan($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6::text::uuid,$7::text::uuid,$8,$9,$10)`,
		r.PeerID, r.AuthorityID, r.Generation, wg, s.c.Member, r.Session.BootID, r.Session.SessionID, ack.Serial, ack.Digest, ack.Challenge).Scan(&accepted)
	if err != nil {
		return dbError(err)
	}
	if !accepted {
		return ErrDenied
	}
	return nil
}

func readInventory(ctx context.Context, tx pgx.Tx, in *network.Inventory, addresses map[string]string) error {
	rows, err := tx.Query(ctx, `SELECT site_id::text,slug,label,location_label,entry_origin,private_zone,status,revision,resolver_a,resolver_b
 FROM mesh.site WHERE network_id=$1::text::uuid ORDER BY site_id LIMIT 4097`, in.NetworkID)
	if err != nil {
		return dbError(err)
	}
	defer rows.Close()
	indices := map[string]int{}
	for rows.Next() {
		var s network.Site
		if err := rows.Scan(&s.ID, &s.Slug, &s.Label, &s.LocationLabel, &s.EntryOrigin, &s.PrivateZone, &s.Status, &s.Revision, &s.Resolvers[0], &s.Resolvers[1]); err != nil {
			return dbError(err)
		}
		if len(in.Sites) >= 4096 {
			return ErrInvalid
		}
		indices[s.ID] = len(in.Sites)
		in.Sites = append(in.Sites, s)
	}
	if rows.Err() != nil {
		return dbError(rows.Err())
	}
	rows, err = tx.Query(ctx, `SELECT site_id::text,route_id::text,purpose,network,retired FROM mesh.prefix ORDER BY site_id,network`)
	if err != nil {
		return dbError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var a network.Allocation
		if err := rows.Scan(&id, &a.RouteID, &a.Purpose, &a.Prefix, &a.Retired); err != nil {
			return dbError(err)
		}
		i, ok := indices[id]
		if !ok || len(in.Sites[i].Prefixes) >= 258 {
			return ErrInvalid
		}
		in.Sites[i].Prefixes = append(in.Sites[i].Prefixes, a)
	}
	if rows.Err() != nil {
		return dbError(rows.Err())
	}
	rows, err = tx.Query(ctx, `WITH eligible AS MATERIALIZED (
 SELECT m.peer_id,m.site_id,m.generation,
 LEAST(m.cutoff,a.valid_until,ng.cutoff,to_timestamp(st.expires_ms/1000.0)) AS valid_until
 FROM mesh.machine m JOIN mesh.gateway_member gm USING(peer_id,site_id)
 JOIN mesh.authority a ON a.authority_id=m.authority_id AND a.site_id=m.site_id
 JOIN mesh.network_grant ng ON ng.peer_id=m.peer_id AND ng.authority_id=a.authority_id AND ng.org_id=a.org_id
 JOIN mesh.stream st ON st.authority_id=a.authority_id AND st.audience='netbranch-cli'
 WHERE m.enabled AND m.generation>m.revocation_floor AND m.cutoff>transaction_timestamp()
 AND a.active AND a.valid_until>transaction_timestamp()
 AND NOT ng.terminal AND ng.cutoff>transaction_timestamp() AND ng.issued_at<=transaction_timestamp()
 AND NOT st.blocked AND NOT st.terminal AND st.acknowledged=st.cursor
 AND floor(extract(epoch FROM transaction_timestamp())*1000) BETWEEN st.issued_ms AND st.expires_ms-1
 FOR SHARE OF ng,st
 )
 SELECT g.site_id::text,g.gateway_id::text,g.installation_id::text,g.arm,g.fault_domain,host(g.public_address),
 encode(decode(g.wireguard_key,'hex'),'base64'),g.overlay_address,g.observed_revision,g.generation,
 g.enabled AND g.isolated_at IS NULL AND NOT p.revoked AND p.kind='gateway'
 AND COALESCE(e.generation=g.verified_machine_generation,false),
 LEAST(COALESCE(g.health_until,'epoch'::timestamptz),e.valid_until)
 FROM mesh.gateway g JOIN mesh.peer p USING(peer_id,site_id) LEFT JOIN eligible e USING(peer_id,site_id)
 ORDER BY g.site_id,g.arm`)
	if err != nil {
		return dbError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var g network.Gateway
		var address string
		if err := rows.Scan(&id, &g.ID, &g.InstallationID, &g.Arm, &g.FaultDomain, &address, &g.WireGuardKey, &g.OverlayAddress, &g.ObservedRevision, &g.Generation, &g.Enabled, &g.HealthUntil); err != nil {
			return dbError(err)
		}
		i, ok := indices[id]
		if !ok {
			return ErrInvalid
		}
		addresses[g.ID] = address
		in.Sites[i].Gateways = append(in.Sites[i].Gateways, g)
	}
	return dbError(rows.Err())
}

func readAssignments(ctx context.Context, tx pgx.Tx, r routeRequest) (network.Attachment, []network.Attachment, uint64, uint64, error) {
	var subject network.Attachment
	var epoch, cursor uint64
	key, err := base64.StdEncoding.Strict().DecodeString(r.WireGuardKey)
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != r.WireGuardKey {
		return subject, nil, 0, 0, ErrInvalid
	}
	// Apply the CLI stream checkpoint for each authority separately. A
	// lagging remote grant is omitted without widening any other deadline.
	rows, err := tx.Query(ctx, `WITH caller AS (
 SELECT p.peer_id,p.kind,p.site_id FROM mesh.peer p JOIN mesh.network_grant g USING(peer_id,wireguard_key)
 WHERE p.peer_id=$1::text::uuid AND g.authority_id=$2::text::uuid AND g.generation=$3::text::uuid AND p.wireguard_key=$4 AND NOT g.terminal AND NOT p.revoked
 )
 SELECT p.peer_id=caller.peer_id,COALESCE(gw.gateway_id,p.peer_id)::text,p.site_id::text,
 encode(decode(p.wireguard_key,'hex'),'base64'),p.overlay_address,p.kind,
 LEAST(g.cutoff,a.valid_until,to_timestamp(st.expires_ms/1000.0),m.cutoff),
 st.epoch,st.cursor
 FROM caller JOIN mesh.site site ON site.site_id=caller.site_id AND site.status='active' JOIN mesh.peer p ON p.peer_id=caller.peer_id OR
  (caller.kind='gateway' AND p.site_id=caller.site_id AND p.kind IN ('human','machine'))
 JOIN mesh.network_grant g ON g.peer_id=p.peer_id AND g.wireguard_key=p.wireguard_key
 JOIN mesh.authority a ON a.authority_id=g.authority_id AND a.org_id=g.org_id
 JOIN mesh.stream st ON st.authority_id=a.authority_id AND st.audience='netbranch-cli'
 LEFT JOIN mesh.gateway_member gw ON gw.peer_id=p.peer_id AND p.kind='gateway'
 LEFT JOIN mesh.machine m ON m.peer_id=p.peer_id AND m.authority_id=a.authority_id AND p.kind IN ('machine','gateway')
 WHERE NOT g.terminal AND NOT p.revoked AND a.active AND NOT st.blocked AND NOT st.terminal
 AND st.cursor>0 AND st.cursor=st.acknowledged AND st.issued_ms<=extract(epoch FROM transaction_timestamp())*1000
 AND g.issued_at<=transaction_timestamp() AND p.kind IN ('gateway','human','machine')
 AND (p.kind='human' OR (m.enabled AND m.generation>m.revocation_floor))
 AND LEAST(g.cutoff,a.valid_until,to_timestamp(st.expires_ms/1000.0),m.cutoff)>transaction_timestamp()
 ORDER BY p.peer_id LIMIT 4098 FOR SHARE OF p,g,a,st`, r.PeerID, r.AuthorityID, r.GrantGeneration, hex.EncodeToString(key))
	if err != nil {
		return subject, nil, 0, 0, dbError(err)
	}
	defer rows.Close()
	var clients []network.Attachment
	for rows.Next() {
		var self bool
		var a network.Attachment
		var kind string
		var e, c uint64
		if err := rows.Scan(&self, &a.ID, &a.SiteID, &a.Key, &a.Address, &kind, &a.GrantUntil, &e, &c); err != nil {
			return subject, nil, 0, 0, dbError(err)
		}
		a.Role = network.Role(kind)
		if kind == "gateway" {
			a.Role = network.Station
		}
		if self {
			a.CertificateUntil = a.GrantUntil
			subject, epoch, cursor = a, e, c
		} else {
			if len(clients) >= 4096 {
				return subject, nil, 0, 0, ErrInvalid
			}
			a.CertificateUntil = a.GrantUntil
			clients = append(clients, a)
		}
	}
	if err := rows.Err(); err != nil {
		return subject, nil, 0, 0, dbError(err)
	}
	if subject.Key != r.WireGuardKey {
		return subject, nil, 0, 0, ErrDenied
	}
	return subject, clients, epoch, cursor, nil
}

func readOpenSSH(ctx context.Context, tx pgx.Tx, plan *network.Plan) error {
	rows, e := tx.Query(ctx, `SELECT destination FROM mesh.service
 WHERE site_id=$1::text::uuid AND exposed AND service_type='openssh' AND direction='ingress'
 AND protocol='tcp' AND port=22 AND certificate_id IS NULL ORDER BY destination LIMIT 4097`, plan.Subject.SiteID)
	if e != nil {
		return dbError(e)
	}
	plan.OpenSSH, e = pgx.CollectRows(rows, pgx.RowTo[netip.Addr])
	if e != nil || plan.Validate() != nil {
		return ErrUnavailable
	}
	return nil
}
