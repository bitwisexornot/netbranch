// topology.go|management/server/mesh/topology.go|rev 5.0.0

package mesh

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// RouteRequest comes from the authenticated Management session. The caller
// binds its own serial, certificate and observed peer key. No role, IP address,
// site assignment, forwarding permission or authorization cutoff is requested.
type RouteRequest struct {
	PeerID, AuthorityID, GrantGeneration, WireGuardKey string
	Serial                                             uint64
	CertificateUntil                                   time.Time
	MTU                                                int
	Exclusions                                         []netip.Prefix
}

type RouteSnapshot struct {
	Plan          network.Plan
	Epoch, Cursor uint64
}

// ReadRoutedPlan reads the fenced authority, gateway and allocation ledgers
// in one repeatable-read transaction. It does not acknowledge installation
// or turn a network grant into an administration capability.
func (s *Store) ReadRoutedPlan(ctx context.Context, request RouteRequest) (RouteSnapshot, error) {
	var result RouteSnapshot
	if !network.ValidID(request.PeerID) || !network.ValidID(request.AuthorityID) || !waveID(request.GrantGeneration) || request.Serial == 0 {
		return result, ErrInvalid
	}
	if err := s.Verify(ctx); err != nil {
		return result, err
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	if err := s.matches(ctx, tx, false); err != nil {
		return result, err
	}
	in := network.Inventory{NetworkID: s.c.NetworkID, CentralSiteID: s.c.BootstrapSite, SingleCentral: !s.c.HA, Exclusions: request.Exclusions}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT generation,overlay,transaction_timestamp() FROM mesh.network WHERE singleton`).Scan(&in.Generation, &in.Overlay, &now); err != nil {
		return result, dbError(err)
	}
	if err := readInventory(ctx, tx, &in); err != nil {
		return result, err
	}
	n, err := network.Compile(in)
	if err != nil {
		return result, err
	}
	subject, clients, epoch, cursor, err := readAssignments(ctx, tx, request)
	if err != nil {
		return result, err
	}
	// A standby has no local forwarding assignments. An expired candidate
	// cannot authorize a replacement without fresh writer observations.
	plan, err := n.Plan(now, request.Serial, request.MTU, request.CertificateUntil, subject, nil)
	if err != nil {
		return result, err
	}
	if plan.Forwarding() && len(clients) > 0 {
		plan, err = n.Plan(now, request.Serial, request.MTU, request.CertificateUntil, subject, clients)
		if err != nil {
			return result, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return result, dbError(err)
	}
	if time.Now().Unix() >= plan.Deadline {
		return result, network.ErrUnavailable
	}
	return RouteSnapshot{plan, epoch, cursor}, nil
}

func readInventory(ctx context.Context, tx pgx.Tx, in *network.Inventory) error {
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
	rows, err = tx.Query(ctx, `SELECT g.site_id::text,g.gateway_id::text,g.installation_id::text,g.arm,g.fault_domain,
 encode(decode(g.wireguard_key,'hex'),'base64'),g.overlay_address,g.observed_revision,g.generation,
 g.enabled AND g.isolated_at IS NULL AND NOT p.revoked AND p.kind='gateway'
 AND COALESCE(m.enabled AND m.generation>m.revocation_floor AND m.cutoff>transaction_timestamp()
 AND a.active AND a.valid_until>transaction_timestamp(),false),
 LEAST(COALESCE(g.health_until,'epoch'::timestamptz),m.cutoff,a.valid_until)
 FROM mesh.gateway g JOIN mesh.peer p USING(peer_id,site_id) LEFT JOIN mesh.machine m USING(peer_id,site_id)
 LEFT JOIN mesh.authority a ON a.authority_id=m.authority_id AND a.site_id=m.site_id ORDER BY g.site_id,g.arm`)
	if err != nil {
		return dbError(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var g network.Gateway
		if err := rows.Scan(&id, &g.ID, &g.InstallationID, &g.Arm, &g.FaultDomain, &g.WireGuardKey, &g.OverlayAddress, &g.ObservedRevision, &g.Generation, &g.Enabled, &g.HealthUntil); err != nil {
			return dbError(err)
		}
		i, ok := indices[id]
		if !ok {
			return ErrInvalid
		}
		in.Sites[i].Gateways = append(in.Sites[i].Gateways, g)
	}
	return dbError(rows.Err())
}

func readAssignments(ctx context.Context, tx pgx.Tx, r RouteRequest) (network.Attachment, []network.Attachment, uint64, uint64, error) {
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
 FROM caller JOIN mesh.peer p ON p.peer_id=caller.peer_id OR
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
 ORDER BY p.peer_id LIMIT 4098`, r.PeerID, r.AuthorityID, r.GrantGeneration, hex.EncodeToString(key))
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
			a.CertificateUntil = r.CertificateUntil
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
