// projection.go|management/server/mesh/projection.go|rev 5.0.1

package mesh

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// Projection exports a fixed allowlist to the offline deployment reviewer.
// It is not a grant, a local user list, an activation or a live health lease.
// Run directly on each coordinator. No remote export route is registered.
func (s *Store) Projection(ctx context.Context, id string) ([]byte, error) {
	c := s.c
	if !network.ValidID(id) || len(s.topologyKey) == 0 || !c.HA || len(c.Origins) != 2 {
		return nil, ErrInvalid
	}
	if e := s.Verify(ctx); e != nil {
		return nil, e
	}
	pair, e := c.listenerTLS()
	if e != nil {
		return nil, e
	}
	leaf, e := x509.ParseCertificate(pair.Certificates[0].Certificate[0])
	if e != nil {
		return nil, ErrInvalid
	}
	var trust string
	if e = s.db.QueryRow(ctx, `SELECT trust_sha256 FROM mesh.authority WHERE authority_id=$1::text::uuid AND active AND valid_until>clock_timestamp()`, id).Scan(&trust); e != nil {
		return nil, ErrDenied
	}
	a, e := c.authority(id, trust)
	if e != nil {
		return nil, e
	}
	keys, e := a.fetch(ctx)
	if e != nil {
		return nil, e
	}
	tx, e := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return nil, ErrUnavailable
	}
	defer txguard.Rollback(ctx, tx)
	if e = s.matches(ctx, tx, false); e != nil {
		return nil, e
	}
	var entry, zone, pool, first, second, location string
	var generation, revision, timeline int64
	var observed time.Time
	// pg_walfile_name exposes the current timeline to the restricted runtime
	// without granting arbitrary file access or cluster administration.
	e = tx.QueryRow(ctx, `SELECT s.entry_origin,s.private_zone,p.network::text,host(s.resolver_a),host(s.resolver_b),s.location_label,
 n.generation,s.revision,('x'||left(pg_walfile_name(pg_current_wal_lsn()),8))::bit(32)::bigint,clock_timestamp()
 FROM mesh.site s JOIN mesh.authority a USING(site_id) JOIN mesh.network n USING(network_id)
 JOIN mesh.prefix p USING(site_id)
 WHERE a.authority_id=$1::text::uuid AND a.trust_sha256=$2 AND a.active AND a.valid_until>clock_timestamp()
 AND a.jwks_epoch=$3 AND a.jwks_sha256=$4 AND s.status IN ('installed','verified','active')
 AND p.purpose='service' AND NOT p.retired AND s.site_id=$5::text::uuid
 AND (SELECT count(*) FROM mesh.stream v WHERE v.authority_id=a.authority_id
 AND NOT v.blocked AND NOT v.terminal AND v.cursor=v.acknowledged AND v.cursor>0
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN v.issued_ms AND v.expires_ms-1
 AND ((v.audience='netbranch-cli' AND v.stream_id=$6::text::uuid AND v.epoch=$7)
 OR (v.audience='netbranch-admin' AND v.stream_id=$8::text::uuid AND v.epoch=$9)))=2`,
		id, trust, keys.Epoch, keys.Digest, a.SiteID, a.CLIStream, a.CLIEpoch, a.AdminStream, a.AdminEpoch).Scan(
		&entry, &zone, &pool, &first, &second, &location, &generation, &revision, &timeline, &observed)
	if e != nil {
		return nil, dbError(e)
	}
	if !network.ValidOrigin(entry) || timeline < 1 || !label(location) || time.Since(keys.Fetched) > 5*time.Second {
		return nil, ErrDenied
	}
	if e = s.checkRedis(ctx, false); e != nil {
		return nil, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, ErrUnavailable
	}
	// Every digest is public verification material. Do not serialize Config,
	// Authority or a nested exchange.Config, even with credential tags.
	return Canonical(map[string]any{
		"contract": network.Contract, "schema_version": network.SchemaVersion, "network_id": c.NetworkID,
		"cluster_id": c.ClusterID, "generation": generation, "timeline": timeline, "observed_ms": observed.UnixMilli(),
		"member": c.Member, "origins": c.Origins, "member_leaf_sha256": exchange.SHA256(leaf.Raw),
		"leaf_expires_ms": leaf.NotAfter.UnixMilli(), "topology_key_sha256": c.TopologyPin,
		"site_id": a.SiteID, "site_revision": revision, "location_label": location, "private_zone": zone,
		"service_prefix": pool, "resolvers": []string{first, second}, "entry_origin": entry,
		"authority_id": id, "deployment_id": a.DeploymentID, "org_id": a.OrgID,
		"login_origin": a.LoginOrigin, "admin_origin": a.AdminOrigin, "issuer": a.Issuer,
		"jwks_url": a.JWKSURL, "jwks_epoch": keys.Epoch, "jwks_sha256": keys.Digest,
		"trust_sha256": trust, "ca_sha256": a.CADigest, "trust_expires_ms": a.ValidUntil,
		"admin_stream_id": a.AdminStream, "admin_epoch": a.AdminEpoch, "cli_stream_id": a.CLIStream,
		"cli_epoch": a.CLIEpoch, "decision_key_sha256": a.Decision.SigningSHA256,
		"installation_sha256": c.Fingerprint(), "schema_sha256": SchemaDigest(),
	})
}
