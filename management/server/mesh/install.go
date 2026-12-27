// install.go|management/server/mesh/install.go|rev 5.0.1
package mesh

import (
	"context"
	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	"github.com/jackc/pgx/v5"
)

func (c Config) Fingerprint() string { return c.fingerprint() }

func readJSON(path string, value any) error {
	b, e := exchange.ReadFile(path, true)
	if e != nil {
		return ErrInvalid
	}
	defer clear(b)
	if exchange.Decode(b, value) != nil {
		return ErrInvalid
	}
	return nil
}
func ReadIntent(path string) (Intent, error) {
	var i Intent
	if readJSON(path, &i) != nil || i.validate() != nil {
		return Intent{}, ErrInvalid
	}
	return i, nil
}

// Refuse imports and repairs by inference. The events transaction can have
// committed first, so only the exact same bootstrap intent can resume it.
func (s *Store) inspect(ctx context.Context, tx pgx.Tx, events bool, hash string) (bool, error) {
	var clean, owned, namespace bool
	expected := "mesh"
	marker := "mesh.network"
	if events {
		marker = "mesh_events.installation"
		expected = "mesh_events"
	}
	if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(52253778197242)"); e != nil {
		return false, dbError(e)
	}
	e := tx.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT FROM pg_namespace WHERE nspname NOT IN ('public','information_schema',$2::text) AND left(nspname,3)<>'pg_')
 AND NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_extension WHERE extname<>'plpgsql'),
 to_regclass($1::text) IS NOT NULL, to_regnamespace($2::text) IS NOT NULL`, marker, expected).Scan(&clean, &owned, &namespace)
	if e != nil {
		return false, dbError(e)
	}
	// A matching installation marker never authorizes adopting another
	// application's objects or a partially created namespace.
	if !clean {
		return false, ErrForeign
	}
	if !namespace {
		return false, nil
	}
	if !owned || s.matches(ctx, tx, events) != nil {
		return false, ErrForeign
	}
	var ok bool
	if tx.QueryRow(ctx, "SELECT bootstrap_digest=$1 FROM "+marker+" WHERE singleton", hash).Scan(&ok) != nil || !ok {
		return false, ErrForeign
	}
	return true, nil
}

// Install never provisions cluster roles or grants an online principal DDL.
// A dry run also stages the DDL and rolls it back, exercising ownership and
// role checks without making a WAVE decision or persisting a credential.
func (s *Store) Install(ctx context.Context, apply bool) error {
	c := s.c
	i, e := ReadIntent(c.BootstrapIntent)
	if e != nil || i.Action != "network.bootstrap" || i.NetworkID != c.NetworkID || i.OperationID != c.BootstrapID ||
		i.Resource != c.BootstrapSite || i.AuthorityID != c.BootstrapAuthority {
		return ErrInvalid
	}
	var b Bootstrap
	if exchange.Decode(i.Payload, &b) != nil || b.Installation != c.fingerprint() || b.Trust != c.BootstrapTrust {
		return ErrInvalid
	}
	hash, e := i.Digest()
	if e != nil {
		return e
	}
	a, e := c.authority(i.AuthorityID, b.Trust)
	if e != nil || a.SiteID != i.Resource {
		return ErrDenied
	}
	if _, e = c.listenerTLS(); e != nil {
		return e
	}
	if e = s.checkRedis(ctx, true); e != nil {
		return e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return ErrUnavailable
	}
	defer txguard.Rollback(ctx, tx)
	ev, e := s.events.Begin(ctx)
	if e != nil {
		return ErrUnavailable
	}
	defer txguard.Rollback(ctx, ev)
	mainReady, e := s.inspect(ctx, tx, false, hash)
	if e != nil {
		return e
	}
	eventsReady, e := s.inspect(ctx, ev, true, hash)
	if e != nil {
		return e
	}
	if mainReady {
		if !eventsReady {
			return ErrForeign
		}
		if apply {
			return s.bindRedis(ctx)
		}
		return nil
	}
	if !eventsReady {
		if e = s.prepareEvents(ctx, ev, hash); e != nil {
			return e
		}
	}
	for _, path := range []string{"schema.sql", "feed/schema.sql"} {
		if _, e = tx.Exec(ctx, ddl(path)); e != nil {
			return dbError(e)
		}
	}
	if _, e = tx.Exec(ctx, `INSERT INTO mesh.network(network_id,cluster_id,contract,schema_version,schema_sha256,installation_sha256,
 bootstrap_id,bootstrap_digest,overlay) VALUES($1::text::uuid,$2::text::uuid,'netbranch-5.0',5,$3,$4,$5::text::uuid,$6,$7::text::cidr)`,
		c.NetworkID, c.ClusterID, SchemaDigest(), c.fingerprint(), i.OperationID, hash, c.Overlay); e != nil {
		return dbError(e)
	}
	if e = stationPlan(ctx, tx, i, b.SitePlan); e != nil {
		return e
	}
	keys, e := a.fetch(ctx)
	if e != nil {
		return e
	}
	if e = addAuthority(ctx, tx, a, keys); e != nil {
		return e
	}
	if !apply {
		return nil
	}
	var credential approvalFile
	if readJSON(c.BootstrapProof, &credential) != nil {
		return ErrInvalid
	}
	approval, e := a.authorize(ctx, c.Member, i, credential.Proof, credential.Token)
	if e != nil {
		return e
	}
	if e = receipt(ctx, tx, i, approval, nil, 1, result(i, "planned", 1)); e != nil {
		return e
	}
	if e = commit(ctx, ev); e != nil {
		return e
	}
	if e = commit(ctx, tx); e != nil {
		return e
	}
	return s.bindRedis(ctx)
}

// prepareEvents creates the independent installation record. The caller
// owns the transaction and commits it before the coordinator transaction.
func (s *Store) prepareEvents(ctx context.Context, ev pgx.Tx, hash string) error {
	c := s.c
	if _, e := ev.Exec(ctx, ddl("events.sql")); e != nil {
		return dbError(e)
	}
	if _, e := ev.Exec(ctx, `INSERT INTO mesh_events.installation(network_id,installation_sha256,bootstrap_digest,contract,schema_version)
  VALUES($1::text::uuid,$2,$3,'netbranch-5.0',5)`, c.NetworkID, c.fingerprint(), hash); e != nil {
		return dbError(e)
	}
	return nil
}
