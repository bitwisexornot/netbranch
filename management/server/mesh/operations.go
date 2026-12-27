// operations.go|management/server/mesh/operations.go|rev 5.0.2
package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type enrollment struct {
	a        Authority
	keys     keySet
	approved approval
}

func trustedAdmin(ctx context.Context, q queryer, id string, lock bool) (string, int64, error) {
	stmt := `SELECT a.trust_sha256::text,least(m.expires_ms,floor(extract(epoch FROM a.valid_until)*1000)::bigint)
 FROM mesh.authority a JOIN mesh.stream m USING(authority_id)
 WHERE a.authority_id=$1::text::uuid AND a.active AND a.valid_until>clock_timestamp()
 AND m.audience='netbranch-admin' AND NOT m.terminal AND NOT m.blocked AND m.acknowledged=m.cursor
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN m.issued_ms AND m.expires_ms-1`
	if lock {
		stmt += " FOR SHARE OF a,m"
	}
	var pin string
	var until int64
	e := q.QueryRow(ctx, stmt, id).Scan(&pin, &until)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", 0, ErrDenied
	}
	return pin, until, dbError(e)
}

func receipt(ctx context.Context, tx pgx.Tx, i Intent, a approval, join *enrollment, serial int64, body json.RawMessage) error {
	var evidence any
	issued, expires := a.Issued, a.Expires
	if join != nil {
		evidence = join.approved.Evidence
		issued = max(issued, join.approved.Issued)
		expires = min(expires, join.approved.Expires)
	}
	if expires <= time.Now().UnixMilli() {
		return ErrDenied
	}
	_, e := tx.Exec(ctx, `INSERT INTO mesh.operation(operation_id,authority_id,actor_ref,action,resource,
 expected_revision,request_sha256,decision_id,proof_sha256,decision_sha256,joining_decision_sha256,issued_ms,expires_ms,result,generation)
 VALUES($1::text::uuid,$2::text::uuid,$3,$4,$5::text::uuid,$6,$7,$8::text::uuid,$9,$10,$11,$12,$13,$14::text::jsonb,$15)`,
		i.OperationID, i.AuthorityID, a.Actor, i.Action, i.Resource, i.Revision, a.Params.RequestDigest, a.DecisionID, a.Params.ProofDigest,
		a.Evidence, evidence, issued, expires, string(body), serial)
	return dbError(e)
}

func commit(ctx context.Context, tx pgx.Tx) error {
	e := tx.Commit(ctx)
	if e == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(e, &pg) {
		return dbError(e)
	}
	return ErrUnknown
}

// Operate obtains fresh decisions without holding a SQL lock. Revalidate the
// issuer and feed under the same write barrier as the mutation and audit row.
// Ambiguous outcomes are reconciled with an independently authorized status
// lookup. No code path resubmits a one-use approval after a transport error.
func (s *Store) Operate(ctx context.Context, r Request, token, joinToken string) (json.RawMessage, error) {
	i := r.Intent
	if i.validate() != nil || i.NetworkID != s.c.NetworkID || i.Action == "network.bootstrap" || !r.Proof.valid() || !digest(token) ||
		(i.Action == "site.enroll") != (r.JoinProof != nil) || (r.JoinProof != nil) != (joinToken != "") {
		return nil, ErrInvalid
	}
	if e := s.Verify(ctx); e != nil {
		return nil, e
	}
	pin, _, e := trustedAdmin(ctx, s.db, i.AuthorityID, false)
	if e != nil {
		return nil, e
	}
	authority, e := s.c.authority(i.AuthorityID, pin)
	if e != nil {
		return nil, e
	}
	var join *enrollment
	if r.JoinProof != nil {
		var p Enrollment
		if exchange.Decode(i.Payload, &p) != nil || !r.JoinProof.valid() || !digest(joinToken) || joinToken == token {
			return nil, ErrInvalid
		}
		j, e := s.c.authority(p.AuthorityID, p.Trust)
		if e != nil || j.SiteID != i.Resource {
			return nil, ErrDenied
		}
		keys, e := j.fetch(ctx)
		if e != nil {
			return nil, e
		}
		approved, e := j.authorize(ctx, s.c.Member, i, *r.JoinProof, joinToken)
		if e != nil {
			return nil, e
		}
		join = &enrollment{j, keys, approved}
	}
	a, e := authority.authorize(ctx, s.c.Member, i, r.Proof, token)
	if e != nil {
		return nil, e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer txguard.Rollback(ctx, tx)
	var serial int64
	e = tx.QueryRow(ctx, `SELECT generation FROM mesh.network WHERE network_id=$1::text::uuid AND cluster_id=$2::text::uuid FOR UPDATE`, s.c.NetworkID, s.c.ClusterID).Scan(&serial)
	if e != nil {
		return nil, dbError(e)
	}
	nowPin, until, e := trustedAdmin(ctx, tx, i.AuthorityID, true)
	if e != nil || nowPin != pin {
		return nil, ErrDenied
	}
	a.Expires = min(a.Expires, until)
	if e = s.checkRedis(ctx, false); e != nil {
		return nil, e
	}
	var prior, actor, hash string
	e = tx.QueryRow(ctx, `SELECT result::text,actor_ref::text,request_sha256::text FROM mesh.operation WHERE operation_id=$1::text::uuid`, i.OperationID).Scan(&prior, &actor, &hash)
	if e == nil {
		if actor != a.Actor || hash != a.Params.RequestDigest || time.Now().UnixMilli() >= a.Expires {
			return nil, ErrConflict
		}
		return json.RawMessage(prior), nil
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return nil, dbError(e)
	}
	var body json.RawMessage
	if i.Action == "site.list" || i.Action == "operation.status" {
		body, e = read(ctx, tx, i)
	} else {
		e = tx.QueryRow(ctx, `UPDATE mesh.network SET generation=generation+1 WHERE singleton RETURNING generation`).Scan(&serial)
		if e != nil {
			return nil, dbError(e)
		}
		body, e = s.mutate(ctx, tx, i, serial, join)
	}
	if e != nil {
		return nil, e
	}
	if e = receipt(ctx, tx, i, a, join, serial, body); e != nil {
		return nil, e
	}
	if e = commit(ctx, tx); e != nil {
		return nil, e
	}
	return body, nil
}

func read(ctx context.Context, tx pgx.Tx, i Intent) (json.RawMessage, error) {
	var raw string
	var e error
	switch i.Action {
	case "site.list":
		var p List
		if exchange.Decode(i.Payload, &p) != nil {
			return nil, ErrInvalid
		}
		e = tx.QueryRow(ctx, `SELECT jsonb_build_object('sites',coalesce(jsonb_agg(to_jsonb(t) ORDER BY slug),'[]'::jsonb))::text FROM
  (SELECT s.site_id,s.slug,s.label,s.location_label,s.entry_origin,s.status,s.revision,a.authority_id,
   coalesce(a.active AND a.valid_until>clock_timestamp(),false) AS issuer_active,
   (SELECT count(*) FROM mesh.gateway_member g JOIN mesh.machine m USING(peer_id,site_id) WHERE g.site_id=s.site_id
     AND g.enabled AND g.health_until>clock_timestamp() AND m.enabled AND m.generation=g.verified_machine_generation
     AND m.cutoff>clock_timestamp()) AS healthy_gateways,
   (SELECT count(*) FROM mesh.peer p JOIN mesh.network_grant n USING(peer_id) WHERE p.site_id=s.site_id AND p.kind IN('human','machine')
     AND NOT p.revoked AND NOT n.terminal AND n.cutoff>clock_timestamp()) AS clients,
   (SELECT count(*) FROM mesh.device d WHERE d.serving_site_id=s.site_id AND NOT d.revoked AND d.cutoff>clock_timestamp()) AS devices,
   (SELECT coalesce(jsonb_agg(jsonb_build_object('arm',g.arm,'gateway_id',g.gateway_id,'fault_domain',g.fault_domain,
     'health_until',g.health_until,'observed_revision',g.observed_revision,'enabled',g.enabled,'isolated_at',g.isolated_at,
     'credential_generation',m.generation,'verified_generation',g.verified_machine_generation)
     ORDER BY g.arm),'[]'::jsonb) FROM mesh.gateway_member g LEFT JOIN mesh.machine m USING(peer_id,site_id) WHERE g.site_id=s.site_id) AS gateways,
   (SELECT coalesce(jsonb_agg(jsonb_build_object('purpose',p.purpose,'network',p.network::text,'retired',p.retired)
     ORDER BY p.purpose,p.network),'[]'::jsonb) FROM mesh.prefix p WHERE p.site_id=s.site_id) AS allocations,
   (SELECT count(*) FROM mesh.route_plan r WHERE r.source_site=s.site_id AND r.valid_until>clock_timestamp()
     AND r.applied_receipt IS NULL) AS pending_routes,
   (SELECT count(*) FROM mesh.service x WHERE x.site_id=s.site_id AND x.exposed) AS published_services,
   (SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.instance_id),'[]'::jsonb) FROM
     (SELECT x.instance_id,x.service_type,host(x.destination) AS destination,x.dns_name,x.port,x.protocol,x.direction,
      coalesce(x.certificate_id::text,'') AS certificate_id FROM mesh.service x WHERE x.site_id=s.site_id AND x.exposed
      ORDER BY x.instance_id LIMIT 32) r) AS service_rules
   FROM mesh.site s LEFT JOIN mesh.authority a USING(site_id) WHERE s.slug>$1 ORDER BY s.slug LIMIT $2) t`, p.After, p.Limit).Scan(&raw)
	case "operation.status":
		e = tx.QueryRow(ctx, `SELECT jsonb_build_object('operation_id',operation_id,'action',action,'resource',resource,'generation',generation,
   'request_sha256',request_sha256,'committed_at',committed_at,'result',CASE WHEN action IN ('site.list','operation.status') THEN NULL ELSE result END)::text
   FROM mesh.operation WHERE operation_id=$1::text::uuid`, i.Resource).Scan(&raw)
	default:
		return nil, ErrInvalid
	}
	return json.RawMessage(raw), dbError(e)
}

func result(i Intent, status string, serial int64) json.RawMessage {
	b, _ := Canonical(map[string]any{"operation_id": i.OperationID, "generation": serial, "site_id": i.Resource, "revision": i.Revision + 1, "status": status})
	return b
}
func (s *Store) mutate(ctx context.Context, tx pgx.Tx, i Intent, serial int64, join *enrollment) (json.RawMessage, error) {
	if i.Action == "site.plan" {
		var p SitePlan
		if exchange.Decode(i.Payload, &p) != nil {
			return nil, ErrInvalid
		}
		return result(i, "planned", serial), stationPlan(ctx, tx, i, p)
	}
	var from string
	var names Rename
	e := tx.QueryRow(ctx, `SELECT status,label::text,location_label::text FROM mesh.site
 WHERE site_id=$1::text::uuid AND revision=$2 AND status<>'retired' FOR UPDATE`, i.Resource, i.Revision).Scan(&from, &names.Label, &names.Location)
	if e != nil {
		return nil, dbError(e)
	}
	to := from
	switch i.Action {
	case "site.reserve":
		if from != "planned" {
			return nil, ErrConflict
		}
		e = reserve(ctx, tx, i)
		to = "reserved"
	case "site.enroll":
		if from != "reserved" || join == nil {
			return nil, ErrConflict
		}
		e = addAuthority(ctx, tx, join.a, join.keys)
		to = "enrollment_pending"
	case "site.rename":
		if exchange.Decode(i.Payload, &names) != nil {
			return nil, ErrInvalid
		}
	case "site.transition":
		var p Transition
		if exchange.Decode(i.Payload, &p) != nil {
			return nil, ErrInvalid
		}
		to = p.Status
		e = s.transition(ctx, tx, i, from, to)
	case "authority.suspend":
		e = suspendIssuer(ctx, tx, i.Resource)
	case "gateway.register", "gateway.verify", "gateway.isolate":
		e = gateway(ctx, tx, i, from)
	case "machine.register":
		e = registerMachine(ctx, tx, i, from)
	case "service.publish", "service.withdraw":
		e = service(ctx, tx, i, from)
	default:
		return nil, ErrInvalid
	}
	if e != nil {
		return nil, e
	}
	row, e := tx.Exec(ctx, `UPDATE mesh.site SET revision=revision+1,last_operation=$1::text::uuid,status=$2,label=$3,
 location_label=$4,retired_at=CASE WHEN $2::text='retired' THEN clock_timestamp() ELSE NULL END
 WHERE site_id=$5::text::uuid AND revision=$6`, i.OperationID, to, names.Label, names.Location, i.Resource, i.Revision)
	if e != nil {
		return nil, dbError(e)
	}
	if row.RowsAffected() != 1 {
		return nil, ErrConflict
	}
	return result(i, to, serial), nil
}
