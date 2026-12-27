// repository.go|management/server/mesh/maintenancepg/repository.go|rev 5.0.0

// Package maintenancepg persists maintenance jobs in an isolated PostgreSQL
// fixture. Callers supply verified WAVE approvals, verified releases and
// authenticated worker receipts. There is no online transport or installer.
package maintenancepg

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	m "github.com/bitwisexornot/netbranch/shared/mesh/maintenance"
)

//go:embed fixture.sql
var schema string

type Repository struct{ DB *pgxpool.Pool }

const fixture = `current_database()='mesh_jobs' AND session_user='mesh_jobs'
 AND current_user=session_user AND NOT pg_is_in_recovery()
 AND current_setting('transaction_read_only')='off'
 AND current_setting('synchronous_commit') IN ('on','remote_apply')
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_database d ON d.datdba=r.oid
 WHERE r.rolname=current_user AND d.datname=current_database()
 AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls))`

func (s Repository) InstallFixture(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		var fresh bool
		if err := tx.QueryRow(ctx, `SELECT `+fixture+`
 AND NOT EXISTS(SELECT FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND left(nspname,3)<>'pg_')
 AND NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT FROM pg_extension WHERE extname<>'plpgsql')`).Scan(&fresh); err != nil {
			return err
		}
		if !fresh {
			return m.ErrStorage
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
}

func load(ctx context.Context, tx pgx.Tx, id string) (*m.Job, error) {
	var state []byte
	var rev int64
	err := tx.QueryRow(ctx, `SELECT j.state,j.revision FROM mesh_jobs.job j
 JOIN mesh_jobs.audit a ON a.job_id=j.id AND a.revision=j.revision AND a.action<>'activate'
 WHERE j.id=$1 AND a.state_digest=sha256(j.state) FOR UPDATE OF j`, id).Scan(&state, &rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, m.ErrFence
	}
	if err != nil {
		return nil, err
	}
	var j m.Job
	if json.Unmarshal(state, &j) != nil || j.Plan.JobID != id || j.Revision != uint64(rev) || j.Leases == nil || j.Results == nil {
		return nil, m.ErrStorage
	}
	return &j, nil
}

// All writers take this transaction-scoped row lock before acquiring a job
// or site. READ COMMITTED sees the winner's commit after waiting for the lock.
func (s Repository) write(ctx context.Context, fn func(pgx.Tx) error) error {
	err := pgx.BeginTxFunc(ctx, s.DB, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT `+fixture+` FROM mesh_jobs.writer WHERE singleton FOR UPDATE`).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return m.ErrStorage
		}
		return fn(tx)
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return m.ErrFence
	}
	return err
}

// Load reconciles an uncertain commit before any further dispatch.
func (s Repository) Load(ctx context.Context, id string) (*m.Job, error) {
	if !mesh.ValidID(id) {
		return nil, m.ErrFence
	}
	var job *m.Job
	err := s.write(ctx, func(tx pgx.Tx) error {
		var e error
		job, e = load(ctx, tx, id)
		return e
	})
	if err != nil {
		return nil, err
	}
	return job, nil
}

func save(ctx context.Context, tx pgx.Tx, j *m.Job, op, action string, request any) error {
	state, err := json.Marshal(j)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	switch action {
	case "create":
		_, err = tx.Exec(ctx, `INSERT INTO mesh_jobs.job(id,revision,state) VALUES($1,$2,$3)`, j.Plan.JobID, j.Revision, state)
	case "activate": // live authorization is a read of this exact revision
	default:
		var tag pgconn.CommandTag
		tag, err = tx.Exec(ctx, `UPDATE mesh_jobs.job SET revision=$2,state=$3 WHERE id=$1 AND revision=$4`, j.Plan.JobID, j.Revision, state, j.Revision-1)
		if err == nil && tag.RowsAffected() != 1 {
			return m.ErrFence
		}
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mesh_jobs.audit(operation,action,job_id,revision,request,state_digest)
 VALUES($1,$2,$3,$4,$5,sha256($6::bytea))`, op, action, j.Plan.JobID, j.Revision, raw, state)
	return err
}

func (s Repository) Create(ctx context.Context, p m.Rollout, r m.Release, a m.Approval) error {
	return s.write(ctx, func(tx pgx.Tx) error {
		now, err := clock(ctx, tx)
		if err != nil {
			return err
		}
		j, err := m.NewJob(p, r, a, now)
		if err != nil {
			return err
		}
		return save(ctx, tx, j, a.OperationID, a.Action, struct {
			Plan     m.Rollout
			Approval m.Approval
		}{j.Plan, a})
	})
}

func clock(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now)
	return now.UTC(), err
}

func (s Repository) approved(ctx context.Context, a m.Approval, apply func(pgx.Tx, *m.Job, time.Time) error) error {
	if !mesh.ValidID(a.JobID) {
		return m.ErrFence
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		j, err := load(ctx, tx, a.JobID)
		if err != nil {
			return err
		}
		if j.Revision != a.Revision {
			return m.ErrFence
		}
		now, err := clock(ctx, tx)
		if err != nil {
			return err
		}
		return apply(tx, j, now)
	})
}

func (s Repository) Control(ctx context.Context, a m.Approval) error {
	return s.approved(ctx, a, func(tx pgx.Tx, j *m.Job, now time.Time) error {
		if err := j.Control(a, now); err != nil {
			return err
		}
		return save(ctx, tx, j, a.OperationID, a.Action, a)
	})
}

func (s Repository) Reserve(ctx context.Context, a m.Approval, t m.Target, until time.Time) (m.Lease, error) {
	var l m.Lease
	err := s.approved(ctx, a, func(tx pgx.Tx, j *m.Job, now time.Time) error {
		var err error
		l, err = j.Reserve(a, t, now, until)
		if err != nil {
			return err
		}
		b, err := json.Marshal(l)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mesh_jobs.occupancy(site,job_id,operation,fence,lease) VALUES ($1,$2,$3,$4,$5)`, t.SiteID, l.JobID, l.OperationID, l.Fence, b); err != nil {
			return err
		}
		return save(ctx, tx, j, a.OperationID, a.Action, struct {
			Approval m.Approval
			Lease    m.Lease
		}{a, l})
	})
	if err != nil {
		return m.Lease{}, err
	}
	return l, nil
}

func owns(ctx context.Context, tx pgx.Tx, l m.Lease) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	var ok bool
	err = tx.QueryRow(ctx, `SELECT true FROM mesh_jobs.occupancy WHERE site=$1 AND job_id=$2 AND operation=$3 AND fence=$4 AND lease=$5 FOR UPDATE`, l.Target.SiteID, l.JobID, l.OperationID, l.Fence, b).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return m.ErrFence
	}
	return err
}

func (s Repository) Activate(ctx context.Context, a m.Approval, l m.Lease, h m.Health) error {
	return s.approved(ctx, a, func(tx pgx.Tx, j *m.Job, now time.Time) error {
		if err := j.Activate(a, l, h, now); err != nil {
			return err
		}
		if err := owns(ctx, tx, l); err != nil {
			return err
		}
		return save(ctx, tx, j, a.OperationID, a.Action, struct {
			Approval m.Approval
			Lease    m.Lease
			Health   m.Health
		}{a, l, h})
	})
}

func (s Repository) Record(ctx context.Context, r m.Receipt) error {
	l := r.Lease
	if !mesh.ValidID(l.JobID) {
		return m.ErrFence
	}
	return s.write(ctx, func(tx pgx.Tx) error {
		j, err := load(ctx, tx, l.JobID)
		if err != nil {
			return err
		}
		rev := j.Revision
		if err = j.Record(r); err != nil {
			return err
		}
		if j.Revision == rev {
			raw, e := json.Marshal(r)
			if e != nil {
				return e
			}
			var ok bool
			if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mesh_jobs.audit WHERE job_id=$1 AND operation=$2 AND action='receipt' AND request=$3)`, l.JobID, l.OperationID, raw).Scan(&ok); e != nil {
				return e
			}
			if !ok {
				return m.ErrFence
			}
			return nil
		}
		if err = owns(ctx, tx, l); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `DELETE FROM mesh_jobs.occupancy WHERE site=$1`, l.Target.SiteID); err != nil {
			return err
		}
		return save(ctx, tx, j, l.OperationID, "receipt", r)
	})
}
