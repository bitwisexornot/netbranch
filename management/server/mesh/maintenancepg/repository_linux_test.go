// repository_linux_test.go|management/server/mesh/maintenancepg/repository_linux_test.go|rev 5.0.0

//go:build integration && !android

package maintenancepg

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	m "github.com/bitwisexornot/netbranch/shared/mesh/maintenance"
)

var guest = flag.Bool("mesh-jobs-guest", false, "use the disposable mesh_jobs database in the Debian integration guest")

func id(n int) string      { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
func hash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

// The worker verifies a signed artifact, but the service adapter never executes it.
const artifact = "synthetic coordinator payload"

func release(t *testing.T, now time.Time) (m.Release, m.Policy, []byte) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	policy := m.Policy{NetworkID: id(1), Role: m.Coordinator, Key: pub, ContractSHA256: hash(mesh.Contract), SchemaSHA256: hash("synthetic schema")}
	manifest := m.Manifest{Contract: mesh.Contract, SchemaVersion: mesh.SchemaVersion, ContractSHA256: policy.ContractSHA256,
		SchemaSHA256: policy.SchemaSHA256, NetworkID: policy.NetworkID, Product: "netbranch", Role: policy.Role,
		Version: "5.0.1", OS: runtime.GOOS, Arch: runtime.GOARCH, Sequence: 2, Issued: now.Add(-time.Hour).Unix(), Expires: now.Add(2 * time.Hour).Unix(),
		Files: []m.File{{Name: "netbranch-mesh", Size: int64(len(artifact)), SHA256: hash(artifact)}}}
	b, e := manifest.SigningBytes()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(m.Envelope{Manifest: manifest, Signature: ed25519.Sign(key, b)})
	if e != nil {
		t.Fatal(e)
	}
	r, e := policy.Verify(raw, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	return r, policy, raw
}

func TestPostgresJobs(t *testing.T) {
	if !*guest {
		t.Skip("disposable guest database required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cfg, e := pgxpool.ParseConfig("postgresql://mesh_jobs@db.local:5432/mesh_jobs?sslmode=verify-full&sslrootcert=/opt/maintenance-pg/ca.crt&sslcert=/opt/maintenance-pg/client.crt&sslkey=/opt/maintenance-pg/client.key")
	if e != nil {
		t.Fatal(e)
	}
	if len(cfg.ConnConfig.Fallbacks) != 0 || cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify || cfg.ConnConfig.TLSConfig.RootCAs == nil {
		t.Fatal("expected verified TLS")
	}
	cfg.ConnConfig.TLSConfig.MinVersion = tls.VersionTLS13
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": "pg_catalog", "statement_timeout": "10000", "lock_timeout": "5000"}
	cfg.MaxConns = 2
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	fence := func(e error) {
		t.Helper()
		if !errors.Is(e, m.ErrFence) {
			t.Fatalf("expected fence, got %v", e)
		}
	}
	repo := Repository{DB: db}
	var now time.Time
	check(db.QueryRow(ctx, `SELECT clock_timestamp() FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl AND version='TLSv1.3' AND client_dn='/CN=mesh_jobs'`).Scan(&now))
	check(repo.InstallFixture(ctx))
	if !errors.Is(repo.InstallFixture(ctx), m.ErrStorage) {
		t.Fatal("reinstalled nonempty database")
	}
	r, policy, manifest := release(t, now)
	end := now.Add(time.Hour)
	approval := func(job string, op int, action string, rev uint64) m.Approval {
		return m.Approval{NetworkID: id(1), JobID: job, OperationID: id(op), Action: action, Revision: rev, ValidUntil: end, Release: r.Digest()}
	}
	targets := []m.Target{{SiteID: id(2), Arm: "A"}, {SiteID: id(2), Arm: "B"}}
	for i, target := range targets {
		p := m.Rollout{JobID: id(10 + i), NetworkID: id(1), Release: r.Digest(), Sequence: r.Sequence(), FailureLimit: 1,
			Waves: [][]m.Target{{target}, {{SiteID: id(3), Arm: target.Arm}}}, Open: now.Add(-time.Minute), Close: end}
		check(repo.Create(ctx, p, r, approval(p.JobID, 20+i, "create", 0)))
	}
	// Two coordinators race for opposite arms of one site.
	type result struct {
		i   int
		l   m.Lease
		err error
	}
	results := make(chan result, 2)
	reserve := func(i int, until time.Time) (m.Lease, error) {
		return repo.Reserve(ctx, approval(id(10+i), 30+i, "reserve", 1), targets[i], until)
	}
	for i := range 2 {
		go func() { l, e := reserve(i, end); results <- result{i, l, e} }()
	}
	win, lose := <-results, <-results
	if win.err != nil {
		win, lose = lose, win
	}
	check(win.err)
	fence(lose.err)
	if lose.l != (m.Lease{}) {
		t.Fatal("uncommitted lease escaped")
	}
	l := win.l
	active := approval(l.JobID, 30+win.i, "activate", 2)
	if !errors.Is(repo.Activate(ctx, active, l, m.Health{}), m.ErrHealth) {
		t.Fatal("ignored unhealthy alternate")
	}
	check(repo.Activate(ctx, active, l, m.Health{AlternateReady: true, WorkloadsQuiesced: true}))
	fence(repo.Control(ctx, approval(l.JobID, 40, "pause", 1)))
	// Reusing a committed create operation fails after the update and rolls it back.
	fence(repo.Control(ctx, approval(l.JobID, 20+win.i, "pause", 2)))
	check(repo.Control(ctx, approval(l.JobID, 41, "cancel", 2)))
	_, e = reserve(lose.i, end)
	fence(e)
	db.Reset()
	job, e := repo.Load(ctx, l.JobID)
	check(e)
	if job.Status != m.Cancelled || job.Leases[l.Target.SiteID] != l || job.Revision != 3 {
		t.Fatal("lost reservation across reconnect")
	}
	receipt := m.Receipt{Lease: l, Outcome: m.Installed, InstalledDigest: r.Digest()}
	changed := receipt
	changed.Lease.Fence++
	fence(repo.Record(ctx, changed))
	check(repo.Record(ctx, receipt))
	check(repo.Record(ctx, receipt))
	fence(repo.Record(ctx, m.Receipt{Lease: l, Outcome: m.Isolated}))
	// A later lease must survive reconciliation of an old duplicate and expiry.
	check(db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
	later, e := reserve(lose.i, now.Add(time.Second))
	check(e)
	check(repo.Record(ctx, receipt))
	_, e = db.Exec(ctx, `SELECT pg_sleep(1.1)`)
	check(e)
	fence(repo.Activate(ctx, approval(later.JobID, 30+lose.i, "activate", 2), later, m.Health{AlternateReady: true, WorkloadsQuiesced: true}))
	job, e = repo.Load(ctx, later.JobID)
	check(e)
	if job.Leases[later.Target.SiteID] != later {
		t.Fatal("lost timed out lease")
	}
	check(repo.Record(ctx, m.Receipt{Lease: later, Outcome: m.Isolated}))
	job, e = repo.Load(ctx, later.JobID)
	check(e)
	if job.Status != m.Failed || job.Revision != 3 {
		t.Fatal("failed canary moved forward")
	}
	var clean bool
	check(db.QueryRow(ctx, `SELECT count(*)=8 AND count(*) FILTER (WHERE action='receipt')=2 AND bool_and(sha256(request)=digest)
 AND NOT EXISTS(SELECT FROM mesh_jobs.occupancy) FROM mesh_jobs.audit`).Scan(&clean))
	if !clean {
		t.Fatal("audit or occupancy mismatch")
	}
	if _, e = db.Exec(ctx, "DELETE FROM mesh_jobs.audit"); e == nil {
		t.Fatal("mutable audit")
	}
	t.Log("two jobs, one site, one winner, reconnect, cancellation and timeout fences, receipt reconciliation, eight immutable audit rows")

	// A separate job drives the real worker on two arms in successive waves.
	// Use a new site because the original timeout test isolated its last arm.
	arms := []m.Target{{SiteID: id(50), Arm: "A"}, {SiteID: id(50), Arm: "B"}}
	plan := m.Rollout{JobID: id(51), NetworkID: policy.NetworkID, Release: r.Digest(), Sequence: r.Sequence(),
		Waves: [][]m.Target{{arms[0]}, {arms[1]}}, Open: now.Add(-time.Minute), Close: end, FailureLimit: 1}
	check(repo.Create(ctx, plan, r, approval(plan.JobID, 52, "create", 0)))
	for i, target := range arms {
		rev := uint64(1 + 2*i)
		op := 53 + i
		lease, e := repo.Reserve(ctx, approval(plan.JobID, op, "reserve", rev), target, end)
		check(e)
		decision := approval(plan.JobID, op, "activate", rev+1)
		saved := recoverInstall(t, ctx, repo, policy, manifest, lease, decision)
		pending, e := repo.Load(ctx, plan.JobID)
		check(e)
		if pending.Revision != rev+1 || pending.Wave != i || pending.Leases[target.SiteID] != lease {
			t.Fatal("reservation lost before receipt reconciliation")
		}
		if i == 0 {
			_, e = repo.Reserve(ctx, approval(plan.JobID, 54, "reserve", pending.Revision), arms[1], end)
			fence(e)
		}
		check(repo.Record(ctx, saved))
		check(repo.Record(ctx, saved))
		applied, e := repo.Load(ctx, plan.JobID)
		check(e)
		want := m.Running
		if i == len(arms)-1 {
			want = m.Complete
		}
		if applied.Status != want || applied.Wave != i+1 || applied.Revision != rev+2 ||
			len(applied.Leases) != 0 || applied.Results[lease.OperationID] != saved {
			t.Fatal("worker receipt failed to advance exactly one wave")
		}
	}
	check(db.QueryRow(ctx, `SELECT count(*)=19 AND bool_and(sha256(request)=digest)
 AND array_agg(action ORDER BY id) FILTER (WHERE job_id=$1::text::uuid) =
 ARRAY['create','reserve','activate','activate','activate','receipt',
 'reserve','activate','activate','activate','receipt']::text[]
 AND NOT EXISTS(SELECT FROM mesh_jobs.occupancy) FROM mesh_jobs.audit`, plan.JobID).Scan(&clean))
	if !clean {
		t.Fatal("worker audit sequence or occupancy mismatch")
	}
	t.Log("two synthetic artifact installations, six writer checks, two recovered receipts, one completed job, nineteen total audit rows")
}

// The service and WAVE approval are synthetic. Each authorization must
// still match the live writer revision and the reservation for this arm.
type fixtureHost struct {
	repo             Repository
	decision         m.Approval
	target           m.Target
	dir              string
	checks, restarts int
}

func (h *fixtureHost) Preflight(_ context.Context, t m.Target) (m.Health, error) {
	if t != h.target {
		return m.Health{}, m.ErrFence
	}
	return m.Health{AlternateReady: true, WorkloadsQuiesced: true}, nil
}

func (h *fixtureHost) Authorize(ctx context.Context, l m.Lease) error {
	health, err := h.Preflight(ctx, l.Target)
	if err != nil {
		return err
	}
	if err = h.repo.Activate(ctx, h.decision, l, health); err != nil {
		return err
	}
	h.checks++
	return nil
}

func (h *fixtureHost) Restart(_ context.Context, r m.Role) error {
	if r != m.Coordinator {
		return m.ErrFence
	}
	h.restarts++
	return nil
}

func (h *fixtureHost) Observe(_ context.Context, t m.Target, digest string) (m.Health, error) {
	current, err := os.Readlink(filepath.Join(h.dir, "current"))
	if err != nil || t != h.target || current != digest || digest != h.decision.Release {
		return m.Health{}, m.ErrFence
	}
	b, err := os.ReadFile(filepath.Join(h.dir, "current", "netbranch-mesh"))
	if err != nil || string(b) != artifact {
		return m.Health{}, m.ErrStorage
	}
	return m.Health{Management: true, PrivateDNS: true, Routes: true, WAVEIdentity: true, AudioCapacity: true}, nil
}

func (*fixtureHost) Isolate(context.Context, m.Target) error { return m.ErrHealth }

func recoverInstall(t *testing.T, ctx context.Context, repo Repository, policy m.Policy, manifest []byte, lease m.Lease, decision m.Approval) m.Receipt {
	t.Helper()
	dir, err := os.MkdirTemp("/opt/maintenance-pg", "worker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	open := func() *m.Worker {
		w, err := m.Open(dir, policy, lease.Target)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := w.Close(); err != nil {
				t.Error(err)
			}
		})
		return w
	}
	w := open()
	staged, err := w.Stage(ctx, manifest, func(_ context.Context, digest string, offset int64) (io.ReadCloser, error) {
		if digest != hash(artifact) || offset != 0 {
			return nil, m.ErrManifest
		}
		return io.NopCloser(strings.NewReader(artifact)), nil
	})
	if err != nil || staged.Digest() != lease.Release || staged.Sequence() != lease.Sequence {
		t.Fatal("staging did not match writer lease", err)
	}
	host := &fixtureHost{repo: repo, decision: decision, target: lease.Target, dir: dir}
	host.decision.Revision--
	if _, err := w.Activate(ctx, lease, host); !errors.Is(err, m.ErrFence) {
		t.Fatal("stale approval reached activation", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "current")); !errors.Is(err, os.ErrNotExist) || host.restarts != 0 {
		t.Fatal("stale approval changed the application")
	}
	host.decision = decision
	result, err := w.Activate(ctx, lease, host)
	if err != nil || result != (m.Receipt{Lease: lease, Outcome: m.Installed, InstalledDigest: lease.Release}) ||
		host.checks != 3 || host.restarts != 1 {
		t.Fatal("signed activation or writer authorization count", err, host.checks, host.restarts)
	}
	// Simulate a lost reply and separate worker and database client restarts.
	// Only a fresh read from the worker's durable journal feeds Record.
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	repo.DB.Reset()
	w = open()
	other := lease
	other.Fence++
	if _, err = w.Result(other); !errors.Is(err, m.ErrFence) {
		t.Fatal("worker accepted a mismatched receipt fence", err)
	}
	saved, err := w.Result(lease)
	if err != nil || saved != result {
		t.Fatal("worker receipt missing after reopen", err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return saved
}
