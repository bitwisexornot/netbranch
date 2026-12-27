// maintenance_test.go|shared/mesh/maintenance/maintenance_test.go|rev 5.0.1

package maintenance

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

func id(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

type publisher struct {
	p       Policy
	signing ed25519.PrivateKey
}

func offline(t *testing.T) publisher {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return publisher{Policy{NetworkID: id(1), Role: Coordinator, Key: pub, ContractSHA256: hash([]byte("contract")), SchemaSHA256: hash([]byte("schema"))}, priv}
}

func (o publisher) manifest(sequence uint64, data []byte, now time.Time) Manifest {
	return Manifest{Contract: mesh.Contract, SchemaVersion: 5, ContractSHA256: o.p.ContractSHA256, SchemaSHA256: o.p.SchemaSHA256,
		NetworkID: o.p.NetworkID, Product: "netbranch", Role: Coordinator, Version: "5.0.1", OS: runtime.GOOS, Arch: runtime.GOARCH,
		Sequence: sequence, Issued: now.Add(-time.Hour).Unix(), Expires: now.Add(24 * time.Hour).Unix(),
		Files: []File{{o.p.Role.binary(), int64(len(data)), hash(data)}}}
}
func (o publisher) sign(t *testing.T, m Manifest) []byte {
	t.Helper()
	raw, e := m.SigningBytes()
	if e != nil {
		t.Fatal(e)
	}
	b, e := json.Marshal(Envelope{Manifest: m, Signature: ed25519.Sign(o.signing, raw)})
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestReleaseBindings(t *testing.T) {
	now := time.Now()
	o := offline(t)
	m := o.manifest(5, []byte("synthetic artifact"), now)
	raw := o.sign(t, m)
	if _, e := o.p.Verify(raw, 4, now); e != nil {
		t.Fatal(e)
	}
	if _, e := o.p.Verify(raw, 5, now); e == nil {
		t.Fatal("lowered floor")
	}
	if _, e := o.p.Verify(raw, 4, time.Unix(m.Expires, 0)); e == nil {
		t.Fatal("accepted expiry")
	}
	if _, e := offline(t).p.Verify(raw, 0, now); e == nil {
		t.Fatal("wrong publisher")
	}
	if _, e := o.p.Verify(append(raw, ' '), 0, now); e == nil {
		t.Fatal("alternate encoding")
	}
	for _, alter := range []func(*Manifest){
		func(m *Manifest) { m.Contract = "old" },
		func(m *Manifest) { m.SchemaVersion = 4 },
		func(m *Manifest) { m.Version = "4.3.0" },
		func(m *Manifest) { m.NetworkID = id(7) },
		func(m *Manifest) { m.Arch = "other" },
		func(m *Manifest) { m.Role = Station },
		func(m *Manifest) { m.ContractSHA256 = hash([]byte("other")) },
		func(m *Manifest) { m.SchemaSHA256 = hash([]byte("other")) },
		func(m *Manifest) { m.Files[0].Name = "../replacement" },
		func(m *Manifest) { m.Files[0].Name = "maintenance-worker" },
		func(m *Manifest) { m.Files[0].Size = MaxArtifact + 1 },
	} {
		changed := o.manifest(5, []byte("synthetic artifact"), now)
		alter(&changed)
		if _, e := o.p.Verify(o.sign(t, changed), 0, now); e == nil {
			t.Fatal("untrusted release accepted")
		}
	}
}

func TestCanaryAndFencing(t *testing.T) {
	now := time.Now().UTC()
	o := offline(t)
	r, e := o.p.Verify(o.sign(t, o.manifest(2, []byte("v2"), now)), 1, now)
	if e != nil {
		t.Fatal(e)
	}
	first, second, third := Target{id(10), "A"}, Target{id(11), "A"}, Target{id(11), "B"}
	plan := Rollout{JobID: id(3), NetworkID: id(1), Release: r.hash, Sequence: 2, Waves: [][]Target{{first}, {second, third}, {Target{id(12), "A"}}},
		Open: now.Add(-time.Minute), Close: now.Add(time.Hour), FailureLimit: 2}
	approve := func(rev uint64, op int, action string) Approval {
		return Approval{plan.JobID, id(op), plan.NetworkID, r.hash, rev, now.Add(time.Minute), action}
	}
	job, e := NewJob(plan, r, approve(0, 2, "create"), now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := job.Reserve(approve(1, 4, "reserve"), second, now, now.Add(time.Second)); e == nil {
		t.Fatal("skipped canary")
	}
	lease, e := job.Reserve(approve(1, 5, "reserve"), first, now, now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	good := Health{AlternateReady: true, WorkloadsQuiesced: true}
	if job.Activate(approve(2, 5, "activate"), lease, Health{}, now) == nil {
		t.Fatal("unavailable alternate")
	}
	if job.Activate(approve(1, 5, "activate"), lease, good, now) == nil {
		t.Fatal("stale revision")
	}
	if job.Activate(approve(2, 5, "activate"), lease, good, now) != nil {
		t.Fatal("healthy canary")
	}
	encoded, _ := json.Marshal(job)
	var lost Job
	if json.Unmarshal(encoded, &lost) != nil {
		t.Fatal("unreadable persisted intent")
	}
	if e := lost.Record(Receipt{lease, Restored, hash([]byte("prior"))}); e != nil || lost.Status != Failed {
		t.Fatal("canary did not stop rollout")
	}
	receipt := Receipt{lease, Installed, r.hash}
	if err := job.Record(receipt); err != nil {
		t.Fatal(err)
	}
	if job.Record(receipt) != nil || job.Wave != 1 {
		t.Fatal("lost acknowledgment")
	}
	if e := job.Control(approve(job.Revision, 6, "pause"), now); e != nil {
		t.Fatal(e)
	}
	if _, e := job.Reserve(approve(job.Revision, 7, "reserve"), second, now, now.Add(time.Second)); e == nil {
		t.Fatal("ignored pause")
	}
	if e := job.Control(approve(job.Revision, 8, "resume"), now); e != nil {
		t.Fatal(e)
	}
	lease, e = job.Reserve(approve(job.Revision, 9, "reserve"), second, now, now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = job.Reserve(approve(job.Revision, 10, "reserve"), third, now.Add(2*time.Second), now.Add(3*time.Second)); e == nil {
		t.Fatal("drained both arms after timeout")
	}
	if e := job.Record(Receipt{lease, Installed, r.hash}); e != nil {
		t.Fatal(e)
	}
	encoded, _ = json.Marshal(job)
	if json.Unmarshal(encoded, &lost) != nil {
		t.Fatal("reload")
	}
	if e := lost.Control(approve(lost.Revision, 11, "cancel"), now); e != nil || lost.Status != Cancelled {
		t.Fatal("cancel")
	}
	for i, target := range []Target{third, plan.Waves[2][0]} {
		l, e := job.Reserve(approve(job.Revision, 12+i, "reserve"), target, now, now.Add(time.Second))
		if e != nil || job.Record(Receipt{l, Installed, r.hash}) != nil {
			t.Fatal("expansion", e)
		}
	}
	if job.Status != Complete {
		t.Fatal("incomplete")
	}
}
