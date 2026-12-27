// rollout.go|shared/mesh/maintenance/rollout.go|rev 5.0.0

package maintenance

import (
	"slices"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

type Target struct {
	SiteID string
	Arm    string
}

func (t Target) valid() bool { return mesh.ValidID(t.SiteID) && (t.Arm == "A" || t.Arm == "B") }

type Rollout struct {
	JobID, NetworkID, Release string
	Sequence                  uint64
	Waves                     [][]Target // wave zero is the mandatory canary group
	Open, Close               time.Time
	FailureLimit              int
}

// Approval must be constructed by the WAVE decision verifier. A station's
// network grant by itself cannot create, resume, lease or activate a job.
type Approval struct {
	JobID, OperationID, NetworkID, Release string
	Revision                               uint64
	ValidUntil                             time.Time
	Action                                 string
}

func (a Approval) allows(r Rollout, action string, revision uint64, now time.Time) bool {
	return a.Action == action && a.JobID == r.JobID && a.Release == r.Release && mesh.ValidID(a.OperationID) &&
		a.NetworkID == r.NetworkID && a.Revision == revision && now.Before(a.ValidUntil)
}

type Lease struct {
	JobID, OperationID, NetworkID, Release string
	Target                                 Target
	Sequence, Fence                        uint64
	Until                                  time.Time
}

func (l Lease) valid(now time.Time) bool {
	return mesh.ValidID(l.JobID) && mesh.ValidID(l.OperationID) && mesh.ValidID(l.NetworkID) && digest(l.Release) &&
		l.Sequence > 0 && l.Fence > 0 && l.Target.valid() && now.Before(l.Until)
}

type Outcome string

const (
	Installed Outcome = "installed"
	Restored  Outcome = "restored"
	Isolated  Outcome = "isolated"
)

type Receipt struct {
	Lease           Lease
	Outcome         Outcome
	InstalledDigest string
}

type Status string

const (
	Running   Status = "running"
	Paused    Status = "paused"
	Cancelled Status = "cancelled"
	Complete  Status = "complete"
	Failed    Status = "failed"
)

// Job is the serialized aggregate for a single deployment rollout. The owner
// must lock the deployment and its site rows, compare Revision, persist the
// new state and audit record in the same transaction before dispatch. Each
// site remains occupied across timeout until reconciliation of its operation.
type Job struct {
	Plan           Rollout
	Status         Status
	Revision       uint64
	Wave, Failures int
	Leases         map[string]Lease
	Results        map[string]Receipt
}

func NewJob(plan Rollout, release Release, a Approval, now time.Time) (*Job, error) {
	if !mesh.ValidID(plan.JobID) || !a.allows(plan, "create", 0, now) || plan.NetworkID != release.manifest.NetworkID ||
		plan.Release != release.hash || !digest(plan.Release) || plan.Sequence != release.Sequence() ||
		len(plan.Waves) < 2 || len(plan.Waves) > 4096 || plan.FailureLimit < 1 || !plan.Open.Before(plan.Close) ||
		!now.Before(plan.Close) || plan.Close.After(time.Unix(release.manifest.Expires, 0)) {
		return nil, ErrFence
	}
	seen := map[Target]bool{}
	plan.Waves = slices.Clone(plan.Waves)
	for i, wave := range plan.Waves {
		if len(wave) == 0 || len(wave) > 4096 {
			return nil, ErrFence
		}
		plan.Waves[i] = slices.Clone(wave)
		for _, target := range wave {
			if !target.valid() || seen[target] || len(seen) >= 8192 {
				return nil, ErrFence
			}
			seen[target] = true
		}
	}
	return &Job{Plan: plan, Status: Running, Revision: 1, Leases: map[string]Lease{}, Results: map[string]Receipt{}}, nil
}

func (j *Job) Control(a Approval, now time.Time) error {
	if !a.allows(j.Plan, a.Action, j.Revision, now) {
		return ErrFence
	}
	switch {
	case a.Action == "pause" && j.Status == Running:
		j.Status = Paused
	case a.Action == "resume" && j.Status == Paused && now.Before(j.Plan.Close):
		j.Status = Running
	case a.Action == "cancel" && (j.Status == Running || j.Status == Paused):
		j.Status = Cancelled
	default:
		return ErrFence
	}
	j.Revision++
	return nil
}

func (j *Job) done(target Target) bool {
	for _, result := range j.Results {
		if result.Lease.Target == target {
			return true
		}
	}
	return false
}

// Reserve keeps the lock on a whole site, not just the selected arm.
func (j *Job) Reserve(a Approval, target Target, now, until time.Time) (Lease, error) {
	if !a.allows(j.Plan, "reserve", j.Revision, now) || j.Status != Running || now.Before(j.Plan.Open) || !now.Before(until) ||
		until.After(j.Plan.Close) || until.After(a.ValidUntil) || j.Wave >= len(j.Plan.Waves) || !slices.Contains(j.Plan.Waves[j.Wave], target) ||
		j.done(target) || j.Leases[target.SiteID].Fence != 0 {
		return Lease{}, ErrFence
	}
	if _, ok := j.Results[a.OperationID]; ok {
		return Lease{}, ErrFence
	}
	for _, existing := range j.Leases {
		if existing.OperationID == a.OperationID {
			return Lease{}, ErrFence
		}
	}
	j.Revision++
	l := Lease{j.Plan.JobID, a.OperationID, j.Plan.NetworkID, j.Plan.Release, target, j.Plan.Sequence, j.Revision, until.UTC()}
	j.Leases[target.SiteID] = l
	return l, nil
}

type Health struct {
	AlternateReady, WorkloadsQuiesced                           bool
	Management, PrivateDNS, Routes, WAVEIdentity, AudioCapacity bool
}

func (h Health) healthy() bool {
	return h.Management && h.PrivateDNS && h.Routes && h.WAVEIdentity && h.AudioCapacity
}

// Activate rechecks the live decision and alternate immediately before the
// worker swaps files. The callback must consult the current writer revision.
func (j *Job) Activate(a Approval, l Lease, h Health, now time.Time) error {
	if j.Status != Running || !a.allows(j.Plan, "activate", j.Revision, now) || a.OperationID != l.OperationID ||
		!l.valid(now) || j.Leases[l.Target.SiteID] != l || now.Before(j.Plan.Open) || !now.Before(j.Plan.Close) {
		return ErrFence
	}
	if !h.AlternateReady || !h.WorkloadsQuiesced {
		return ErrHealth
	}
	return nil
}

// Record accepts an authenticated durable receipt even if the worker lease
// elapsed in transit. The original reservation must still own the site.
func (j *Job) Record(r Receipt) error {
	l := r.Lease
	if old, ok := j.Results[l.OperationID]; ok {
		if old == r {
			return nil
		}
		return ErrFence
	}
	if j.Leases[l.Target.SiteID] != l || l.Fence == 0 || l.JobID != j.Plan.JobID || l.Release != j.Plan.Release {
		return ErrFence
	}
	switch r.Outcome {
	case Installed:
		if r.InstalledDigest != l.Release {
			return ErrFence
		}
	case Restored:
		if !digest(r.InstalledDigest) || r.InstalledDigest == l.Release {
			return ErrFence
		}
	case Isolated:
		if r.InstalledDigest != "" {
			return ErrFence
		}
	default:
		return ErrFence
	}
	j.Results[l.OperationID] = r
	delete(j.Leases, l.Target.SiteID)
	j.Revision++
	if r.Outcome != Installed {
		j.Failures++
		if j.Status != Cancelled && (j.Wave == 0 || r.Outcome == Isolated || j.Failures >= j.Plan.FailureLimit) {
			j.Status = Failed
		}
	}
	if j.Status == Cancelled || j.Status == Failed {
		return nil
	}
	for _, target := range j.Plan.Waves[j.Wave] {
		if !j.done(target) {
			return nil
		}
	}
	j.Wave++
	if j.Wave == len(j.Plan.Waves) {
		j.Status = Complete
	}
	return nil
}
