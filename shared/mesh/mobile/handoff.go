// handoff.go|shared/mesh/mobile/handoff.go|rev 5.0.0

// Package mobile defines deterministic, payload-free assignment transitions
// and separately consented location and media processing at the endpoints.
// Credentials and WAVE authorization are verified by the owning service.
package mobile

import (
	"errors"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var (
	ErrDenied      = errors.New("current device authorization required")
	ErrSequence    = errors.New("stale or unexpected device event")
	ErrObservation = errors.New("invalid sensor observation")
)

type Attachment struct {
	NetworkID, DeviceID, PeerID, HomeID, ServingID, SessionID string
	Generation                                                uint64
	Cutoff                                                    time.Time
}

func (a Attachment) valid() bool {
	return mesh.ValidID(a.NetworkID) && mesh.ValidID(a.DeviceID) && mesh.ValidID(a.PeerID) && mesh.ValidID(a.HomeID) &&
		mesh.ValidID(a.ServingID) && mesh.ValidID(a.SessionID) && a.DeviceID != a.PeerID && a.DeviceID != a.SessionID &&
		a.PeerID != a.SessionID && a.Generation > 0 && !a.Cutoff.IsZero()
}

func (a Attachment) equal(b Attachment) bool {
	if !a.Cutoff.Equal(b.Cutoff) {
		return false
	}
	a.Cutoff = b.Cutoff
	return a == b
}

type Phase string

const (
	Active    Phase = "active"
	Prepared  Phase = "prepared"
	Proven    Phase = "return_verified"
	Withdrawn Phase = "withdrawn"
	Committed Phase = "awaiting_home"
	Stopped   Phase = "stopped"
)

// State is a value, suitable for storing under one row lock per enrolled
// device. Persist every successful transition before delivering its effects.
// Revision fences racing moves and survives coordinator or receiver restart.
type State struct {
	Revision      uint64
	Phase         Phase
	Current, Next Attachment
	Operation     string
	Deadline      time.Time
	RevokeFloor   uint64
}

func (s State) Admits(a Attachment, now time.Time) bool {
	return s.Revision > 0 && a.valid() && a.equal(s.Current) && s.RevokeFloor < a.Generation && now.Before(a.Cutoff) &&
		(s.Phase == Active || s.Phase == Prepared || s.Phase == Proven)
}

// Prepare is called only after WAVE verifies possession and binds the
// candidate to this enrollment. The home site is immutable across handoff.
func (s State) Prepare(revision uint64, op string, candidate Attachment, now, deadline time.Time) (State, error) {
	old := s.Current
	if revision == s.Revision && s.Phase == Prepared && op == s.Operation && candidate.equal(s.Next) && deadline.Equal(s.Deadline) && now.Before(deadline) {
		return s, nil
	}
	if revision != s.Revision || s.Phase != Active || !s.Admits(old, now) || !mesh.ValidID(op) || op == s.Operation ||
		!candidate.valid() || candidate.DeviceID != old.DeviceID || candidate.NetworkID != old.NetworkID ||
		candidate.HomeID != old.HomeID || candidate.ServingID == old.ServingID || candidate.SessionID == old.SessionID ||
		candidate.Generation != old.Generation+1 || !deadline.After(now) || deadline.After(candidate.Cutoff) {
		return s, ErrDenied
	}
	s.Revision++
	s.Next, s.Operation, s.Deadline, s.Phase = candidate, op, deadline, Prepared
	return s, nil
}

// PathProof is derived from current gateway readbacks and authenticated
// return evidence, never from an arbitrary destination supplied by a device.
type PathProof struct {
	NetworkID, ServingID, HomeID string
	Generation                   uint64
	Link                         mesh.Assignment
	Path                         mesh.Path
	Forward, Return              bool
	Observed, Until              time.Time
}

func (p PathProof) Valid(a Attachment, now time.Time) bool {
	if !a.valid() || p.NetworkID != a.NetworkID || p.ServingID != a.ServingID || p.HomeID != a.HomeID || p.Generation != a.Generation ||
		!p.Forward || !p.Return || p.Observed.After(now) || !p.Until.After(now) || p.Until.After(a.Cutoff) ||
		p.Until.Sub(p.Observed) > mesh.PolicyHorizon {
		return false
	}
	if a.ServingID == a.HomeID {
		return p.Path == mesh.Local && p.Link == (mesh.Assignment{})
	}
	link := p.Link
	return (p.Path == mesh.Direct || p.Path == mesh.Relayed) && link.Pair.NetworkID == a.NetworkID &&
		link.Pair.Left == min(a.ServingID, a.HomeID) && link.Pair.Right == max(a.ServingID, a.HomeID) &&
		link.Generation > 0 && link.LeftKey != "" && link.RightKey != "" && link.LeftKey != link.RightKey &&
		link.MTU >= 1280 && !p.Until.After(time.Unix(link.Deadline, 0))
}

// Receipt is supplied only after the authenticated station's durable write.
// A stale operation, phase, site, device, session or generation cannot advance
// a move even if another member of the HA pair received the original request.
type Receipt struct {
	Operation, SiteID string
	Attachment        Attachment
	Revision          uint64
	Phase             Phase
}

func (s State) Match(r Receipt) bool {
	if r.Revision != s.Revision || r.Operation != s.Operation || !mesh.ValidID(r.Operation) || r.Phase != s.Phase {
		return false
	}
	switch s.Phase {
	case Prepared, Withdrawn:
		return r.Attachment.equal(s.Next) && r.SiteID == s.Next.HomeID
	case Proven:
		return r.Attachment.equal(s.Current) && r.SiteID == s.Current.ServingID
	case Committed:
		return r.Attachment.equal(s.Current) && r.SiteID == s.Current.HomeID
	}
	return false
}

func (s State) Advance(r Receipt, path PathProof, now time.Time) (State, error) {
	if !s.Match(r) || s.Phase != Committed && !now.Before(s.Deadline) {
		return s, ErrSequence
	}
	switch s.Phase {
	case Prepared:
		if !path.Valid(s.Next, now) {
			return s, ErrDenied
		}
		s.Phase = Proven
	case Proven:
		s.Phase = Withdrawn
		s.RevokeFloor = s.Current.Generation
	case Withdrawn:
		if !path.Valid(s.Next, now) || s.Next.Generation <= s.RevokeFloor {
			return s, ErrDenied
		}
		s.Current, s.Next, s.Phase = s.Next, Attachment{}, Committed
	case Committed:
		if !path.Valid(s.Current, now) {
			return s, ErrDenied
		}
		s.Phase, s.Deadline = Active, time.Time{}
	default:
		return s, ErrSequence
	}
	s.Revision++
	return s, nil
}

// ExpireOld is the only alternative to an authenticated cutoff receipt.
// The safety margin comes from protected clock and kernel policy.
func (s State) ExpireOld(op string, revision uint64, now time.Time, margin time.Duration) (State, error) {
	if s.Phase != Proven || op != s.Operation || revision != s.Revision || margin <= 0 || !now.Before(s.Deadline) || now.Before(s.Current.Cutoff.Add(margin)) {
		return s, ErrDenied
	}
	s.Phase, s.RevokeFloor = Withdrawn, s.Current.Generation
	s.Revision++
	return s, nil
}

func (s State) Abort(op string, revision uint64, now time.Time) (State, error) {
	if op != s.Operation || revision != s.Revision || s.Phase != Prepared && s.Phase != Proven {
		return s, ErrSequence
	}
	if s.Admits(s.Current, now) {
		s.Phase = Active
	} else {
		s.Phase, s.RevokeFloor = Stopped, s.Current.Generation
	}
	s.Revision++
	s.Next, s.Deadline = Attachment{}, time.Time{}
	return s, nil
}

func (s State) Revoke() State {
	s.Revision++
	s.Phase = Stopped
	s.RevokeFloor = max(s.RevokeFloor, s.Current.Generation, s.Next.Generation)
	s.Next, s.Deadline = Attachment{}, time.Time{}
	return s
}

// Consent is the narrow result of a separate WAVE device decision. Revoking
// a sensor never alters an ordinary network assignment. On movement, a new
// session and generation require fresh confirmation at the receiving station.
type Consent struct {
	Attachment           Attachment
	Location, Audio      bool
	Visible, StopEnabled bool
	Until                time.Time
}

func (c Consent) active(s State, path PathProof, now time.Time) bool {
	return c.Visible && c.StopEnabled && now.Before(c.Until) && !c.Until.After(c.Attachment.Cutoff) &&
		s.Admits(c.Attachment, now) && path.Valid(c.Attachment, now)
}
