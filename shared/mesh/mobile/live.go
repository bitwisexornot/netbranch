// live.go|shared/mesh/mobile/live.go|rev 5.0.0

package mobile

import (
	"sync"
	"time"
)

// LiveQueue is a one-slot mailbox per device. Replacing an unsent
// observation records a drop. The receiver sees the same sequence gap.
// Neither a disconnected client nor a slow consumer builds an archive.
type LiveQueue struct {
	mu         sync.Mutex
	held       Observation
	last       uint64
	dropped    uint64
	stopped    bool
	assignment Attachment
}

func NewLiveQueue(a Attachment) (*LiveQueue, error) {
	if !a.valid() {
		return nil, ErrDenied
	}
	return &LiveQueue{assignment: a}, nil
}

func (q *LiveQueue) Put(s State, c Consent, path PathProof, o Observation, now time.Time) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped || !c.Location || !c.active(s, path, now) || !q.assignment.equal(c.Attachment) {
		q.held = Observation{}
		return ErrDenied
	}
	if !o.Attachment.equal(q.assignment) || o.Sequence <= q.last || !o.Sent.IsZero() ||
		o.Observed.After(now) || now.Sub(o.Observed) >= Interval || o.Valid != (o.Fix != nil) || o.Valid && !o.Fix.valid() {
		return ErrObservation
	}
	if q.held.Sequence > 0 {
		q.dropped++
	}
	o.Fix = copyFix(o.Fix)
	q.held, q.last = o, o.Sequence
	return nil
}

func (q *LiveQueue) Take(s State, c Consent, path PathProof, now time.Time) (Observation, uint64, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	o := q.held
	q.held = Observation{}
	if q.stopped || !c.Location || !c.active(s, path, now) || !q.assignment.equal(c.Attachment) {
		return Observation{}, q.dropped, ErrDenied
	}
	if o.Sequence == 0 {
		return Observation{}, q.dropped, ErrSequence
	}
	if now.Before(o.Observed) || now.Sub(o.Observed) >= Interval {
		q.dropped++
		return Observation{}, q.dropped, ErrObservation
	}
	o.Sent = now.UTC()
	return o, q.dropped, nil
}

func (q *LiveQueue) Stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.held = Observation{}
	q.stopped = true
}

// Supervisor owns a bounded number of independent capture admissions. The
// caller must commit enrollment in WAVEAudio's protected journal first.
// Replacing an admission needs a new epoch, capture ID and journal entry.
type Supervisor struct {
	mu      sync.Mutex
	limit   int
	entries map[string]*Capture
}

func NewSupervisor(capacity int) (*Supervisor, error) {
	if capacity < 1 || capacity > 4096 {
		return nil, ErrDenied
	}
	return &Supervisor{limit: capacity, entries: map[string]*Capture{}}, nil
}

func (s *Supervisor) Start(e Enrollment, state State, c Consent, path PathProof, now time.Time) (*Capture, error) {
	candidate, err := BeginCapture(e, state, c, path, now)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := e.Attachment.DeviceID
	old := s.entries[id]
	if old == nil && len(s.entries) >= s.limit {
		return nil, ErrDenied
	}
	for _, entry := range s.entries {
		if entry.enrollment.CaptureID == e.CaptureID || entry.enrollment.JournalDigest == e.JournalDigest {
			return nil, ErrDenied
		}
	}
	if old != nil {
		prior := old.enrollment
		if e.Epoch <= prior.Epoch || prior.Attachment.NetworkID != e.Attachment.NetworkID || prior.Attachment.HomeID != e.Attachment.HomeID ||
			e.Attachment.Generation < prior.Attachment.Generation {
			return nil, ErrSequence
		}
		old.Stop()
	}
	s.entries[id] = candidate
	return candidate, nil
}

func (s *Supervisor) Stop(deviceID, captureID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.entries[deviceID]
	if c == nil || c.enrollment.CaptureID != captureID {
		return false
	}
	c.Stop()
	delete(s.entries, deviceID)
	return true
}

// Sweep removes elapsed or stopped admissions when there is no media
// traffic. A per-device stop does not tear down the shared station link.
func (s *Supervisor) Sweep(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.entries {
		if !now.Before(c.enrollment.Until) || c.Counts().Stopped {
			c.Stop()
			delete(s.entries, id)
		}
	}
}
