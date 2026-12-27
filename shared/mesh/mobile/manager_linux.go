// manager_linux.go|shared/mesh/mobile/manager_linux.go|rev 5.0.1
//go:build linux && !android

package mobile

import (
	"os"
	"sync"
	"time"
)

// Manager is the home station's local enforcement point. Its caller verifies
// the coordinator's decisions, the enrolled peer, the WAVE application grants
// and the gateway evidence. Do not expose these methods directly as an RPC.
type Manager struct {
	mu     sync.RWMutex
	root   *os.Root
	lock   *os.File
	state  homeJournal
	maxAge time.Duration
	live   map[string]*liveDevice
}

type liveDevice struct {
	consent       Consent
	locationSince time.Time
	positions     *Receiver
	audio         *Capture
}

func (m *Manager) stop(id string) {
	if d := m.live[id]; d != nil && d.audio != nil {
		d.audio.Stop()
	}
	delete(m.live, id)
}

// Stop immediately drops both admissions and the most recent fix. The
// decision floor was persisted before admission, so an old decision cannot
// resume either sensor, including after process exit.
func (m *Manager) Stop(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stop(id)
}

// Enroll mirrors a verified new coordinator assignment. It enables neither
// sensor. Terminal records remain tombstones and consume enrollment capacity.
func (m *Manager) Enroll(a Attachment, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil || a.Generation != 1 || !a.valid() || a.HomeID != m.state.HomeID ||
		a.NetworkID != m.state.NetworkID || now.IsZero() || !now.Before(a.Cutoff) {
		return ErrDenied
	}
	if _, exists := m.state.Devices[a.DeviceID]; exists || len(m.state.Devices) >= maxDevices {
		return ErrSequence
	}
	return m.save(homeRecord{Assignment: State{Revision: 1, Phase: Active, Current: a}})
}

// Lookup returns the last durable assignment and latest consumed decision
// and capture epochs. It does not return an authorization for either sensor.
func (m *Manager) Lookup(id string) (State, uint64, uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.state.Devices[id]
	if !ok || m.lock == nil {
		return State{}, 0, 0, ErrDenied
	}
	return r.Assignment, r.Decision, r.Epoch, nil
}

// Every phase is durable before the caller may acknowledge it. The old
// session ends on withdrawal, before a new home admission can be reported.
func (m *Manager) change(id string, step func(State) (State, error)) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.state.Devices[id]
	if !ok || m.lock == nil {
		return State{}, ErrDenied
	}
	next, err := step(r.Assignment)
	if err != nil {
		return State{}, err
	}
	if next != r.Assignment {
		r.Assignment = next
		if err := m.save(r); err != nil {
			return State{}, err
		}
		if next.Phase == Withdrawn || next.Phase == Committed || next.Phase == Stopped {
			m.stop(id)
		}
	}
	return next, nil
}

func (m *Manager) Prepare(revision uint64, op string, candidate Attachment, now, deadline time.Time) (State, error) {
	return m.change(candidate.DeviceID, func(s State) (State, error) {
		return s.Prepare(revision, op, candidate, now, deadline)
	})
}

func (m *Manager) Advance(receipt Receipt, path PathProof, now time.Time) (State, error) {
	return m.change(receipt.Attachment.DeviceID, func(s State) (State, error) {
		return s.Advance(receipt, path, now)
	})
}

func (m *Manager) ExpireOld(id, op string, revision uint64, now time.Time, margin time.Duration) (State, error) {
	return m.change(id, func(s State) (State, error) {
		return s.ExpireOld(op, revision, now, margin)
	})
}

func (m *Manager) Abort(id, op string, revision uint64, now time.Time) (State, error) {
	return m.change(id, func(s State) (State, error) {
		return s.Abort(op, revision, now)
	})
}

func (m *Manager) Revoke(id string, revision uint64) (State, error) {
	return m.change(id, func(s State) (State, error) {
		if s.Revision != revision || s.Phase == Stopped {
			return State{}, ErrSequence
		}
		return s.Revoke(), nil
	})
}

// Authorize consumes a separately verified, increasing decision per device.
// Loss of visibility, the stop control or both permissions withdraws the
// current decision without waiting for a working return path.
func (m *Manager) Authorize(decision uint64, c Consent, path PathProof, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := c.Attachment.DeviceID
	r, ok := m.state.Devices[id]
	if !ok || m.lock == nil || !c.Attachment.equal(r.Assignment.Current) || decision <= r.Decision ||
		r.Assignment.Phase == Stopped || r.Assignment.Phase == Committed || r.Assignment.Phase == Withdrawn {
		return ErrDenied
	}
	r.Decision = decision
	if err := m.save(r); err != nil {
		return err
	}
	if !c.Location && !c.Audio || !c.active(r.Assignment, path, now) {
		m.stop(id)
		if !c.Location && !c.Audio {
			return nil
		}
		return ErrDenied
	}
	d := m.live[id]
	if d == nil || !now.Before(d.consent.Until) {
		m.stop(id)
		d = &liveDevice{}
		m.live[id] = d
	}
	if !c.Location {
		d.positions = nil
	} else if d.positions == nil {
		d.positions, _ = NewReceiver(c.Attachment, m.maxAge) // both validated at enrollment and open
		d.locationSince = now
	}
	if d.audio != nil && (!c.Audio || d.audio.enrollment.Until.After(c.Until)) {
		d.audio.Stop()
		d.audio = nil
	}
	d.consent = c
	return nil
}

// Observe accepts one authenticated report from the commissioned link.
// A new permission cannot disclose reports predating that permission.
func (m *Manager) Observe(o Observation, path PathProof, arrival time.Time) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id := o.Attachment.DeviceID
	d := m.live[id]
	if d == nil || d.positions == nil || o.Scheduled.Before(d.locationSince) ||
		o.Fix != nil && o.Fix.UTC.Before(d.locationSince) {
		return ErrDenied
	}
	return d.positions.Accept(m.state.Devices[id].Assignment, d.consent, path, o, arrival)
}

// Follow additionally requires an independently scoped application decision.
func (m *Manager) Follow(disclosure Consent, path PathProof, now time.Time) (Observation, time.Time, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id := disclosure.Attachment.DeviceID
	d := m.live[id]
	s := m.state.Devices[id].Assignment
	if d == nil || d.positions == nil || !d.consent.active(s, path, now) {
		return Observation{}, time.Time{}, ErrDenied
	}
	return d.positions.Latest(s, disclosure, path, now)
}

// StartCapture follows the protected WAVEAudio journal commit. The journal
// remains authoritative for the complete capture/key history across devices.
func (m *Manager) StartCapture(e Enrollment, path PathProof, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := e.Attachment.DeviceID
	r := m.state.Devices[id]
	d := m.live[id]
	if d == nil || e.Epoch <= r.Epoch {
		return ErrDenied
	}
	for _, other := range m.state.Devices {
		if other.CaptureID == e.CaptureID || other.JournalDigest == e.JournalDigest {
			return ErrDenied
		}
	}
	next, err := BeginCapture(e, r.Assignment, d.consent, path, now)
	if err != nil {
		return err
	}
	r.CaptureID, r.Epoch, r.JournalDigest = e.CaptureID, e.Epoch, e.JournalDigest
	if err := m.save(r); err != nil {
		return err
	}
	if d.audio != nil {
		d.audio.Stop()
	}
	d.audio = next
	return nil
}

func (m *Manager) Control(id string, cmd Command, p ControlProof, path PathProof, now time.Time) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d := m.live[id]
	if d == nil || d.audio == nil || p.CaptureID != d.audio.enrollment.CaptureID || p.Epoch != d.audio.enrollment.Epoch {
		return ErrDenied
	}
	return d.audio.Control(cmd, p, m.state.Devices[id].Assignment, d.consent, path, now)
}

// Receive admits only the authenticated packet metadata. A late packet
// from a former station must not tear down a healthy successor session.
func (m *Manager) Receive(id string, p Packet, path PathProof, arrival time.Time) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d := m.live[id]
	if d == nil || d.audio == nil || p.CaptureID != d.audio.enrollment.CaptureID ||
		p.Epoch != d.audio.enrollment.Epoch || p.Generation != d.consent.Attachment.Generation {
		return ErrDenied
	}
	return d.audio.Receive(p, m.state.Devices[id].Assignment, d.consent, path, arrival)
}

// Sweep is also called while idle. Expired permissions clear the latest
// position even when the application has stopped requesting updates.
func (m *Manager) Sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, d := range m.live {
		if !now.Before(d.consent.Until) {
			m.stop(id)
		} else if d.audio != nil && (!now.Before(d.audio.enrollment.Until) || d.audio.Counts().Stopped) {
			d.audio.Stop()
			d.audio = nil
		}
	}
}

func (m *Manager) Media(id string) MediaCounts {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if d := m.live[id]; d != nil && d.audio != nil {
		return d.audio.Counts()
	}
	return MediaCounts{Stopped: true}
}

// Positions reports only aggregate counts for the current location session.
func (m *Manager) Positions(id string) Counters {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if d := m.live[id]; d != nil && d.positions != nil {
		return d.positions.Counts()
	}
	return Counters{}
}
