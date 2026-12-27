// pairs.go|shared/mesh/pairs.go|rev 5.0.0

package mesh

import (
	"errors"
	"slices"
	"sync"
	"time"
)

type Path string

const (
	Local       Path = "local"
	Direct      Path = "direct"
	Relayed     Path = "relayed"
	Unavailable Path = "unavailable"
)

var ErrCapacity = errors.New("direct pair budget exhausted; retain approved relay")

// Pair identifies one network-wide, unordered assignment. Operation IDs
// track independent users of the same ICE attempt, not separate tunnels.
type Pair struct{ NetworkID, Left, Right string }

type Assignment struct {
	Pair              Pair
	Generation        uint64
	LeftKey, RightKey string
	Deadline          int64
	MTU               int
}

func (a Assignment) same(b Assignment) bool {
	a.Deadline, b.Deadline = 0, 0
	return a == b
}

func (a Assignment) current(now time.Time) bool { return now.Unix() < a.Deadline }

// LinkEvidence must come from observations at the two authenticated
// gateways. ICE negotiation alone is insufficient for a direct path claim.
type LinkEvidence struct {
	Assignment                        Assignment
	At                                time.Time
	RTT, Jitter                       time.Duration
	LossPermille, UtilizationPermille int
	MTU                               int
	Sent, Received, CentralPayload    uint64
	VerifiedSources, Ready            bool
}

func (e LinkEvidence) healthy() bool {
	return e.Ready && e.VerifiedSources && e.MTU >= e.Assignment.MTU && e.Sent > 0 && e.Received > 0 && e.CentralPayload == 0 &&
		e.RTT > 0 && e.RTT <= 2*time.Second && e.Jitter >= 0 && e.Jitter <= 500*time.Millisecond &&
		e.LossPermille >= 0 && e.LossPermille <= 50 && e.UtilizationPermille >= 0 && e.UtilizationPermille <= 950
}

type demand struct {
	a           Assignment
	users       map[string]time.Time
	since, last time.Time
	direct      bool
}

type Pairs struct {
	mu           sync.Mutex
	network      string
	generation   uint64
	capacity     int
	idle, stable time.Duration
	entries      map[Pair]*demand
	last         time.Time
}

func NewPairs(networkID string, generation uint64, capacity int, idle, stable time.Duration) (*Pairs, error) {
	if !ValidID(networkID) || generation == 0 || capacity < 1 || capacity > 65536 || stable <= 0 || stable >= idle || idle > PolicyHorizon {
		return nil, ErrPlan
	}
	return &Pairs{network: networkID, generation: generation, capacity: capacity, idle: idle, stable: stable, entries: map[Pair]*demand{}}, nil
}

// Advance is called at durable topology publication, even when there is
// no new traffic. Never revive a withdrawn pair from a late event.
func (p *Pairs) Advance(generation uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if generation < p.generation {
		return ErrPlan
	}
	if generation > p.generation {
		clear(p.entries)
		p.generation = generation
	}
	return nil
}

func (p *Pairs) expire(now time.Time) bool {
	if now.Before(p.last) || now.IsZero() {
		return false
	}
	p.last = now
	for k, d := range p.entries {
		if !d.a.current(now) {
			delete(p.entries, k)
			continue
		}
		for id, end := range d.users {
			if !now.Before(end) {
				delete(d.users, id)
			}
		}
		if len(d.users) == 0 {
			delete(p.entries, k)
		}
	}
	return true
}

func authorized(a, b Plan, now time.Time) (Assignment, error) {
	if a.NetworkID != b.NetworkID || a.Generation != b.Generation || a.Subject.SiteID == b.Subject.SiteID ||
		a.MTU != b.MTU || a.Issued > now.Unix() || b.Issued > now.Unix() ||
		a.Validate() != nil || b.Validate() != nil || !a.Forwarding() || !b.Forwarding() {
		return Assignment{}, ErrPlan
	}
	if a.Subject.SiteID > b.Subject.SiteID {
		a, b = b, a
	}
	result := Assignment{Pair: Pair{a.NetworkID, a.Subject.SiteID, b.Subject.SiteID}, Generation: a.Generation,
		LeftKey: a.Subject.Key, RightKey: b.Subject.Key, Deadline: min(a.Deadline, b.Deadline), MTU: a.MTU}
	check := func(src, dst Plan) bool {
		for _, d := range src.Destinations {
			if d.SiteID != dst.Subject.SiteID {
				continue
			}
			if len(d.Candidates) == 0 || !slices.Equal(d.Blocks, dst.Entry().Blocks) {
				return false
			}
			m := d.Candidates[0]
			result.Deadline = min(result.Deadline, m.Until)
			m.Until = dst.Subject.Until
			return m == dst.Subject
		}
		return false
	}
	if !check(a, b) || !check(b, a) || !result.current(now) {
		return Assignment{}, ErrUnavailable
	}
	return result, nil
}

// Acquire returns start=true exactly once per live pair. A full budget
// only denies direct optimization, and never changes AllowedIPs.
func (p *Pairs) Acquire(a, b Plan, operation string, now time.Time) (assignment Assignment, start bool, err error) {
	next, err := authorized(a, b, now)
	if err != nil {
		return Assignment{}, false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if next.Pair.NetworkID != p.network || next.Generation != p.generation || !ValidID(operation) || !p.expire(now) {
		return Assignment{}, false, ErrPlan
	}
	d := p.entries[next.Pair]
	if d == nil {
		if len(p.entries) >= p.capacity {
			return next, false, ErrCapacity
		}
		d = &demand{a: next, users: map[string]time.Time{}}
		p.entries[next.Pair] = d
		start = true
	} else if !d.a.same(next) {
		return Assignment{}, false, ErrPlan
	}
	if _, ok := d.users[operation]; !ok && len(d.users) >= 4096 {
		return next, false, ErrCapacity
	}
	// A stale acquisition may shorten but never renew another operation.
	d.a.Deadline = next.Deadline
	d.users[operation] = now.Add(min(p.idle, time.Unix(next.Deadline, 0).Sub(now)))
	return next, start, nil
}

func (p *Pairs) Release(a Assignment, operation string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.entries[a.Pair]
	if d == nil || !d.a.same(a) {
		return false
	}
	if _, ok := d.users[operation]; !ok {
		return false
	}
	delete(d.users, operation)
	if len(d.users) > 0 {
		return false
	}
	delete(p.entries, a.Pair)
	return true
}

// Observe degrades immediately, promotes only after sustained good samples,
// and refuses stale metrics or proof from a previous assignment.
func (p *Pairs) Observe(e LinkEvidence, now time.Time) Path {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.expire(now) {
		return Unavailable
	}
	d := p.entries[e.Assignment.Pair]
	if d == nil || d.a != e.Assignment {
		return Unavailable
	}
	if e.At.After(now) || now.Sub(e.At) >= p.idle || !e.At.After(d.last) {
		return Unavailable
	}
	if e.At.Sub(d.last) >= p.idle {
		d.since = time.Time{}
		d.direct = false
	}
	d.last = e.At
	if !e.healthy() {
		d.since = time.Time{}
		d.direct = false
		return Relayed
	}
	if d.since.IsZero() {
		d.since = e.At
	}
	if e.At.Sub(d.since) >= p.stable {
		d.direct = true
		return Direct
	}
	return Relayed
}

func (p *Pairs) Path(a Assignment, now time.Time) Path {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.expire(now) || !a.current(now) || a.Generation != p.generation || a.Pair.NetworkID != p.network {
		return Unavailable
	}
	if d := p.entries[a.Pair]; d != nil && d.a == a && d.direct && now.Sub(d.last) < p.idle {
		return Direct
	}
	return Relayed
}

// Leased verifies a specific operation before exchanging a candidate or
// switching transport. Path alone may describe the approved relay baseline
// even when an individual caller's demand has already ended.
func (p *Pairs) Leased(a Assignment, operation string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.expire(now) {
		return false
	}
	d := p.entries[a.Pair]
	return d != nil && d.a == a && now.Before(d.users[operation])
}
