// position.go|shared/mesh/mobile/position.go|rev 5.0.0

package mobile

import (
	"math"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

const Interval = 100 * time.Millisecond

// Fix is a WGS-84 observation. Angles are degrees, distances meters and
// speeds meters per second. Missing readings never become (0,0) positions.
type Fix struct {
	UTC                           time.Time
	Latitude, Longitude, Accuracy float64
	Altitude, Heading, Speed      *float64
}

func finite(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }
func coordinate(lat, lon float64) bool {
	return finite(lat) && finite(lon) && math.Abs(lat) <= 90 && math.Abs(lon) <= 180
}
func (f Fix) valid() bool {
	return !f.UTC.IsZero() && coordinate(f.Latitude, f.Longitude) && finite(f.Accuracy) && f.Accuracy >= 0 &&
		(f.Altitude == nil || finite(*f.Altitude)) &&
		(f.Heading == nil || finite(*f.Heading) && *f.Heading >= 0 && *f.Heading < 360) &&
		(f.Speed == nil || finite(*f.Speed) && *f.Speed >= 0)
}

func copyFix(f *Fix) *Fix {
	if f == nil {
		return nil
	}
	c := *f
	c.UTC = f.UTC.UTC()
	duplicate := func(x *float64) *float64 {
		if x == nil {
			return nil
		}
		v := *x
		return &v
	}
	c.Heading, c.Speed, c.Altitude = duplicate(f.Heading), duplicate(f.Speed), duplicate(f.Altitude)
	return &c
}

type Observation struct {
	Attachment                Attachment
	Sequence, Missed          uint64
	Scheduled, Observed, Sent time.Time
	Age, Uncertainty          time.Duration
	Valid, Repeated           bool
	Fix                       *Fix
}

type Sampler struct {
	assignment Attachment
	anchor     time.Time
	last       time.Time
	previous   uint64
	maxAge     time.Duration
}

func NewSampler(a Attachment, start time.Time, maxAge time.Duration) (*Sampler, error) {
	if !a.valid() || start.IsZero() || !start.Before(a.Cutoff) || maxAge < Interval || maxAge > time.Minute {
		return nil, ErrDenied
	}
	return &Sampler{assignment: a, anchor: start, maxAge: maxAge}, nil
}

// Next stays anchored to the original monotonic start. Use time.Now values
// directly for scheduling. UTC conversion happens only at the wire boundary.
func (s *Sampler) Next() time.Time { return s.anchor.Add(time.Duration(s.previous) * Interval) }

// Sample runs on the station's one sampling worker per device. Delayed wakeups
// report a gap and the current sample, never regenerated historical fixes.
func (s *Sampler) Sample(state State, c Consent, path PathProof, now time.Time, uncertainty time.Duration, fix *Fix) (Observation, error) {
	if !c.Location || !c.active(state, path, now) || !s.assignment.equal(c.Attachment) {
		return Observation{}, ErrDenied
	}
	if now.Before(s.Next()) || uncertainty < 0 || uncertainty > time.Second {
		return Observation{}, ErrSequence
	}
	seq := uint64(now.Sub(s.anchor)/Interval) + 1
	o := Observation{Attachment: s.assignment, Sequence: seq, Missed: seq - s.previous - 1,
		Scheduled: s.anchor.Add(time.Duration(seq-1) * Interval).UTC(), Observed: now.UTC(), Uncertainty: uncertainty}
	if fix != nil {
		if !fix.valid() || fix.UTC.After(o.Observed) || fix.UTC.Before(s.last) {
			return Observation{}, ErrObservation
		}
		o.Fix = copyFix(fix)
		o.Age = o.Observed.Sub(fix.UTC)
		o.Repeated = fix.UTC.Equal(s.last)
		o.Valid = o.Age <= s.maxAge
		s.last = o.Fix.UTC
		if !o.Valid {
			o.Fix = nil
		}
	}
	s.previous = seq
	return o, nil
}

type Counters struct {
	Accepted, Unavailable, Repeated, Missing, Duplicates, OutOfOrder uint64
}

// Receiver retains only the newest accepted observation. Historical storage
// needs its own authorization and is deliberately outside this live path.
type Receiver struct {
	mu         sync.Mutex
	assignment Attachment
	maxAge     time.Duration
	latest     Observation
	arrival    time.Time
	counts     Counters
}

func NewReceiver(a Attachment, maxAge time.Duration) (*Receiver, error) {
	if !a.valid() || maxAge < Interval || maxAge > time.Minute {
		return nil, ErrDenied
	}
	return &Receiver{assignment: a, maxAge: maxAge}, nil
}

func (r *Receiver) Accept(state State, c Consent, path PathProof, o Observation, arrival time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !c.Location || !c.active(state, path, arrival) || !o.Attachment.equal(c.Attachment) || !o.Attachment.equal(r.assignment) {
		return ErrDenied
	}
	if o.Sequence == 0 || o.Uncertainty < 0 || o.Uncertainty > time.Second || o.Scheduled.IsZero() ||
		o.Observed.Before(o.Scheduled) || o.Observed.Sub(o.Scheduled) >= Interval || o.Sent.Before(o.Observed) ||
		arrival.Add(o.Uncertainty).Before(o.Sent) || arrival.Sub(o.Observed) > r.maxAge+o.Uncertainty ||
		o.Valid != (o.Fix != nil) || o.Age < 0 {
		return ErrObservation
	}
	if o.Sequence <= r.latest.Sequence {
		if o.Sequence == r.latest.Sequence {
			r.counts.Duplicates++
		} else {
			r.counts.OutOfOrder++
		}
		return ErrSequence
	}
	if o.Missed > o.Sequence-r.latest.Sequence-1 {
		return ErrSequence
	}
	if o.Valid {
		if !o.Fix.valid() || o.Age != o.Observed.Sub(o.Fix.UTC) || o.Age > r.maxAge ||
			r.latest.Fix != nil && o.Fix.UTC.Before(r.latest.Fix.UTC) {
			return ErrObservation
		}
		if o.Repeated {
			r.counts.Repeated++
		}
	} else {
		r.counts.Unavailable++
	}
	r.counts.Missing += o.Sequence - r.latest.Sequence - 1
	r.counts.Accepted++
	o.Fix = copyFix(o.Fix)
	r.latest, r.arrival = o, arrival.UTC()
	return nil
}

func (r *Receiver) Counts() Counters {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts
}

// Latest requires the application's own verified location disclosure grant.
func (r *Receiver) Latest(state State, c Consent, path PathProof, now time.Time) (Observation, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !c.Location || !c.active(state, path, now) || !r.assignment.equal(c.Attachment) || !r.latest.Valid ||
		now.Sub(r.latest.Fix.UTC) > r.maxAge || now.Before(r.arrival) {
		return Observation{}, time.Time{}, ErrDenied
	}
	o := r.latest
	o.Fix = copyFix(o.Fix)
	return o, r.arrival, nil
}

type Survey struct {
	SiteID              string
	Latitude, Longitude float64
	RTT                 time.Duration
	Loss, Load          float64 // ratios [0,1]
	Available           bool
}

type Selection struct {
	Manual           string
	LastMove         time.Time
	MinDwell, MaxAge time.Duration
	Hysteresis       float64 // minimum fractional score improvement [0,1)
}

// Suggest is advisory only. Site coordinates are never used as sensor data.
// All candidates must come from the authenticated station directory.
func (s Selection) Suggest(o Observation, sites []Survey, now time.Time) (string, error) {
	if !o.Attachment.valid() || !now.Before(o.Attachment.Cutoff) || !o.Valid || o.Fix == nil || !o.Fix.valid() ||
		s.MaxAge <= 0 || s.MaxAge > time.Minute || s.MinDwell < 0 || s.LastMove.After(now) || now.Before(o.Fix.UTC) || now.Sub(o.Fix.UTC) > s.MaxAge ||
		!finite(s.Hysteresis) || s.Hysteresis < 0 || s.Hysteresis >= 1 {
		return "", ErrObservation
	}
	scores := map[string]float64{}
	best := ""
	const radians = math.Pi / 180
	for _, site := range sites {
		if !mesh.ValidID(site.SiteID) || !coordinate(site.Latitude, site.Longitude) || site.RTT < 0 ||
			!finite(site.Loss) || !finite(site.Load) || site.Loss < 0 || site.Load < 0 || site.Loss > 1 || site.Load > 1 {
			return "", ErrObservation
		}
		if !site.Available || site.Loss >= 1 || site.Load >= 1 {
			continue
		}
		lat1, lat2 := o.Fix.Latitude*radians, site.Latitude*radians
		dLon := (o.Fix.Longitude - site.Longitude) * radians
		h := math.Pow(math.Sin((lat1-lat2)/2), 2) + math.Cos(lat1)*math.Cos(lat2)*math.Pow(math.Sin(dLon/2), 2)
		distanceKM := 12742 * math.Asin(math.Sqrt(min(1, h)))
		// Convert distance to estimated RTT milliseconds in fiber; use
		// observed RTT as the dominant cost and penalize loss and load.
		score := (distanceKM/100 + float64(site.RTT)/float64(time.Millisecond)) / ((1 - site.Loss) * (1 - site.Load))
		if _, ok := scores[site.SiteID]; ok {
			return "", ErrObservation
		}
		scores[site.SiteID] = score
		if best == "" || score < scores[best] || score == scores[best] && site.SiteID < best {
			best = site.SiteID
		}
	}
	if s.Manual != "" {
		if _, ok := scores[s.Manual]; ok {
			return s.Manual, nil
		}
		return "", ErrDenied
	}
	if best == "" {
		return "", ErrDenied
	}
	current := o.Attachment.ServingID
	if score, ok := scores[current]; ok && (now.Sub(s.LastMove) < s.MinDwell || scores[best] >= score*(1-s.Hysteresis)) {
		return current, nil
	}
	return best, nil
}
