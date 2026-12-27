// capture.go|shared/mesh/mobile/capture.go|rev 5.0.0

package mobile

import (
	"net/netip"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

const (
	SampleRate       = 48000
	SamplesPerPacket = 480
	PacketInterval   = 10 * time.Millisecond
	PCMBytes         = 2 * SamplesPerPacket
	ProtectedBytes   = 12 + PCMBytes + 16
	PacketBudget     = 2_880_000
)

// Enrollment contains no media keys, PCM, position or credentials. WAVEAudio
// owns its protected key journal, RTSPS, SRTP authentication and DSP. This
// endpoint contract controls only the currently commissioned tuple.
type Enrollment struct {
	Attachment             Attachment
	CaptureID, CollectorID string
	Epoch                  uint64
	Control, Source, Sink  netip.AddrPort
	SSRC                   uint32
	PayloadType            uint8
	Sequence               uint16
	RTPClock               uint32
	Start, Until           time.Time
	ClockUncertainty       time.Duration
	JournalDigest          [32]byte
}

func (e Enrollment) valid() bool {
	if !e.Attachment.valid() || !mesh.ValidID(e.CaptureID) || !mesh.ValidID(e.CollectorID) || e.CaptureID == e.CollectorID ||
		e.CaptureID == e.Attachment.DeviceID || e.CaptureID == e.Attachment.SessionID || e.CaptureID == e.Attachment.PeerID ||
		e.Epoch == 0 || e.JournalDigest == ([32]byte{}) || e.SSRC == 0 || e.PayloadType < 96 || e.PayloadType > 127 ||
		e.Start.IsZero() || !e.Until.After(e.Start) || e.Until.Sub(e.Start) > PacketBudget*PacketInterval ||
		e.Until.After(e.Attachment.Cutoff) || e.ClockUncertainty < 0 || e.ClockUncertainty >= Interval {
		return false
	}
	for _, tuple := range []netip.AddrPort{e.Control, e.Source, e.Sink} {
		if !tuple.IsValid() || tuple.Port() == 0 || mesh.ValidatePrefix(netip.PrefixFrom(tuple.Addr(), 32)) != nil {
			return false
		}
	}
	return e.Control.Addr() == e.Source.Addr() && e.Control != e.Source && e.Source.Addr() != e.Sink.Addr()
}

type Command string

const (
	Describe  Command = "DESCRIBE"
	Setup     Command = "SETUP"
	Play      Command = "PLAY"
	KeepAlive Command = "GET_PARAMETER"
	Teardown  Command = "TEARDOWN"
)

// ControlProof is local output of the WAVEAudio verifier. Never decode the
// verification flags from a device message or accept a caller-selected sink.
type ControlProof struct {
	CollectorID, CaptureID                                        string
	Epoch                                                         uint64
	Control, Source, Sink                                         netip.AddrPort
	MutualTLS, CertificateCurrent, Presentation, Track, SRTPReady bool
	JournalDigest                                                 [32]byte
	Sequence                                                      uint64
}

type Capture struct {
	mu                     sync.Mutex
	enrollment             Enrollment
	phase                  Command
	sequence               uint64
	high, accepted, window uint64
	duplicates, reordered  uint64
}

func BeginCapture(e Enrollment, s State, c Consent, path PathProof, now time.Time) (*Capture, error) {
	if !e.valid() || !c.Audio || !c.Attachment.equal(e.Attachment) || !c.active(s, path, now) ||
		e.Until.After(c.Until) || !now.Before(e.Until) {
		return nil, ErrDenied
	}
	return &Capture{enrollment: e}, nil
}

func (x *Capture) Stop()       { x.mu.Lock(); defer x.mu.Unlock(); x.stopLocked() }
func (x *Capture) stopLocked() { x.phase = Teardown }

func (x *Capture) check(s State, c Consent, path PathProof, now time.Time) error {
	if x.phase == Teardown || !c.Audio || !x.enrollment.Attachment.equal(c.Attachment) || !c.active(s, path, now) ||
		!now.Before(x.enrollment.Until) || x.enrollment.Until.After(c.Until) {
		x.stopLocked()
		return ErrDenied
	}
	return nil
}

// Control models confirmed RTSP/1.0 events on a mutually authenticated
// connection initiated by the home collector. No arbitrary command strings,
// redirects, additional tracks or transport destinations are supported.
func (x *Capture) Control(cmd Command, p ControlProof, s State, c Consent, path PathProof, now time.Time) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if err := x.check(s, c, path, now); err != nil {
		return err
	}
	e := x.enrollment
	if !p.MutualTLS || !p.CertificateCurrent || !p.Presentation || !p.Track || p.CollectorID != e.CollectorID ||
		p.CaptureID != e.CaptureID || p.Epoch != e.Epoch || p.JournalDigest != e.JournalDigest ||
		p.Control != e.Control || p.Source != e.Source || p.Sink != e.Sink || cmd != Describe && !p.SRTPReady {
		x.stopLocked()
		return ErrDenied
	}
	if p.Sequence == 0 || p.Sequence != x.sequence+1 {
		return ErrSequence
	}
	switch {
	case cmd == Describe && x.phase == "":
	case cmd == Setup && x.phase == Describe:
	case cmd == Play && x.phase == Setup:
	case cmd == KeepAlive && x.phase == Play:
	case cmd == Teardown && x.phase != "":
	default:
		return ErrSequence
	}
	if cmd != KeepAlive {
		x.phase = cmd
	}
	x.sequence = p.Sequence
	return nil
}

// Packet contains only the fixed header fields and transport evidence of a
// packet already authenticated by libSRTP. No sensor metadata enters RTP.
type Packet struct {
	CaptureID         string
	Epoch, Generation uint64
	Source, Sink      netip.AddrPort
	Sequence          uint16
	RTPClock, SSRC    uint32
	PayloadType       uint8
	Bytes             int
	Authenticated     bool
}

type MediaCounts struct {
	Accepted, Missing, Duplicates, Reordered uint64
	Stopped                                  bool
}

func (x *Capture) Counts() MediaCounts {
	x.mu.Lock()
	defer x.mu.Unlock()
	return MediaCounts{x.accepted, x.high - x.accepted, x.duplicates, x.reordered, x.phase == Teardown}
}

// Receive checks the exact session and 64-packet reorder window only after
// SRTP authentication. The enrollment spans less than a 32-bit clock cycle,
// so modular subtraction also handles both RTP timestamp and sequence wrap.
func (x *Capture) Receive(p Packet, s State, c Consent, path PathProof, arrival time.Time) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if err := x.check(s, c, path, arrival); err != nil {
		return err
	}
	e := x.enrollment
	if x.phase != Play || !p.Authenticated || p.CaptureID != e.CaptureID || p.Epoch != e.Epoch || p.Generation != e.Attachment.Generation ||
		p.Source != e.Source || p.Sink != e.Sink || p.Bytes != ProtectedBytes || p.PayloadType != e.PayloadType || p.SSRC != e.SSRC {
		return ErrDenied
	}
	offset := p.RTPClock - e.RTPClock
	index := uint64(offset / SamplesPerPacket)
	if index >= PacketBudget {
		x.stopLocked()
		return ErrDenied
	}
	if offset%SamplesPerPacket != 0 || p.Sequence != e.Sequence+uint16(index) ||
		e.Start.Add(time.Duration(index)*PacketInterval).After(arrival.Add(e.ClockUncertainty)) {
		return ErrSequence
	}
	next := index + 1
	if next > x.high {
		x.window = x.window<<(next-x.high) | 1
		x.high = next
	} else {
		back := x.high - next
		if back >= 64 {
			return ErrSequence
		}
		bit := uint64(1) << back
		if x.window&bit != 0 {
			x.duplicates++
			return ErrSequence
		}
		x.window |= bit
		x.reordered++
	}
	x.accepted++
	if x.high == PacketBudget {
		x.stopLocked()
	}
	return nil
}

// Correlation remains a separate authenticated record. A position interval
// may overlap packet boundaries. Audio delivery never waits for a fix.
type Correlation struct {
	CaptureID                                  string
	Epoch, ServingGeneration, PositionSequence uint64
	StartSample, EndSample                     uint64
	Uncertainty                                time.Duration
}

func (e Enrollment) Correlate(o Observation) (Correlation, error) {
	delta := o.Scheduled.Sub(e.Start)
	if !e.valid() || !o.Attachment.equal(e.Attachment) || o.Sequence == 0 || delta < 0 || o.Uncertainty < 0 ||
		o.Uncertainty+e.ClockUncertainty >= Interval || o.Scheduled.Add(Interval).After(e.Until) {
		return Correlation{}, ErrObservation
	}
	first := uint64(delta) * SampleRate / uint64(time.Second)
	return Correlation{e.CaptureID, e.Epoch, e.Attachment.Generation, o.Sequence, first, first + SampleRate/10, o.Uncertainty + e.ClockUncertainty}, nil
}
