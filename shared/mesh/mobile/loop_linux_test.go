// loop_linux_test.go|shared/mesh/mobile/loop_linux_test.go|rev 5.0.0
//go:build linux && !android

package mobile

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

func startLoop(t *testing.T, m *Manager, e Enrollment, path PathProof, now time.Time) {
	t.Helper()
	if err := m.StartCapture(e, path, now); err != nil {
		t.Fatal("capture", err)
	}
	p := ControlProof{CollectorID: e.CollectorID, CaptureID: e.CaptureID, Epoch: e.Epoch, Control: e.Control, Source: e.Source, Sink: e.Sink,
		JournalDigest: e.JournalDigest, MutualTLS: true, Presentation: true, Track: true, CertificateCurrent: true, SRTPReady: true}
	for _, command := range []Command{Describe, Setup, Play, KeepAlive} {
		p.Sequence++
		if err := m.Control(e.Attachment.DeviceID, command, p, path, now); err != nil {
			t.Fatal("control", err)
		}
	}
}

// The fixture represents the clear side of a verified WAVEAudio adapter.
// The RTP header and L16 samples are real. Authentication, route readback,
// negotiated tuples and the 16-byte tag overhead are synthetic inputs.
func frame(e Enrollment, i uint32) [12 + PCMBytes]byte {
	seed := (int(e.SSRC)-10)*31000 - 17000
	var raw [12 + PCMBytes]byte
	raw[0], raw[1] = 0x80, e.PayloadType
	binary.BigEndian.PutUint16(raw[2:], e.Sequence+uint16(i))
	binary.BigEndian.PutUint32(raw[4:], e.RTPClock+i*SamplesPerPacket)
	binary.BigEndian.PutUint32(raw[8:], e.SSRC)
	for j := range SamplesPerPacket {
		// A deterministic signed ramp, different on each stream.
		binary.BigEndian.PutUint16(raw[12+2*j:], uint16(seed+int(i)*SamplesPerPacket+j))
	}
	return raw
}

func deliver(m *Manager, e Enrollment, raw [12 + PCMBytes]byte, path PathProof, now time.Time) error {
	if raw[0] != 0x80 {
		return ErrDenied
	}
	p := Packet{CaptureID: e.CaptureID, Epoch: e.Epoch, Generation: e.Attachment.Generation, Source: e.Source, Sink: e.Sink,
		Sequence: binary.BigEndian.Uint16(raw[2:]), RTPClock: binary.BigEndian.Uint32(raw[4:]),
		SSRC: binary.BigEndian.Uint32(raw[8:]), PayloadType: raw[1], Bytes: len(raw) + 16, Authenticated: true}
	if err := m.Receive(e.Attachment.DeviceID, p, path, now); err != nil {
		return err
	}
	// Decode only at the admitted sink. Reconstruct the expected sample
	// from this receiver's stream and the parsed RTP clock, independently
	// of the sending loop index, including timestamp wrap and reordering.
	want := int16(int(p.RTPClock-e.RTPClock) + (int(e.SSRC)-10)*31000 - 17000)
	for n := range SamplesPerPacket {
		if int16(binary.BigEndian.Uint16(raw[12+2*n:])) != want {
			return ErrObservation
		}
		want++
	}
	return nil
}

func TestHomeSyntheticMediaLoop(t *testing.T) {
	m, dir := home(t)
	states := [2]State{device(10), device(11)}
	var configs [2]Enrollment
	var samplers [2]*Sampler
	for j := range states {
		states[j].Current.ServingID = id(3)
		a := states[j].Current
		p := proof(a, origin)
		if m.Enroll(a, origin) != nil || m.StartCapture(enrollment(a), p, origin) == nil ||
			m.Authorize(1, consent(a), p, origin) != nil {
			t.Fatal("authorization")
		}
		e := enrollment(a)
		if j == 1 {
			e.CaptureID, e.JournalDigest, e.SSRC = id(902), [32]byte{2}, 11
			e.Control = netip.MustParseAddrPort("10.5.0.3:8554")
			e.Source = netip.MustParseAddrPort("10.5.0.3:4000")
			e.Sink = netip.MustParseAddrPort("172.22.0.7:4101")
		}
		startLoop(t, m, e, p, origin)
		configs[j] = e
		samplers[j], _ = NewSampler(a, origin, freshness)
	}
	if proof(states[0].Current, origin).Link != proof(states[1].Current, origin).Link {
		t.Fatal("different gateway assignments")
	}
	var slow Fix
	var direct, relayed, decoded uint64
	minDelay, maxDelay := time.Second, time.Duration(0)
	var maxVariation time.Duration
	var previous [2]time.Duration
	for slot := range 60000 {
		now := origin.Add(time.Duration(slot) * PacketInterval)
		for j, s := range states {
			a, e := s.Current, configs[j]
			path := proof(a, now)
			if slot >= 20000 && slot < 30000 {
				path.Path = mesh.Relayed
			}
			if slot%10 == 0 {
				n := slot / 10
				f := &Fix{UTC: now, Latitude: 31.123456, Longitude: 20, Accuracy: 10}
				if j == 0 {
					if n%5 == 0 {
						slow = *f
					}
					f = &slow
					if n%100 == 2 {
						f = nil
					}
				}
				o, err := samplers[j].Sample(s, consent(a), path, now, time.Millisecond, f)
				if err != nil || o.Sequence != uint64(n+1) || o.Missed != 0 || !o.Scheduled.Equal(now) {
					t.Fatal("report", n, err)
				}
				o.Sent = now
				span, err := e.Correlate(o)
				if err != nil || span.StartSample != uint64(slot)*SamplesPerPacket || span.EndSample-span.StartSample != 4800 {
					t.Fatal("position correlation")
				}
				if j != 0 || n != 11 {
					if err := m.Observe(o, path, now); err != nil {
						t.Fatal("observation", n, err)
					}
					if n == 0 && m.Observe(o, path, now) != ErrSequence {
						t.Fatal("duplicate observation")
					}
					if _, _, err := m.Follow(consent(a), path, now); (err == nil) != o.Valid {
						t.Fatal("stale fix disclosure")
					}
				}
			}
			// One dropped packet and six swaps. Delay is 1..4 ms, plus
			// one 10 ms frame for the second arrival of each swapped pair.
			if j == 0 && slot == 20123 {
				continue
			}
			k := slot
			if j == 0 {
				switch slot % 10000 {
				case 10:
					k++
				case 11:
					k--
				}
			}
			arrival := now.Add(time.Duration(slot%4+1) * time.Millisecond)
			if k > slot {
				arrival = now.Add(PacketInterval + time.Millisecond)
			}
			delay := arrival.Sub(origin.Add(time.Duration(k) * PacketInterval))
			minDelay, maxDelay = min(minDelay, delay), max(maxDelay, delay)
			if slot > 0 {
				maxVariation = max(maxVariation, (delay - previous[j]).Abs())
			}
			previous[j] = delay
			raw := frame(e, uint32(k))
			if slot == 0 && deliver(m, configs[1-j], raw, path, arrival) == nil {
				t.Fatal("cross-stream admission")
			}
			if err := deliver(m, e, raw, path, arrival); err != nil {
				t.Fatal("packet", j, slot, err)
			}
			decoded += SamplesPerPacket
			if path.Path == mesh.Relayed {
				relayed++
			} else {
				direct++
			}
		}
	}
	if direct != 100000 || relayed != 19999 || decoded != 119999*SamplesPerPacket {
		t.Fatal("path counts", direct, relayed, decoded)
	}
	if minDelay != time.Millisecond || maxDelay != 14*time.Millisecond || maxVariation != 13*time.Millisecond {
		t.Fatal("modeled delay", minDelay, maxDelay, maxVariation)
	}
	left, right := states[0].Current, states[1].Current
	if n := m.Positions(left.DeviceID); n != (Counters{Accepted: 5999, Unavailable: 2460, Repeated: 2339, Missing: 1, Duplicates: 1}) {
		t.Fatal("slow sensor", n)
	}
	if n := m.Positions(right.DeviceID); n != (Counters{Accepted: 6000, Duplicates: 1}) {
		t.Fatal("second sensor", n)
	}
	if n := m.Media(left.DeviceID); n != (MediaCounts{Accepted: 59999, Missing: 1, Reordered: 6}) {
		t.Fatal("first stream", n)
	}
	if n := m.Media(right.DeviceID); n != (MediaCounts{Accepted: 60000}) {
		t.Fatal("second stream", n)
	}
	// The measured window is [0, 600 s). Its last slow fix was taken at
	// 599.5 s. The 599.9 s report is unavailable, even with full consent.
	now := origin.Add(10 * time.Minute)
	c := consent(left)
	path := proof(left, now)
	if _, _, err := m.Follow(c, path, now); err != ErrDenied {
		t.Fatal("stale location disclosed before withdrawal", err)
	}
	c.Audio = false
	if m.Authorize(2, c, proof(left, now), now) != nil || !m.Media(left.DeviceID).Stopped ||
		deliver(m, configs[0], frame(configs[0], 60000), proof(left, now), now) == nil ||
		deliver(m, configs[1], frame(configs[1], 60000), proof(right, now), now) != nil {
		t.Fatal("independent audio withdrawal")
	}
	if _, _, err := m.Follow(c, path, now); err != ErrDenied {
		t.Fatal("audio withdrawal revived a stale location", err)
	}
	// Exercise the next scheduled sensor update outside the measured window.
	// The receiver must retain the same sequence and loss counters.
	slow.UTC = now
	fresh, err := samplers[0].Sample(states[0], c, path, now, time.Millisecond, &slow)
	if err != nil || !fresh.Valid || fresh.Repeated || fresh.Sequence != 6001 || fresh.Missed != 0 {
		t.Fatal("next location sample", err)
	}
	fresh.Sent = now
	if err := m.Observe(fresh, path, now); err != nil {
		t.Fatal("location update after audio withdrawal", err)
	}
	got, arrival, err := m.Follow(c, path, now)
	if err != nil || got.Sequence != fresh.Sequence || got.Fix == nil || *got.Fix != slow || !arrival.Equal(now) {
		t.Fatal("location interrupted by audio withdrawal", err)
	}
	if n := m.Positions(left.DeviceID); n != (Counters{Accepted: 6000, Unavailable: 2460, Repeated: 2339, Missing: 1, Duplicates: 1}) {
		t.Fatal("location session reset on audio withdrawal", n)
	}
	m.Stop(left.DeviceID)
	if _, _, err := m.Follow(c, proof(left, now), now); err == nil || m.Authorize(2, c, proof(left, now), now) == nil {
		t.Fatal("stopped decision replayed")
	}
	raw, err := os.ReadFile(filepath.Join(dir, snapshot))
	if err != nil || bytes.Contains(raw, []byte("31.123456")) || bytes.Contains(raw, []byte("Latitude")) || bytes.Contains(raw, []byte("PCM")) {
		t.Fatal("sensor content in journal")
	}
	t.Logf("modeled delay range %v to %v, maximum adjacent change %v", minDelay, maxDelay, maxVariation)
	t.Logf("virtual 600 s, direct=%d fallback=%d decoded=%d scheduled=12000 received=11999 invalid=2460 duplicate=2 lost=1 reordered_audio=6", direct, relayed, decoded)
}

func TestHomeCollectorRestart(t *testing.T) {
	m, dir := home(t)
	a := device(10).Current
	path := proof(a, origin)
	e := enrollment(a)
	if m.Enroll(a, origin) != nil || m.Authorize(1, consent(a), path, origin) != nil {
		t.Fatal("initial admission")
	}
	startLoop(t, m, e, path, origin)
	m = reopen(t, dir, m)
	if !m.Media(a.DeviceID).Stopped || m.Authorize(1, consent(a), path, origin) == nil ||
		m.Authorize(2, consent(a), path, origin) != nil || m.StartCapture(e, path, origin) == nil {
		t.Fatal("decision or epoch reused after restart")
	}
	next := e
	next.Epoch++
	next.CaptureID = id(903)
	next.CollectorID = id(904)
	next.Sink = netip.MustParseAddrPort("172.22.0.9:4100")
	if m.StartCapture(next, path, origin) == nil {
		t.Fatal("reused capture journal entry")
	}
	next.JournalDigest = [32]byte{3}
	startLoop(t, m, next, path, origin)
	if m.Receive(a.DeviceID, packet(e, 0), path, origin) == nil ||
		m.Receive(a.DeviceID, packet(next, 0), path, origin) != nil {
		t.Fatal("late collector")
	}
	denied := packet(next, 1)
	denied.Authenticated = false
	if m.Receive(a.DeviceID, denied, path, origin.Add(PacketInterval)) == nil {
		t.Fatal("unauthenticated packet")
	}
	c := consent(a)
	c.Visible = false
	if m.Authorize(3, c, PathProof{}, origin) == nil || !m.Media(a.DeviceID).Stopped {
		t.Fatal("lost visible indicator")
	}
}
