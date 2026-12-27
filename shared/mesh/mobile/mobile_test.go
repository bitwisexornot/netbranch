// mobile_test.go|shared/mesh/mobile/mobile_test.go|rev 5.0.0

package mobile

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var origin = time.Unix(2_000_000_000, 0).UTC()

func id(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func device(n int) State {
	return State{Revision: 1, Phase: Active, Current: Attachment{NetworkID: id(1), DeviceID: id(n), PeerID: id(n + 100),
		HomeID: id(2), ServingID: id(2), SessionID: id(n + 200), Generation: 1, Cutoff: origin.Add(9 * time.Hour)}}
}
func consent(a Attachment) Consent { return Consent{a, true, true, true, true, a.Cutoff} }

func proof(a Attachment, now time.Time) PathProof {
	p := PathProof{NetworkID: a.NetworkID, ServingID: a.ServingID, HomeID: a.HomeID, Generation: a.Generation,
		Path: mesh.Local, Forward: true, Return: true, Observed: now, Until: now.Add(10 * time.Second)}
	if a.ServingID != a.HomeID {
		p.Path = mesh.Direct
		p.Link = mesh.Assignment{Pair: mesh.Pair{NetworkID: a.NetworkID, Left: min(a.HomeID, a.ServingID), Right: max(a.HomeID, a.ServingID)},
			Generation: 2, LeftKey: "left", RightKey: "right", MTU: 1380, Deadline: p.Until.Unix() + 1}
	}
	return p
}
func confirmation(s State) Receipt {
	r := Receipt{Revision: s.Revision, Operation: s.Operation, Phase: s.Phase, SiteID: s.Current.HomeID, Attachment: s.Next}
	if s.Phase == Proven {
		r.SiteID = s.Current.ServingID
		r.Attachment = s.Current
	}
	if s.Phase == Committed {
		r.Attachment = s.Current
	}
	return r
}

func TestHandoffFences(t *testing.T) {
	a, b := device(10), device(11)
	for i, dst := range []string{id(3), id(4), id(2)} {
		old := a.Current
		next := old
		next.ServingID = dst
		next.Generation++
		next.SessionID = id(300 + i)
		op := id(400 + i)
		now := origin.Add(time.Duration(i) * time.Minute)
		pending, e := a.Prepare(a.Revision, op, next, now, now.Add(time.Minute))
		if e != nil || !pending.Admits(old, now) || pending.Admits(next, now) {
			t.Fatal("prepare", e)
		}
		if _, e := pending.Prepare(pending.Revision, id(600), next, now, now.Add(time.Minute)); e == nil {
			t.Fatal("competing move")
		}
		if _, e := pending.Advance(confirmation(pending), PathProof{}, now); e == nil {
			t.Fatal("unproven return path")
		}
		restored, e := pending.Abort(op, pending.Revision, now)
		if e != nil || !restored.Admits(old, now) {
			t.Fatal("abort")
		}
		path := proof(next, now)
		if i == 1 {
			path.Path = mesh.Relayed
		}
		step, e := pending.Advance(confirmation(pending), path, now)
		if e != nil || step.Phase != Proven {
			t.Fatal(e)
		}
		ack := confirmation(step)
		step, e = step.Advance(ack, path, now)
		if e != nil || step.Admits(old, now) || step.Admits(next, now) {
			t.Fatal("withdrawal boundary")
		}
		if _, e = step.Advance(ack, path, now); e == nil {
			t.Fatal("late acknowledgment")
		}
		step, e = step.Advance(confirmation(step), path, now)
		if e != nil || step.Admits(next, now) {
			t.Fatal("delivered before home admission")
		}
		if _, e = step.Abort(op, step.Revision, now); e == nil {
			t.Fatal("postcommit rollback")
		}
		// Coordinator recovery loads the exact committed value.
		recovered := step
		a, e = recovered.Advance(confirmation(recovered), path, now)
		if e != nil || !a.Admits(next, now) || a.Admits(old, now) || a.Current.HomeID != id(2) || !b.Admits(b.Current, now) {
			t.Fatal("wrong owner")
		}
	}
	if a.Revoke().Admits(a.Current, origin) {
		t.Fatal("revocation")
	}
}

func TestLostWithdrawalReceipt(t *testing.T) {
	s := device(10)
	next := s.Current
	s.Current.Cutoff = origin.Add(2 * time.Second)
	next.SessionID, next.ServingID, next.Generation = id(40), id(3), 2
	s, e := s.Prepare(1, id(20), next, origin, origin.Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	s, e = s.Advance(confirmation(s), proof(next, origin), origin)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.ExpireOld(s.Operation, s.Revision, s.Current.Cutoff, time.Second); e == nil {
		t.Fatal("ignored safety margin")
	}
	if recovered, e := s.ExpireOld(s.Operation, s.Revision, s.Current.Cutoff.Add(time.Second), time.Second); e != nil || recovered.Phase != Withdrawn {
		t.Fatal("cutoff recovery")
	}
}

func enrollment(a Attachment) Enrollment {
	return Enrollment{Attachment: a, CaptureID: id(900), CollectorID: id(901), Epoch: 1, Control: netip.MustParseAddrPort("10.5.0.2:8554"),
		Source: netip.MustParseAddrPort("10.5.0.2:4000"), Sink: netip.MustParseAddrPort("172.22.0.7:4100"), SSRC: 10,
		PayloadType: 98, Sequence: 65530, RTPClock: math.MaxUint32 - 900, Start: origin, Until: origin.Add(8 * time.Hour),
		ClockUncertainty: time.Millisecond, JournalDigest: [32]byte{1}}
}

func started(t *testing.T, s State, c Consent, e Enrollment) *Capture {
	t.Helper()
	path := proof(s.Current, origin)
	session, err := BeginCapture(e, s, c, path, origin)
	if err != nil {
		t.Fatal(err)
	}
	p := ControlProof{CollectorID: e.CollectorID, CaptureID: e.CaptureID, Epoch: e.Epoch, Control: e.Control, Source: e.Source, Sink: e.Sink,
		JournalDigest: e.JournalDigest, MutualTLS: true, Presentation: true, Track: true, CertificateCurrent: true, SRTPReady: true, Sequence: 1}
	if err := session.Control(Play, p, s, c, path, origin); err == nil {
		t.Fatal("admitted out-of-order PLAY")
	}
	for _, cmd := range []Command{Describe, Setup, Play, KeepAlive} {
		if err := session.Control(cmd, p, s, c, path, origin); err != nil {
			t.Fatal(err)
		}
		p.Sequence++
	}
	return session
}

func packet(e Enrollment, index uint32) Packet {
	return Packet{CaptureID: e.CaptureID, Epoch: e.Epoch, Generation: e.Attachment.Generation, Source: e.Source, Sink: e.Sink,
		Sequence: e.Sequence + uint16(index), RTPClock: e.RTPClock + index*SamplesPerPacket, SSRC: e.SSRC, PayloadType: e.PayloadType,
		Authenticated: true, Bytes: ProtectedBytes}
}

// Synthetic metadata and virtual clocks exercise schedule arithmetic. This
// is neither a live ten-minute run nor proof of SRTP or microphone traffic.
func TestVirtualSchedules(t *testing.T) {
	s := device(10)
	s.Current.ServingID = id(3)
	c := consent(s.Current)
	sampler, e := NewSampler(s.Current, origin, 250*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	home, e := NewReceiver(s.Current, 250*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	cfg := enrollment(s.Current)
	capture := started(t, s, c, cfg)
	var fix Fix
	for i := range 60000 {
		now := origin.Add(time.Duration(i) * PacketInterval)
		path := proof(s.Current, now)
		if i >= 20000 && i < 30000 {
			path.Path = mesh.Relayed
		}
		if err := capture.Receive(packet(cfg, uint32(i)), s, c, path, now); err != nil {
			t.Fatalf("media packet %d: %v", i, err)
		}
		if i%10 != 0 {
			continue
		}
		// The sensor fixes every 500ms while the station reports each 100ms.
		if i%50 == 0 {
			fix = Fix{UTC: now, Latitude: 1, Longitude: 2, Accuracy: 10}
		}
		o, e := sampler.Sample(s, c, path, now.Add(time.Millisecond), time.Millisecond, &fix)
		if e != nil || o.Missed != 0 || !o.Scheduled.Equal(now) {
			t.Fatalf("sample %d: %v", i, e)
		}
		o.Sent = now.Add(2 * time.Millisecond)
		if err := home.Accept(s, c, path, o, now.Add(3*time.Millisecond)); err != nil {
			t.Fatalf("home %d: %v", i, err)
		}
		span, e := cfg.Correlate(o)
		if e != nil || span.StartSample != uint64(i)*480 || span.EndSample-span.StartSample != 4800 {
			t.Fatal("clock alignment")
		}
	}
	if n := home.Counts(); n.Accepted != 6000 || n.Unavailable != 2400 || n.Repeated != 2400 || n.Missing != 0 {
		t.Fatal(n)
	}
	if n := capture.Counts(); n.Accepted != 60000 || n.Missing != 0 {
		t.Fatal(n)
	}
}

func TestSeparateConsentLossAndSelection(t *testing.T) {
	s := device(10)
	c := consent(s.Current)
	path := proof(s.Current, origin)
	cfg := enrollment(s.Current)
	capture := started(t, s, c, cfg)
	sampler, _ := NewSampler(s.Current, origin, time.Second)
	receiver, _ := NewReceiver(s.Current, time.Second)
	c.Audio = false
	if capture.Receive(packet(cfg, 0), s, c, path, origin) == nil || !capture.Counts().Stopped || !s.Admits(s.Current, origin) {
		t.Fatal("audio withdrawal")
	}
	if _, e := sampler.Sample(s, c, path, origin, 0, &Fix{UTC: origin, Latitude: math.NaN()}); e == nil {
		t.Fatal("accepted NaN")
	}
	now := origin.Add(3 * Interval)
	o, e := sampler.Sample(s, c, path, now, 0, &Fix{UTC: now, Latitude: 1, Longitude: 2, Accuracy: 10})
	if e != nil || o.Missed != 3 {
		t.Fatal(e)
	}
	o.Sent = now
	if receiver.Accept(s, c, path, o, now) != nil || receiver.Accept(s, c, path, o, now) == nil ||
		receiver.Counts().Missing != 3 || receiver.Counts().Duplicates != 1 {
		t.Fatal("gap accounting")
	}
	sites := []Survey{{SiteID: id(2), Available: true, RTT: 100 * time.Millisecond}, {SiteID: id(3), Available: true, RTT: time.Millisecond}}
	policy := Selection{LastMove: origin, MinDwell: time.Second, MaxAge: time.Second, Hysteresis: 0.1}
	if site, e := policy.Suggest(o, sites, now); e != nil || site != id(2) {
		t.Fatal("dwell")
	}
	policy.Manual = id(3)
	if site, e := policy.Suggest(o, sites, now); e != nil || site != id(3) {
		t.Fatal("manual override")
	}
	if _, e := policy.Suggest(o, sites, now.Add(2*time.Second)); e == nil {
		t.Fatal("stale fix")
	}
	c.Location = false
	if _, _, e := receiver.Latest(s, c, path, now); !errors.Is(e, ErrDenied) {
		t.Fatal("disclosed revoked location")
	}
	if _, e := sampler.Sample(s, c, path, now, 0, nil); !errors.Is(e, ErrDenied) {
		t.Fatal("revoked location")
	}
}

func TestReorderAndPacketLimit(t *testing.T) {
	s := device(10)
	c := consent(s.Current)
	cfg := enrollment(s.Current)
	x := started(t, s, c, cfg)
	for _, i := range []uint32{0, 2, 1} {
		if err := x.Receive(packet(cfg, i), s, c, proof(s.Current, origin), origin.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := x.Receive(packet(cfg, 1), s, c, proof(s.Current, origin), origin.Add(time.Second)); err == nil || x.Counts().Reordered != 1 || x.Counts().Missing != 0 {
		t.Fatal("replayed packet")
	}
	late := packet(cfg, 3)
	late.Generation++
	if x.Receive(late, s, c, proof(s.Current, origin), origin.Add(time.Second)) == nil {
		t.Fatal("wrong generation")
	}
	now := cfg.Until.Add(-PacketInterval)
	if err := x.Receive(packet(cfg, PacketBudget-1), s, c, proof(s.Current, now), now); err != nil || !x.Counts().Stopped {
		t.Fatal("enrollment exhaustion")
	}
	if err := x.Receive(packet(cfg, PacketBudget), s, c, proof(s.Current, now), now); err == nil {
		t.Fatal("exceeded enrollment")
	}
}

func TestBoundedQueueAndIndependentSessions(t *testing.T) {
	a, b := device(10), device(11)
	p, q := proof(a.Current, origin), proof(b.Current, origin)
	c := consent(a.Current)
	queue, e := NewLiveQueue(a.Current)
	if e != nil {
		t.Fatal(e)
	}
	sampler, _ := NewSampler(a.Current, origin, time.Second)
	for i := range 2 {
		now := origin.Add(time.Duration(i) * Interval)
		o, err := sampler.Sample(a, c, p, now, 0, nil)
		if err != nil || queue.Put(a, c, p, o, now) != nil {
			t.Fatal("queue rejected current slot")
		}
	}
	o, dropped, e := queue.Take(a, c, p, origin.Add(Interval))
	if e != nil || o.Sequence != 2 || dropped != 1 || o.Valid {
		t.Fatal("mailbox loss accounting")
	}
	queue.Stop()
	if _, _, err := queue.Take(a, c, p, origin.Add(Interval)); err != ErrDenied {
		t.Fatal("queue allowed after stop")
	}
	supervisors, err := NewSupervisor(2)
	if err != nil {
		t.Fatal(err)
	}
	first, second := enrollment(a.Current), enrollment(b.Current)
	second.CaptureID = id(902)
	second.JournalDigest = [32]byte{2}
	x, err := supervisors.Start(first, a, c, p, origin)
	if err != nil {
		t.Fatal(err)
	}
	y, err := supervisors.Start(second, b, consent(b.Current), q, origin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = supervisors.Start(first, a, c, p, origin); err == nil {
		t.Fatal("duplicate enrollment")
	}
	if !supervisors.Stop(a.Current.DeviceID, first.CaptureID) || !x.Counts().Stopped || y.Counts().Stopped {
		t.Fatal("cross-device teardown")
	}
	newer := second
	newer.Epoch++
	newer.CaptureID = id(903)
	newer.JournalDigest = [32]byte{3}
	z, err := supervisors.Start(newer, b, consent(b.Current), q, origin)
	if err != nil || !y.Counts().Stopped || z.Counts().Stopped || supervisors.Stop(b.Current.DeviceID, second.CaptureID) {
		t.Fatal("collector handover")
	}
	supervisors.Sweep(newer.Until)
	if !z.Counts().Stopped {
		t.Fatal("collector retained expired admission")
	}
}
