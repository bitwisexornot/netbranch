// manager_linux_test.go|shared/mesh/mobile/manager_linux_test.go|rev 5.0.0
//go:build linux && !android

package mobile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

const freshness = 250 * time.Millisecond

func home(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	m, err := CreateHome(dir, id(1), id(2), freshness)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m, dir
}

func reopen(t *testing.T, dir string, m *Manager) *Manager {
	t.Helper()
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := OpenHome(dir, id(1), id(2), freshness)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Close() })
	return next
}

func TestHomeOwnershipAndCorruption(t *testing.T) {
	m, dir := home(t)
	if _, err := OpenHome(dir, id(1), id(2), freshness); err == nil {
		t.Fatal("second writer")
	}
	a := device(10).Current
	if m.Enroll(a, origin) != nil || m.Enroll(a, origin) == nil {
		t.Fatal("fresh enrollment")
	}
	m.Close()
	if _, err := CreateHome(dir, id(1), id(2), freshness); err == nil {
		t.Fatal("reinitialized over previous enrollment")
	}
	if _, err := OpenHome(dir, id(1), id(3), freshness); err == nil {
		t.Fatal("other home took ownership")
	}
	path := filepath.Join(dir, snapshot)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{
		bytes.Replace(b, []byte(mesh.Contract), []byte("unrecognized"), 1),
		bytes.Replace(b, []byte(`"RevokeFloor":0`), []byte(`"RevokeFloor":1`), 1),
		append(b, ' '),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenHome(dir, id(1), id(2), freshness); err == nil {
			t.Fatal("unbound or malformed journal")
		}
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, data) {
			t.Fatal("invalid state was modified")
		}
	}
	if os.Remove(path) != nil {
		t.Fatal("fixture removal")
	}
	if _, err := OpenHome(dir, id(1), id(2), freshness); err == nil {
		t.Fatal("initialized missing journal")
	}
}

func TestHomeTravelWithRestart(t *testing.T) {
	m, dir := home(t)
	a, b := device(10), device(11)
	key := a.Current.DeviceID
	if m.Enroll(a.Current, origin) != nil || m.Enroll(b.Current, origin) != nil {
		t.Fatal("enrollment")
	}
	var former Enrollment
	for i, destination := range []string{id(3), id(4), id(2)} {
		now := origin.Add(time.Duration(i) * time.Minute)
		old := a.Current
		c := consent(old)
		oldPath := proof(old, now)
		if m.Authorize(uint64(i+1), c, oldPath, now) != nil {
			t.Fatal("sensor decision")
		}
		active := enrollment(old)
		active.Start, active.CaptureID, active.Epoch = now, id(850+i), uint64(i+1)
		active.JournalDigest = [32]byte{byte(i + 1)}
		startLoop(t, m, active, oldPath, now)
		if i > 0 && m.Receive(key, packet(former, 1), proof(former.Attachment, now), now) == nil {
			t.Fatal("previous station media admitted")
		}
		if m.Receive(key, packet(active, 0), oldPath, now) != nil {
			t.Fatal("new station media interrupted")
		}
		former = active
		sensor, _ := NewSampler(old, now, freshness)
		o, err := sensor.Sample(a, c, oldPath, now, 0, &Fix{UTC: now, Latitude: 1, Longitude: 2, Accuracy: 10})
		o.Sent = now
		if err != nil || m.Observe(o, oldPath, now) != nil {
			t.Fatal("serving path")
		}
		follow, _, err := m.Follow(c, oldPath, now)
		if err != nil || !follow.Attachment.equal(old) {
			t.Fatal("home follow")
		}
		disallowed := c
		disallowed.Location = false
		if _, _, err := m.Follow(disallowed, oldPath, now); err == nil {
			t.Fatal("disclosure without viewer permission")
		}
		policy := Selection{MinDwell: time.Second, LastMove: now.Add(-time.Minute), MaxAge: freshness, Hysteresis: 0.1}
		sites := []Survey{{SiteID: old.ServingID, Available: true, RTT: time.Second},
			{SiteID: destination, Latitude: 1, Longitude: 2, Available: true, RTT: time.Millisecond}}
		selected, err := policy.Suggest(follow, sites, now)
		if err != nil || selected != destination {
			t.Fatal("geographic suggestion")
		}
		next := old
		next.ServingID, next.SessionID, next.Generation = selected, id(1000+i), old.Generation+1
		path := proof(next, now)
		if i == 1 {
			path.Path = mesh.Relayed
		}
		if i == 0 {
			p, err := m.Prepare(a.Revision, id(500), next, now, now.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = m.Advance(confirmation(p), PathProof{}, now); err == nil {
				t.Fatal("accepted unverified successor")
			}
			a, err = m.Abort(key, p.Operation, p.Revision, now)
			if err != nil || !a.Admits(old, now) {
				t.Fatal("rollback before withdrawal")
			}
		}
		p, err := m.Prepare(a.Revision, id(501+i), next, now, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Prepare(p.Revision, id(600), next, now, now.Add(time.Minute)); err == nil {
			t.Fatal("competing successor")
		}
		for _, phase := range []Phase{Proven, Withdrawn, Committed, Active} {
			receipt := confirmation(p)
			p, err = m.Advance(receipt, path, now)
			if err != nil || p.Phase != phase {
				t.Fatal("handoff", phase, err)
			}
			if phase == Withdrawn || phase == Committed {
				if !m.Media(key).Stopped || m.Receive(key, packet(active, 1), oldPath, now.Add(PacketInterval)) == nil {
					t.Fatal("old media survived withdrawal")
				}
				m = reopen(t, dir, m)
				loaded, floor, epoch, err := m.Lookup(key)
				if err != nil || loaded != p || floor != uint64(i+1) || epoch != active.Epoch ||
					loaded.Admits(old, now) || loaded.Admits(next, now) {
					t.Fatal("lost durable handoff state")
				}
				if _, err := m.Advance(receipt, path, now); err == nil {
					t.Fatal("repeated acknowledgment")
				}
			}
		}
		if !p.Admits(next, now) || p.Admits(old, now) || p.Current.HomeID != id(2) ||
			m.Observe(o, oldPath, now) == nil || m.Authorize(200, c, oldPath, now) == nil {
			t.Fatal("late former owner")
		}
		if other, _, _, err := m.Lookup(b.Current.DeviceID); err != nil || other != b {
			t.Fatal("handoff changed other device")
		}
		a = p
	}
	if _, err := m.Revoke(key, a.Revision); err != nil {
		t.Fatal(err)
	}
	m = reopen(t, dir, m)
	now := origin.Add(3 * time.Minute)
	if m.Enroll(device(10).Current, now) == nil || m.Authorize(10, consent(a.Current), proof(a.Current, now), now) == nil {
		t.Fatal("revoked device restored")
	}
	t.Log("home -> station 1 -> station 2 -> home, 6 handoff restarts, 1 revoked restart")
}

func TestHomeIdleWithdrawal(t *testing.T) {
	m, dir := home(t)
	a := device(10).Current
	a.Cutoff = origin.Add(2 * time.Second)
	if m.Enroll(a, origin) != nil {
		t.Fatal("enrollment")
	}
	c := consent(a)
	c.Until = origin.Add(time.Second)
	path := proof(a, origin)
	path.Until = a.Cutoff
	if m.Authorize(1, c, path, origin) != nil {
		t.Fatal("short consent")
	}
	m.Sweep(c.Until)
	if m.live[a.DeviceID] != nil {
		t.Fatal("idle consent expiration")
	}
	next := a
	next.Generation, next.SessionID, next.ServingID, next.Cutoff = 2, id(888), id(3), origin.Add(time.Minute)
	p, err := m.Prepare(1, id(999), next, c.Until, next.Cutoff)
	if err != nil {
		t.Fatal(err)
	}
	p, err = m.Advance(confirmation(p), proof(next, c.Until), c.Until)
	if err != nil {
		t.Fatal(err)
	}
	m = reopen(t, dir, m)
	if _, err := m.ExpireOld(a.DeviceID, p.Operation, p.Revision, a.Cutoff, time.Second); err == nil {
		t.Fatal("cutoff safety margin")
	}
	q, err := m.ExpireOld(a.DeviceID, p.Operation, p.Revision, a.Cutoff.Add(time.Second), time.Second)
	if err != nil || q.Phase != Withdrawn || q.RevokeFloor != 1 {
		t.Fatal("lost acknowledgment", err)
	}
}
