// plan_test.go|shared/mesh/plan_test.go|rev 5.0.1

package mesh

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var at = time.Unix(2_000_000_000, 0)

func testID(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", i) }
func testKey(i int) string {
	var b [32]byte
	binary.BigEndian.PutUint64(b[:], uint64(i+1))
	return base64.StdEncoding.EncodeToString(b[:])
}
func inventory(n int) Inventory {
	in := Inventory{NetworkID: testID(1), CentralSiteID: testID(10), Generation: 7, Overlay: netip.MustParsePrefix("100.90.0.0/16")}
	for i := range n {
		id := 10 * (i + 1)
		slug := fmt.Sprintf("site%03d", i)
		s := Site{ID: testID(id), Slug: slug, Label: "Site " + slug, LocationLabel: "Location " + slug,
			EntryOrigin: "https://" + slug + ".example.org", PrivateZone: slug + ".wavenet.lan", Status: "active", Revision: 1,
			Prefixes: []Allocation{
				{testID(id + 1), "service", netip.MustParsePrefix(fmt.Sprintf("172.22.%d.0/24", i)), false},
				{testID(id + 2), "return", netip.MustParsePrefix(fmt.Sprintf("10.40.%d.0/24", i)), false},
			},
			Resolvers: [2]netip.Addr{netip.MustParseAddr(fmt.Sprintf("172.22.%d.2", i)), netip.MustParseAddr(fmt.Sprintf("172.22.%d.3", i))},
		}
		for j, arm := range []string{"A", "B"} {
			s.Gateways = append(s.Gateways, Gateway{ID: testID(id + 3 + j), InstallationID: testID(id + 5 + j), Arm: arm, FaultDomain: arm,
				WireGuardKey: testKey(id + j), OverlayAddress: netip.MustParseAddr(fmt.Sprintf("100.90.%d.%d", i, j+1)), Enabled: true,
				HealthUntil: at.Add(time.Minute), Generation: in.Generation, ObservedRevision: s.Revision})
		}
		in.Sites = append(in.Sites, s)
	}
	return in
}
func station(s Site, arm int) Attachment {
	g := s.Gateways[arm]
	return Attachment{g.ID, s.ID, g.WireGuardKey, g.OverlayAddress, Station, at.Add(time.Minute), at.Add(time.Hour)}
}
func client(s Site) Attachment {
	return Attachment{testID(8000), s.ID, testKey(8000), s.allocation("return").Addr().Next(), Machine, at.Add(12 * time.Second), at.Add(8 * time.Second)}
}
func plan(t *testing.T, n *Network, subject Attachment, clients ...Attachment) Plan {
	t.Helper()
	p, err := n.Plan(at, 42, 1380, at.Add(time.Minute), subject, clients)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// This is a deterministic planner test. It does not claim the separate
// installed C100-E DNS, ICE, TCP/UDP or failover qualification.
func TestOrderedMatrix100(t *testing.T) {
	in := inventory(100)
	n, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	pairs := map[Pair]bool{}
	ordered := 0
	for _, s := range in.Sites {
		p := plan(t, n, station(s, 0))
		table, e := p.Table()
		if e != nil || len(table.Routes) != 198 {
			t.Fatalf("site %s: routes=%d %v", s.Slug, len(table.Routes), e)
		}
		byPrefix := map[netip.Prefix]string{}
		central := 0
		for _, peer := range table.Neighbors {
			if peer.SiteID == in.CentralSiteID && peer.Eager {
				central++
			}
			for _, a := range peer.Allowed {
				if byPrefix[a] != "" {
					t.Fatal("duplicate owner")
				}
				byPrefix[a] = peer.Key
			}
		}
		if s.ID != in.CentralSiteID && central != 2 {
			t.Fatal("missing redundant central links")
		}
		for _, dst := range in.Sites {
			if dst.ID == s.ID {
				continue
			}
			owner := dst.Gateways[0].WireGuardKey
			if byPrefix[dst.allocation("service")] != owner || byPrefix[dst.allocation("return")] != owner {
				t.Fatalf("%s to %s has no symmetric delegation", s.Slug, dst.Slug)
			}
			ordered++
			pairs[Pair{in.NetworkID, min(s.ID, dst.ID), max(s.ID, dst.ID)}] = true
		}
	}
	if ordered != 9900 || len(pairs) != 4950 {
		t.Fatalf("matrix %d/%d", ordered, len(pairs))
	}
	bigger := inventory(101)
	if _, err := Compile(bigger); err != nil {
		t.Fatal(err)
	}
	for i, s := range in.Sites {
		if !slices.Equal(s.Prefixes, bigger.Sites[i].Prefixes) {
			t.Fatal("renumbered")
		}
	}
	in.Sites[11].Status = "pending_isolation"
	in.Sites[0].Gateways[0].HealthUntil = at
	n, err = Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range in.Sites {
		if i == 11 {
			continue
		}
		arm := 0
		if i == 0 {
			arm = 1
		}
		table, e := plan(t, n, station(s, arm)).Table()
		if e != nil || len(table.Routes) != 196 {
			t.Fatalf("withdrawal %s: %v", s.Slug, e)
		}
		for _, r := range table.Routes {
			if r.SiteID == in.Sites[11].ID || r.SiteID == in.CentralSiteID && r.Peer.Key != in.Sites[0].Gateways[1].WireGuardKey {
				t.Fatal("stale route")
			}
		}
	}
}

func TestPlanRolesAndValidation(t *testing.T) {
	in := inventory(3)
	n, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	s := in.Sites[1]
	c := client(s)
	for _, role := range []Role{Machine, Human} {
		c.Role = role
		p := plan(t, n, c)
		table, e := p.Table()
		if e != nil || p.Forwarding() || len(table.Neighbors) != 1 || len(table.Routes) != 3 || len(table.Transit) != 0 || p.Deadline != at.Unix()+8 {
			t.Fatalf("role %v %+v %v", role, table, e)
		}
		for _, r := range table.Routes {
			if r.Purpose != "service" || r.Peer.Key != s.Gateways[0].WireGuardKey {
				t.Fatal("wrong path")
			}
		}
	}
	backup := plan(t, n, station(s, 1))
	if backup.Forwarding() {
		t.Fatal("standby elected")
	}
	p := plan(t, n, station(s, 0), c)
	raw, e := p.Encode()
	decoded, f := Decode(raw)
	if e != nil || f != nil || !decoded.Forwarding() {
		t.Fatalf("canonical codec %v %v", e, f)
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), bytes.Replace(raw, []byte("{"), []byte(`{"serial":42,`), 1), bytes.Replace(raw, []byte("netbranch-5.0"), []byte("netbranch-4.0"), 1)} {
		if _, e := Decode(bad); e == nil {
			t.Fatal("invalid encoding")
		}
	}
	decoded.Destinations[0].Blocks[0].Prefix = netip.MustParsePrefix("0.0.0.0/0")
	if _, e := decoded.Table(); e == nil {
		t.Fatal("default route")
	}
	in.Exclusions = []netip.Prefix{netip.MustParsePrefix("172.22.1.1/32")}
	if _, e := Compile(in); !errors.Is(e, ErrOverlap) {
		t.Fatal("underlay recursion")
	}
}

func TestCoalescingAndFallback(t *testing.T) {
	in := inventory(3)
	n, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := plan(t, n, station(in.Sites[0], 0)), plan(t, n, station(in.Sites[1], 0)), plan(t, n, station(in.Sites[2], 0))
	pool, e := NewPairs(in.NetworkID, in.Generation, 1, 4*time.Second, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	var starts atomic.Int32
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			_, start, err := pool.Acquire(b, a, testID(5000+i), at)
			if err != nil {
				t.Error(err)
			}
			if start {
				starts.Add(1)
			}
		})
	}
	wg.Wait()
	link, start, e := pool.Acquire(a, b, testID(5000), at)
	if e != nil || start || starts.Load() != 1 || pool.Path(link, at) != Relayed {
		t.Fatal("pair was not coalesced")
	}
	if _, _, e := pool.Acquire(a, c, testID(9000), at); !errors.Is(e, ErrCapacity) {
		t.Fatal(e)
	}
	m := LinkEvidence{Assignment: link, At: at, VerifiedSources: true, Ready: true, RTT: time.Millisecond, MTU: 1380, Sent: 1, Received: 1}
	if pool.Observe(m, at) != Relayed {
		t.Fatal("premature direct")
	}
	m.At = at.Add(time.Second)
	if pool.Observe(m, m.At) != Direct {
		t.Fatal("direct promotion")
	}
	m.CentralPayload = 1
	m.At = at.Add(2 * time.Second)
	if pool.Observe(m, m.At) != Relayed {
		t.Fatal("failed fallback")
	}
	if pool.Release(link, testID(5000)) {
		t.Fatal("evicted other users")
	}
	if _, start, err := pool.Acquire(a, c, testID(9100), at.Add(5*time.Second)); err != nil || !start {
		t.Fatal("idle expiry")
	}
	if pool.Advance(8) != nil || pool.Advance(7) == nil || pool.Path(link, at.Add(6*time.Second)) != Unavailable {
		t.Fatal("generation rollback")
	}
}

func TestOpenSSHIngress(t *testing.T) {
	in := inventory(2)
	n, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	entry := in.Sites[0]
	before := plan(t, n, station(entry, 0))
	enabled := before
	hosts := func(values ...string) []netip.Addr {
		var out []netip.Addr
		for _, value := range values {
			out = append(out, netip.MustParseAddr(value))
		}
		return out
	}
	enabled.OpenSSH = hosts("172.22.0.9", "172.22.0.10")
	old, err := before.Digest()
	changed, e := enabled.Digest()
	raw, enc := enabled.Encode()
	round, dec := Decode(raw)
	if err != nil || e != nil || enc != nil || dec != nil || old == changed || before.SameRoutes(enabled, at) ||
		!slices.Equal(round.OpenSSH, enabled.OpenSSH) || !round.SameRoutes(enabled, at) {
		t.Fatal("service edits must change the authenticated plan and staged policy")
	}
	for _, ips := range [][]netip.Addr{
		hosts("172.22.0.9", "172.22.0.9"), hosts("172.22.0.10", "172.22.0.9"),
		hosts("172.22.0.0"), hosts("172.22.0.255"), hosts("172.22.1.9"), hosts("10.40.0.9"), hosts("::1"),
	} {
		bad := enabled
		bad.OpenSSH = ips
		if _, err := bad.Table(); err == nil {
			t.Fatal("invalid destination accepted", ips)
		}
	}
	for _, a := range []Attachment{client(entry), station(entry, 1)} {
		other := plan(t, n, a)
		other.OpenSSH = enabled.OpenSSH
		if other.Validate() == nil {
			t.Fatal("non-forwarding subject received ingress policy")
		}
	}
}
