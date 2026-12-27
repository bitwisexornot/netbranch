// installer_test.go|client/internal/routemanager/routed/installer_test.go|rev 5.0.0

package routed

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

type system struct {
	calls string
	drift bool
	dns   *rpc.DNSConfig
}

func (s *system) stage(mesh.Plan) error                  { s.calls += "stage "; return nil }
func (s *system) apply(mesh.Plan) error                  { s.calls += "routes "; return nil }
func (s *system) publish(mesh.Plan, time.Duration) error { s.calls += "publish "; return nil }
func (s *system) suspend() error                         { s.calls += "suspend "; return nil }
func (s *system) close() error                           { s.calls += "close "; return nil }
func (s *system) Apply(_ context.Context, config *rpc.DNSConfig) error {
	s.calls += "dns "
	s.dns = config
	return nil
}
func (s *system) Observe(context.Context) (*rpc.DNSConfig, error) {
	s.calls += "observe "
	if s.drift {
		s.dns.NameServerGroups[0].Primary = true
	}
	return s.dns, nil
}

func TestInstallationBarrier(t *testing.T) {
	id := func(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", i) }
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	now := time.Now()
	end := now.Add(time.Minute)
	s := mesh.Site{ID: id(2), Slug: "central", Label: "Central", LocationLabel: "Chicago", Revision: 1, Status: "active",
		EntryOrigin: "https://central.example.org", PrivateZone: "central.example.lan",
		Resolvers: [2]netip.Addr{netip.MustParseAddr("172.22.0.2"), netip.MustParseAddr("172.22.0.3")},
		Prefixes: []mesh.Allocation{
			{RouteID: id(3), Purpose: "service", Prefix: netip.MustParsePrefix("172.22.0.0/24")},
			{RouteID: id(4), Purpose: "return", Prefix: netip.MustParsePrefix("10.5.0.0/24")},
		}, Gateways: []mesh.Gateway{{ID: id(5), InstallationID: id(6), Arm: "A", FaultDomain: "A", WireGuardKey: key(5), Enabled: true,
			OverlayAddress: netip.MustParseAddr("100.90.0.5"), HealthUntil: end, Generation: 1, ObservedRevision: 1}},
	}
	n, e := mesh.Compile(mesh.Inventory{NetworkID: id(1), CentralSiteID: s.ID, SingleCentral: true, Generation: 2,
		Overlay: netip.MustParsePrefix("100.90.0.0/16"), Sites: []mesh.Site{s}})
	if e != nil {
		t.Fatal(e)
	}
	c := mesh.Attachment{ID: id(7), SiteID: s.ID, Key: key(7), Address: netip.MustParseAddr("10.5.0.2"), Role: mesh.Human,
		GrantUntil: end, CertificateUntil: end}
	p, e := n.Plan(now, 1, 1380, end, c, nil)
	if e != nil {
		t.Fatal(e)
	}
	hello := &rpc.EndpointHello{Version: 5, Boot: bytes.Repeat([]byte{1}, 32), Connection: bytes.Repeat([]byte{2}, 32)}
	binding := endpoint.Binding{NetworkID: p.NetworkID, SiteID: s.ID, SubjectID: c.ID, Key: c.Key, Role: c.Role, GrantUntil: end}
	m, f, e := endpoint.IssueRouted(hello, c.Key, p, 1, 2, 3, now)
	if e != nil {
		t.Fatal(e)
	}
	sys := &system{drift: true}
	i := Installer{binding: binding, hello: hello, dns: sys, link: sys}
	if r, e := i.Apply(t.Context(), m, f); e == nil || r != nil || i.prior != nil || sys.calls != "stage routes dns observe suspend " {
		t.Fatal("acknowledged partial application", sys.calls)
	}
	sys.calls, sys.drift = "", false
	r, e := i.Apply(t.Context(), m, f)
	if e != nil || !endpoint.MatchesReceipt(f, r, c.Key, time.Now()) || sys.calls != "stage routes dns observe publish " {
		t.Fatal("valid receipt", sys.calls, e)
	}
	sys.calls = ""
	if r, e := i.Apply(t.Context(), m, f); e == nil || r != nil || sys.calls != "suspend " {
		t.Fatal("stale frame")
	}
	if continuous(now, now.Add(10*time.Second), 1, 2) || continuous(now, now, 1, 2*time.Second) {
		t.Fatal("clock discontinuity")
	}
}
