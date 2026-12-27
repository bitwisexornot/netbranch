// agent_linux_test.go|client/internal/routemanager/routed/agent_linux_test.go|rev 5.0.0
//go:build linux && !android

package routed

import (
	"bytes"
	"context"
	"flag"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var guestAgent = flag.Bool("mesh-agent-guest", false, "install a synthetic human lease only inside a dedicated disposable guest")

func TestManagedLeaseGuest(t *testing.T) {
	if !*guestAgent {
		t.Skip("requires isolated QEMU endpoint")
	}
	id := func() string {
		v, e := mesh.NewID()
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	key := func() wgtypes.Key {
		v, e := wgtypes.GeneratePrivateKey()
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	const name = "nb5fixture"
	// The guest must own this TEST-NET address on loopback. No outside traffic.
	addr := netip.MustParseAddrPort("192.0.2.10:51820")
	path, e := netlink.RouteGet(net.IP(addr.Addr().AsSlice()))
	if e != nil || len(path) != 1 || path[0].LinkIndex != 1 {
		t.Fatal("require local fixture target")
	}
	private, peer := key(), key().PublicKey().String()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	handle, e := NewManaged(name, id(), private, 0, nil)
	if e != nil {
		t.Fatal("gate", e)
	}
	defer handle.Close()
	dns, e := NewResolvedDNS(name)
	if e != nil {
		t.Fatal("resolver", e)
	}
	defer dns.Close()
	now, site := time.Now().Unix(), id()
	plan := mesh.Plan{Contract: mesh.Contract, SchemaVersion: 5, NetworkID: id(), CentralSiteID: site,
		Generation: 1, Serial: 1, Issued: now, Deadline: now + 15, MTU: 1380, Role: mesh.Human, Overlay: netip.MustParsePrefix("100.90.0.0/16"),
		Subject: mesh.Member{ID: id(), SiteID: site, Key: private.PublicKey().String(), Address: netip.MustParseAddr("10.40.1.5"), Until: now + 15},
		Destinations: []mesh.Destination{{SiteID: site, Zone: "one.wavenet.lan", Until: now + 15,
			Resolvers:  []netip.Addr{netip.MustParseAddr("172.22.1.2"), netip.MustParseAddr("172.22.1.3")},
			Blocks:     []mesh.Block{{RouteID: id(), Purpose: "return", Prefix: netip.MustParsePrefix("10.40.1.0/24")}, {RouteID: id(), Purpose: "service", Prefix: netip.MustParsePrefix("172.22.1.0/24")}},
			Candidates: []mesh.Member{{ID: id(), SiteID: site, Key: peer, Address: netip.MustParseAddr("100.90.0.1"), Until: now + 15}},
		}}}
	hello := &rpc.EndpointHello{Version: endpoint.RoutedVersion, Boot: bytes.Repeat([]byte{2}, 32), Connection: bytes.Repeat([]byte{3}, 32)}
	binding := endpoint.Binding{NetworkID: plan.NetworkID, SiteID: site, SubjectID: plan.Subject.ID, Key: plan.Subject.Key, Role: mesh.Human, GrantUntil: time.Unix(now+60, 0)}
	for pass := 1; pass <= 3; pass++ {
		plan.Serial = uint64(pass)
		if pass == 3 {
			addr = netip.AddrPortFrom(addr.Addr(), 51821)
		}
		if e = handle.Install(ctx, binding, hello, plan, 1, 4, map[string]netip.AddrPort{peer: addr}, dns); e != nil {
			t.Fatal("install", pass, e)
		}
		if handle.steady != (pass == 2) {
			t.Fatal("unexpected renewal path", pass)
		}
		link, e := net.InterfaceByName(name)
		if e != nil {
			t.Fatal("link", e)
		}
		path, e = netlink.RouteGet(net.ParseIP("172.22.1.4"))
		if e != nil || len(path) != 1 || path[0].LinkIndex != link.Index || !path[0].Src.Equal(net.ParseIP("10.40.1.5")) {
			t.Fatal("service path or source")
		}
		binding.Generation, binding.Serial, binding.Epoch, binding.Cursor = 1, plan.Serial, 1, 4
	}
	if e = handle.Withdraw(); e != nil {
		t.Fatal("withdraw", e)
	}
	if _, e = net.InterfaceByName(name); e == nil {
		t.Fatal("link survived withdrawal")
	}
}
