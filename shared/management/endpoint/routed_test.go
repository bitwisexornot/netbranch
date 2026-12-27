// routed_test.go|shared/management/endpoint/routed_test.go|rev 5.0.0

package endpoint

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"
	"time"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	pb "google.golang.org/protobuf/proto"
)

func TestRoutedFrame(t *testing.T) {
	id := func(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", i) }
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	at := time.Unix(2000000000, 0)
	end := at.Unix() + 10
	p := mesh.Plan{Contract: mesh.Contract, SchemaVersion: 5, NetworkID: id(1), CentralSiteID: id(2), Generation: 9, Serial: 10,
		Issued: at.Unix(), Deadline: end, MTU: 1380, Overlay: netip.MustParsePrefix("100.90.0.0/16"), Role: mesh.Machine,
		Subject: mesh.Member{ID: id(3), SiteID: id(2), Key: key(3), Address: netip.MustParseAddr("10.5.0.2"), Until: end},
		Destinations: []mesh.Destination{{SiteID: id(2), Zone: "central.wavenet.lan", Until: end,
			Resolvers:  []netip.Addr{netip.MustParseAddr("172.22.0.2"), netip.MustParseAddr("172.22.0.3")},
			Candidates: []mesh.Member{{ID: id(4), SiteID: id(2), Key: key(4), Address: netip.MustParseAddr("100.90.0.10"), Until: end}},
			Blocks: []mesh.Block{{RouteID: id(5), Purpose: "return", Prefix: netip.MustParsePrefix("10.5.0.0/24")},
				{RouteID: id(6), Purpose: "service", Prefix: netip.MustParsePrefix("172.22.0.0/24")}},
		}},
	}
	h := &rpc.EndpointHello{Version: RoutedVersion, Boot: bytes.Repeat([]byte{1}, 32), Connection: bytes.Repeat([]byte{2}, 32)}
	b := Binding{NetworkID: p.NetworkID, SiteID: id(2), SubjectID: id(3), Key: key(3), Role: mesh.Machine, GrantUntil: time.Unix(end, 0)}
	m, f, e := IssueRouted(h, b.Key, p, 1, 2, 3, at)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := b.CheckRouted(h, nil, f, m, at); e != nil {
		t.Fatal(e)
	}
	if _, _, e := Snapshot(m, b.Key); e == nil {
		t.Fatal("routed map accepted by direct profile")
	}
	receipt := &rpc.EndpointReceipt{FrameDigest: Digest(f), InstalledMap: f.MapDigest, Challenge: f.Challenge}
	if !MatchesReceipt(f, receipt, b.Key, at) || MatchesReceipt(f, receipt, b.Key, b.GrantUntil) {
		t.Fatal("receipt binding")
	}
	for _, mutation := range []func(*rpc.NetworkMap){
		func(x *rpc.NetworkMap) { x.Routes[0].Network = "0.0.0.0/0" },
		func(x *rpc.NetworkMap) { x.Routes[0].Masquerade = true },
		func(x *rpc.NetworkMap) { x.RemotePeers[0].AllowedIps = []string{"10.0.0.0/8"} },
		func(x *rpc.NetworkMap) { x.DNSConfig.NameServerGroups[0].Primary = true },
		func(x *rpc.NetworkMap) { x.FirewallRules = nil },
		func(x *rpc.NetworkMap) { x.RoutedPlan = nil },
		func(x *rpc.NetworkMap) { x.PeerConfig.Mtu++ },
	} {
		alt := pb.Clone(m).(*rpc.NetworkMap)
		mutation(alt)
		changed := pb.Clone(f).(*rpc.EndpointFrame)
		changed.MapDigest = Digest(alt)
		if _, err := b.CheckRouted(h, nil, changed, alt, at); err == nil {
			t.Fatal("mismatched expanded policy")
		}
		if MatchesReceipt(changed, receipt, b.Key, at) {
			t.Fatal("reused receipt")
		}
	}
	f.Hello.Boot[0]++
	if _, err := b.CheckRouted(h, nil, f, m, at); err == nil || MatchesReceipt(f, receipt, b.Key, at) {
		t.Fatal("wrong boot")
	}
	h.Version = Version
	if _, _, err := IssueRouted(h, b.Key, p, 1, 2, 3, at); err == nil {
		t.Fatal("legacy hello")
	}
}
