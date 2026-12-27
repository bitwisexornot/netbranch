// unbound_linux_test.go|client/internal/routemanager/routed/unbound_linux_test.go|rev 5.0.0
//go:build linux && !android

package routed

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	pb "google.golang.org/protobuf/proto"
)

var guestDNS = flag.Bool("mesh-dns-guest", false, "use a disposable guest with an isolated Unbound instance")

func privatePair() *rpc.DNSConfig {
	return &rpc.DNSConfig{ServiceEnable: true, NameServerGroups: []*rpc.NameServerGroup{
		{Domains: []string{"one.wavenet.lan"}, NameServers: []*rpc.NameServer{
			{IP: "172.22.1.2", Port: 53, NSType: 1}, {IP: "172.22.1.3", Port: 53, NSType: 1},
		}}}, CustomZones: []*rpc.CustomZone{{Domain: "gone.wavenet.lan", SearchDomainDisabled: true}}}
}

func TestResolverBoundaries(t *testing.T) {
	d := &ResolvedDNS{parents: []string{"wavenet.lan"}}
	for _, zone := range []string{"wavenet.lan", "one.wavenet.lan.example", "nested.gone.wavenet.lan", "elsewhere.example", "bad\n.wavenet.lan"} {
		m := privatePair()
		m.NameServerGroups[0].Domains[0] = zone
		if _, _, e := d.render(m); e == nil {
			t.Fatal("unauthorized delegation")
		}
	}
}

func TestResolverGuest(t *testing.T) {
	if !*guestDNS {
		t.Skip("requires dedicated guest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, e := NewResolvedDNS("lo")
	if e != nil {
		t.Fatal("open", e)
	}
	defer d.Close()
	m := privatePair()
	if e = d.Apply(ctx, m); e != nil {
		t.Fatal("apply", e)
	}
	for _, cmd := range []string{"list_forwards", "list_local_zones"} {
		body, e := control(ctx, cmd)
		if e != nil {
			t.Fatal(cmd, e)
		}
		for _, line := range strings.Split(body, "\n") {
			if strings.Contains(line, "wavenet.lan") {
				t.Log(line)
			}
		}
	}
	got, e := d.Observe(ctx)
	if e != nil || !pb.Equal(got, m) {
		t.Fatal("readback", e, got)
	}
	if e = d.Close(); e != nil {
		t.Fatal(e)
	}
	current, e := control(ctx, "list_forwards")
	if e != nil || strings.Contains(current, ".wavenet.lan.") {
		t.Fatal("stale delegation")
	}
}

func TestStationLocalZone(t *testing.T) {
	z := LocalZone{Zone: "west.wavenet.lan", LAN: "eth0", Services: netip.MustParsePrefix("10.0.2.0/24"),
		Hosts: map[string]netip.Addr{"app": netip.MustParseAddr("10.0.2.89"), "auth": netip.MustParseAddr("10.0.2.90")}}
	if !z.Valid() {
		t.Fatal("valid local zone")
	}
	for name, ip := range map[string]string{"outside": "10.0.3.3", "bcast": "10.0.2.255", "base": "10.0.2.0", "a.b": "10.0.2.8", "x\n": "10.0.2.9"} {
		z.Hosts[name] = netip.MustParseAddr(ip)
		if z.Valid() {
			t.Fatal("invalid offline record", name)
		}
		delete(z.Hosts, name)
	}
	if !*guestDNS {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	d, e := NewResolvedDNS("nb5station")
	if e != nil {
		t.Fatal("resolver open", e)
	}
	defer d.Close()
	if e = d.Apply(ctx, privatePair()); e != nil {
		t.Fatal("initial map", e)
	}
	if e = d.LocalOnly(ctx, z); e != nil {
		t.Fatal("local mode", e)
	}
	lookup := func(name string, allowed bool) {
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:53")
		}}
		ips, e := r.LookupNetIP(ctx, "ip4", name+".")
		var de *net.DNSError
		if allowed && (e != nil || len(ips) != 1 || ips[0].Unmap() != z.Hosts["app"]) ||
			!allowed && (!errors.As(e, &de) || !de.IsNotFound) {
			t.Fatal(name, ips, e)
		}
	}
	lookup("app.west.wavenet.lan", true)
	lookup("app.one.wavenet.lan", false)
	if e = d.Apply(ctx, privatePair()); e != nil {
		t.Fatal("restore", e)
	}
	lookup("app.west.wavenet.lan", false)
}
