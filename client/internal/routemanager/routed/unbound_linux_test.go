// unbound_linux_test.go|client/internal/routemanager/routed/unbound_linux_test.go|rev 5.0.1
//go:build linux && !android

package routed

import (
	"context"
	"errors"
	"flag"
	"io"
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

func TestBoundedResolverControl(t *testing.T) {
	for _, tc := range []struct {
		name, op, answer string
		valid            bool
	}{
		{"reload", "reload", "ok\n", true},
		{"empty forwards", "list_forwards", "", true},
		{"live zones", "list_local_zones", "wavenet.lan. static\n", true},
		{"local records", "list_local_data", "host.wavenet.lan. 60 IN A 10.0.0.1\n", true},
		{"empty reload", "reload", "", false},
		{"unknown reload", "reload", "failed\n", false},
		{"server error", "list_forwards", "error failed\n", false},
		{"missing guard", "list_local_zones", "", false},
		{"partial", "list_local_data", "abc", false},
		{"nul", "list_local_data", "a\x00b\n", false},
		{"too large", "list_forwards", strings.Repeat("a", 1<<20) + "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a, b := net.Pipe()
			defer a.Close()
			sent := make(chan string, 1)
			go func() {
				defer b.Close()
				frame := make([]byte, len("UBCT1  \n")+len(tc.op))
				n, _ := io.ReadFull(b, frame)
				sent <- string(frame[:n])
				_, _ = io.WriteString(b, tc.answer)
			}()
			got, e := queryControl(ctx, a, tc.op)
			a.Close()
			if <-sent != "UBCT1  "+tc.op+"\n" || (e == nil) != tc.valid || tc.valid && got != tc.answer || !tc.valid && got != "" {
				t.Fatal("invalid control response handling")
			}
		})
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, op := range []string{"flush", "reload\nlist_forwards", "list_forwards "} {
		if _, e := queryControl(ctx, a, op); !errors.Is(e, errDNS) {
			t.Fatal("unexpected command accepted")
		}
	}
	go func() { var one [1]byte; _, _ = b.Read(one[:]); cancel() }()
	if _, e := queryControl(ctx, a, "reload"); !errors.Is(e, errDNS) || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("cancellation ignored")
	}
}
