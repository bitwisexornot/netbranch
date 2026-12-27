// unbound_linux_test.go|client/internal/routemanager/routed/unbound_linux_test.go|rev 5.0.0
//go:build linux && !android

package routed

import (
	"context"
	"flag"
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
