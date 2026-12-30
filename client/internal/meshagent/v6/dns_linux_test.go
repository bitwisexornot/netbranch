// dns_linux_test.go|client/internal/meshagent/v6/dns_linux_test.go|rev 6.0.2
//go:build linux && !android

package v6

import (
	"context"
	"syscall"
	"testing"
	"time"

	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func dnsLease() *wire.Lease {
	return &wire.Lease{Expires: time.Now().Add(time.Minute),
		Self:  wire.Peer{Name: "alice.nb.connect.example.org", Address: "100.64.0.2"},
		Peers: []wire.Peer{{Name: "build.nb.connect.example.org", Address: "100.64.0.3"}}}
}
func query(name string, qtype uint16) *dns.Msg {
	return new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
}
func TestScopedPeerDNS(t *testing.T) {
	d := &peerDNS{suffix: "nb.connect.example.org"}
	q := query("Build.nb.connect.example.org", dns.TypeA)
	if d.answer(q).Rcode != dns.RcodeNameError {
		t.Fatal("answered before activation")
	}
	lease := dnsLease()
	if err := d.publish(lease); err != nil {
		t.Fatal(err)
	}
	a := d.answer(q)
	if !a.Authoritative || a.RecursionAvailable || len(a.Answer) != 1 || a.Answer[0].Header().Ttl != 0 || a.Answer[0].(*dns.A).A.String() != "100.64.0.3" {
		t.Fatal("invalid private A response")
	}
	if d.answer(query("connect.example.org", dns.TypeA)).Rcode != dns.RcodeRefused {
		t.Fatal("unrelated public query accepted")
	}
	if len(d.answer(query(lease.Self.Name, dns.TypeAAAA)).Answer) != 0 {
		t.Fatal("IPv6 data in IPv4 map")
	}
	lease.Peers = nil
	if d.publish(lease) != nil || d.answer(q).Rcode != dns.RcodeNameError {
		t.Fatal("retained removed name")
	}
	lease.Self.Name = "elsewhere.example.org"
	if d.publish(lease) == nil {
		t.Fatal("accepted another suffix")
	}
	d.clear()
	if d.answer(query("alice.nb.connect.example.org", dns.TypeA)).Rcode != dns.RcodeNameError {
		t.Fatal("retained private map after disconnect")
	}
}

// TestKernel has already proven that this is an empty, isolated guest
// network namespace. The resolver must not alter the parent system bus.
func exerciseDNS(t *testing.T, c config) {
	t.Helper()
	loop, err := netlink.LinkByName("lo")
	if err != nil || netlink.LinkSetUp(loop) != nil {
		t.Fatal("activate isolated loopback")
	}
	c.Origin = "https://connect.example.org"
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	d, err := c.startDNS(ctx, stop)
	if err != nil {
		t.Fatal("resolver startup", err)
	}
	defer d.close()
	for _, socket := range []any{d.udp.PacketConn, d.tcp.Listener} {
		raw, err := socket.(syscall.Conn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var name string
		var bindErr error
		err = raw.Control(func(fd uintptr) {
			name, bindErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		})
		if err != nil || bindErr != nil || name != dnsInterface {
			t.Fatal("resolver must receive only on the private dummy interface", name, err, bindErr)
		}
	}
	if err := d.publish(dnsLease()); err != nil {
		t.Fatal(err)
	}
	q := query("build.nb.connect.example.org", dns.TypeA)
	for _, network := range []string{"udp4", "tcp4"} {
		cl := dns.Client{Net: network, Timeout: 5 * time.Second}
		a, _, err := cl.ExchangeContext(ctx, q, dnsAddress+":53")
		if err != nil || len(a.Answer) != 1 || a.Answer[0].(*dns.A).A.String() != "100.64.0.3" {
			t.Fatal("local resolver", network, err)
		}
	}
	d.clear()
	cl := dns.Client{Net: "udp4", Timeout: 5 * time.Second}
	a, _, err := cl.ExchangeContext(ctx, q, dnsAddress+":53")
	if err != nil || a.Rcode != dns.RcodeNameError {
		t.Fatal("disconnected DNS", err)
	}
	t.Log("PASS isolated UDP4, TCP4 and disconnected peer DNS")
}
