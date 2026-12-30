// tunnel_linux_test.go|client/android/mobilejoin/tunnel_linux_test.go|rev 6.1.0
//go:build linux

package mobilejoin

import (
	"net"
	"net/netip"
	"testing"
	"time"

	wg "github.com/bitwisexornot/netbranch/client/iface/wgbackend"
)

type denySocket struct{ *phone }

func (denySocket) ExcludeSocket(int64) bool { return false }

func TestProtectedUDPv4(t *testing.T) {
	p := &phone{consent: true}
	denied := &udp4Bind{p: denySocket{p}}
	if _, _, err := denied.Open(0); err == nil || denied.conn != nil {
		t.Fatal("accepted a socket without VpnService protection")
	}
	b := &udp4Bind{p: p}
	read, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if len(read) != 1 || port == 0 || b.BatchSize() != 1 {
		t.Fatal("expected a single IPv4 listener")
	}
	if _, err = b.ParseEndpoint("[::1]:51820"); err == nil {
		t.Fatal("accepted IPv6")
	}
	if _, err = b.ParseEndpoint("100.64.0.9:51820"); err == nil {
		t.Fatal("accepted tunnel recursion")
	}
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	limit := time.Now().Add(10 * time.Second)
	if peer.SetDeadline(limit) != nil || b.conn.SetDeadline(limit) != nil {
		t.Fatal("deadline unavailable")
	}
	dest := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	if _, err = peer.WriteToUDPAddrPort([]byte("a"), dest); err != nil {
		t.Fatal(err)
	}
	data := [][]byte{make([]byte, 10)}
	size, endpoints := make([]int, 1), make([]wg.Endpoint, 1)
	n, err := read[0](data, size, endpoints)
	if err != nil || n != 1 || size[0] != 1 || data[0][0] != 'a' {
		t.Fatal("IPv4 read")
	}
	if err = b.Send([][]byte{[]byte("b")}, endpoints[0]); err != nil {
		t.Fatal(err)
	}
	n, from, err := peer.ReadFromUDPAddrPort(data[0])
	if err != nil || n != 1 || from != dest || data[0][0] != 'b' {
		t.Fatal("IPv4 reply")
	}
	if err = b.Close(); err != nil || b.Send(data, endpoints[0]) != net.ErrClosed {
		t.Fatal("transport did not stop")
	}
}
