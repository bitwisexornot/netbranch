// station_boot_linux_test.go|client/internal/meshagent/station_boot_linux_test.go|rev 5.0.0
//go:build linux && !android && integration

package meshagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	dns "golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

var stationBoot = flag.String("mesh-station-boot", "", "optional disposable guest stage: prepare or resume")

// Only the test coordinator persists this state, in root's private guest
// directory. The service must use its own independently stored installation.
const stationRecordFile = "/root/station-boot.json"

type stationLeaf struct {
	Key ed25519.PrivateKey
	DER []byte
}
type stationRecord struct {
	Registration         map[string]string
	Leaves               map[int]stationLeaf
	Signer               ed25519.PrivateKey
	Serial               uint64
	Boot, Session, Grant string
}

func saveStationRecord(t *testing.T, v stationRecord) {
	t.Helper()
	b, e := json.Marshal(v)
	stationMust(t, e)
	stationMust(t, write(stationRecordFile, b, 0600, true, 0))
}
func loadStationRecord(t *testing.T) stationRecord {
	t.Helper()
	var v stationRecord
	b, e := read(stationRecordFile, true)
	stationMust(t, e)
	stationMust(t, json.Unmarshal(b, &v))
	if v.Registration == nil || len(v.Signer) != ed25519.PrivateKeySize || len(v.Leaves) != 2 || v.Serial == 0 || v.Boot == "" || v.Session == "" || v.Grant == "" {
		t.Fatal("missing pre-boot authority")
	}
	stationMust(t, os.Remove(stationRecordFile))
	return v
}

const (
	siteA       = "172.29.1.9"
	siteB       = "172.29.2.9"
	visitorB    = "10.123.2.9"
	serviceName = "app.station2.wavenet.lan."
)

type stationLAN struct {
	local, peer, visitor *net.UDPConn
	lan, wan             netns.NsHandle
	hits                 atomic.Uint32
	bad                  atomic.Bool
}

func ipBlock(ip string, bits int) *net.IPNet {
	return &net.IPNet{IP: net.ParseIP(ip).To4(), Mask: net.CIDRMask(bits, 32)}
}

func inStationNS(t *testing.T, ns netns.NsHandle, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	outer, e := netns.Get()
	stationMust(t, e)
	defer outer.Close()
	stationMust(t, netns.Set(ns))
	defer func() { stationMust(t, netns.Set(outer)) }()
	f()
}

func stationUDP(t *testing.T, ip string, port int) *net.UDPConn {
	t.Helper()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
	stationMust(t, e)
	t.Cleanup(func() { _ = c.Close() })
	raw, e := c.SyscallConn()
	stationMust(t, e)
	var set error
	stationMust(t, raw.Control(func(fd uintptr) {
		set = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
	}))
	stationMust(t, set)
	return c
}

// A separate LAN host is mandatory. Binding both service addresses directly
// to the station would bypass the installed forwarding policy.
func newStationLAN(t *testing.T) *stationLAN {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	parent, e := netns.Get()
	stationMust(t, e)
	defer parent.Close()
	child, e := netns.New()
	stationMust(t, e)
	stationMust(t, netns.Set(parent))
	lab := &stationLAN{lan: child}
	t.Cleanup(func() { _ = child.Close() })
	edge := netlink.NewVeth(netlink.LinkAttrs{Name: "nb5lan"})
	edge.PeerName = "service"
	edge.PeerNamespace = netlink.NsFd(child)
	stationMust(t, netlink.LinkAdd(edge))
	t.Cleanup(func() { _ = netlink.LinkDel(edge) })
	stationMust(t, netlink.AddrAdd(edge, &netlink.Addr{IPNet: ipBlock("172.29.1.1", 24)}))
	stationMust(t, netlink.LinkSetUp(edge))
	inStationNS(t, child, func() {
		h, e := netlink.NewHandle(unix.NETLINK_ROUTE)
		stationMust(t, e)
		defer h.Close()
		link, e := h.LinkByName("service")
		stationMust(t, e)
		stationMust(t, h.AddrAdd(link, &netlink.Addr{IPNet: ipBlock(siteA, 24)}))
		stationMust(t, h.LinkSetUp(link))
		for _, dst := range []string{"172.29.2.0", "10.123.2.0"} {
			stationMust(t, h.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipBlock(dst, 24), Gw: net.ParseIP("172.29.1.1").To4()}))
		}
		lab.local = stationUDP(t, siteA, 0)
	})
	return lab
}

// Called on the remote namespace thread. The peer represents a directly
// attached service and a remote client. Both send back through WireGuard.
func (l *stationLAN) remote(t *testing.T, h *netlink.Handle, link netlink.Link) {
	t.Helper()
	ns, e := netns.Get()
	stationMust(t, e)
	l.wan = ns
	t.Cleanup(func() { _ = ns.Close() })
	stationMust(t, h.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipBlock("172.29.1.0", 24), Scope: netlink.SCOPE_LINK}))
	for _, ip := range []string{siteB, visitorB, "172.29.2.2", "172.29.2.3"} {
		stationMust(t, h.AddrAdd(link, &netlink.Addr{IPNet: ipBlock(ip, 32)}))
	}
	l.peer = stationUDP(t, siteB, 0)
	l.visitor = stationUDP(t, visitorB, 0)
	for _, ip := range []string{"172.29.2.2", "172.29.2.3"} {
		c := stationUDP(t, ip, 53)
		go l.serveDNS(c)
	}
}

func (l *stationLAN) serveDNS(c *net.UDPConn) {
	var buf [2048]byte
	for {
		n, from, e := c.ReadFromUDP(buf[:])
		if e != nil {
			return
		}
		var m, d dns.Message
		if from.IP.String() != overlayLocal || m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
			l.bad.Store(true)
			continue
		}
		d.ID, d.Response, d.Questions, d.RecursionDesired = m.ID, true, m.Questions, m.RecursionDesired
		d.RecursionAvailable = true
		q := m.Questions[0]
		if strings.EqualFold(q.Name.String(), serviceName) && q.Type == dns.TypeA {
			d.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: q.Name, Type: dns.TypeA, Class: dns.ClassINET}, Body: &dns.AResource{A: [4]byte(net.ParseIP(siteB).To4())}}}
			l.hits.Add(1)
		} else {
			d.RCode = dns.RCodeNameError
		}
		wire, e := d.Pack()
		if e == nil {
			_, _ = c.WriteToUDP(wire, from)
		}
	}
}

func (l *stationLAN) resolve(t *testing.T, want bool) {
	t.Helper()
	before := l.hits.Load()
	q := dns.Message{Header: dns.Header{ID: 1503, RecursionDesired: true}, Questions: []dns.Question{{Name: dns.MustNewName(serviceName), Type: dns.TypeA, Class: dns.ClassINET}}}
	wire, e := q.Pack()
	stationMust(t, e)
	c, e := net.Dial("udp4", "127.0.0.1:53")
	stationMust(t, e)
	defer c.Close()
	stationMust(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	_, e = c.Write(wire)
	stationMust(t, e)
	var d dns.Message
	var data [2048]byte
	n, e := c.Read(data[:])
	stationMust(t, e)
	stationMust(t, d.Unpack(data[:n]))
	if !d.Response || d.ID != q.ID || len(d.Questions) != 1 || d.Questions[0] != q.Questions[0] {
		t.Fatal("wrong resolver reply")
	}
	if l.bad.Load() {
		t.Fatal("resolver source or query mismatch")
	}
	if !want {
		if d.RCode != dns.RCodeNameError || len(d.Answers) != 0 || before != l.hits.Load() {
			t.Fatal("name not withdrawn", d.RCode)
		}
		return
	}
	if d.RCode != dns.RCodeSuccess || len(d.Answers) != 1 || l.hits.Load() <= before {
		t.Fatal("no forwarded answer", d.RCode, l.hits.Load())
	}
	a, ok := d.Answers[0].Body.(*dns.AResource)
	if !ok || net.IP(a.A[:]).String() != siteB {
		t.Fatal("wrong service")
	}
}

func stationDatagram(t *testing.T, src, dst *net.UDPConn, size int, deliver bool) {
	t.Helper()
	payload := make([]byte, size)
	_, e := rand.Read(payload)
	stationMust(t, e)
	limit := time.Now().Add(2 * time.Second)
	if !deliver {
		limit = time.Now().Add(350 * time.Millisecond)
	}
	stationMust(t, src.SetDeadline(limit))
	stationMust(t, dst.SetDeadline(limit))
	_, e = src.WriteToUDP(payload, dst.LocalAddr().(*net.UDPAddr))
	if deliver {
		stationMust(t, e)
	} else if e != nil && !errors.Is(e, unix.EMSGSIZE) {
		t.Fatal(e)
	}
	buf := make([]byte, size+1)
	n, from, e := dst.ReadFromUDP(buf)
	if !deliver {
		if !os.IsTimeout(e) {
			t.Fatal("unexpected delivery or socket failure", n, e)
		}
		return
	}
	stationMust(t, e)
	if !bytes.Equal(payload, buf[:n]) || from.String() != src.LocalAddr().String() {
		t.Fatal("UDP source or payload mismatch")
	}
}

func stationTCP(t *testing.T, from, to netns.NsHandle, src, dst string) {
	t.Helper()
	var listener *net.TCPListener
	var sender *net.TCPConn
	inStationNS(t, to, func() {
		var e error
		listener, e = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(dst)})
		stationMust(t, e)
	})
	defer listener.Close()
	end := time.Now().Add(3 * time.Second)
	stationMust(t, listener.SetDeadline(end))
	inStationNS(t, from, func() {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Deadline: end}
		c, e := d.Dial("tcp4", listener.Addr().String())
		stationMust(t, e)
		sender = c.(*net.TCPConn)
	})
	defer sender.Close()
	receiver, e := listener.AcceptTCP()
	stationMust(t, e)
	defer receiver.Close()
	stationMust(t, sender.SetDeadline(end))
	stationMust(t, receiver.SetDeadline(end))
	if receiver.RemoteAddr().String() != sender.LocalAddr().String() {
		t.Fatal("TCP source mismatch")
	}
	var b, w [4096]byte
	_, e = rand.Read(b[:])
	stationMust(t, e)
	for _, pair := range [][2]*net.TCPConn{{sender, receiver}, {receiver, sender}} {
		_, e = pair[0].Write(b[:])
		stationMust(t, e)
		_, e = io.ReadFull(pair[1], w[:])
		stationMust(t, e)
		if w != b {
			t.Fatal("TCP payload mismatch")
		}
		clear(w[:])
	}
}

func (l *stationLAN) check(t *testing.T, phase string) {
	t.Helper()
	link, e := net.InterfaceByName("nb4station")
	stationMust(t, e)
	routes, e := netlink.RouteList(nil, netlink.FAMILY_V4)
	stationMust(t, e)
	for _, route := range routes {
		if route.Dst == nil || route.Dst.String() == "0.0.0.0/0" {
			t.Fatal("unexpected guest default route")
		}
	}
	if link.MTU != 1380 {
		t.Fatal("wrong installed MTU")
	}
	for _, pair := range [][2]*net.UDPConn{{l.local, l.peer}, {l.peer, l.local}, {l.visitor, l.local}, {l.local, l.visitor}} {
		stationDatagram(t, pair[0], pair[1], 1352, true)
	}
	stationTCP(t, l.lan, l.wan, siteA, siteB)
	stationTCP(t, l.wan, l.lan, siteB, siteA)
	stationTCP(t, l.wan, l.lan, visitorB, siteA)
	l.resolve(t, true)
	stationDatagram(t, l.local, l.peer, 1353, false)
	stationDatagram(t, l.peer, l.local, 1353, false)
	t.Log("STATION_LAN", phase, "service and return UDP, 3 TCP streams, IPv4 DF 1380 passed / 1381 refused, private A resolved")
}

func (l *stationLAN) denied(t *testing.T, phase string) {
	t.Helper()
	l.resolve(t, false)
	stationDatagram(t, l.local, l.peer, 64, false)
	stationDatagram(t, l.peer, l.local, 64, false)
	t.Log("STATION_DENIED", phase, "both directions and Unbound NXDOMAIN")
}

// Limit only a copy of the disposable installation's state. Do not fill
// the guest root disk. Keep this mount through the final denial so that
// the earlier checkpoint underneath it can never be used for recovery.
func stationQuota(t *testing.T, state string) {
	t.Helper()
	identity, e := read(state+"/identity.toml", true)
	stationMust(t, e)
	checkpoint, e := read(state+"/checkpoint.toml", true)
	stationMust(t, e)
	stationMust(t, unix.Mount("tmpfs", state, "tmpfs", unix.MS_NODEV|unix.MS_NOEXEC|unix.MS_NOSUID, "size=256k,mode=0700"))
	stationMust(t, write(state+"/identity.toml", identity, 0600, true, 0))
	stationMust(t, write(state+"/checkpoint.toml", checkpoint, 0600, true, 0))
}

func stationFill(t *testing.T, state string) func() {
	t.Helper()
	var fs unix.Statfs_t
	stationMust(t, unix.Statfs(state, &fs))
	if fs.Type != unix.TMPFS_MAGIC || fs.Blocks*uint64(fs.Bsize) > 256<<10 {
		t.Fatal("invalid fixture state quota")
	}
	path := state + "/full"
	e := write(path, make([]byte, fs.Bavail*uint64(fs.Bsize)), 0600, true, 0)
	stationMust(t, e)
	if e = write(path+".probe", []byte("probe"), 0600, true, 0); !errors.Is(e, unix.ENOSPC) {
		t.Fatal("state did not reach ENOSPC", e)
	}
	return func() { stationMust(t, os.Remove(path)) }
}
