// matrix_linux_test.go|shared/mesh/meshlab/matrix_linux_test.go|rev 5.0.0
//go:build linux && !android && integration

// Package meshlab exercises the routed planner against isolated, real Linux
// WireGuard links. No physical interfaces, public hosts or live credentials.
package meshlab

import (
	"bytes"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var withTCP = flag.Bool("mesh-tcp", false, "include TCP and client return probes in direct coverage")
var sites = flag.Int("mesh-sites", 4, "number of isolated stations, 4 through 100")

const device = "wgmesh"
const port = 51820

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func guest(t *testing.T) {
	marker, e := os.Lstat("/run/netbranch-qemu-stage01")
	if os.Geteuid() != 0 || e != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 || marker.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Skip("requires marked, disposable root QEMU guest")
	}
	vm, e := exec.Command("systemd-detect-virt", "--vm").Output()
	if e != nil || strings.TrimSpace(string(vm)) != "qemu" && strings.TrimSpace(string(vm)) != "kvm" {
		t.Skip("requires QEMU")
	}
	for _, kind := range []string{"net", "mnt"} {
		init, e := os.Stat("/proc/1/ns/" + kind)
		must(t, e)
		self, e := os.Stat("/proc/thread-self/ns/" + kind)
		must(t, e)
		if os.SameFile(init, self) {
			t.Fatal("requires unshare -mn --mount-proc")
		}
	}
	links, e := netlink.LinkList()
	must(t, e)
	if len(links) != 1 || links[0].Attrs().Name != "lo" {
		t.Fatal("refusing a populated parent namespace")
	}
	if *sites < 4 || *sites > 100 {
		t.Fatal("mesh-sites must be 4..100")
	}
}

type station struct {
	ns                        netns.NsHandle
	wg                        *wgctrl.Client
	handle                    *netlink.Handle
	pub                       wgtypes.Key
	underlay, service, client netip.Addr
	serviceUDP, clientUDP     *net.UDPConn
	listener                  *net.TCPListener
	site                      mesh.Site
	routes                    map[netip.Prefix]netlink.Route
	link                      netlink.Link
}

func (s *station) close() {
	if s.listener != nil {
		s.listener.Close()
	}
	if s.clientUDP != nil {
		s.clientUDP.Close()
	}
	if s.serviceUDP != nil {
		s.serviceUDP.Close()
	}
	if s.wg != nil {
		s.wg.Close()
	}
	if s.handle != nil {
		s.handle.Close()
	}
	if s.ns.IsOpen() {
		s.ns.Close()
	}
}

func addr(a, b, c, d int) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)})
}
func ipnet(a netip.Addr, bits int) *net.IPNet {
	return &net.IPNet{IP: net.IP(a.AsSlice()), Mask: net.CIDRMask(bits, 32)}
}
func endpoint(a netip.Addr, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IP(a.AsSlice()), Port: port}
}
func id(t *testing.T) string { v, e := mesh.NewID(); must(t, e); return v }

func build(t *testing.T, parent netns.NsHandle, bridge netlink.Link, i int, until time.Time) *station {
	t.Helper()
	ns, e := netns.New()
	must(t, e)
	s := &station{ns: ns, underlay: addr(192, 0, 2, i+1), service: addr(172, 22, i, 10), client: addr(10, 40, i, 20), routes: map[netip.Prefix]netlink.Route{}}
	t.Cleanup(s.close)
	must(t, netns.Set(parent))
	v := netlink.NewVeth(netlink.LinkAttrs{Name: fmt.Sprintf("test%d", i)})
	v.PeerName = "uplink"
	v.PeerNamespace = netlink.NsFd(ns)
	must(t, netlink.LinkAdd(v))
	must(t, netlink.LinkSetMaster(v, bridge))
	must(t, netlink.LinkSetUp(v))
	must(t, netns.Set(ns))
	defer func() { must(t, netns.Set(parent)) }()
	h, e := netlink.NewHandle(unix.NETLINK_ROUTE)
	must(t, e)
	s.handle = h
	lo, e := h.LinkByName("lo")
	must(t, e)
	must(t, h.LinkSetUp(lo))
	for _, a := range []netip.Addr{s.service, s.client} {
		must(t, h.AddrAdd(lo, &netlink.Addr{IPNet: ipnet(a, 32)}))
	}
	uplink, e := h.LinkByName("uplink")
	must(t, e)
	must(t, h.AddrAdd(uplink, &netlink.Addr{IPNet: ipnet(s.underlay, 24)}))
	must(t, h.LinkSetUp(uplink))
	must(t, h.LinkAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: device, MTU: 1380}, LinkType: "wireguard"}))
	s.link, e = h.LinkByName(device)
	must(t, e)
	overlay := addr(100, 90, i, 1)
	must(t, h.AddrAdd(s.link, &netlink.Addr{IPNet: ipnet(overlay, 32)}))
	s.wg, e = wgctrl.New()
	must(t, e)
	key, e := wgtypes.GeneratePrivateKey()
	must(t, e)
	listen := port
	must(t, s.wg.ConfigureDevice(device, wgtypes.Config{PrivateKey: &key, ListenPort: &listen}))
	must(t, h.LinkSetUp(s.link))
	s.pub = key.PublicKey()
	clear(key[:])
	slug := fmt.Sprintf("site%03d", i)
	s.site = mesh.Site{ID: id(t), Slug: slug, Label: slug, LocationLabel: "synthetic", EntryOrigin: "https://" + slug + ".example.org",
		PrivateZone: slug + ".example.lan", Status: "active", Revision: 1, Resolvers: [2]netip.Addr{addr(172, 22, i, 2), addr(172, 22, i, 3)},
		Prefixes: []mesh.Allocation{{RouteID: id(t), Purpose: "service", Prefix: netip.PrefixFrom(addr(172, 22, i, 0), 24)},
			{RouteID: id(t), Purpose: "return", Prefix: netip.PrefixFrom(addr(10, 40, i, 0), 24)}},
		Gateways: []mesh.Gateway{{ID: id(t), InstallationID: id(t), Arm: "A", FaultDomain: "A", WireGuardKey: s.pub.String(),
			OverlayAddress: overlay, HealthUntil: until, ObservedRevision: 1, Generation: 1, Enabled: true}},
	}
	s.serviceUDP, e = net.ListenUDP("udp4", endpoint(s.service, 0))
	must(t, e)
	s.clientUDP, e = net.ListenUDP("udp4", endpoint(s.client, 0))
	must(t, e)
	s.listener, e = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP(s.service.AsSlice())})
	must(t, e)
	return s
}

// Install the actual generated AllowedIPs, including the reverse /24.
// Every station is an independent kernel network stack and has no default.
func materialize(t *testing.T, in mesh.Inventory, nodes []*station) {
	t.Helper()
	network, e := mesh.Compile(in)
	must(t, e)
	index := map[string]*station{}
	for _, s := range nodes {
		index[s.pub.String()] = s
	}
	// One HA site can own two distinct gateway namespaces. Do not infer
	// inventory identity or withdrawal from the order of the namespaces.
	status := make(map[string]string, len(in.Sites))
	for _, site := range in.Sites {
		status[site.ID] = site.Status
	}
	for _, s := range nodes {
		var config wgtypes.Config
		expected := map[netip.Prefix]bool{}
		state, ok := status[s.site.ID]
		if !ok {
			t.Fatal("missing site record")
		}
		if state == "active" {
			g := s.site.Gateways[0]
			a := mesh.Attachment{ID: g.ID, SiteID: s.site.ID, Address: g.OverlayAddress, Key: g.WireGuardKey, Role: mesh.Station,
				GrantUntil: g.HealthUntil, CertificateUntil: g.HealthUntil}
			p, e := network.Plan(time.Now(), in.Generation, 1380, g.HealthUntil, a, nil)
			must(t, e)
			table, e := p.Table()
			must(t, e)
			for _, peer := range table.Neighbors {
				other := index[peer.Key]
				if other == nil {
					t.Fatal("unknown peer")
				}
				pc := wgtypes.PeerConfig{PublicKey: other.pub, ReplaceAllowedIPs: true, Endpoint: endpoint(other.underlay, port)}
				for _, prefix := range peer.Allowed {
					if expected[prefix] || prefix.Bits() == 0 {
						t.Fatal("ambiguous owner or default")
					}
					expected[prefix] = true
					pc.AllowedIPs = append(pc.AllowedIPs, *ipnet(prefix.Addr(), prefix.Bits()))
				}
				config.Peers = append(config.Peers, pc)
			}
		}
		config.ReplacePeers = true
		must(t, s.wg.ConfigureDevice(device, config))
		for prefix, r := range s.routes {
			if !expected[prefix] {
				must(t, s.handle.RouteDel(&r))
				delete(s.routes, prefix)
			}
		}
		for prefix := range expected {
			if _, ok := s.routes[prefix]; ok {
				continue
			}
			r := netlink.Route{LinkIndex: s.link.Attrs().Index, Dst: ipnet(prefix.Addr(), prefix.Bits()), Scope: netlink.SCOPE_LINK}
			must(t, s.handle.RouteAdd(&r))
			s.routes[prefix] = r
		}
		d, e := s.wg.Device(device)
		must(t, e)
		if d.Type != wgtypes.LinuxKernel || d.PublicKey != s.pub || len(d.Peers) != len(config.Peers) {
			t.Fatal("kernel peer set drift")
		}
		for _, peer := range d.Peers {
			for _, prefix := range peer.AllowedIPs {
				p, e := netip.ParsePrefix(prefix.String())
				must(t, e)
				if !expected[p] {
					t.Fatal("unexpected kernel AllowedIP")
				}
				delete(expected, p)
			}
		}
		if len(expected) > 0 {
			t.Fatal("missing kernel AllowedIP")
		}
	}
}

// relay forwards opaque WG datagrams only between this exact fixture pair.
// It has no tunnel key, application listener or generalized forwarding API.
type relay struct {
	conn       *net.UDPConn
	count      atomic.Uint64
	transition sync.Mutex
	enabled    bool
	done       chan struct{}
}

func startRelay(t *testing.T, parent netns.NsHandle, central, left, right *station) *relay {
	t.Helper()
	must(t, netns.Set(central.ns))
	conn, e := net.ListenUDP("udp4", endpoint(central.underlay, 0))
	must(t, netns.Set(parent))
	must(t, e)
	r := &relay{conn: conn, done: make(chan struct{})}
	a, b := netip.AddrPortFrom(left.underlay, port), netip.AddrPortFrom(right.underlay, port)
	go func() {
		defer close(r.done)
		var buf [2048]byte
		for {
			n, from, e := conn.ReadFromUDPAddrPort(buf[:])
			if e != nil {
				return
			}
			var dst netip.AddrPort
			switch from {
			case a:
				dst = b
			case b:
				dst = a
			default:
				continue
			}
			// Exclude small handshake/control traffic from payload counts.
			if n > 1024 {
				r.count.Add(1)
			}
			r.transition.Lock()
			if r.enabled {
				_, e = conn.WriteToUDPAddrPort(buf[:n], dst)
			}
			r.transition.Unlock()
			if e != nil {
				return
			}
		}
	}()
	return r
}

// Drain any dispatch already inside WriteTo before changing both peers.
// Keep counting large datagrams even while forwarding is disabled: a
// direct phase must show zero attempts to carry a measured probe here.
func (r *relay) setEnabled(enabled bool) {
	r.transition.Lock()
	defer r.transition.Unlock()
	r.enabled = enabled
}

func (r *relay) close() { r.conn.Close(); <-r.done }

func point(t *testing.T, s, d *station, via *net.UDPAddr) {
	t.Helper()
	if via == nil {
		via = endpoint(d.underlay, port)
	}
	must(t, s.wg.ConfigureDevice(device, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: d.pub, UpdateOnly: true, Endpoint: via}}}))
}

func udp(t *testing.T, a, b *net.UDPConn) {
	t.Helper()
	must(t, udpRoundTrip(a, b, time.Now().Add(8*time.Second)))
}

func udpRoundTrip(a, b *net.UDPConn, deadline time.Time) error {
	if e := a.SetDeadline(deadline); e != nil {
		return e
	}
	if e := b.SetDeadline(deadline); e != nil {
		return e
	}
	var challenge, reply [1200]byte
	if _, e := rand.Read(challenge[:]); e != nil {
		return e
	}
	for i := range 2 {
		if _, e := a.WriteToUDP(challenge[:], b.LocalAddr().(*net.UDPAddr)); e != nil {
			return e
		}
		n, from, e := b.ReadFromUDP(reply[:])
		if e != nil {
			return e
		}
		if n != len(reply) || !bytes.Equal(challenge[:], reply[:]) || from.String() != a.LocalAddr().String() {
			return fmt.Errorf("UDP leg %d source, size or nonce", i)
		}
		a, b = b, a
	}
	return nil
}

func tcp(t *testing.T, parent netns.NsHandle, a, b *station) {
	t.Helper()
	must(t, netns.Set(a.ns))
	dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(a.service.AsSlice())}, Timeout: 8 * time.Second}
	conn, e := dial.Dial("tcp4", b.listener.Addr().String())
	must(t, netns.Set(parent))
	must(t, e)
	defer conn.Close()
	deadline := time.Now().Add(8 * time.Second)
	must(t, b.listener.SetDeadline(deadline))
	incoming, e := b.listener.AcceptTCP()
	must(t, e)
	defer incoming.Close()
	if incoming.RemoteAddr().String() != conn.LocalAddr().String() || incoming.LocalAddr().String() != conn.RemoteAddr().String() {
		t.Fatal("TCP endpoints changed")
	}
	must(t, incoming.SetDeadline(deadline))
	must(t, conn.SetDeadline(deadline))
	var challenge, reply [128]byte
	_, e = rand.Read(challenge[:])
	must(t, e)
	_, e = conn.Write(challenge[:])
	must(t, e)
	_, e = io.ReadFull(incoming, reply[:])
	must(t, e)
	_, e = incoming.Write(reply[:])
	must(t, e)
	_, e = io.ReadFull(conn, reply[:])
	must(t, e)
	if !bytes.Equal(challenge[:], reply[:]) {
		t.Fatal("TCP nonce mismatch")
	}
	// Complete both FINs before changing the path. Late authenticated TCP
	// control packets can otherwise roam a peer back to its former endpoint.
	must(t, conn.(*net.TCPConn).CloseWrite())
	if n, e := incoming.Read(reply[:]); n != 0 || e != io.EOF {
		t.Fatal("TCP request close", n, e)
	}
	must(t, incoming.CloseWrite())
	if n, e := conn.Read(reply[:]); n != 0 || e != io.EOF {
		t.Fatal("TCP reply close", n, e)
	}
}

func verifyPeer(t *testing.T, a, b *station) {
	t.Helper()
	routes, e := a.handle.RouteGet(net.IP(b.service.AsSlice()))
	must(t, e)
	if len(routes) != 1 || routes[0].LinkIndex != a.link.Attrs().Index {
		t.Fatal("wrong route owner")
	}
	d, e := a.wg.Device(device)
	must(t, e)
	for _, p := range d.Peers {
		if p.PublicKey != b.pub {
			continue
		}
		if p.Endpoint == nil || p.Endpoint.String() != endpoint(b.underlay, port).String() ||
			p.TransmitBytes == 0 || p.ReceiveBytes == 0 || p.LastHandshakeTime.IsZero() {
			t.Fatal("direct key or traffic proof missing")
		}
		return
	}
	t.Fatal("missing direct peer")
}

// Converge the two endpoints before the measured nonce exchange. A small,
// authenticated challenge on a separate socket cannot satisfy the 1200-byte
// payload counter or leave a late reply in any measurement socket.
func settle(t *testing.T, parent netns.NsHandle, a, b *station, via *net.UDPAddr) {
	t.Helper()
	open := func(s *station) *net.UDPConn {
		must(t, netns.Set(s.ns))
		c, e := net.ListenUDP("udp4", endpoint(s.service, 0))
		must(t, netns.Set(parent))
		must(t, e)
		return c
	}
	left, right := open(a), open(b)
	defer left.Close()
	defer right.Close()
	matches := func(s, d *station) bool {
		expected := via
		if expected == nil {
			expected = endpoint(d.underlay, port)
		}
		dev, e := s.wg.Device(device)
		must(t, e)
		for _, peer := range dev.Peers {
			if peer.PublicKey == d.pub {
				return peer.Endpoint != nil && peer.Endpoint.String() == expected.String() && !peer.LastHandshakeTime.IsZero()
			}
		}
		return false
	}
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		point(t, a, b, via)
		point(t, b, a, via)
		deadline := time.Now().Add(750 * time.Millisecond)
		must(t, left.SetDeadline(deadline))
		must(t, right.SetDeadline(deadline))
		var token, reply [48]byte
		_, e := rand.Read(token[:])
		must(t, e)
		exchange := func(from, to *net.UDPConn) bool {
			_, e := from.WriteToUDP(token[:], to.LocalAddr().(*net.UDPAddr))
			must(t, e)
			n, src, e := to.ReadFromUDP(reply[:])
			if e != nil && os.IsTimeout(e) {
				return false
			}
			must(t, e)
			return n == len(token) && src.String() == from.LocalAddr().String() && bytes.Equal(token[:], reply[:])
		}
		if exchange(left, right) && exchange(right, left) && matches(a, b) && matches(b, a) {
			return
		}
	}
	t.Fatal("WireGuard endpoints failed to converge at cutover")
}

func pair(t *testing.T, parent netns.NsHandle, central, a, b *station) {
	t.Helper()
	r := startRelay(t, parent, central, a, b)
	defer r.close()
	via := r.conn.LocalAddr().(*net.UDPAddr)
	for stage := range 4 {
		var use *net.UDPAddr
		if stage%2 == 0 {
			use = via
		}
		r.setEnabled(use != nil)
		settle(t, parent, a, b, use)
		before := r.count.Load()
		udp(t, a.serviceUDP, b.serviceUDP)
		udp(t, b.serviceUDP, a.serviceUDP)
		udp(t, a.clientUDP, b.serviceUDP)
		udp(t, b.clientUDP, a.serviceUDP)
		if stage < 2 {
			tcp(t, parent, a, b)
			tcp(t, parent, b, a)
		}
		if use != nil {
			if r.count.Load()-before < 8 {
				t.Fatal("missing encrypted fallback payload")
			}
		} else {
			if r.count.Load() != before {
				t.Fatalf("stage=%d payload still used the relay: %d datagrams", stage, r.count.Load()-before)
			}
			verifyPeer(t, a, b)
			verifyPeer(t, b, a)
		}
	}
}

func TestKernelMatrix(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	guest(t)
	parent, e := netns.Get()
	must(t, e)
	defer parent.Close()
	defer func() { must(t, netns.Set(parent)) }()
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "nbfixture"}}
	must(t, netlink.LinkAdd(bridge))
	defer netlink.LinkDel(bridge)
	must(t, netlink.LinkSetUp(bridge))
	in := mesh.Inventory{NetworkID: id(t), Generation: 1, SingleCentral: true, Overlay: netip.MustParsePrefix("100.90.0.0/16"),
		Exclusions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	var nodes []*station
	for i := range *sites {
		s := build(t, parent, bridge, i, time.Now().Add(time.Hour))
		nodes = append(nodes, s)
		in.Sites = append(in.Sites, s.site)
	}
	in.CentralSiteID = nodes[0].site.ID
	materialize(t, in, nodes)
	total := 0
	for i, a := range nodes {
		for _, b := range nodes[i+1:] {
			t.Logf("site=%s destination=%s", a.site.Slug, b.site.Slug)
			pair(t, parent, nodes[0], a, b)
			total += 2
		}
	}
	if total != *sites*(*sites-1) {
		t.Fatal("ordered coverage mismatch")
	}
	t.Logf("confirmed sites=%d ordered=%d pairs=%d protocols=TCP,UDP relay-to-direct-to-relay-to-direct", *sites, total, total/2)
	removed := len(nodes) - 1
	in.Sites[removed].Status = "pending_isolation"
	in.Generation++
	materialize(t, in, nodes)
	survivors := 0
	for _, a := range nodes[:removed] {
		if routes, e := a.handle.RouteGet(net.IP(nodes[removed].service.AsSlice())); e == nil && len(routes) > 0 {
			t.Fatal("withdrawn route retained")
		}
		for _, b := range nodes[:removed] {
			if a == b {
				continue
			}
			udp(t, a.serviceUDP, b.serviceUDP)
			survivors++
		}
	}
	t.Logf("verified survivors=%d after withdrawal ordered=%d", removed, survivors)
}

// TestDirectCoverage isolates simultaneous kernel installation and bidirectional
// traffic on every ordered pair. The full path transition test is separate.
// Circle scheduling gives each station exclusive use of its socket per round.
func TestDirectCoverage(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	guest(t)
	parent, e := netns.Get()
	must(t, e)
	defer parent.Close()
	defer func() { must(t, netns.Set(parent)) }()
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "nbfixture"}}
	must(t, netlink.LinkAdd(bridge))
	defer netlink.LinkDel(bridge)
	must(t, netlink.LinkSetUp(bridge))
	in := mesh.Inventory{NetworkID: id(t), Generation: 1, SingleCentral: true, Overlay: netip.MustParsePrefix("100.90.0.0/16"),
		Exclusions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	var nodes []*station
	for i := range *sites {
		s := build(t, parent, bridge, i, time.Now().Add(time.Hour))
		nodes = append(nodes, s)
		in.Sites = append(in.Sites, s.site)
	}
	in.CentralSiteID = nodes[0].site.ID
	materialize(t, in, nodes)
	if len(nodes)%2 != 0 {
		t.Fatal("direct coverage needs an even station count")
	}
	fmt.Printf("DIRECT_READY sites=%d time_ms=%d\n", len(nodes), time.Now().UnixMilli())
	order := append([]*station(nil), nodes...)
	for round := 0; round < len(nodes)-1; round++ {
		begin := time.Now()
		ok := t.Run(fmt.Sprintf("round%d", round), func(t *testing.T) {
			for i := 0; i < len(order)/2; i++ {
				a, b := order[i], order[len(order)-1-i]
				t.Run(a.site.Slug+"_"+b.site.Slug, func(t *testing.T) {
					t.Parallel()
					udp(t, a.serviceUDP, b.serviceUDP)
					udp(t, b.serviceUDP, a.serviceUDP)
					if *withTCP {
						udp(t, a.clientUDP, b.serviceUDP)
						udp(t, b.clientUDP, a.serviceUDP)
						runtime.LockOSThread()
						defer runtime.UnlockOSThread()
						tcp(t, parent, a, b)
						tcp(t, parent, b, a)
					}
				})
			}
		})
		if !ok {
			t.Fatal("direct exchange incomplete")
		}
		fmt.Printf("DIRECT_ROUND index=%d ordered=%d elapsed_ms=%d\n", round, len(nodes), time.Since(begin).Milliseconds())
		last := order[len(order)-1]
		copy(order[2:], order[1:len(order)-1])
		order[1] = last
	}
	dest := map[string]*station{}
	for _, node := range nodes {
		dest[node.pub.String()] = node
	}
	var total int
	for i, node := range nodes {
		d, e := node.wg.Device(device)
		must(t, e)
		seen := map[string]bool{}
		if len(d.Peers) != len(nodes)-1 {
			t.Fatal("peer count")
		}
		for _, peer := range d.Peers {
			other := dest[peer.PublicKey.String()]
			if other == nil || other == node || seen[other.site.ID] || peer.Endpoint == nil ||
				peer.Endpoint.String() != endpoint(other.underlay, port).String() ||
				peer.LastHandshakeTime.IsZero() || peer.TransmitBytes < 2400 || peer.ReceiveBytes < 2400 {
				t.Fatal("missing authenticated direct traffic", i)
			}
			seen[other.site.ID] = true
			total++
		}
		fmt.Printf("DIRECT_STATION source=%s id=%s authenticated_peers=%d\n", node.site.Slug, node.site.ID, len(seen))
	}
	if total != len(nodes)*(len(nodes)-1) {
		t.Fatal("direct matrix count")
	}
	protocol := "UDP"
	if *withTCP {
		protocol = "TCP,UDP"
	}
	fmt.Printf("DIRECT_PASS sites=%d ordered=%d protocol=%s time_ms=%d\n", len(nodes), total, protocol, time.Now().UnixMilli())
}
