// config_linux_test.go|client/internal/meshagent/v6/config_linux_test.go|rev 6.0.4
//go:build linux && !android

package v6

import (
	"errors"
	"flag"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/pelletier/go-toml/v2"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestProtectedState(t *testing.T) {
	dir := t.TempDir()
	id, _ := network.NewID()
	cfg := config{Schema: 1, Installation: id, Origin: "https://connect.example.org", Label: "device", Role: "human", Endpoint: "10.77.0.12:51820", Directory: dir}
	name := filepath.Join(dir, "agent.toml")
	b, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := readConfig(name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.load(true)
	if err != nil {
		t.Fatal(err)
	}
	back, err := c.load(false)
	if err != nil || s.Secret != back.Secret || s.Operation != back.Operation {
		t.Fatal("replaced durable identity", err)
	}
	otherID, _ := network.NewID()
	for _, change := range []func(*config){
		func(other *config) { other.Origin = "https://another.example.org" },
		func(other *config) { other.Installation = otherID },
		func(other *config) { other.Role = "machine" },
		func(other *config) { other.Label = "unrelated" },
	} {
		other := c
		change(&other)
		if _, err = other.load(false); err == nil {
			t.Fatal("enrollment accepted by another tenant, installation, role or label")
		}
	}
	c.Endpoint = "10.77.0.12:51821"
	if _, err := c.load(false); err == nil {
		t.Fatal("accepted endpoint change without enrollment")
	}
	if os.Chmod(name, 0644) != nil {
		t.Fatal("changing test mode")
	}
	if _, err = readConfig(name); err == nil {
		t.Fatal("accepted public config")
	}
}

func TestBoundedMap(t *testing.T) {
	for _, value := range []string{"[::1]:51820", "127.0.0.1:51820", "100.65.1.2:1111", "0.0.0.0:51820", "10.77.0.12:0", "10.77.0.12:01", "10.77.0.12"} {
		if wire.ValidEndpoint(value) {
			t.Fatalf("invalid endpoint accepted %s", value)
		}
	}
	key, _ := wgtypes.GeneratePrivateKey()
	other, _ := wgtypes.GeneratePrivateKey()
	id, _ := network.NewID()
	remote, _ := network.NewID()
	s := &state{Network: id, Secret: key, Generation: 3, Serial: 4, Address: "100.64.0.1"}
	c := config{Endpoint: "10.77.0.12:51820"}
	l := wire.Lease{Network: id, Issued: time.Now(), Generation: 3, Serial: 5, RefreshSeconds: 120, Self: wire.Peer{
		ID: id, Key: key.PublicKey(), Endpoint: c.Endpoint, Address: s.Address}, Peers: []wire.Peer{{ID: remote, Key: other.PublicKey(), Endpoint: "10.77.0.11:51820", Address: "100.64.0.2"}}}
	l.Expires = l.Issued.Add(600 * time.Second)
	if err := validate(c, s, &l); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*wire.Lease){
		func(l *wire.Lease) { l.Generation-- }, func(l *wire.Lease) { l.Serial-- }, func(l *wire.Lease) { l.Self.Key = other.PublicKey() },
		func(l *wire.Lease) { l.Expires = l.Issued.Add(601 * time.Second) }, func(l *wire.Lease) { l.Expires = l.Issued.Add(-time.Second) },
		func(l *wire.Lease) { l.Network = remote }, func(l *wire.Lease) { l.Self.Address = "10.1.1.1" }, func(l *wire.Lease) { l.Peers = append(l.Peers, l.Self) },
	} {
		changed := l
		mutate(&changed)
		if validate(c, s, &changed) == nil {
			t.Fatal("invalid, repeated or stale map was accepted")
		}
	}
}

// A fresh network namespace inside an Ubuntu QEMU guest is required.
var kernel = flag.Bool("v6-kernel", false, "exercise the WireGuard controller inside an empty guest network namespace")

func TestKernel(t *testing.T) {
	if !*kernel {
		t.Skip("requires isolated privileged network namespace")
	}
	current, e := os.Readlink("/proc/self/ns/net")
	initial, e2 := os.Readlink("/proc/1/ns/net")
	interfaces, e3 := net.Interfaces()
	if os.Geteuid() != 0 || e != nil || e2 != nil || e3 != nil || current == initial || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("fresh isolated network namespace required")
	}
	id, _ := network.NewID()
	otherID, _ := network.NewID()
	key, _ := wgtypes.GeneratePrivateKey()
	remote, _ := wgtypes.GeneratePrivateKey()
	c := config{Installation: id, Directory: t.TempDir(), Endpoint: "10.77.0.11:51820"}
	s := &state{Network: id, Secret: key}
	lease := &wire.Lease{Network: id, Issued: time.Now(), Generation: 1, Serial: 1, RefreshSeconds: 120,
		Self:  wire.Peer{ID: id, Address: "100.64.0.1", Endpoint: c.Endpoint, Key: key.PublicKey()},
		Peers: []wire.Peer{{ID: otherID, Address: "100.64.0.2", Endpoint: "10.77.0.12:51820", Key: remote.PublicKey()}}}
	lease.Expires = lease.Issued.Add(600 * time.Second)
	if err := c.apply(s, lease); err != nil {
		t.Fatal("install", err)
	}
	defer func(initial config) {
		if err := initial.withdraw(); err != nil {
			t.Errorf("withdraw test interface: %v", err)
		}
	}(c)
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil || len(routes) != 1 || routes[0].Dst.String() != "100.64.0.2/32" {
		t.Fatal("host route", err)
	}
	table, err := nft("", "list", "table", "ip", "netbranch_lease")
	if err != nil || !strings.Contains(table, "100.64.0.2 timeout") {
		t.Fatal("per-peer timeout", err)
	}
	// The renewal must retain the peer and restrict this workstation's
	// application traffic to the active non-root UID before allowing it.
	// Renewal can only reconcile main-table routes, even on its own link.
	foreign := &netlink.Route{LinkIndex: routes[0].LinkIndex, Table: 4827, Dst: hostNet("192.0.2.7"), Scope: netlink.SCOPE_LINK}
	if err := netlink.RouteAdd(foreign); err != nil {
		t.Fatal(err)
	}
	c.Role = "human"
	c.uid = 1001
	lease.Serial++
	if err := c.apply(s, lease); err != nil {
		t.Fatal("attended renewal", err)
	}
	if err := netlink.RouteDel(foreign); err != nil {
		t.Fatal("renewal removed a policy-table route", err)
	}
	table, err = nft("", "-n", "list", "table", "ip", "netbranch_lease")
	// Numeric output keeps UID checks independent of the local user database.
	// The same flag also renders ICMP echo-request as type 8 on Ubuntu 26.04.
	const incoming = `iifname "netbranch6" ip saddr @live icmp type `
	request := strings.Contains(table, incoming+"8 accept") || strings.Contains(table, incoming+"echo-request accept")
	if err != nil || !strings.Contains(table, `oifname "netbranch6" meta skuid 1001 ip daddr @live accept`) || !request {
		t.Fatal("missing attended UID gate", err, table)
	}
	c.uid = 0
	lease.Serial++
	if err := c.apply(s, lease); err == nil {
		t.Fatal("human map allowed without an active UID")
	}
	c.Role = "machine"
	site := 42
	c.GatewaySite = &site
	// A centrally disabled gateway should retain its ordinary enrollment
	// without a LAN or a forwarding rule.
	if err := c.apply(s, lease); err != nil {
		t.Fatal("centrally withdrawn site", err)
	}
	table, err = nft("", "list", "table", "ip", "netbranch_lease")
	if err != nil || strings.Contains(table, "snat") || strings.Contains(table, "skuid") {
		t.Fatal("stale forwarding or user rule", err)
	}
	other := 43
	lease.Self.GatewaySite = &other
	lease.Serial++
	if err := c.apply(s, lease); err == nil {
		t.Fatal("accepted another gateway site")
	}
	lease.Self.GatewaySite = nil
	c.GatewaySite = nil
	lease.Serial++
	lease.Generation++
	lease.Peers = nil
	if err := c.apply(s, lease); err != nil {
		t.Fatal("withdraw peer", err)
	}
	routes, err = netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil || len(routes) != 0 {
		t.Fatal("stale route", err)
	}
	if err := c.withdraw(); err != nil {
		t.Fatal(err)
	}
	if l, err := c.link(); l != nil || !errors.Is(err, errLinkAbsent) {
		t.Fatal("expected interface to be absent after withdrawal", err)
	}
	t.Log("PASS real kernel WireGuard, timed peer guard, active UID egress, gateway withdrawal and route replacement")
	exerciseDNS(t, c)
	exercisePolicyTable(t, c)
}

func TestSiteOwnership(t *testing.T) {
	site := 42
	invalid := 255
	for n, expected := range map[int]string{0: "172.16.0.0/24", 42: "172.16.42.0/24", 254: "172.16.254.0/24"} {
		if wire.SiteNetwork(n).String() != expected {
			t.Fatal(n)
		}
	}
	if wire.ValidSite(&invalid) || wire.SiteNetwork(-1).IsValid() {
		t.Fatal("reserved site")
	}
	c := config{Role: "human", Endpoint: "192.0.2.6:51820"}
	l := wire.Lease{Self: wire.Peer{Endpoint: c.Endpoint}, Peers: []wire.Peer{{ID: "gateway", GatewaySite: &site, Endpoint: "192.0.2.9:51820"}}}
	g, err := c.planSites(&l, nil, 0)
	if err != nil || g.routes["gateway"].String() != "172.16.42.0/24" {
		t.Fatal(g, err)
	}
	_, subnet, _ := net.ParseCIDR("172.16.42.0/24")
	local := netlink.Route{LinkIndex: 2, Dst: subnet, Table: unix.RT_TABLE_MAIN, Scope: netlink.SCOPE_LINK, Protocol: unix.RTPROT_KERNEL}
	host := netlink.Route{LinkIndex: 2, Dst: hostNet("172.16.42.6"), Table: unix.RT_TABLE_LOCAL, Protocol: unix.RTPROT_KERNEL, Type: unix.RTN_LOCAL}
	broadcast := host
	broadcast.Dst, broadcast.Type = hostNet("172.16.42.255"), unix.RTN_BROADCAST
	g, err = c.planSites(&l, []netlink.Route{host, broadcast, local}, 0)
	if err != nil || len(g.routes) != 0 {
		t.Fatal("local site should stay local", err)
	}
	host.LinkIndex = 3
	if _, err := c.planSites(&l, []netlink.Route{local, host}, 0); err == nil {
		t.Fatal("local address on another interface conflicts")
	}
	policy := local
	policy.Table = 4827
	if _, err := c.planSites(&l, []netlink.Route{policy}, 0); err == nil {
		t.Fatal("a policy table cannot prove local LAN attachment")
	}
	local.Gw = net.ParseIP("192.0.2.1")
	if _, err := c.planSites(&l, []netlink.Route{local}, 0); err == nil {
		t.Fatal("route conflict")
	}
	l.Peers[0].Endpoint = "172.16.42.3:51820"
	if _, err := c.planSites(&l, nil, 0); err == nil {
		t.Fatal("recursive endpoint")
	}
}

func exercisePolicyTable(t *testing.T, c config) {
	t.Helper()
	lan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "existing-vpn"}}
	if err := netlink.LinkAdd(lan); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := netlink.LinkDel(lan); err != nil {
			t.Errorf("delete test VPN link: %v", err)
		}
	}()
	if err := netlink.LinkSetUp(lan); err != nil {
		t.Fatal(err)
	}
	_, prefix, _ := net.ParseCIDR("100.120.3.0/24")
	r := &netlink.Route{LinkIndex: lan.Index, Dst: prefix, Scope: netlink.SCOPE_LINK, Table: 4827}
	if err := netlink.RouteAdd(r); err != nil {
		t.Fatal(err)
	}
	if _, err := c.checkRoutes(nil); err == nil || !strings.Contains(err.Error(), "100.120.3.0/24 on existing-vpn (table 4827)") {
		t.Fatal("missing explicit VPN conflict", err)
	}
	if err := netlink.RouteDel(r); err != nil {
		t.Fatal("changed unrelated route", err)
	}
	site := 2
	lease := wire.Lease{Peers: []wire.Peer{{ID: "branch", GatewaySite: &site, Endpoint: "192.0.2.9:51820"}}}
	for _, conflict := range []struct {
		table int
		cidr  string
	}{{4827, "172.16.0.0/16"}, {4827, "172.16.2.0/24"}, {2053, "172.16.2.254/32"}} {
		_, r.Dst, _ = net.ParseCIDR(conflict.cidr)
		r.Table = conflict.table
		if err := netlink.RouteAdd(r); err != nil {
			t.Fatal(err)
		}
		routes, err := c.checkRoutes(nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.planSites(&lease, routes, 0); err == nil || !strings.Contains(err.Error(), conflict.cidr) {
			t.Fatalf("missing site conflict for %s in table %d: %v", conflict.cidr, conflict.table, err)
		}
		if err = netlink.RouteDel(r); err != nil {
			t.Fatal("changed unrelated site route", err)
		}
	}
	t.Log("PASS site conflicts in policy tables 4827 and 2053; foreign routes retained")
	_, r.Dst, _ = net.ParseCIDR("0.0.0.0/0")
	if err := netlink.RouteAdd(r); err != nil {
		t.Fatal(err)
	}
	routes, err := c.checkRoutes(nil)
	if err != nil {
		t.Fatal("ordinary default conflicts", err)
	}
	if plan, err := c.planSites(&lease, routes, 0); err != nil || plan.routes["branch"].String() != "172.16.2.0/24" {
		t.Fatal("a default route must not hide an advertised site", err)
	}
	t.Log("PASS policy-table conflict identifies the exact interface, CIDR and table while preserving the default")
}
