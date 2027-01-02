// wireguard_linux.go|client/internal/meshagent/v6/wireguard_linux.go|rev 6.0.3
//go:build linux && !android

package v6

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const iface = "netbranch6"
const marker = "netbranch-installer-v4"

var pool = netip.MustParsePrefix("100.64.0.0/10")

func validate(c config, s *state, l *wire.Lease) error {
	if l == nil || l.Network != s.Network || l.Generation < 1 || l.Serial <= s.Serial || l.Generation < s.Generation ||
		l.Issued.After(time.Now().Add(5*time.Second)) || time.Until(l.Expires) < time.Second ||
		l.Expires.Sub(l.Issued) > 600*time.Second || !l.Expires.After(l.Issued) ||
		l.RefreshSeconds < 1 || l.RefreshSeconds > 120 || l.Self.Key != s.Secret.PublicKey() || l.Self.Endpoint != c.Endpoint ||
		s.Address != "" && s.Address != l.Self.Address || l.Self.GatewaySite != nil && !wire.SameSite(c.GatewaySite, l.Self.GatewaySite) {
		return errAuthority
	}
	ids := map[string]bool{}
	ips := map[string]bool{}
	keys := map[wgtypes.Key]bool{}
	sites := map[int]bool{}
	for _, p := range append([]wire.Peer{l.Self}, l.Peers...) {
		if p.GatewaySite != nil {
			if !wire.ValidSite(p.GatewaySite) || sites[*p.GatewaySite] {
				return errAuthority
			}
			sites[*p.GatewaySite] = true
		}
		ip, err := netip.ParseAddr(p.Address)
		if err != nil || !pool.Contains(ip) || p.Address == "100.64.0.0" || p.Address == "100.127.255.254" || p.Address == "100.127.255.255" ||
			!wire.ValidEndpoint(p.Endpoint) || !network.ValidID(p.ID) || p.Key == (wgtypes.Key{}) || ips[p.Address] || ids[p.ID] || keys[p.Key] {
			return errAuthority
		}
		ids[p.ID], ips[p.Address], keys[p.Key] = true, true, true
	}
	return nil
}

func nft(script string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w (nftables)", errDevice)
	}
	return string(out), nil
}

// The timed sets expire independently of daemon liveness. A LAN grant
// admits only overlay-initiated sessions and their tracked responses.
func guard(l *wire.Lease, remove bool, g sitePlan) error {
	tables, err := nft("", "list", "tables")
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if strings.Contains("\n"+tables, "\ntable ip netbranch_lease\n") {
		old, err := nft("", "list", "table", "ip", "netbranch_lease")
		if err != nil || !strings.Contains(old, `comment "netbranch-installer-v4"`) {
			return fmt.Errorf("%w (unrecognized firewall owner)", errDevice)
		}
		b.WriteString("delete table ip netbranch_lease\n")
	}
	if !remove {
		b.WriteString("table ip netbranch_lease {\n comment \"netbranch-installer-v4\"\n")
		var live, routed []string
		if l != nil && len(l.Peers) > 0 {
			ttl := int(time.Until(l.Expires)/time.Second) - 1
			if ttl < 1 || ttl > 600 {
				return errAuthority
			}
			for _, p := range l.Peers {
				live = append(live, fmt.Sprintf("%s timeout %ds", p.Address, ttl))
				if lan, ok := g.routes[p.ID]; ok {
					routed = append(routed, fmt.Sprintf("%s timeout %ds", lan, ttl))
				}
			}
		}
		b.WriteString(" set live {\n  type ipv4_addr\n  flags timeout\n")
		if len(live) > 0 {
			fmt.Fprintf(&b, "  elements = { %s }\n", strings.Join(live, ", "))
		}
		b.WriteString(" }\n")
		if len(routed) > 0 {
			fmt.Fprintf(&b, " set sites {\n  type ipv4_addr\n  flags interval,timeout\n  elements = { %s }\n }\n", strings.Join(routed, ", "))
		}
		b.WriteString(` chain ingress {
  type filter hook input priority -15; policy accept;
`)
		owner := ""
		if g.uid != 0 {
			// A local desktop may initiate connections only as its enrolled
			// Unix user. Do not deliver inbound application requests to
			// unrelated local daemons. Keep authorized kernel ping replies.
			b.WriteString(`  iifname "netbranch6" ip saddr @live icmp type echo-request accept
  iifname "netbranch6" ct state != { established, related } drop
`)
			owner = fmt.Sprintf("meta skuid %d ", g.uid)
		}
		b.WriteString("  iifname \"netbranch6\" ip saddr @live accept\n")
		if len(routed) > 0 {
			b.WriteString("  iifname \"netbranch6\" ip saddr @sites ct state established,related accept\n")
		}
		b.WriteString(`  iifname "netbranch6" drop
 }
 chain egress {
  type filter hook output priority -15; policy accept;
`)
		if g.uid != 0 {
			b.WriteString("  oifname \"netbranch6\" ip daddr @live icmp type echo-reply ct state established accept\n")
		}
		fmt.Fprintf(&b, "  oifname \"netbranch6\" %sip daddr @live accept\n", owner)
		if len(routed) > 0 {
			fmt.Fprintf(&b, "  oifname \"netbranch6\" %sip daddr @sites accept\n", owner)
		}
		b.WriteString(`  oifname "netbranch6" drop
 }
 chain transit {
  type filter hook forward priority -15; policy accept;
`)
		if g.local.IsValid() {
			fmt.Fprintf(&b, `  iifname "netbranch6" oifname %q ip saddr @live ip daddr %s accept
  iifname %q oifname "netbranch6" ip saddr %s ip daddr @live ct state established,related accept
`, g.device, g.local, g.device, g.local)
			// If we enabled forwarding for the dedicated LAN, unrelated traffic
			// must still be unable to use it for transit.
			if g.owned {
				fmt.Fprintf(&b, "  iifname %q drop\n", g.device)
			}
		}
		b.WriteString(`  iifname "netbranch6" drop
  oifname "netbranch6" drop
 }
`)
		if g.local.IsValid() {
			fmt.Fprintf(&b, ` chain translate {
  type nat hook postrouting priority srcnat; policy accept;
  iifname "netbranch6" oifname %q ip saddr @live ip daddr %s snat to %s
 }
`, g.device, g.local, g.gateway())
		}
		b.WriteString("}\n")
	}
	if b.Len() == 0 {
		return nil
	}
	_, err = nft(b.String(), "-f", "-")
	return err
}

// Only a confirmed absence permits creating a new link or finishing withdrawal.
var errLinkAbsent = errors.New("mesh interface absent")

func (c config) link() (netlink.Link, error) {
	l, err := netlink.LinkByName(iface)
	var absent netlink.LinkNotFoundError
	if errors.As(err, &absent) {
		return nil, errLinkAbsent
	}
	if err != nil || l == nil || l.Type() != "wireguard" || l.Attrs().Alias != marker+":"+c.Installation {
		return nil, fmt.Errorf("%w (unrecognized interface owner)", errDevice)
	}
	return l, nil
}

func (c config) withdraw() error {
	if c.dns != nil {
		c.dns.clear()
	}
	if c.ready != nil {
		c.ready.Store(false)
	}
	l, err := c.link()
	if err != nil && !errors.Is(err, errLinkAbsent) {
		return err
	}
	if l != nil {
		if netlink.LinkDel(l) != nil {
			_ = guard(nil, false, sitePlan{})
			return fmt.Errorf("%w (link deletion)", errDevice)
		}
	}
	if err := c.restoreSite(); err != nil {
		return err
	}
	return guard(nil, true, sitePlan{})
}

func hostNet(ip string) *net.IPNet {
	return &net.IPNet{IP: net.ParseIP(ip).To4(), Mask: net.CIDRMask(32, 32)}
}

func (c config) apply(s *state, l *wire.Lease) error {
	if err := validate(c, s, l); err != nil {
		return err
	}
	link, err := c.link()
	if err != nil && !errors.Is(err, errLinkAbsent) {
		return err
	}
	routes, err := c.checkRoutes(link)
	if err != nil {
		return err
	}
	own := 0
	if link != nil {
		own = link.Attrs().Index
	}
	if c.GatewaySite != nil && l.Self.GatewaySite == nil {
		// An authenticated administrative withdrawal disables transit,
		// without retiring the machine or changing its original assignment.
		if link != nil {
			if os.WriteFile(forwarding(iface), []byte("0\n"), 0600) != nil {
				return errSite
			}
		}
		if err := c.restoreSite(); err != nil {
			return err
		}
		c.GatewaySite = nil
	}
	plan, err := c.planSites(l, routes, own)
	if err != nil {
		return err
	}
	if c.Role == "human" && c.uid == 0 {
		return errAuthority
	}
	plan.uid = c.uid
	if c.ready != nil {
		c.ready.Store(false)
	}
	if c.dns != nil {
		c.dns.clear()
	}
	if guard(nil, false, plan) != nil {
		return fmt.Errorf("%w (initial firewall)", errDevice)
	}
	if link == nil {
		link = &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: iface, Alias: marker + ":" + c.Installation, MTU: 1380}, LinkType: "wireguard"}
		if err := netlink.LinkAdd(link); err != nil {
			return fmt.Errorf("%w (link creation: %v)", errDevice, err)
		}
		// WireGuard's rtnl_newlink handler can ignore IFLA_IFALIAS on
		// creation. Set and verify the marker by the new interface index.
		if err := netlink.LinkSetAlias(link, marker+":"+c.Installation); err != nil {
			_ = netlink.LinkDel(link)
			return fmt.Errorf("%w (interface marker: %v)", errDevice, err)
		}
		link, err = c.link()
		if err != nil || link == nil {
			return fmt.Errorf("%w (interface identity)", errDevice)
		}
		if netlink.AddrAdd(link, &netlink.Addr{IPNet: hostNet(l.Self.Address)}) != nil {
			return fmt.Errorf("%w (IPv4 assignment)", errDevice)
		}
	}
	if err := disableIPv6(iface); err != nil {
		return err
	}
	port, _ := netip.ParseAddrPort(c.Endpoint)
	listen := int(port.Port())
	// Reconcile instead of resetting peer state on every lease renewal.
	// In particular preserve the endpoint selected by ICE or the relay.
	device, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("%w (WireGuard netlink)", errDevice)
	}
	defer device.Close()
	existing, err := device.Device(iface)
	if err != nil || existing.PublicKey != (wgtypes.Key{}) && existing.PublicKey != s.Secret.PublicKey() {
		return errDevice
	}
	old := map[wgtypes.Key]bool{}
	for _, p := range existing.Peers {
		old[p.PublicKey] = true
	}
	cfg := wgtypes.Config{}
	if existing.PublicKey == (wgtypes.Key{}) {
		cfg.PrivateKey = &s.Secret
	}
	if existing.ListenPort != listen {
		cfg.ListenPort = &listen
	}
	targets := map[string]*net.IPNet{}
	for _, p := range l.Peers {
		addr, _ := netip.ParseAddrPort(p.Endpoint)
		host := hostNet(p.Address)
		allowed := []net.IPNet{*host}
		targets[host.String()] = host
		if site, ok := plan.routes[p.ID]; ok {
			block := &net.IPNet{IP: net.IP(site.Addr().AsSlice()), Mask: net.CIDRMask(24, 32)}
			allowed = append(allowed, *block)
			targets[block.String()] = block
		}
		interval := keepalive
		peer := wgtypes.PeerConfig{PublicKey: p.Key, ReplaceAllowedIPs: true, AllowedIPs: allowed, PersistentKeepaliveInterval: &interval}
		if !old[p.Key] {
			peer.Endpoint = net.UDPAddrFromAddrPort(addr)
		}
		cfg.Peers = append(cfg.Peers, peer)
		delete(old, p.Key)
	}
	for key := range old {
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: key, Remove: true})
	}
	if c.paths != nil {
		if err := c.paths.update(l); err != nil {
			return err
		}
	}
	if device.ConfigureDevice(iface, cfg) != nil || netlink.LinkSetUp(link) != nil {
		return fmt.Errorf("%w (WireGuard configuration)", errDevice)
	}
	for _, r := range routes {
		if r.Table != unix.RT_TABLE_MAIN || r.LinkIndex != link.Attrs().Index || r.Dst == nil {
			continue
		}
		ip := r.Dst.String()
		if targets[ip] != nil {
			delete(targets, ip)
		} else if netlink.RouteDel(&r) != nil {
			return fmt.Errorf("%w (route deletion)", errDevice)
		}
	}
	for _, dst := range targets {
		route := netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK, Src: net.ParseIP(l.Self.Address).To4()}
		if netlink.RouteAdd(&route) != nil {
			return fmt.Errorf("%w (route creation)", errDevice)
		}
	}
	if err := c.enableSite(plan); err != nil {
		return err
	}
	if c.paths != nil && !c.paths.active() {
		return errAuthority
	}
	if guard(l, false, plan) != nil {
		return fmt.Errorf("%w (firewall deadline)", errDevice)
	}
	s.Address, s.Serial, s.Generation, s.Expires = l.Self.Address, l.Serial, l.Generation, l.Expires
	s.Routes = []string{}
	for _, p := range l.Peers {
		if lan, ok := plan.routes[p.ID]; ok {
			s.Routes = append(s.Routes, lan.String())
		}
	}
	if c.dns != nil {
		if err := c.dns.publish(l); err != nil {
			return err
		}
	}
	if err := c.save(s); err != nil {
		return err
	}
	if c.ready != nil {
		c.ready.Store(true)
	}
	return nil
}

func (c config) checkRoutes(link netlink.Link) ([]netlink.Route, error) {
	// A VPN can install explicit routes outside the main table. Inspect the
	// complete IPv4 inventory, but reconcile only our own main-table routes.
	all, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("%w (IPv4 inventory)", errDevice)
	}
	for _, r := range all {
		if link != nil && r.LinkIndex == link.Attrs().Index || r.Dst == nil || c.dns != nil && r.LinkIndex == c.dns.link.Attrs().Index && r.Dst.String() == dnsAddress+"/32" {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		if bits == 0 {
			continue
		}
		dst, err := netip.ParsePrefix(r.Dst.String())
		if err != nil || pool.Overlaps(dst) {
			name := fmt.Sprintf("ifindex %d", r.LinkIndex)
			if other, e := netlink.LinkByIndex(r.LinkIndex); e == nil {
				name = other.Attrs().Name
			}
			return nil, fmt.Errorf("private conflicts with IPv4 route %s on %s (table %d)", r.Dst, name, r.Table)
		}
	}
	return all, nil
}

func disableIPv6(name string) error {
	// Constrain only our own interface. IPv6 may also be compiled out
	// or disabled system-wide, in which case the knob is absent.
	disable := "/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6"
	if v, e := os.ReadFile(disable); e == nil {
		if string(v) != "1\n" && os.WriteFile(disable, []byte("1\n"), 0600) != nil {
			return fmt.Errorf("%w (IPv4-only interface)", errDevice)
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return errDevice
	}
	return nil
}
