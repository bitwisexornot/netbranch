// wireguard_linux.go|client/internal/meshagent/v6/wireguard_linux.go|rev 4.0.0
//go:build linux && !android

package v6

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/vishvananda/netlink"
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
		s.Address != "" && s.Address != l.Self.Address || !wire.SameSite(c.GatewaySite, l.Self.GatewaySite) {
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
  iifname "netbranch6" ip saddr @live accept
`)
		if len(routed) > 0 {
			b.WriteString("  iifname \"netbranch6\" ip saddr @sites ct state established,related accept\n")
		}
		b.WriteString(`  iifname "netbranch6" drop
 }
 chain egress {
  type filter hook output priority -15; policy accept;
  oifname "netbranch6" ip daddr @live accept
`)
		if len(routed) > 0 {
			b.WriteString("  oifname \"netbranch6\" ip daddr @sites accept\n")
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
func (c config) link() (netlink.Link, error) {
	l, err := netlink.LinkByName(iface)
	var absent netlink.LinkNotFoundError
	if errors.As(err, &absent) {
		return nil, nil
	}
	if err != nil || l.Type() != "wireguard" || l.Attrs().Alias != marker+":"+c.Installation {
		return nil, fmt.Errorf("%w (unrecognized interface owner)", errDevice)
	}
	return l, nil
}

func (c config) withdraw() error {
	l, err := c.link()
	if err != nil {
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
	if err != nil {
		return err
	}
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("%w (IPv4 inventory)", errDevice)
	}
	for _, r := range routes {
		if link != nil && r.LinkIndex == link.Attrs().Index || r.Dst == nil {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		if bits == 0 {
			continue
		}
		dst, err := netip.ParsePrefix(r.Dst.String())
		if err != nil || pool.Overlaps(dst) {
			return errors.New("Private conflicts with an existing IPv4 route")
		}
	}
	own := 0
	if link != nil {
		own = link.Attrs().Index
	}
	plan, err := c.planSites(l, routes, own)
	if err != nil {
		return err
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
	port, _ := netip.ParseAddrPort(c.Endpoint)
	listen := int(port.Port())
	cfg := wgtypes.Config{PrivateKey: &s.Secret, ListenPort: &listen, ReplacePeers: true}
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
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.Key, Endpoint: net.UDPAddrFromAddrPort(addr), ReplaceAllowedIPs: true, AllowedIPs: allowed})
	}
	device, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("%w (WireGuard netlink)", errDevice)
	}
	defer device.Close()
	if device.ConfigureDevice(iface, cfg) != nil || netlink.LinkSetUp(link) != nil {
		return fmt.Errorf("%w (WireGuard configuration)", errDevice)
	}
	for _, r := range routes {
		if r.LinkIndex != link.Attrs().Index || r.Dst == nil {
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
	if guard(l, false, plan) != nil {
		return fmt.Errorf("%w (firewall deadline)", errDevice)
	}
	s.Address, s.Serial, s.Generation, s.Expires = l.Self.Address, l.Serial, l.Generation, l.Expires
	return c.save(s)
}
