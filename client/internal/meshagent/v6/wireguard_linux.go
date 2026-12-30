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
		s.Address != "" && s.Address != l.Self.Address {
		return errAuthority
	}
	ids := map[string]bool{}
	ips := map[string]bool{}
	keys := map[wgtypes.Key]bool{}
	for _, p := range append([]wire.Peer{l.Self}, l.Peers...) {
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

// guard limits both directions independently of daemon liveness. Only
// host-to-host IPv4 traffic is authorized. This table never permits forwarding.
func guard(l *wire.Lease, remove bool) error {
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
		b.WriteString(`table ip netbranch_lease {
 comment "netbranch-installer-v4"
 set live {
  type ipv4_addr
  flags timeout
`)
		if l != nil && len(l.Peers) > 0 {
			ttl := int(time.Until(l.Expires)/time.Second) - 1
			if ttl < 1 || ttl > 600 {
				return errAuthority
			}
			elements := make([]string, 0, len(l.Peers))
			for _, p := range l.Peers {
				elements = append(elements, fmt.Sprintf("%s timeout %ds", p.Address, ttl))
			}
			fmt.Fprintf(&b, "  elements = { %s }\n", strings.Join(elements, ", "))
		}
		b.WriteString(` }
 chain ingress {
  type filter hook input priority -15; policy accept;
  iifname "netbranch6" ip saddr @live accept
  iifname "netbranch6" drop
 }
 chain egress {
  type filter hook output priority -15; policy accept;
  oifname "netbranch6" ip daddr @live accept
  oifname "netbranch6" drop
 }
 chain transit {
  type filter hook forward priority -15; policy accept;
  iifname "netbranch6" drop
  oifname "netbranch6" drop
 }
}
`)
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
			_ = guard(nil, false)
			return fmt.Errorf("%w (link deletion)", errDevice)
		}
	}
	return guard(nil, true)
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
	if guard(nil, false) != nil {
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
	targets := map[string]bool{}
	for _, p := range l.Peers {
		addr, _ := netip.ParseAddrPort(p.Endpoint)
		cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.Key, Endpoint: net.UDPAddrFromAddrPort(addr), ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{*hostNet(p.Address)}})
		targets[p.Address] = true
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
		ip := r.Dst.IP.String()
		if targets[ip] {
			delete(targets, ip)
		} else if netlink.RouteDel(&r) != nil {
			return fmt.Errorf("%w (route deletion)", errDevice)
		}
	}
	for ip := range targets {
		route := netlink.Route{LinkIndex: link.Attrs().Index, Dst: hostNet(ip), Scope: netlink.SCOPE_LINK}
		if netlink.RouteAdd(&route) != nil {
			return fmt.Errorf("%w (route creation)", errDevice)
		}
	}
	if guard(l, false) != nil {
		return fmt.Errorf("%w (firewall deadline)", errDevice)
	}
	s.Address, s.Serial, s.Generation, s.Expires = l.Self.Address, l.Serial, l.Generation, l.Expires
	return c.save(s)
}
