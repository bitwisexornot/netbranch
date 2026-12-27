// install_linux.go|client/internal/routemanager/routed/install_linux.go|rev 5.0.0
//go:build linux && !android

package routed

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

type kernel struct {
	gate      *leaseguard.Gate
	link      netlink.Link
	name, key string
}

func open(name, key string) (platform, error) {
	parsed, err := wgtypes.ParseKey(key)
	if err != nil || parsed == (wgtypes.Key{}) || parsed.String() != key {
		return nil, fmt.Errorf("identity: %w", endpoint.ErrPolicy)
	}
	link, err := netlink.LinkByName(name)
	if err != nil || link.Type() != "wireguard" {
		return nil, ErrUnsupported
	}
	client, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	device, err := client.Device(name)
	if err != nil || device.PublicKey != parsed || device.Type != wgtypes.LinuxKernel {
		return nil, fmt.Errorf("kernel link: %w", endpoint.ErrPolicy)
	}
	guard, err := leaseguard.New(name)
	if err != nil {
		return nil, err
	}
	return &kernel{guard, link, name, key}, nil
}

func (k *kernel) stage(plan mesh.Plan) error { return k.gate.StageRouted(plan) }
func (k *kernel) suspend() error             { return k.gate.Suspend() }
func (k *kernel) close() error               { return k.gate.Close() }
func (k *kernel) publish(plan mesh.Plan, remaining time.Duration) error {
	return k.gate.AllowRouted(plan, remaining)
}

func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), 32)}
}

func (k *kernel) apply(plan mesh.Plan) error { return k.configure(plan, false) }

func (k *kernel) configure(plan mesh.Plan, verifyOnly bool) error {
	table, e := plan.Table()
	if e != nil {
		return e
	}
	link, e := netlink.LinkByName(k.name)
	if e != nil || link.Attrs().Index != k.link.Attrs().Index || link.Type() != "wireguard" || plan.Subject.Key != k.key {
		return fmt.Errorf("link changed: %w", endpoint.ErrPolicy)
	}
	addrs, e := netlink.AddrList(link, netlink.FAMILY_V4)
	if e != nil || len(addrs) != 1 || addrs[0].IPNet.String() != netip.PrefixFrom(plan.Subject.Address, 32).String() {
		return fmt.Errorf("interface address: %w", endpoint.ErrPolicy)
	}
	if plan.Forwarding() {
		value, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		if e != nil || strings.TrimSpace(string(value)) != "1" {
			return fmt.Errorf("forwarding disabled: %w", endpoint.ErrPolicy)
		}
	}
	client, e := wgctrl.New()
	if e != nil {
		return e
	}
	defer client.Close()
	dev, e := client.Device(k.name)
	if e != nil || dev.PublicKey.String() != k.key || dev.Type != wgtypes.LinuxKernel {
		return fmt.Errorf("kernel key: %w", endpoint.ErrPolicy)
	}
	var config wgtypes.Config
	desired := map[string]bool{}
	want := map[netip.Prefix]bool{}
	for _, peer := range table.Neighbors {
		key, err := wgtypes.ParseKey(peer.Key)
		if err != nil {
			return fmt.Errorf("peer key: %w", endpoint.ErrPolicy)
		}
		desired[peer.Key] = true
		update := wgtypes.PeerConfig{PublicKey: key, ReplaceAllowedIPs: true}
		for _, prefix := range peer.Allowed {
			if want[prefix] {
				return fmt.Errorf("prefix ownership: %w", endpoint.ErrPolicy)
			}
			want[prefix] = true
			update.AllowedIPs = append(update.AllowedIPs, *ipnet(prefix))
		}
		config.Peers = append(config.Peers, update)
	}
	for _, peer := range dev.Peers {
		if !desired[peer.PublicKey.String()] {
			config.Peers = append(config.Peers, wgtypes.PeerConfig{PublicKey: peer.PublicKey, Remove: true})
		}
	}
	// Preserve the transport endpoints and session state of unchanged keys.
	// Only this dedicated, authenticated interface is reconciled.
	if !verifyOnly {
		if e := client.ConfigureDevice(k.name, config); e != nil {
			return e
		}
	}
	if link.Attrs().MTU != plan.MTU {
		if verifyOnly {
			return endpoint.ErrPolicy
		}
		if err := netlink.LinkSetMTU(link, plan.MTU); err != nil {
			return err
		}
	}
	index := link.Attrs().Index
	if err := reconcile(index, want, verifyOnly); err != nil {
		return err
	}
	return verify(index, want)
}

// The fixed protocol and metric identify our routes only on the exclusively
// owned WireGuard interface. Never replace another route to win a conflict.
const (
	routeProtocol = 193
	routeMetric   = 5050
)

func owned(r netlink.Route, index int) bool {
	return r.LinkIndex == index && r.Protocol == routeProtocol && r.Priority == routeMetric &&
		r.Table == unix.RT_TABLE_MAIN && r.Scope == netlink.SCOPE_LINK && r.Type == unix.RTN_UNICAST &&
		r.Dst != nil && len(r.Gw) == 0 && len(r.MultiPath) == 0
}

func reconcile(index int, want map[netip.Prefix]bool, verifyOnly bool) error {
	routes, e := netlink.RouteList(nil, netlink.FAMILY_V4)
	if e != nil {
		return e
	}
	present := map[netip.Prefix]bool{}
	var obsolete []netlink.Route
	for _, r := range routes {
		if r.Dst == nil {
			if r.LinkIndex == index {
				return fmt.Errorf("default route: %w", endpoint.ErrPolicy)
			}
			continue
		}
		p, e := netip.ParsePrefix(r.Dst.String())
		if e != nil {
			return fmt.Errorf("route prefix: %w", endpoint.ErrPolicy)
		}
		if owned(r, index) {
			if want[p] {
				present[p] = true
			} else {
				obsolete = append(obsolete, r)
			}
			continue
		}
		if r.LinkIndex == index {
			return fmt.Errorf("foreign route: %w", endpoint.ErrPolicy)
		}
		if p.Bits() > 0 {
			for w := range want {
				if w.Overlaps(p) {
					return mesh.ErrOverlap
				}
			}
		}
	}
	if verifyOnly {
		if len(obsolete) > 0 || len(present) != len(want) {
			return endpoint.ErrPolicy
		}
		return nil
	}
	for _, r := range obsolete {
		if e := netlink.RouteDel(&r); e != nil {
			return e
		}
	}
	for p := range want {
		if present[p] {
			continue
		}
		route := netlink.Route{LinkIndex: index, Dst: ipnet(p), Family: netlink.FAMILY_V4, Scope: netlink.SCOPE_LINK,
			Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Priority: routeMetric, Protocol: routeProtocol}
		if e := netlink.RouteAdd(&route); e != nil {
			return e
		}
	}
	return nil
}

func verify(index int, want map[netip.Prefix]bool) error {
	// This profile supports only the ordinary Linux ruleset. Refuse any
	// policy redirect, nonstandard table or suppressor until it can be
	// validated explicitly for all routed sources and destinations.
	rules, e := netlink.RuleList(netlink.FAMILY_V4)
	if e != nil || len(rules) != 3 {
		return fmt.Errorf("rule count: %w", endpoint.ErrPolicy)
	}
	expected := map[int]int{0: unix.RT_TABLE_LOCAL, 32766: unix.RT_TABLE_MAIN, 32767: unix.RT_TABLE_DEFAULT}
	for _, r := range rules {
		table, ok := expected[r.Priority]
		if !ok || table != r.Table || r.Src != nil || r.Dst != nil || r.IifName != "" || r.OifName != "" || r.Mark != 0 || r.Invert {
			return fmt.Errorf("policy rule: %w", endpoint.ErrPolicy)
		}
		delete(expected, r.Priority)
	}
	routes, e := netlink.RouteList(nil, netlink.FAMILY_V4)
	if e != nil {
		return e
	}
	seen := map[netip.Prefix]bool{}
	for _, r := range routes {
		if r.LinkIndex != index {
			continue
		}
		if !owned(r, index) {
			return fmt.Errorf("route ownership: %w", endpoint.ErrPolicy)
		}
		p, e := netip.ParsePrefix(r.Dst.String())
		if e != nil || seen[p] || !want[p] {
			return fmt.Errorf("route prefix: %w", endpoint.ErrPolicy)
		}
		seen[p] = true
	}
	if len(seen) != len(want) {
		return fmt.Errorf("route count: %w", endpoint.ErrPolicy)
	}
	for p := range want {
		chosen, e := netlink.RouteGet(net.IP(p.Addr().AsSlice()))
		if e != nil || len(chosen) != 1 || chosen[0].LinkIndex != index || len(chosen[0].Gw) != 0 {
			return fmt.Errorf("route lookup: %w", endpoint.ErrPolicy)
		}
	}
	return nil
}
