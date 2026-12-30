// site_linux.go|client/internal/meshagent/v6/site_linux.go|rev 6.0.1
//go:build linux && !android

package v6

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var errSite = errors.New("site gateway requires its assigned .254/24 on a dedicated, directly connected IPv4 LAN")
var safeLink = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,14}$`)

type sitePlan struct {
	uid    uint32                  // nonzero for the active attended desktop only
	routes map[string]netip.Prefix // peer ID to remote LAN
	local  netip.Prefix
	device string
	index  int
	owned  bool
}

func (g sitePlan) gateway() string {
	a := g.local.Addr().As4()
	a[3] = 254
	return netip.AddrFrom4(a).String()
}

func forwarding(name string) string {
	return "/proc/sys/net/ipv4/conf/" + name + "/forwarding"
}
func lanDevice(name string) bool {
	return safeLink.MatchString(name) && name != iface && name != "all" && name != "default" && name != "lo"
}
func (c config) marker() string   { return filepath.Join(c.Directory, "gateway-forwarding") }
func (g sitePlan) record() string { return fmt.Sprintf("%s %d %s\n", g.device, g.index, g.local) }

// Resolve the LAN from its assigned address on every refresh. Never accept
// an interface name, arbitrary route, or gateway IP from the remote service.
func (c config) localSite() (sitePlan, error) {
	g := sitePlan{routes: make(map[string]netip.Prefix)}
	if c.GatewaySite == nil {
		return g, nil
	}
	if c.Role != "machine" || !wire.ValidSite(c.GatewaySite) {
		return g, errSite
	}
	g.local = wire.SiteNetwork(*c.GatewaySite)
	addr, _ := netip.ParseAddrPort(c.Endpoint)
	if g.local.Contains(addr.Addr()) {
		return g, errSite
	}
	addresses, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return g, errSite
	}
	for _, a := range addresses {
		if a.IP.String() != g.gateway() {
			continue
		}
		bits, _ := a.Mask.Size()
		link, e := netlink.LinkByIndex(a.LinkIndex)
		if g.device != "" || bits != 24 || e != nil || link.Attrs().Flags&net.FlagUp == 0 || link.Attrs().Flags&net.FlagLoopback != 0 {
			return g, errSite
		}
		g.device, g.index = link.Attrs().Name, a.LinkIndex
	}
	if !lanDevice(g.device) {
		return g, errSite
	}
	f, err := os.ReadFile(forwarding(g.device))
	if err != nil || string(f) != "0\n" && string(f) != "1\n" {
		return g, errSite
	}
	record, err := os.ReadFile(c.marker())
	if err != nil && !errors.Is(err, os.ErrNotExist) || err == nil && string(record) != g.record() {
		return g, errSite
	}
	g.owned = err == nil || string(f) == "0\n"
	return g, nil
}

// Only interfaces explicitly authorized for routing can be changed. The
// guard is already in place when these writes occur. No global sysctl.
func (c config) enableSite(g sitePlan) error {
	if !g.local.IsValid() {
		return nil
	}
	if g.owned {
		if _, err := os.Lstat(c.marker()); errors.Is(err, os.ErrNotExist) {
			file, e := os.OpenFile(c.marker(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				return errSite
			}
			_, e = file.WriteString(g.record())
			if e == nil {
				e = file.Sync()
			}
			if file.Close() != nil || e != nil {
				return errSite
			}
		} else if err != nil {
			return errSite
		}
		if os.WriteFile(forwarding(g.device), []byte("1\n"), 0600) != nil {
			return errSite
		}
	}
	if os.WriteFile(forwarding(iface), []byte("1\n"), 0600) != nil {
		return errSite
	}
	return nil
}

func (c config) restoreSite() error {
	body, err := os.ReadFile(c.marker())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	fields := strings.Fields(string(body))
	if err != nil || len(fields) != 3 || !lanDevice(fields[0]) {
		return errSite
	}
	index, err := strconv.Atoi(fields[1])
	if err != nil || index < 1 {
		return errSite
	}
	link, err := netlink.LinkByIndex(index)
	var absent netlink.LinkNotFoundError
	if errors.As(err, &absent) {
		return os.Remove(c.marker())
	}
	if err != nil || link.Attrs().Name != fields[0] {
		return errSite
	}
	site, err := netip.ParsePrefix(fields[2])
	if err != nil || !site.Addr().Is4() || site != wire.SiteNetwork(int(site.Addr().As4()[2])) {
		return errSite
	}
	if os.WriteFile(forwarding(fields[0]), []byte("0\n"), 0600) != nil {
		return errSite
	}
	return os.Remove(c.marker())
}

func (c config) planSites(l *wire.Lease, routes []netlink.Route, own int) (sitePlan, error) {
	g, err := c.localSite()
	if err != nil {
		return g, err
	}
	localRoute := !g.local.IsValid()
	for _, r := range routes {
		if r.LinkIndex == g.index && g.index > 0 && r.Dst != nil && r.Dst.String() == g.local.String() && r.Scope == netlink.SCOPE_LINK && r.Gw == nil {
			localRoute = true
		}
	}
	if !localRoute {
		return g, errSite
	}
	for _, p := range l.Peers {
		if p.GatewaySite == nil {
			continue
		}
		prefix := wire.SiteNetwork(*p.GatewaySite)
		local := false
		for _, r := range routes {
			if own > 0 && r.LinkIndex == own || r.Dst == nil {
				continue
			}
			existing, e := netip.ParsePrefix(r.Dst.String())
			if e != nil {
				return g, errDevice
			}
			if existing.Bits() == 0 || !existing.Overlaps(prefix) {
				continue
			}
			if existing == prefix && r.Scope == netlink.SCOPE_LINK && r.Gw == nil && r.Protocol == unix.RTPROT_KERNEL {
				// Roaming devices keep their direct, kernel-owned connected /24.
				local = true
				continue
			}
			return g, fmt.Errorf("%w (existing route overlaps site %s)", errDevice, prefix)
		}
		if local {
			continue
		}
		for _, peer := range append([]wire.Peer{l.Self}, l.Peers...) {
			endpoint, _ := netip.ParseAddrPort(peer.Endpoint)
			if prefix.Contains(endpoint.Addr()) {
				return g, fmt.Errorf("%w (site captures endpoint)", errDevice)
			}
		}
		g.routes[p.ID] = prefix
	}
	return g, nil
}
