// local_linux.go|client/internal/routemanager/routed/local_linux.go|rev 5.0.0
//go:build linux && !android

package routed

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/vishvananda/netlink"
)

// LocalZone is an operator-provisioned station record set. No route,
// authorization or record can be imported from a previous remote map.
type LocalZone struct {
	Zone     string                `toml:"zone"`
	LAN      string                `toml:"interface"`
	Services netip.Prefix          `toml:"service_prefix"`
	Hosts    map[string]netip.Addr `toml:"hosts"`
}

func (z LocalZone) Valid() bool {
	if !dnsName(z.Zone) || !mesh.ValidSlug(z.LAN) || z.LAN == "lo" || len(z.LAN) > 15 ||
		!z.Services.Addr().IsPrivate() || mesh.ValidatePrefix(z.Services) != nil || z.Services.Bits() > 30 ||
		len(z.Hosts) == 0 || len(z.Hosts) > 128 {
		return false
	}
	for name, ip := range z.Hosts {
		if !mesh.ValidSlug(name) || len(name)+1+len(z.Zone) > 253 || !z.Services.Contains(ip) ||
			ip == z.Services.Addr() || !z.Services.Contains(ip.Next()) {
			return false
		}
	}
	return true
}

// A newly authorized entry must agree with the locally commissioned
// allocation. A foreign zone or an overlapping return route is never adopted.
func (z LocalZone) Matches(p mesh.Plan) bool {
	d := p.Entry()
	if p.Role != mesh.Station || d.Zone != z.Zone {
		return false
	}
	for _, b := range d.Blocks {
		if b.Purpose == "service" {
			return b.Prefix == z.Services
		}
	}
	return false
}

func (z LocalZone) OnLAN() bool {
	if !z.Valid() {
		return false
	}
	link, e := net.InterfaceByName(z.LAN)
	if e != nil || link.Flags&net.FlagUp == 0 || link.Flags&net.FlagLoopback != 0 {
		return false
	}
	for _, ip := range z.Hosts {
		routes, e := netlink.RouteGet(net.IP(ip.AsSlice()))
		if e != nil || len(routes) != 1 || routes[0].LinkIndex != link.Index || len(routes[0].Gw) != 0 || len(routes[0].MultiPath) != 0 {
			return false
		}
	}
	return true
}

func (z LocalZone) records() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "server:\n  local-zone: %s. static\n", z.Zone)
	names := make([]string, 0, len(z.Hosts))
	for name := range z.Hosts {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&b, "  local-data: \"%s.%s. 0 IN A %s\"\n", name, z.Zone, z.Hosts[name])
	}
	return b.Bytes()
}

// LocalOnly replaces *all* leased forwarding zones. Explicit zero TTL
// answers prevent these locally provisioned names from persisting in caches.
func (d *ResolvedDNS) LocalOnly(ctx context.Context, z LocalZone) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lock == nil || !d.owns(z.Zone) || !localResolver() || !z.OnLAN() {
		return errDNS
	}
	roots, e := guardRoots()
	if e != nil || !slices.Equal(roots, d.parents) {
		return errDNS
	}
	if e = d.replace(ctx, z.records()); e != nil {
		return e
	}
	d.order = []string{z.Zone}
	got, e := d.observe(ctx)
	if e != nil || len(got.CustomZones) != 1 || got.CustomZones[0].Domain != z.Zone || len(got.NameServerGroups) != 0 {
		return errDNS
	}
	data, e := control(ctx, "list_local_data")
	if e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		domain := strings.TrimSuffix(f[0], ".")
		if !d.owns(domain) {
			continue
		}
		name, ok := strings.CutSuffix(domain, "."+z.Zone)
		if !ok || len(f) != 5 || f[1] != "0" || f[2] != "IN" || f[3] != "A" || seen[name] || z.Hosts[name].String() != f[4] {
			return errDNS
		}
		seen[name] = true
	}
	if len(seen) != len(z.Hosts) {
		return errDNS
	}
	return nil
}
