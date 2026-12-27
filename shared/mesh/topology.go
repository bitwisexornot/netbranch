// topology.go|shared/mesh/topology.go|rev 5.0.0

package mesh

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrTopology    = errors.New("invalid mesh topology")
	ErrUnavailable = errors.New("mesh assignment unavailable")
	ErrPlan        = errors.New("invalid routed mesh plan")
)

// Inventory is one consistent, committed snapshot. Exclusions come from
// external ledgers and local discovery. They need not be mutually disjoint.
type Inventory struct {
	NetworkID     string
	Generation    uint64
	CentralSiteID string
 SingleCentral bool
	Overlay       netip.Prefix
	Exclusions    []netip.Prefix
	Sites         []Site
}

type Site struct {
	ID, Slug, Label, LocationLabel, EntryOrigin, PrivateZone, Status string
	Revision                                                         uint64
	Resolvers                                                        [2]netip.Addr
	Prefixes                                                         []Allocation
	Gateways                                                         []Gateway
}

type Allocation struct {
	RouteID string
	Purpose string
	Prefix  netip.Prefix
	Retired bool
}

type Gateway struct {
	ID, InstallationID, Arm, FaultDomain, WireGuardKey string
	OverlayAddress                                     netip.Addr
	HealthUntil                                        time.Time
	ObservedRevision, Generation                       uint64
	Enabled                                            bool
}

type Role string

const (
	Human   Role = "human"
	Machine Role = "machine"
	Station Role = "station"
)

// Attachment is a verified authority grant, never an enrollment request.
// For a station ID is the gateway ID. Address is exact, including for a
// roaming client. CertificateUntil also bounds unattended authorizations.
type Attachment struct {
	ID, SiteID, Key              string
	Address                      netip.Addr
	Role                         Role
	GrantUntil, CertificateUntil time.Time
}

type Network struct {
	id, central string
	generation  uint64
	overlay     netip.Prefix
	sites       []Site
	keys        map[string]bool
	addresses   map[netip.Addr]bool
}

func validKey(s string) bool {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return len(s) == 44 && err == nil && len(b) == 32 && string(b) != string(make([]byte, 32))
}

func label(s string) bool {
	return s != "" && len(s) <= 256 && utf8.ValidString(s) && s == strings.TrimSpace(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func within(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

func (s Site) allocation(purpose string) netip.Prefix {
	for _, a := range s.Prefixes {
		if !a.Retired && a.Purpose == purpose {
			return a.Prefix
		}
	}
	return netip.Prefix{}
}

func hostIn(p netip.Prefix, a netip.Addr) bool {
	if !p.Contains(a) || !a.Is4() {
		return false
	}
	if p.Bits() >= 31 {
		return true
	}
	return a != p.Addr() && start(netip.PrefixFrom(a, 32)) != start(p)+size(p.Bits())-1
}

// Compile freezes a validated snapshot before any site's exports are used.
// Even inactive allocations and disabled gateway addresses remain reserved.
func Compile(in Inventory) (*Network, error) {
	if !ValidID(in.NetworkID) || !ValidID(in.CentralSiteID) || in.Generation == 0 || ValidatePrefix(in.Overlay) != nil || len(in.Sites) == 0 || len(in.Sites) > 4096 {
		return nil, ErrTopology
	}
	n := &Network{id: in.NetworkID, central: in.CentralSiteID, generation: in.Generation, overlay: in.Overlay, keys: map[string]bool{}, addresses: map[netip.Addr]bool{}}
	ids := map[string]bool{in.NetworkID: true}
	unique := func(s string) bool {
		if !ValidID(s) || ids[s] {
			return false
		}
		ids[s] = true
		return true
	}
	prefixes := []netip.Prefix{in.Overlay}
	names := map[string]bool{}
	central := false
	for _, s := range in.Sites {
		if !unique(s.ID) || !ValidSlug(s.Slug) || !label(s.Label) || !label(s.LocationLabel) || !ValidOrigin(s.EntryOrigin) ||
			!validName(s.PrivateZone) || names[s.Slug] || names[s.EntryOrigin] || s.Revision == 0 || len(s.Gateways) > 2 {
			return nil, ErrTopology
		}
		for _, other := range n.sites {
			if within(s.PrivateZone, other.PrivateZone) || within(other.PrivateZone, s.PrivateZone) {
				return nil, ErrTopology
			}
		}
		names[s.Slug], names[s.EntryOrigin] = true, true
		s.Prefixes, s.Gateways = slices.Clone(s.Prefixes), slices.Clone(s.Gateways)
		slices.SortFunc(s.Prefixes, func(a, b Allocation) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
		slices.SortFunc(s.Gateways, func(a, b Gateway) int { return strings.Compare(a.Arm, b.Arm) })
		counts := map[string]int{}
		for _, a := range s.Prefixes {
			if !unique(a.RouteID) {
				return nil, ErrTopology
			}
			switch a.Purpose {
			case "service", "return", "lan":
				if ValidatePrefix(a.Prefix) != nil {
					return nil, ErrPrefix
				}
			case "reserved":
			default:
				return nil, ErrTopology
			}
			if !a.Retired {
				counts[a.Purpose]++
			}
			prefixes = append(prefixes, a.Prefix)
		}
		if counts["service"] > 1 || counts["return"] > 1 {
			return nil, ErrTopology
		}
		for i, g := range s.Gateways {
			if !unique(g.ID) || !unique(g.InstallationID) || !validKey(g.WireGuardKey) || n.keys[g.WireGuardKey] ||
				!hostIn(in.Overlay, g.OverlayAddress) || n.addresses[g.OverlayAddress] ||
				(g.Arm != "A" && g.Arm != "B") || !label(g.FaultDomain) ||
				i > 0 && (s.Gateways[i-1].Arm == g.Arm || s.Gateways[i-1].FaultDomain == g.FaultDomain) {
				return nil, ErrTopology
			}
			n.keys[g.WireGuardKey], n.addresses[g.OverlayAddress] = true, true
		}
		if s.Status == "active" {
			services := s.allocation("service")
			if counts["service"] != 1 || counts["return"] != 1 || len(s.Gateways) == 0 ||
				s.Resolvers[0] == s.Resolvers[1] || !hostIn(services, s.Resolvers[0]) || !hostIn(services, s.Resolvers[1]) {
				return nil, ErrTopology
			}
			if s.ID == in.CentralSiteID {
				if !in.SingleCentral && len(s.Gateways) != 2 {
					return nil, ErrTopology
				}
				central = true
			}
		}
		n.sites = append(n.sites, s)
	}
	if !central {
		return nil, ErrTopology
	}
	if err := ValidateReservations(prefixes); err != nil {
		return nil, err
	}
	for _, x := range in.Exclusions {
		if !x.IsValid() || x != x.Masked() || x.Addr().Is4In6() {
			return nil, ErrPrefix
		}
		for _, p := range prefixes {
			if x.Overlaps(p) {
				return nil, fmt.Errorf("%w: underlay %s and allocation %s", ErrOverlap, x, p)
			}
		}
	}
	for _, s := range n.sites {
		name, _, _ := strings.Cut(strings.TrimPrefix(s.EntryOrigin, "https://"), ":")
		for _, zone := range n.sites {
			if within(name, zone.PrivateZone) {
				return nil, ErrTopology
			}
		}
	}
	slices.SortFunc(n.sites, func(a, b Site) int { return strings.Compare(a.ID, b.ID) })
	return n, nil
}

func (n *Network) eligible(s Site, now time.Time) []Gateway {
	var candidates []Gateway
	if s.Status == "active" {
		for _, g := range s.Gateways {
			// Gateway verification advances independently of site renames,
            // sibling verification and the mesh-wide allocation generation.
            if g.Enabled && g.Generation > 0 && g.ObservedRevision > 0 && g.ObservedRevision <= s.Revision && g.HealthUntil.Unix() > now.Unix() {
				candidates = append(candidates, g)
			}
		}
	}
	return candidates
}
