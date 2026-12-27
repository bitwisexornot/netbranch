// forwarding.go|shared/mesh/forwarding.go|rev 5.0.0

package mesh

import (
	"net/netip"
	"slices"
	"strings"
)

// Neighbor binds one and only one WireGuard key to each source and
// destination. A transport switch must never change this ownership.
type Neighbor struct {
	Member
	Eager   bool
	Allowed []netip.Prefix
}

type Route struct {
	Block
	SiteID string
	Peer   Member
}

// Transit is enforced only at an elected gateway. Source prefixes and
// destination owner are explicit, including the service return direction.
type Transit struct {
	RouteID     string
	Sources     []netip.Prefix
	Destination netip.Prefix
}

type Table struct {
	Neighbors []Neighbor
	Routes    []Route
	Transit   []Transit
}

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, 32) }

func (p Plan) Table() (Table, error) {
	if err := p.Validate(); err != nil {
		return Table{}, err
	}
	entry := p.Entry()
	serving := p.Forwarding()
	var t Table
	owners := map[string]int{}
	add := func(m Member, eager bool) {
		if m == p.Subject {
			return
		}
		owners[m.Key] = len(t.Neighbors)
		t.Neighbors = append(t.Neighbors, Neighbor{Member: m, Eager: eager, Allowed: []netip.Prefix{host(m.Address)}})
	}
	for _, d := range p.Destinations {
		for i, m := range d.Candidates {
			if p.Role != Station {
				if i == 0 {
					add(m, true)
				}
			} else if i == 0 && (serving || entry.SiteID == p.CentralSiteID) || d.SiteID == p.CentralSiteID || d.SiteID == entry.SiteID {
				add(m, d.SiteID == p.CentralSiteID || entry.SiteID == p.CentralSiteID || d.SiteID == entry.SiteID)
			}
		}
	}
	localClients := make([]netip.Prefix, 0, len(p.Clients))
	for _, m := range p.Clients {
		add(m, true)
		localClients = append(localClients, host(m.Address))
	}
	var localServices, remoteServices, remoteClients []netip.Prefix
	for _, d := range p.Destinations {
		if len(d.Resolvers) == 0 {
			continue
		}
		for _, b := range d.Blocks {
			if b.Purpose == "withdrawn" {
				continue
			}
			next := entry.Candidates[0]
			if p.Role == Station {
				if !serving {
					continue
				}
				if d.SiteID == entry.SiteID {
					if b.Purpose != "return" {
						localServices = append(localServices, b.Prefix)
					}
					continue
				}
				next = d.Candidates[0]
				if b.Purpose == "return" {
					remoteClients = append(remoteClients, b.Prefix)
				} else {
					remoteServices = append(remoteServices, b.Prefix)
				}
			} else if b.Purpose == "return" {
				continue
			}
			next.Until = min(next.Until, d.Until)
			t.Routes = append(t.Routes, Route{Block: b, SiteID: d.SiteID, Peer: next})
			peer := &t.Neighbors[owners[next.Key]]
			peer.Allowed = append(peer.Allowed, b.Prefix)
		}
	}
	if len(t.Neighbors) > 4096 {
		return Table{}, ErrPlan
	}
	slices.SortFunc(t.Neighbors, func(a, b Neighbor) int { return strings.Compare(a.Key, b.Key) })
	if !serving {
		return t, nil
	}
	// A local client's request may be forwarded only to a published service.
	// Remote client and service requests terminate at local services. There
	// is no station-to-third-station transit, or client-to-client forwarding.
	toLocal := slices.Concat(localClients, remoteClients, remoteServices)
	toClients := slices.Concat(localServices, remoteServices)
	toRemote := slices.Concat(localClients, localServices)
	for _, b := range entry.Blocks {
		if b.Purpose == "service" || b.Purpose == "lan" {
			t.Transit = append(t.Transit, Transit{b.RouteID, toLocal, b.Prefix})
		}
		if b.Purpose == "return" {
			for _, c := range localClients {
				t.Transit = append(t.Transit, Transit{b.RouteID, toClients, c})
			}
		}
	}
	for _, r := range t.Routes {
		sources := toRemote
		if r.Purpose == "return" {
			sources = localServices
		}
		t.Transit = append(t.Transit, Transit{r.RouteID, sources, r.Prefix})
	}
	return t, nil
}
