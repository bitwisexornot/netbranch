// map.go|shared/management/networkmap/routed/map.go|rev 5.0.0

// Package routed materializes the same versioned routing policy at both
// ends of an authenticated Management stream.
package routed

import (
	"net/netip"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	pb "google.golang.org/protobuf/proto"
)

func prefixes(ips []netip.Prefix) []string {
	out := make([]string, len(ips))
	for i, p := range ips {
		out[i] = p.String()
	}
	return out
}

// Build emits no arbitrary names, SSH/VNC authorizations, default routes,
// NAT, wildcard DNS delegation or peer-to-peer client forwarding rules.
func Build(plan mesh.Plan) (*rpc.NetworkMap, []*rpc.EndpointGrant, error) {
	raw, err := plan.Encode()
	if err != nil {
		return nil, nil, err
	}
	table, err := plan.Table()
	if err != nil {
		return nil, nil, err
	}
	m := &rpc.NetworkMap{
		Serial: plan.Serial, RoutedPlan: raw,
		PeerConfig:         &rpc.PeerConfig{Address: netip.PrefixFrom(plan.Subject.Address, 32).String(), Mtu: int32(plan.MTU), LazyConnectionEnabled: plan.Role == mesh.Station},
		DNSConfig:          &rpc.DNSConfig{ServiceEnable: true},
		RemotePeersIsEmpty: len(table.Neighbors) == 0,
	}
	grants := make([]*rpc.EndpointGrant, 0, len(table.Neighbors))
	for _, peer := range table.Neighbors {
		lazy := rpc.LazyState_LazyStateLazy
		if peer.Eager {
			lazy = rpc.LazyState_LazyStateEager
		}
		m.RemotePeers = append(m.RemotePeers, &rpc.RemotePeerConfig{WgPubKey: peer.Key, AllowedIps: prefixes(peer.Allowed), LazyState: lazy})
		grants = append(grants, &rpc.EndpointGrant{PeerKey: peer.Key, Expires: peer.Until})
		var compact [][]byte
		for _, p := range peer.Allowed {
			compact = append(compact, append(p.Addr().AsSlice(), byte(p.Bits())))
		}
		for _, dir := range []rpc.RuleDirection{rpc.RuleDirection_IN, rpc.RuleDirection_OUT} {
			m.FirewallRules = append(m.FirewallRules, &rpc.FirewallRule{PolicyID: []byte(peer.ID), Protocol: rpc.RuleProtocol_ALL, Direction: dir, Action: rpc.RuleAction_ACCEPT, SourcePrefixes: compact})
		}
	}
	for _, r := range table.Routes {
		m.Routes = append(m.Routes, &rpc.Route{ID: r.RouteID, NetID: r.RouteID, Peer: r.Peer.Key, Network: r.Prefix.String(), NetworkType: 1, Metric: 100})
	}
	// Limit expansion of the compact policy into the legacy repeated source
	// ranges in the wire map. Refuse the entire map on overflow.
	budget := 1 << 16
	for _, r := range table.Transit {
		if len(r.Sources) == 0 {
			continue
		}
		budget -= len(r.Sources)
		if budget < 0 {
			return nil, nil, mesh.ErrPlan
		}
		m.RoutesFirewallRules = append(m.RoutesFirewallRules, &rpc.RouteFirewallRule{RouteID: r.RouteID, PolicyID: []byte(r.RouteID),
			Destination: r.Destination.String(), SourceRanges: prefixes(r.Sources), Action: rpc.RuleAction_ACCEPT, Protocol: rpc.RuleProtocol_ALL})
	}
	m.FirewallRulesIsEmpty = len(m.FirewallRules) == 0
	m.RoutesFirewallRulesIsEmpty = len(m.RoutesFirewallRules) == 0
	for _, d := range plan.Destinations {
		if len(d.Resolvers) == 0 {
			// Negative local authority prevents fallback for a removed zone.
			m.DNSConfig.CustomZones = append(m.DNSConfig.CustomZones, &rpc.CustomZone{Domain: d.Zone, SearchDomainDisabled: true})
			continue
		}
		g := &rpc.NameServerGroup{Domains: []string{d.Zone}}
		for _, addr := range d.Resolvers {
			g.NameServers = append(g.NameServers, &rpc.NameServer{IP: addr.String(), NSType: 1, Port: 53})
		}
		m.DNSConfig.NameServerGroups = append(m.DNSConfig.NameServerGroups, g)
	}
	return m, grants, nil
}

// Verify rederives all fields, including firewall, route ownership and DNS.
// An authenticated map with unexpected extra fields is not a v5 policy.
func Verify(m *rpc.NetworkMap, local string) (mesh.Plan, []*rpc.EndpointGrant, error) {
	p, err := mesh.Decode(m.GetRoutedPlan())
	if err != nil || p.Subject.Key != local {
		return mesh.Plan{}, nil, mesh.ErrPlan
	}
	expected, grants, err := Build(p)
	if err != nil || !pb.Equal(m, expected) {
		return mesh.Plan{}, nil, mesh.ErrPlan
	}
	return p, grants, nil
}
