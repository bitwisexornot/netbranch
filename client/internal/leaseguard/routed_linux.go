// routed_linux.go|client/internal/leaseguard/routed_linux.go|rev 5.0.1
//go:build linux && !android

package leaseguard

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

// Both policies use the same atomic table replacement and independent wall
// and elapsed cutoffs. No prefix is admitted by the direct-only policy.
type restriction interface {
	build(*nftables.Conn, *nftables.Table) error
	restrict(*nftables.Conn, *nftables.Table, *nftables.Chain, expr.MetaKey, []byte, []byte)
}

type routedPolicy struct {
	index                  uint32
	plan                   mesh.Plan
	table                  mesh.Table
	remaining              time.Duration
	ends                   map[netip.Prefix]int64
	expires                map[int64]*nftables.Set
	input, output, transit string
	name                   []byte
}

// Read back the entire cryptokey routing table. An unexpected add, missing
// prefix, stale owner or empty placeholder peer cannot be acknowledged.
func checkWG(dev *wgtypes.Device, plan mesh.Plan, table mesh.Table) bool {
	if dev == nil || dev.Type != wgtypes.LinuxKernel || dev.PublicKey.String() != plan.Subject.Key || len(dev.Peers) != len(table.Neighbors) {
		return false
	}
	expected := map[string]map[netip.Prefix]bool{}
	for _, n := range table.Neighbors {
		expected[n.Key] = map[netip.Prefix]bool{}
		for _, p := range n.Allowed {
			expected[n.Key][p] = true
		}
	}
	for _, peer := range dev.Peers {
		key := peer.PublicKey.String()
		ips := expected[key]
		if ips == nil || len(ips) != len(peer.AllowedIPs) {
			return false
		}
		for _, ip := range peer.AllowedIPs {
			ones, bits := ip.Mask.Size()
			a, ok := netip.AddrFromSlice(ip.IP)
			p := netip.PrefixFrom(a.Unmap(), ones)
			if !ok || bits != 32 || !ips[p] {
				return false
			}
			delete(ips, p)
		}
		delete(expected, key)
	}
	return len(expected) == 0
}

// AllowRouted is called only after suspending the old gate and confirming
// the staged route, rule and split DNS readbacks. Any failure leaves it shut.
func (g *Gate) AllowRouted(plan mesh.Plan, remaining time.Duration) (err error) {
	if g == nil || g.lock == nil {
		return errGate
	}
	defer func() {
		if err != nil && g.Suspend() != nil {
			err = errGate
		}
	}()
	table, e := plan.Table()
	if e != nil || time.Now().Unix() < plan.Issued || remaining > mesh.PolicyHorizon {
		return errGate
	}
	intf, e := net.InterfaceByName(g.name)
	if e != nil || intf.MTU != plan.MTU || intf.Flags&net.FlagUp == 0 {
		return errGate
	}
	client, e := wgctrl.New()
	if e != nil {
		return errGate
	}
	defer client.Close()
	dev, e := client.Device(g.name)
	if e != nil || !checkWG(dev, plan, table) {
		return errGate
	}
	until := time.Unix(plan.Deadline, 0).Add(-250 * time.Millisecond)
	remaining = min(remaining-250*time.Millisecond, time.Until(until))
	if remaining < time.Millisecond {
		return ErrPolicyWindow
	}
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, g.name)
	policy := &routedPolicy{index: uint32(intf.Index), plan: plan, table: table, remaining: remaining, name: name,
		ends: map[netip.Prefix]int64{}, expires: map[int64]*nftables.Set{}}
	if err := g.install(until, remaining, policy); err != nil {
		return err
	}
	if !time.Now().Before(until) {
		return ErrPolicyWindow
	}
	return nil
}

// Secure routed prefixes against public underlay fallback, even when route
// reconciliation is interrupted. Local LANs at their owning station stay on
// their existing interfaces. A suspended gate keeps these negative rules.
func (g *Gate) StageRouted(plan mesh.Plan) error {
	protected, err := RoutedPrefixes(plan)
	if g == nil || g.lock == nil || err != nil {
		return errGate
	}
	g.protected = protected
	return g.Suspend()
}

// NewRouted restores the last durable negative routes before any stale
// interface is touched. Reboot must never restore a positive grant.
func NewRouted(name string, protected []netip.Prefix) (*Gate, error) {
	if len(protected) > 65536 {
		return nil, errGate
	}
	for _, p := range protected {
		if mesh.ValidatePrefix(p) != nil {
			return nil, errGate
		}
	}
	return newGate(name, slices.Clone(protected))
}

func RoutedPrefixes(plan mesh.Plan) ([]netip.Prefix, error) {
	if plan.Validate() != nil {
		return nil, errGate
	}
	protected := []netip.Prefix{plan.Overlay}
	for _, d := range plan.Destinations {
		for _, b := range d.Blocks {
			if plan.Role == mesh.Station && d.SiteID == plan.Subject.SiteID && (b.Purpose == "service" || b.Purpose == "lan") {
				continue
			}
			protected = append(protected, b.Prefix)
		}
	}
	return protected, nil
}

func addrMatch(offset uint32, p netip.Prefix) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: net.CIDRMask(p.Bits(), 32), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Addr().AsSlice()},
	}
}

func (g *Gate) blockFallback(conn *nftables.Conn, t *nftables.Table, c *nftables.Chain, name, marker []byte) {
	for _, p := range g.protected {
		rules := []expr.Any{&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: name}}
		rules = append(rules, addrMatch(16, p)...)
		rules = append(rules, &expr.Verdict{Kind: expr.VerdictDrop})
		conn.AddRule(&nftables.Rule{Table: t, Chain: c, Exprs: rules, UserData: marker})
	}
}

func (p *routedPolicy) admit(offset uint32, a netip.Prefix) []expr.Any {
	rules := addrMatch(offset, a)
	if end := p.ends[a]; end > 0 && end < p.plan.Deadline {
		set := p.expires[end]
		cutoff := time.Unix(end, 0).Add(-250 * time.Millisecond)
		rules = append(rules,
			&expr.Immediate{Register: 1, Data: p.name},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Meta{Key: nftMetaTimeNS, Register: 1},
			&expr.Byteorder{SourceRegister: 1, DestRegister: 2, Op: expr.ByteorderHton, Len: 8, Size: 8},
			&expr.Cmp{Op: expr.CmpOpLt, Register: 2, Data: binaryutil.BigEndian.PutUint64(uint64(cutoff.UnixNano()))})
	}
	return rules
}

func (p *routedPolicy) build(conn *nftables.Conn, t *nftables.Table) error {
	for _, n := range p.table.Neighbors {
		p.ends[netip.PrefixFrom(n.Address, 32)] = n.Until
	}
	for _, r := range p.table.Routes {
		p.ends[r.Prefix] = r.Peer.Until
	}
	for _, end := range p.ends {
		if end == p.plan.Deadline || p.expires[end] != nil {
			continue
		}
		set := &nftables.Set{Table: t, Name: fmt.Sprintf("before_%d", end), KeyType: nftables.TypeIFName, HasTimeout: true}
		ttl := min(p.remaining, time.Until(time.Unix(end, 0).Add(-250*time.Millisecond)), p.remaining-time.Duration(p.plan.Deadline-end)*time.Second)
		var values []nftables.SetElement
		if ttl >= time.Millisecond {
			values = []nftables.SetElement{{Key: p.name, Timeout: ttl}}
		}
		if err := conn.AddSet(set, values); err != nil {
			return err
		}
		p.expires[end] = set
	}
	chain := func(name string) *nftables.Chain { return conn.AddChain(&nftables.Chain{Name: name, Table: t}) }
	rule := func(c *nftables.Chain, checks []expr.Any, v expr.VerdictKind, target string) {
		conn.AddRule(&nftables.Rule{Table: t, Chain: c, Exprs: append(checks, &expr.Verdict{Kind: v, Chain: target})})
	}
	local := netip.PrefixFrom(p.plan.Subject.Address, 32)
	for _, input := range []bool{true, false} {
		from, to := uint32(12), uint32(16)
		name := "mesh_input"
		if !input {
			from, to = to, from
			name = "mesh_output"
		}
		c := chain(name)
		if input {
			p.input = name
		} else {
			p.output = name
		}
		for _, n := range p.table.Neighbors {
			for _, a := range n.Allowed {
				checks := append(p.admit(from, a), addrMatch(to, local)...)
				rule(c, checks, expr.VerdictReturn, "")
			}
		}
		rule(c, nil, expr.VerdictDrop, "")
	}
	transit := chain("mesh_transit")
	p.transit = transit.Name
	// Filter ordinary SSH only on ingress from this mesh to a local
	// service or LAN. A listed host must still pass normal source, route,
	// interface and deadline checks below. Host login remains with sshd.
	if p.plan.Forwarding() {
		ssh := chain("mesh_openssh")
		for _, a := range p.plan.OpenSSH {
			rule(ssh, addrMatch(16, netip.PrefixFrom(a, 32)), expr.VerdictReturn, "")
		}
		rule(ssh, nil, expr.VerdictDrop, "")
		rule(transit, []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.name},
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: p.name},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(22)},
		}, expr.VerdictJump, ssh.Name)
	}
	// Share equal source lists across destinations. Each destination must
	// pass its own cutoff, then exactly one source must also match.
	type group struct {
		sources []netip.Prefix
		name    string
	}
	var groups []group
	for _, r := range p.table.Transit {
		if len(r.Sources) == 0 {
			continue
		}
		var name string
		for _, g := range groups {
			if slices.Equal(r.Sources, g.sources) {
				name = g.name
				break
			}
		}
		if name == "" {
			name = fmt.Sprintf("mesh_src_%d", len(groups))
			groups = append(groups, group{r.Sources, name})
			src := chain(name)
			for _, a := range r.Sources {
				checks := p.admit(12, a)
				// Plain LAN traffic may only claim this station's services.
				// Authenticated remote and client sources must arrive on WG.
				op := expr.CmpOpNeq
				if p.ends[a] > 0 {
					op = expr.CmpOpEq
				}
				checks = append(checks, &expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1}, &expr.Cmp{Op: op, Register: 1, Data: p.name})
				rule(src, checks, expr.VerdictReturn, "")
			}
			rule(src, nil, expr.VerdictDrop, "")
		}
		checks := p.admit(16, r.Destination)
		op := expr.CmpOpNeq
		if p.ends[r.Destination] > 0 {
			op = expr.CmpOpEq
		}
		checks = append(checks, &expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1}, &expr.Cmp{Op: op, Register: 1, Data: p.name})
		rule(transit, checks, expr.VerdictGoto, name)
	}
	rule(transit, nil, expr.VerdictDrop, "")
	return nil
}

func (p *routedPolicy) restrict(conn *nftables.Conn, t *nftables.Table, c *nftables.Chain, key expr.MetaKey, name, marker []byte) {
	field, target := expr.MetaKeyIIF, p.input
	if key == expr.MetaKeyOIFNAME {
		field, target = expr.MetaKeyOIF, p.output
	}
	if c.Name == "guard_forward" {
		target = p.transit
	}
	scoped := func(v ...expr.Any) {
		rules := []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name}}
		conn.AddRule(&nftables.Rule{Table: t, Chain: c, Exprs: append(rules, v...), UserData: marker})
	}
	if !bytes.Equal(p.name, name) {
		scoped(&expr.Verdict{Kind: expr.VerdictDrop})
		return
	}
	scoped(&expr.Meta{Key: field, Register: 1}, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(p.index)}, &expr.Verdict{Kind: expr.VerdictDrop})
	scoped(&expr.Verdict{Kind: expr.VerdictJump, Chain: target})
}
