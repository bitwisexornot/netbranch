// agent_linux.go|client/internal/routemanager/routed/agent_linux.go|rev 5.0.1
//go:build linux && !android

package routed

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

// Managed owns the device and the namespace gate for one serialized agent.
// The gate outlives individual grants, server connections and DNS instances.
type Managed struct {
	layout    mesh.Plan
	endpoints map[string]netip.AddrPort
	steady    bool
	*kernel
	alias    string
	private  wgtypes.Key
	port     int
	targets  map[string]netip.AddrPort
	prior    *rpc.EndpointFrame
	lastWall time.Time
	lastBoot time.Duration
}

func NewManaged(name, installation string, private wgtypes.Key, listen int, denied []netip.Prefix) (*Managed, error) {
	if !mesh.ValidID(installation) || private == (wgtypes.Key{}) || listen < 0 || listen > 65535 {
		return nil, fmt.Errorf("identity: %w", endpoint.ErrPolicy)
	}
	m := &Managed{kernel: &kernel{name: name, key: private.PublicKey().String()}, alias: "netbranch-5.0/" + installation, private: private, port: listen}
	// Never install a drop hook on a pre-existing unrelated interface.
	if _, _, err := m.owned(); err != nil {
		return nil, err
	}
	gate, err := leaseguard.NewRouted(name, denied)
	if err != nil {
		return nil, err
	}
	m.gate = gate
	if err := m.Withdraw(); err != nil {
		_ = gate.Close()
		return nil, err
	}
	return m, nil
}

// A missing link is normal before installation and after withdrawal.
func (m *Managed) owned() (netlink.Link, bool, error) {
	link, err := netlink.LinkByName(m.name)
	if err != nil {
		var absent netlink.LinkNotFoundError
		if errors.As(err, &absent) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if link.Type() != "wireguard" || link.Attrs().Alias != m.alias ||
		m.link != nil && link.Attrs().Index != m.link.Attrs().Index {
		return nil, false, fmt.Errorf("link ownership: %w", endpoint.ErrPolicy)
	}
	return link, true, nil
}

// Withdraw shuts the gate first. Deleting only our owned link also removes
// the private key, every peer and the associated host and prefix routes.
func (m *Managed) Withdraw() error {
	m.forgetLayout()
	closed := m.gate.Suspend()
	link, present, err := m.owned()
	if err == nil && present {
		err = netlink.LinkDel(link)
	}
	if err == nil {
		m.link = nil
		m.lastWall = time.Time{}
		m.lastBoot = 0
	}
	return errors.Join(closed, err)
}

func (m *Managed) Close() error {
	err := m.Withdraw()
	clear(m.private[:])
	return errors.Join(err, m.gate.Close())
}

// Install materializes a verified coordinator snapshot on the existing
// endpoint contract. The wire acknowledgment follows successful local
// readback. Targets are keyed by the exact gateway public key in that map.
func (m *Managed) Install(ctx context.Context, b endpoint.Binding, h *rpc.EndpointHello, plan mesh.Plan, epoch, cursor uint64, targets map[string]netip.AddrPort, dns DNS) error {
	if b.Key != m.key || dns == nil || !endpoint.RoutedHello(h) {
		return fmt.Errorf("endpoint binding: %w", endpoint.ErrPolicy)
	}
	network, frame, err := endpoint.IssueRouted(h, m.key, plan, m.prior.GetSequence()+1, epoch, cursor, time.Now())
	if err != nil {
		return err
	}
	m.targets = targets
	defer func() { m.targets = nil }()
	installer := Installer{binding: b, hello: h, prior: m.prior, dns: dns, link: m, lastWall: m.lastWall, lastBoot: m.lastBoot}
	receipt, err := installer.Apply(ctx, network, frame)
	if err != nil {
		m.forgetLayout()
		return err
	}
	if !endpoint.MatchesReceipt(frame, receipt, m.key, time.Now()) {
		m.forgetLayout()
		return errors.Join(fmt.Errorf("receipt mismatch: %w", endpoint.ErrPolicy), m.suspend())
	}
	m.prior = frame
	m.lastWall, m.lastBoot = installer.lastWall, installer.lastBoot
	return nil
}

func (m *Managed) forgetLayout() {
	m.steady = false
	m.layout = mesh.Plan{}
	m.endpoints = nil
}

// The installer invokes stage only after checking the signed frame and
// serial. Keep a still-authorized previous gate while checking an unchanged
// layout. The final policy replaces the entire nftables table atomically.
// Anything else, including a different public target, uses the closed path.
func (m *Managed) stage(p mesh.Plan) error {
	m.steady = m.link != nil && maps.Equal(m.endpoints, m.targets) &&
		m.layout.SameRoutes(p, time.Now().Add(250*time.Millisecond))
	// p belongs to the installer, decoded independently of the caller.
	m.layout = p
	m.endpoints = maps.Clone(m.targets)
	if m.steady {
		return nil
	}
	return m.kernel.stage(p)
}

func (m *Managed) apply(p mesh.Plan) error {
	if (p.Role == mesh.Station) != (m.port != 0) {
		return fmt.Errorf("role and port: %w", endpoint.ErrPolicy)
	}
	_, present, err := m.owned()
	if err != nil {
		return err
	}
	if !present && m.steady {
		return endpoint.ErrPolicy
	}
	if !present {
		attrs := netlink.NewLinkAttrs()
		attrs.Name, attrs.MTU = m.name, p.MTU
		fresh := &netlink.Wireguard{LinkAttrs: attrs}
		if err := netlink.LinkAdd(fresh); err != nil {
			return err
		}
		// WireGuard may ignore IFLA_IFALIAS on RTM_NEWLINK. Claim only the
		// new, down device by index, before loading a key or any IP address.
		if fresh.Index <= 0 {
			return fmt.Errorf("new link index: %w", endpoint.ErrPolicy)
		}
		created, err := netlink.LinkByIndex(fresh.Index)
		if err != nil || created.Type() != "wireguard" || created.Attrs().Name != m.name ||
			created.Attrs().Alias != "" || created.Attrs().Flags&net.FlagUp != 0 {
			return fmt.Errorf("new link changed: %w", endpoint.ErrPolicy)
		}
		if err := netlink.LinkSetAlias(created, m.alias); err != nil {
			return errors.Join(err, netlink.LinkDel(created))
		}
		m.link = created
		link, present, err := m.owned()
		if err != nil || !present {
			return fmt.Errorf("new link ownership: %w", endpoint.ErrPolicy)
		}
		m.link = link
		wg, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer wg.Close()
		if err := wg.ConfigureDevice(m.name, wgtypes.Config{PrivateKey: &m.private, ListenPort: &m.port, ReplacePeers: true}); err != nil {
			return err
		}
		// IN6_ADDR_GEN_MODE_NONE. There is no IPv6 publication in this contract.
		if err := netlink.LinkSetIP6AddrGenMode(link, 1); err != nil {
			return err
		}
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipnet(netip.PrefixFrom(p.Subject.Address, 32))}); err != nil {
			return err
		}
		if err := netlink.LinkSetUp(link); err != nil {
			return err
		}
	} else if m.link == nil {
		return fmt.Errorf("unclaimed interface: %w", endpoint.ErrPolicy)
	}
	if err := m.kernel.configure(p, m.steady); err != nil {
		return err
	}
	return m.transport(p)
}

func (m *Managed) transport(p mesh.Plan) error {
	table, err := p.Table()
	if err != nil {
		return err
	}
	local := make(map[string]bool, len(p.Clients))
	for _, c := range p.Clients {
		local[c.Key] = true
	}
	if len(m.targets) != len(table.Neighbors)-len(local) {
		return fmt.Errorf("neighbor count: %w", endpoint.ErrPolicy)
	}
	keep := map[string]time.Duration{}
	var updates wgtypes.Config
	for _, neighbor := range table.Neighbors {
		// Only authenticated roaming can establish a local client's endpoint.
		if local[neighbor.Key] {
			continue
		}
		target := m.targets[neighbor.Key]
		if !target.IsValid() || target.Port() == 0 || !target.Addr().Is4() || !target.Addr().IsGlobalUnicast() {
			return fmt.Errorf("peer target: %w", endpoint.ErrPolicy)
		}
		routes, err := netlink.RouteGet(net.IP(target.Addr().AsSlice()))
		if err != nil || len(routes) != 1 || routes[0].LinkIndex <= 0 || routes[0].LinkIndex == m.link.Attrs().Index {
			return fmt.Errorf("underlay path: %w", endpoint.ErrPolicy)
		}
		public, err := wgtypes.ParseKey(neighbor.Key)
		if err != nil {
			return fmt.Errorf("transport key: %w", endpoint.ErrPolicy)
		}
		var interval time.Duration
		if neighbor.Eager {
			interval = 10 * time.Second
		}
		keep[neighbor.Key] = interval
		updates.Peers = append(updates.Peers, wgtypes.PeerConfig{PublicKey: public, UpdateOnly: true, Endpoint: net.UDPAddrFromAddrPort(target), PersistentKeepaliveInterval: &interval})
	}
	wg, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer wg.Close()
	if !m.steady && len(updates.Peers) > 0 {
		if err := wg.ConfigureDevice(m.name, updates); err != nil {
			return err
		}
	}
	dev, err := wg.Device(m.name)
	if err != nil || dev.ListenPort == 0 || m.port != 0 && dev.ListenPort != m.port || dev.FirewallMark != 0 {
		return fmt.Errorf("local socket: %w", endpoint.ErrPolicy)
	}
	for _, peer := range dev.Peers {
		key := peer.PublicKey.String()
		if local[key] {
			continue
		}
		want, ok := m.targets[key]
		if !ok || peer.Endpoint == nil || peer.Endpoint.AddrPort() != want || peer.PersistentKeepaliveInterval != keep[key] {
			return fmt.Errorf("remote socket: %w", endpoint.ErrPolicy)
		}
	}
	return nil
}
