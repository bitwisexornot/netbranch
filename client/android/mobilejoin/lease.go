// lease.go|client/android/mobilejoin/lease.go|rev 6.1.0

package mobilejoin

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var pool = netip.MustParsePrefix("100.64.0.0/10")

func validLease(st *state, l *wire.Lease, session string) bool {
	now := time.Now()
	if l == nil || !st.Approved || l.Session != session || l.Network != st.Network ||
		l.Generation < 1 || l.Serial <= st.Serial || l.Generation < st.Generation ||
		l.Issued.After(now.Add(5*time.Second)) || l.Expires.Before(now.Add(time.Second)) ||
		!l.Expires.After(l.Issued) || l.Expires.Sub(l.Issued) > 600*time.Second ||
		l.RefreshSeconds < 1 || l.RefreshSeconds > 120 || l.MTU != 1380 ||
		l.Self.Key != st.Secret.PublicKey() || l.Self.Endpoint != st.Endpoint ||
		st.Address != "" && st.Address != l.Self.Address || l.Self.GatewaySite != nil {
		return false
	}
	ids, ips := map[string]bool{}, map[string]bool{}
	keys, sites := map[wgtypes.Key]bool{}, map[int]bool{}
	for _, peer := range append([]wire.Peer{l.Self}, l.Peers...) {
		if n := peer.GatewaySite; n != nil {
			if !wire.ValidSite(n) || sites[*n] {
				return false
			}
			sites[*n] = true
		}
		ip, err := netip.ParseAddr(peer.Address)
		if err != nil || !pool.Contains(ip) || ip.String() != peer.Address || ip == pool.Addr() ||
			peer.Address == "100.127.255.254" || peer.Address == "100.127.255.255" ||
			!network.ValidID(peer.ID) || !wire.ValidEndpoint(peer.Endpoint) ||
			peer.Key == (wgtypes.Key{}) || keys[peer.Key] || ips[peer.Address] || ids[peer.ID] {
			return false
		}
		ids[peer.ID], ips[peer.Address], keys[peer.Key] = true, true, true
	}
	return true
}

// Routing stays split. No other prefix or endpoint can arrive via browser
// input. WireGuard accepts a branch LAN only from its one authorized gateway.
func render(st *state, lease *wire.Lease) (string, string) {
	ep, _ := netip.ParseAddrPort(st.Endpoint)
	var config strings.Builder
	fmt.Fprintf(&config, "private_key=%x\nlisten_port=%d\nreplace_peers=true\n", st.Secret[:], ep.Port())
	routes := []string{pool.String()}
	for _, peer := range lease.Peers {
		fmt.Fprintf(&config, "public_key=%x\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
			peer.Key[:], peer.Endpoint, peer.Address)
		if peer.GatewaySite != nil {
			lan := wire.SiteNetwork(*peer.GatewaySite).String()
			fmt.Fprintf(&config, "allowed_ip=%s\n", lan)
			routes = append(routes, lan)
		}
	}
	return strings.Join(routes, ";"), config.String()
}

func (s *Session) install(st *state, lease *wire.Lease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || !s.p.Consent() || !time.Now().Before(lease.Expires) {
		return errConsent
	}
	if s.vpn == nil {
		s.vpn = newTunnel(s.p)
	}
	if err := s.vpn.apply(st, lease); err != nil {
		return errTunnel
	}
	st.Address, st.Serial, st.Generation = lease.Self.Address, lease.Serial, lease.Generation
	return st.save(s.p)
}
