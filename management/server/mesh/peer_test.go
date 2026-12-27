// peer_test.go|management/server/mesh/peer_test.go|rev 5.0.0

package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Exercise the real TLS handler, key proof, topology signature and receipt.
// Replace only the database command with one deterministic grant and map.
func TestAuthenticatedTopologyExchange(t *testing.T) {
	id := func() string {
		x, err := network.NewID()
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	key := func() wgtypes.Key {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	const origin = "https://example.com"
	pub, seed, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k := key()
	c := network.TopologyClient{NetworkID: id(), ClusterID: id(), AuthorityID: id(), PeerID: id(), GrantGeneration: id(),
		BootID: id(), SessionID: id(), WireGuardPrivate: k, ManagementKey: pub, Roots: x509.NewCertPool(), MTU: 1380}
	s := Store{c: Config{Member: origin, NetworkID: c.NetworkID, ClusterID: c.ClusterID}, topologyKey: seed}
	now, site, gateway := time.Now().Unix(), id(), id()
	plan := network.Plan{Contract: network.Contract, SchemaVersion: network.SchemaVersion, NetworkID: c.NetworkID, CentralSiteID: site,
		Generation: 1, Serial: 2, Issued: now, Deadline: now + 15, MTU: c.MTU, Role: network.Human, Overlay: netip.MustParsePrefix("100.90.0.0/16"),
		Subject: network.Member{ID: c.PeerID, SiteID: site, Key: k.PublicKey().String(), Address: netip.MustParseAddr("10.40.0.2"), Until: now + 15},
		Destinations: []network.Destination{{Until: now + 15, SiteID: site, Zone: "central.example.org",
			Resolvers:  []netip.Addr{netip.MustParseAddr("172.22.0.2"), netip.MustParseAddr("172.22.0.3")},
			Blocks:     []network.Block{{RouteID: id(), Purpose: "return", Prefix: netip.MustParsePrefix("10.40.0.0/24")}, {RouteID: id(), Purpose: "service", Prefix: netip.MustParsePrefix("172.22.0.0/24")}},
			Candidates: []network.Member{{ID: gateway, SiteID: site, Key: key().PublicKey().String(), Address: netip.MustParseAddr("100.90.0.1"), Until: now + 15}}}}}
	expected := network.SignedTopology{Plan: plan, ClusterID: c.ClusterID, Origin: origin, AuthorityID: c.AuthorityID, PeerID: c.PeerID, GrantGeneration: c.GrantGeneration,
		Session: network.PlanSession{BootID: c.BootID, SessionID: c.SessionID, MTU: c.MTU}, Epoch: 1, Cursor: 7, Challenge: strings.Repeat("a", 64),
		Gateways: []network.GatewayEndpoint{{ID: gateway, Address: "192.0.2.10"}}}
	receipt, err := expected.Receipt()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(s.handler(func(_ context.Context, r network.PeerRequest, caller wgtypes.Key) (any, error) {
		if caller != k.PublicKey() || r.AuthorityID != expected.AuthorityID || r.PeerID != expected.PeerID || r.Generation != expected.GrantGeneration ||
			r.Session == nil || *r.Session != expected.Session {
			return nil, ErrDenied
		}
		if r.Action == "fetch" && r.Receipt == nil {
			return expected, nil
		}
		if r.Action == "ack" && r.Receipt != nil && *r.Receipt == receipt {
			return struct{}{}, nil
		}
		return nil, ErrDenied
	}))
	server.Config.ConnContext = withPeerConnection
	server.StartTLS()
	defer server.Close()
	c.Roots.AddCert(server.Certificate())
	c.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	got, err := c.Fetch(t.Context(), origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Acknowledge(t.Context(), origin, got, c.BootID, c.SessionID); err != nil {
		t.Fatal(err)
	}
	c.WireGuardPrivate = key()
	if _, err = c.Fetch(t.Context(), origin); !errors.Is(err, network.ErrDenied) {
		t.Fatalf("unbound peer returned %v", err)
	}
	c.ManagementKey = make(ed25519.PublicKey, ed25519.PublicKeySize)
	if _, err = c.Identity(t.Context(), origin); !errors.Is(err, network.ErrIdentity) {
		t.Fatalf("unknown signer returned %v", err)
	}
}
