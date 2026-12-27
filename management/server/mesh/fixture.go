// fixture.go|management/server/mesh/fixture.go|rev 5.0.0
//go:build integration

package mesh

import (
	"context"
	"crypto/ed25519"
	"net"
	"net/http"
	"net/url"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// FixturePeerConnection is the ConnContext for the test-only peer listener.
func FixturePeerConnection(ctx context.Context, c net.Conn) context.Context {
	return withPeerConnection(ctx, c)
}

// FixturePeerHandler exercises the production peer handshake, channel binding,
// command decoding and signed responses in a disposable lab. Only readiness
// and the injected command executor stand in for persistent control state.
// Neither the administrative API nor the site manager is exposed here.
func FixturePeerHandler(origin, networkID, clusterID string, signer ed25519.PrivateKey,
	execute func(context.Context, network.PeerRequest, wgtypes.Key) (any, error)) http.Handler {
	u, err := url.Parse(origin)
	if err != nil || !network.ValidOrigin(origin) || !network.ValidID(networkID) ||
		!network.ValidID(clusterID) || networkID == clusterID || len(signer) != ed25519.PrivateKeySize || execute == nil {
		return http.NotFoundHandler()
	}
	store := Store{c: Config{Member: origin, NetworkID: networkID, ClusterID: clusterID}, topologyKey: signer}
	peer := store.handler(execute)
	ready, _ := Canonical(map[string]any{"cluster_id": clusterID, "network_id": networkID,
		"contract": network.Contract, "schema_version": network.SchemaVersion, "ready": true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case network.PeerIdentityPath, network.PeerCommandPath:
			peer.ServeHTTP(w, r)
		case "/v5/ready":
			if r.TLS == nil || r.Host != u.Host || r.TLS.ServerName != u.Hostname() ||
				r.Method != http.MethodGet || r.RequestURI != r.URL.Path || r.ContentLength != 0 {
				problem(w, ErrInvalid)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(ready)
		default:
			http.NotFound(w, r)
		}
	})
}
