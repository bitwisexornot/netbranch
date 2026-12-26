// machine.go|management/internals/shared/grpc/machine.go|rev 4.3.0
package grpc

import (
	"context"
	"github.com/bitwisexornot/netbranch/management/server/auth"
	"github.com/bitwisexornot/netbranch/management/server/authority"
	"github.com/bitwisexornot/netbranch/shared/machine"
	"google.golang.org/grpc/metadata"
)

// Fail closed on duplicate headers, including duplicate empty proofs.
func (s *Server) machineRequest(ctx context.Context, method, key string, body []byte, authKey, sshKey string) (context.Context, error) {
	values := metadata.ValueFromIncomingContext(ctx, machine.Header)
	if len(values) == 0 {
		return ctx, nil
	}
	manager, ok := s.authManager.(auth.PeerManager)
	if !ok || len(values) != 1 || values[0] == "" {
		return ctx, deniedPeer()
	}
	server, e := s.secretsManager.GetWGKey()
	if e != nil {
		return ctx, unavailablePeer()
	}
	q, stop := context.WithTimeout(ctx, syncSessionCheckTimeout)
	defer stop()
	m, e := manager.Authority().ProveMachine(q, method, key, server.PublicKey().String(), body, values[0], authKey, sshKey)
	if e != nil {
		return ctx, peerAuthorityError(e)
	}
	return m.Bind(ctx), nil
}
func isMachine(ctx context.Context) bool { return authority.Machine(ctx) != nil }
