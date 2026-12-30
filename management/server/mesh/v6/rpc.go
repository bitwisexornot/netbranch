// rpc.go|management/server/mesh/v6/rpc.go|rev 4.0.0

package v6

import (
	"context"
	"errors"
	"time"

	envelope "github.com/bitwisexornot/netbranch/shared/management/proto"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const protocolVersion = 6

type rpcServer struct {
	rpc.UnimplementedManagementServer
	core *Coordinator
}

// RPC exposes the typed service without binding a socket or registering
// any legacy management methods. The caller owns ingress and TLS.
func (c *Coordinator) RPC() rpc.ManagementServer {
	return &rpcServer{core: c}
}

// Report a bounded set of statuses. Database, authority and encryption
// errors can contain sensitive detail and never cross the RPC boundary.
func rpcError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	switch {
	case errors.Is(err, ErrDenied):
		return status.Error(codes.PermissionDenied, "request denied")
	case errors.Is(err, ErrPending):
		return status.Error(codes.FailedPrecondition, "approval pending")
	case errors.Is(err, ErrConflict):
		return status.Error(codes.Aborted, "operation conflict")
	default:
		return status.Error(codes.Unavailable, "coordinator unavailable")
	}
}

func (s *rpcServer) GetServerKey(ctx context.Context, _ *envelope.Empty) (*rpc.ServerKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	info, err := s.core.Discover(ctx)
	if err != nil {
		return nil, rpcError(ctx, err)
	}
	return &rpc.ServerKey{Version: protocolVersion, Origin: info.Origin, NetworkId: info.Network,
		WgPubKey: info.PublicKey.String(), Challenge: info.Challenge, ExpiresAt: timestamppb.New(info.ExpiresAt)}, nil
}

func (s *rpcServer) exchange(ctx context.Context, method string, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	if in.GetVersion() != protocolVersion || len(in.GetWgPubKey()) != 44 {
		return nil, rpcError(ctx, ErrDenied)
	}
	key, err := wgtypes.ParseKey(in.WgPubKey)
	if err != nil || key.String() != in.WgPubKey {
		return nil, rpcError(ctx, ErrDenied)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Each handler supplies a literal method name. The core compares it
	// against the authenticated request before consuming the challenge.
	result, err := s.core.Exchange(ctx, method, key, in.Body)
	if err != nil {
		return nil, rpcError(ctx, err)
	}
	return &envelope.EncryptedMessage{Version: protocolVersion, WgPubKey: s.core.key.PublicKey().String(), Body: result}, nil
}

func (s *rpcServer) BeginJoin(ctx context.Context, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	return s.exchange(ctx, "BeginJoin", in)
}

func (s *rpcServer) FinishJoin(ctx context.Context, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	return s.exchange(ctx, "FinishJoin", in)
}

func (s *rpcServer) Sync(in *envelope.EncryptedMessage, stream grpc.ServerStreamingServer[envelope.EncryptedMessage]) error {
	first, err := s.exchange(stream.Context(), "Sync", in)
	if err != nil {
		return err
	}
	// One authenticated snapshot, followed by clean EOF. Additional frames
	// require a subscription mechanism and independent lease renewal.
	return stream.Send(first)
}
