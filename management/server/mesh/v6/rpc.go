// rpc.go|management/server/mesh/v6/rpc.go|rev 4.0.0

package v6

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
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

func (s *rpcServer) Login(ctx context.Context, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	return s.exchange(ctx, "Login", in)
}
func (s *rpcServer) ReceiptStatus(ctx context.Context, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	return s.exchange(ctx, "ReceiptStatus", in)
}
func (s *rpcServer) Acknowledge(ctx context.Context, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	return s.exchange(ctx, "Acknowledge", in)
}
func (s *rpcServer) Logout(ctx context.Context, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	return s.exchange(ctx, "Logout", in)
}

// Sync authenticates one request. Every subsequent frame is independently
// encrypted, carries the same challenge, and advances the persisted serial.
// The stream lifetime is independent of each bounded database operation.
func (s *rpcServer) Sync(in *envelope.EncryptedMessage, stream grpc.ServerStreamingServer[envelope.EncryptedMessage]) error {
	ctx := stream.Context()
	if in.GetVersion() != protocolVersion || len(in.GetWgPubKey()) != 44 {
		return rpcError(ctx, ErrDenied)
	}
	key, err := wgtypes.ParseKey(in.WgPubKey)
	if err != nil || key.String() != in.WgPubKey {
		return rpcError(ctx, ErrDenied)
	}
	child, cancel := context.WithTimeout(ctx, 30*time.Second)
	req, err := s.core.receive(child, "Sync", key, in.Body)
	cancel()
	if err != nil {
		return rpcError(ctx, err)
	}
	if !network.ValidID(req.Join) || req.Receipt != nil || req.GatewaySite != nil || req.Invitation != "" || req.Endpoint != "" || req.Label != "" {
		return rpcError(ctx, ErrDenied)
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		child, cancel := context.WithTimeout(ctx, 30*time.Second)
		lease, err := s.core.lease(child, key, *req)
		cancel()
		if err != nil {
			return rpcError(ctx, err)
		}
		data, err := json.Marshal(Reply{Join: req.Join, Challenge: req.Challenge, Operation: req.Operation, Lease: lease})
		if err != nil {
			return rpcError(ctx, err)
		}
		body, err := encryption.Encrypt(data, key, s.core.key)
		if err != nil {
			return rpcError(ctx, err)
		}
		if err := stream.Send(&envelope.EncryptedMessage{Version: protocolVersion, WgPubKey: s.core.key.PublicKey().String(), Body: body}); err != nil {
			return err
		}
		refresh := time.Now().Add(time.Duration(lease.RefreshSeconds) * time.Second)
		for {
			select {
			case <-ctx.Done():
				return status.FromContextError(ctx.Err()).Err()
			case <-tick.C:
			}
			child, cancel := context.WithTimeout(ctx, 30*time.Second)
			var generation, serial int64
			var enabled, revoked, accepted, failed, fresh bool
			err = s.core.db.QueryRowContext(child, `SELECT n.generation,n.enabled,a.revoked,d.serial,
                d.applied IS TRUE,d.applied IS FALSE,
                coalesce(m.checked_at,a.checked_at)>clock_timestamp()-interval '60 seconds'
                FROM netbranch_v6.network n JOIN netbranch_v6.admission a ON n.id=a.network
                JOIN netbranch_v6.delivery d ON d.admission=a.id LEFT JOIN netbranch_v6.machine m ON m.admission=a.id
                WHERE n.id=$1 AND a.id=$2`, s.core.networkID, req.Join).Scan(&generation, &enabled, &revoked, &serial, &accepted, &failed, &fresh)
			cancel()
			if err != nil {
				return rpcError(ctx, ErrUnavailable)
			}
			if !enabled || revoked {
				return rpcError(ctx, ErrDenied)
			}
			if serial != lease.Serial || failed {
				return rpcError(ctx, ErrConflict)
			}
			if !accepted {
				if time.Since(lease.Issued) > 30*time.Second {
					return status.Error(codes.DeadlineExceeded, "map acknowledgement expired")
				}
				continue
			}
			if generation != lease.Generation || time.Now().After(refresh) {
				break
			}
			if !fresh {
				child, cancel := context.WithTimeout(ctx, 30*time.Second)
				err = s.core.refresh(child, key, *req)
				cancel()
				if err != nil {
					return rpcError(ctx, err)
				}
			}
		}
	}
}
