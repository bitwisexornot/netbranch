// machine.go|shared/management/client/machine.go|rev 4.3.0
package client

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/shared/machine"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	pb "google.golang.org/protobuf/proto"
)

type machineLogin struct {
	mu      sync.Mutex
	request *rpc.LoginRequest
	stamp   int64
	loginNS int64
}

func (c *GrpcClient) MachineAuthenticated() bool {
	c.device.mu.Lock()
	defer c.device.mu.Unlock()
	return c.device.request != nil
}

func machineDenied() error {
	return status.Error(codes.PermissionDenied, "machine credential required")
}
func (c *GrpcClient) machineProof(ctx context.Context, method string, server wgtypes.Key, body []byte, prior int64) (context.Context, int64, error) {
	key := c.key.PublicKey()
	credential, e := machine.Load(key[:])
	if errors.Is(e, machine.ErrNotEnrolled) {
		if prior != 0 || c.MachineAuthenticated() {
			return ctx, 0, machineDenied()
		}
		return ctx, 0, nil
	}
	if e != nil || method != machine.Login && prior == 0 {
		return ctx, 0, machineDenied()
	}
	if !c.secureTransport {
		return ctx, 0, machineDenied()
	}
	if enrolled, e := machine.Enrolled(key[:], "https://"+c.serverURL); e != nil || !enrolled {
		return ctx, 0, machineDenied()
	}
	now := time.Now()
	proof := credential.Sign(method, key.String(), server.String(), body, prior, now)
	return metadata.AppendToOutgoingContext(ctx, machine.Header, proof), now.UnixNano(), nil
}

// The first stream consumes the accepted login. A reconnect must prove the
// certificate in a fresh Login before sending another Sync. Nothing from a
// previous human registration, including its JWT, can enter this retry path.
func (c *GrpcClient) machineSync(ctx context.Context, server wgtypes.Key, body []byte) (context.Context, error) {
	c.device.mu.Lock()
	request, stamp := c.device.request, c.device.stamp
	c.device.stamp = 0
	c.device.mu.Unlock()
	if request == nil {
		return ctx, nil
	}
	if stamp == 0 {
		if _, e := c.login(ctx, pb.Clone(request).(*rpc.LoginRequest)); e != nil {
			return ctx, e
		}
		c.device.mu.Lock()
		stamp = c.device.stamp
		c.device.stamp = 0
		c.device.mu.Unlock()
	}
	if stamp == 0 {
		return ctx, machineDenied()
	}
	out, _, e := c.machineProof(ctx, machine.Sync, server, body, stamp)
	return out, e
}
