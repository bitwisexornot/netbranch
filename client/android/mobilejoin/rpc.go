// rpc.go|client/android/mobilejoin/rpc.go|rev 6.1.0

package mobilejoin

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	envelope "github.com/bitwisexornot/netbranch/shared/management/proto"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func dialer(p Platform) *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: func(_, _ string, raw syscall.RawConn) error {
		return exclude(p, raw)
	}}
}

func exclude(p Platform, raw syscall.RawConn) error {
	var ok bool
	if err := raw.Control(func(fd uintptr) { ok = p.ExcludeSocket(int64(fd)) }); err != nil || !ok {
		return errTunnel
	}
	return nil
}

func connect(p Platform, origin string) (*grpc.ClientConn, error) {
	host := strings.TrimPrefix(origin, "https://")
	return grpc.NewClient("passthrough:///"+serverAddr(origin), grpc.WithNoProxy(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: host})),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer(p).DialContext(ctx, "tcp4", addr)
		}))
}

type coordinator struct {
	p   Platform
	api rpc.ManagementClient
	st  *state
}

func failure(err error) error {
	switch status.Code(err) {
	case codes.FailedPrecondition:
		return errPending
	case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument, codes.Aborted:
		return errDenied
	default:
		return errOffline
	}
}

func (c coordinator) prepare(ctx context.Context, r *wire.Request) (*envelope.EncryptedMessage, error) {
	child, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	info, err := c.api.GetServerKey(child, &envelope.Empty{})
	if err != nil {
		return nil, failure(err)
	}
	if info == nil || info.Version != 6 || info.Origin != c.st.Origin || !network.ValidID(info.NetworkId) ||
		info.ExpiresAt.CheckValid() != nil || !time.Now().Before(info.ExpiresAt.AsTime()) ||
		time.Until(info.ExpiresAt.AsTime()) > 35*time.Second {
		return nil, errDenied
	}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(info.Challenge)
	if err != nil || len(challenge) != 32 || len(info.Challenge) != 43 {
		return nil, errDenied
	}
	pub, err := wgtypes.ParseKey(info.WgPubKey)
	if err != nil || pub == (wgtypes.Key{}) || pub.String() != info.WgPubKey || pub == c.st.Secret.PublicKey() {
		return nil, errDenied
	}
	if c.st.Network == "" {
		c.st.Network, c.st.Server = info.NetworkId, pub
		if err := c.st.save(c.p); err != nil {
			return nil, err
		}
	}
	if c.st.Server != pub || c.st.Network != info.NetworkId {
		return nil, errDenied
	}
	r.Installation, r.Network, r.Challenge = c.st.Installation, c.st.Network, info.Challenge
	if r.Operation == "" {
		r.Operation, err = network.NewID()
		if err != nil {
			return nil, errState
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, errState
	}
	body, err := encryption.Encrypt(data, pub, c.st.Secret)
	if err != nil || len(body) > 4096 {
		return nil, errDenied
	}
	return &envelope.EncryptedMessage{Version: 6, WgPubKey: c.st.Secret.PublicKey().String(), Body: body}, nil
}

func (c coordinator) decode(r wire.Request, packet *envelope.EncryptedMessage) (wire.Reply, error) {
	var out wire.Reply
	if packet.GetVersion() != 6 || packet.GetWgPubKey() != c.st.Server.String() {
		return out, errDenied
	}
	data, err := encryption.Decrypt(packet.Body, c.st.Server, c.st.Secret)
	if err != nil || json.Unmarshal(data, &out) != nil || out.Challenge != r.Challenge ||
		out.Operation != r.Operation || !network.ValidID(out.Join) || r.Join != "" && r.Join != out.Join {
		return wire.Reply{}, errDenied
	}
	return out, nil
}

func (c coordinator) call(ctx context.Context, req wire.Request) (wire.Reply, error) {
	child, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	packet, err := c.prepare(child, &req)
	if err != nil {
		return wire.Reply{}, err
	}
	var result *envelope.EncryptedMessage
	switch req.Method {
	case "BeginJoin":
		result, err = c.api.BeginJoin(child, packet)
	case "FinishJoin":
		result, err = c.api.FinishJoin(child, packet)
	case "Acknowledge":
		result, err = c.api.Acknowledge(child, packet)
	case "Logout":
		result, err = c.api.Logout(child, packet)
	default:
		return wire.Reply{}, errState
	}
	if err != nil {
		return wire.Reply{}, failure(err)
	}
	return c.decode(req, result)
}

type frame struct {
	packet *envelope.EncryptedMessage
	err    error
}

func (s *Session) follow(c coordinator) error {
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	req := wire.Request{Method: "Sync", Join: c.st.Join}
	packet, err := c.prepare(ctx, &req)
	if err != nil {
		return err
	}
	stream, err := c.api.Sync(ctx, packet)
	if err != nil {
		return failure(err)
	}
	incoming := make(chan frame)
	go func() {
		for {
			p, e := stream.Recv()
			select {
			case <-ctx.Done():
				return
			case incoming <- frame{p, e}:
			}
			if e != nil {
				return
			}
		}
	}()
	// Preserve both a wall-clock and elapsed-time cutoff. Expiry cancels
	// potentially blocked acknowledgements and removes the descriptor.
	expiry := time.Now().Add(30 * time.Second)
	deadline := time.AfterFunc(30*time.Second, s.Stop)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return errOffline
		case <-tick.C:
			if !s.p.Consent() || !time.Now().Before(expiry) {
				return errConsent
			}
		case next := <-incoming:
			if next.err != nil {
				return failure(next.err)
			}
			reply, err := c.decode(req, next.packet)
			if err != nil || !validLease(c.st, reply.Lease, req.Operation) {
				return errDenied
			}
			lease := reply.Lease
			expiry = lease.Expires
			deadline.Reset(min(time.Until(expiry), time.Duration(lease.RefreshSeconds+30)*time.Second))
			if err = s.install(c.st, lease); err != nil {
				return err
			}
			if _, err = c.call(ctx, wire.Request{Method: "Acknowledge", Join: req.Join,
				Receipt: &wire.Receipt{Generation: lease.Generation, Serial: lease.Serial, Applied: true}}); err != nil {
				return err
			}
			if ctx.Err() != nil || !s.p.Consent() || !time.Now().Before(expiry) {
				return errConsent
			}
			s.p.NotifyState("active", c.st.Origin, "", "")
		}
	}
}
