// rpc_test.go|management/server/mesh/v6/rpc_test.go|rev 4.0.0

package v6

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	envelope "github.com/bitwisexornot/netbranch/shared/management/proto"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// This test client models the loopback side of the HTTPS proxy. The expected
// identity is independently supplied, never learned from a cleartext reply.
type deviceFixture struct {
	ctx             context.Context
	client          rpc.ManagementClient
	key             wgtypes.Key
	network, origin string
}

func loopbackRPC(t *testing.T, c *Coordinator) deviceFixture {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(8192))
	rpc.RegisterManagementServer(server, c.RPC())
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})
	conn, err := grpc.NewClient("passthrough:///"+listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithNoProxy())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return deviceFixture{t.Context(), rpc.NewManagementClient(conn), c.key.PublicKey(), c.networkID, c.binding.Origin}
}

func (d deviceFixture) prepare(ctx context.Context, req *Request, client wgtypes.Key) (*envelope.EncryptedMessage, error) {
	hello, err := d.client.GetServerKey(ctx, &envelope.Empty{})
	if err != nil {
		return nil, err
	}
	if hello.Version != 6 || hello.Origin != d.origin || hello.NetworkId != d.network ||
		hello.WgPubKey != d.key.String() || len(hello.Challenge) != 43 || hello.ExpiresAt.CheckValid() != nil ||
		!hello.ExpiresAt.AsTime().After(time.Now()) || time.Until(hello.ExpiresAt.AsTime()) > 30*time.Second {
		return nil, errors.New("unexpected discovery response")
	}
	req.Challenge = hello.Challenge
	req.Network = hello.NetworkId
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	sealed, err := encryption.Encrypt(raw, d.key, client)
	if err != nil {
		return nil, err
	}
	return &envelope.EncryptedMessage{Version: 6, WgPubKey: client.PublicKey().String(), Body: sealed}, nil
}

func (d deviceFixture) invoke(ctx context.Context, method string, in *envelope.EncryptedMessage) (*envelope.EncryptedMessage, error) {
	switch method {
	case "BeginJoin":
		return d.client.BeginJoin(ctx, in)
	case "FinishJoin":
		return d.client.FinishJoin(ctx, in)
	case "Login":
		return d.client.Login(ctx, in)
	case "Acknowledge":
		return d.client.Acknowledge(ctx, in)
	case "ReceiptStatus":
		return d.client.ReceiptStatus(ctx, in)
	case "Logout":
		return d.client.Logout(ctx, in)
	case "Sync":
		stream, err := d.client.Sync(ctx, in)
		if err != nil {
			return nil, err
		}
		first, err := stream.Recv()
		if err != nil {
			return nil, err
		}
		return first, nil
	default:
		return nil, errors.New("unsupported fixture method")
	}
}

func (d deviceFixture) call(req Request, client wgtypes.Key) (Reply, error) {
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	var out Reply
	in, err := d.prepare(ctx, &req, client)
	if err != nil {
		return out, err
	}
	result, err := d.invoke(ctx, req.Method, in)
	if err != nil {
		switch status.Code(err) {
		case codes.PermissionDenied:
			return out, ErrDenied
		case codes.FailedPrecondition:
			return out, ErrPending
		case codes.Aborted:
			return out, ErrConflict
		case codes.Unavailable:
			return out, ErrUnavailable
		default:
			return out, err
		}
	}
	if result.Version != 6 || result.WgPubKey != d.key.String() {
		return out, errors.New("wrong reply identity")
	}
	if _, err = d.invoke(ctx, req.Method, in); status.Code(err) != codes.PermissionDenied {
		return out, errors.New("challenge replay")
	}
	return d.decode(req, client, result)
}
func (d deviceFixture) decode(req Request, client wgtypes.Key, result *envelope.EncryptedMessage) (Reply, error) {
	var out Reply
	data, err := encryption.Decrypt(result.Body, d.key, client)
	if err != nil || json.Unmarshal(data, &out) != nil || out.Challenge != req.Challenge || out.Operation != req.Operation {
		return out, errors.New("invalid encrypted reply")
	}
	return out, nil
}

func (d deviceFixture) rejectMismatches(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Method: "BeginJoin", Installation: id(t), Operation: id(t), Label: "fixture", Endpoint: "10.77.0.12:51820"}
	in, err := d.prepare(ctx, &req, key)
	if err != nil {
		t.Fatal(err)
	}
	denied := func(method string, msg *envelope.EncryptedMessage) {
		t.Helper()
		result, err := d.invoke(ctx, method, msg)
		if result != nil || status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "request denied" {
			t.Fatalf("expected generic rejection from %s, got %v", method, err)
		}
	}
	denied("FinishJoin", in)
	denied("Sync", in)
	denied("BeginJoin", &envelope.EncryptedMessage{Version: 5, WgPubKey: in.WgPubKey, Body: in.Body})
	denied("BeginJoin", &envelope.EncryptedMessage{Version: 6, WgPubKey: "invalid", Body: in.Body})
	denied("BeginJoin", &envelope.EncryptedMessage{Version: 6, WgPubKey: in.WgPubKey, Body: []byte("plaintext")})
	denied("BeginJoin", &envelope.EncryptedMessage{Version: 6, WgPubKey: in.WgPubKey, Body: make([]byte, 4097)})
	if _, err = d.client.BeginJoin(ctx, in); err != nil {
		t.Fatal("mismatch consumed challenge", err)
	}
	denied("BeginJoin", in)
	t.Log("PASS typed IPv4 h2c discovery, method and envelope validation, one-use challenge")
}
