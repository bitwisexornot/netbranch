// machine_test.go|shared/management/client/machine_test.go|rev 4.3.0
package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/client/system"
	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	"github.com/bitwisexornot/netbranch/shared/machine"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Exercise the production encrypted client over a real TLS gRPC channel.
// The fixture replaces persistence only. The writer is tested separately
// by TestMachineRoutingPeer with its disposable PostgreSQL schema.
type deviceFixture struct {
	rpc.UnimplementedManagementServiceServer
	mu              sync.Mutex
	key, peer       wgtypes.Key
	grant           machine.Grant
	logins, streams int
	deny            bool
}

func (s *deviceFixture) GetServerKey(context.Context, *rpc.Empty) (*rpc.ServerKeyResponse, error) {
	return &rpc.ServerKeyResponse{Key: s.key.PublicKey().String()}, nil
}
func (s *deviceFixture) proof(ctx context.Context, r *rpc.EncryptedMessage, method string) (int64, error) {
	v := metadata.ValueFromIncomingContext(ctx, machine.Header)
	if len(v) != 1 || r.WgPubKey != s.peer.String() || s.deny {
		return 0, machineDenied()
	}
	return s.grant.Verify(method, r.WgPubKey, s.key.PublicKey().String(), r.Body, v[0], time.Now())
}
func (s *deviceFixture) Login(ctx context.Context, r *rpc.EncryptedMessage) (*rpc.EncryptedMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var req rpc.LoginRequest
	if encryption.DecryptMessage(s.peer, s.key, r.Body, &req) != nil || req.JwtToken != "" || req.SetupKey != "" || req.OperationId != "" {
		return nil, machineDenied()
	}
	stamp, e := s.proof(ctx, r, machine.Login)
	if e != nil || stamp <= s.grant.LoginNS {
		return nil, machineDenied()
	}
	s.grant.LoginNS = stamp
	s.logins++
	body, e := encryption.EncryptMessage(s.peer, s.key, &rpc.LoginResponse{PeerConfig: &rpc.PeerConfig{Address: "100.111.0.42/16"}})
	return &rpc.EncryptedMessage{Body: body}, e
}
func (s *deviceFixture) Sync(r *rpc.EncryptedMessage, stream rpc.ManagementService_SyncServer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var req rpc.SyncRequest
	if encryption.DecryptMessage(s.peer, s.key, r.Body, &req) != nil || req.Endpoint != nil || s.streams >= s.logins {
		return machineDenied()
	}
	if _, e := s.proof(stream.Context(), r, machine.Sync); e != nil {
		return machineDenied()
	}
	s.streams++
	body, e := encryption.EncryptMessage(s.peer, s.key, &rpc.SyncResponse{NetworkMap: &rpc.NetworkMap{Serial: uint64(s.streams)}})
	if e != nil {
		return e
	}
	if e = stream.Send(&rpc.EncryptedMessage{Body: body}); e != nil {
		return e
	}
	return status.Error(codes.Unavailable, "test transport interruption")
}

func (s *deviceFixture) SyncMeta(ctx context.Context, r *rpc.EncryptedMessage) (*rpc.Empty, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var m rpc.SyncMetaRequest
	if encryption.DecryptMessage(s.peer, s.key, r.Body, &m) != nil || m.Meta == nil || m.Applied != nil {
		return nil, machineDenied()
	}
	if _, e := s.proof(ctx, r, machine.SyncMeta); e != nil {
		return nil, machineDenied()
	}
	return &rpc.Empty{}, nil
}

func TestMachineTLSReconnect(t *testing.T) {
	const tool = "/opt/nb-cert/build/nb-cert"
	if _, e := os.Stat(tool); os.IsNotExist(e) {
		t.Skip("integrated guest only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	key, e := wgtypes.GeneratePrivateKey()
	require.NoError(t, e)
	peer := key.PublicKey()
	vault := filepath.Join(t.TempDir(), "issuer")
	dir := filepath.Join("/etc/netbranch/machines", fmt.Sprintf("%x", sha256.Sum256(peer[:])))
	require.NoDirExists(t, dir)
	require.NoError(t, os.MkdirAll(filepath.Dir(dir), 0700))
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	run := func(cmd string, args ...string) string {
		t.Helper()
		out, e := exec.CommandContext(ctx, cmd, args...).Output()
		require.NoError(t, e)
		return strings.TrimSpace(string(out))
	}
	pin := run(tool, "init", vault, "site")
	id := run(tool, "request", dir, "edge")
	require.Equal(t, id, run(tool, "sign", vault, "edge", filepath.Join(dir, "request.pem")))
	ca := filepath.Join(vault, "ca.pem")
	fp := run(tool, "install", dir, ca, pin, filepath.Join(vault, id+".pem"))
	data, e := os.ReadFile(ca)
	require.NoError(t, e)
	server, e := wgtypes.GeneratePrivateKey()
	require.NoError(t, e)
	f := &deviceFixture{key: server, peer: peer, grant: machine.Grant{Site: "site", Name: "edge", CA: string(data), SHA256: fp, Generation: 1}}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, e)
	addr := ln.Addr().String()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "management.origin"), []byte("https://"+addr+"\n"), 0600))
	tmp := t.TempDir()
	crt, priv := filepath.Join(tmp, "server.pem"), filepath.Join(tmp, "server.key")
	run("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1", "-subj", "/CN=fixture", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", priv, "-out", crt)
	pair, e := tls.LoadX509KeyPair(crt, priv)
	require.NoError(t, e)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})))
	rpc.RegisterManagementServiceServer(srv, f)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()
	roots := x509.NewCertPool()
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, e)
	roots.AddCert(leaf)
	conn, e := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots})))
	require.NoError(t, e)
	defer conn.Close()
	c := &GrpcClient{key: key, ctx: ctx, conn: conn, realClient: rpc.NewManagementServiceClient(conn), serverURL: addr, secureTransport: true}
	info := &system.Info{GoOS: "linux"}
	_, e = c.Login(info, nil, nil)
	require.NoError(t, e)
	require.True(t, c.MachineAuthenticated())
	_, e = c.login(ctx, &rpc.LoginRequest{JwtToken: "forbidden"})
	require.ErrorIs(t, e, machineDenied())
	for i := uint64(1); i <= 2; i++ {
		stream, e := c.connectToSyncStream(ctx, server.PublicKey(), info, nil)
		require.NoError(t, e)
		seen := false
		err := c.receiveUpdatesEvents(stream, server.PublicKey(), func(m *rpc.SyncResponse) error {
			require.Nil(t, m.SessionExpiresAt)
			require.Nil(t, m.Endpoint)
			require.Zero(t, m.PolicyExpiresAt)
			require.Equal(t, i, m.GetNetworkMap().GetSerial())
			seen = true
			return nil
		}, nil)
		require.True(t, seen)
		require.NoError(t, c.SyncMeta(info))
		require.Equal(t, codes.Unavailable, status.Code(err))
	}
	f.mu.Lock()
	f.deny = true
	logins, streams := f.logins, f.streams
	f.mu.Unlock()
	require.Equal(t, 2, logins)
	require.Equal(t, 2, streams)
	_, e = c.connectToSyncStream(ctx, server.PublicKey(), info, nil)
	require.True(t, syncTerminal(e))
}
