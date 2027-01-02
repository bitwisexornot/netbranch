// session_test.go|client/android/mobilejoin/session_test.go|rev 6.1.1

package mobilejoin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	envelope "github.com/bitwisexornot/netbranch/shared/management/proto"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const origin = "https://connect.lab.example"

type phone struct {
	stored  []byte
	consent bool
	notify  func(string, string, string, string)
	broken  bool
}

func (p *phone) Consent() bool                                   { return p.consent }
func (p *phone) ExcludeSocket(int64) bool                        { return true }
func (p *phone) OpenTunnel(string, int64, string) (int64, error) { return -1, errTunnel }
func (p *phone) NotifyState(state, host, url, display string) {
	if p.notify != nil {
		p.notify(state, host, url, display)
	}
}
func (p *phone) Load() ([]byte, error) {
	if p.broken {
		return nil, errState
	}
	return append([]byte(nil), p.stored...), nil
}
func (p *phone) Save(data []byte) error {
	if p.broken {
		return errState
	}
	p.stored = append([]byte(nil), data...)
	return nil
}

func id(t *testing.T) string {
	t.Helper()
	value, err := network.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func key(t *testing.T) wgtypes.Key {
	t.Helper()
	value, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// The coordinator fixture uses the production v6 envelope in both directions.
// It never hands the browser a credential and accepts no callback from it.
type authority struct {
	rpc.ManagementClient
	t                                  *testing.T
	secret, device                     wgtypes.Key
	origin, network, join, challenge   string
	installation, operation, endpoint  string
	starts, finishes, acked            int
	wrongURL, pending, lost, wrongEcho bool
	lastSerial                         int64
	onPoll                             func()
}

func setup(t *testing.T) (*phone, *state, *authority) {
	p := &phone{consent: true}
	st, err := create(p, origin, "10.77.0.12:51820")
	if err != nil {
		t.Fatal(err)
	}
	api := &authority{t: t, secret: key(t), device: st.Secret.PublicKey(), origin: origin,
		network: id(t), join: id(t), installation: st.Installation, operation: st.Operation, endpoint: st.Endpoint}
	return p, st, api
}

func (a *authority) GetServerKey(context.Context, *envelope.Empty, ...grpc.CallOption) (*rpc.ServerKey, error) {
	var nonce [32]byte
	rand.Read(nonce[:])
	a.challenge = base64.RawURLEncoding.EncodeToString(nonce[:])
	return &rpc.ServerKey{Version: 6, Origin: a.origin, NetworkId: a.network, Challenge: a.challenge,
		WgPubKey: a.secret.PublicKey().String(), ExpiresAt: timestamppb.New(time.Now().Add(25 * time.Second))}, nil
}

func (a *authority) request(method string, packet *envelope.EncryptedMessage) wire.Request {
	var r wire.Request
	data, err := encryption.Decrypt(packet.Body, a.device, a.secret)
	if err != nil || packet.Version != 6 || packet.WgPubKey != a.device.String() ||
		json.Unmarshal(data, &r) != nil || r.Method != method || r.Network != a.network ||
		r.Installation != a.installation || r.Challenge == "" || r.Challenge != a.challenge ||
		r.Invitation != "" || r.GatewaySite != nil || !network.ValidID(r.Operation) ||
		method != "BeginJoin" && r.Join != a.join {
		a.t.Fatal("incorrect authenticated request")
	}
	a.challenge = ""
	return r
}

func (a *authority) response(r wire.Request, lease *wire.Lease) *envelope.EncryptedMessage {
	reply := wire.Reply{Challenge: r.Challenge, Operation: r.Operation, Join: a.join, Lease: lease}
	if r.Method == "BeginJoin" {
		reply.ReviewURL = a.origin + "/join/" + a.join
		reply.DisplayCode = code(a.join)
		if a.wrongURL {
			reply.ReviewURL += "?callback=unexpected"
		}
	}
	if a.wrongEcho {
		reply.Operation = id(a.t)
	}
	raw, err := json.Marshal(reply)
	if err != nil {
		a.t.Fatal(err)
	}
	body, err := encryption.Encrypt(raw, a.device, a.secret)
	if err != nil {
		a.t.Fatal(err)
	}
	return &envelope.EncryptedMessage{Version: 6, WgPubKey: a.secret.PublicKey().String(), Body: body}
}

func (a *authority) BeginJoin(_ context.Context, packet *envelope.EncryptedMessage, _ ...grpc.CallOption) (*envelope.EncryptedMessage, error) {
	r := a.request("BeginJoin", packet)
	if r.Operation != a.operation || r.Endpoint != a.endpoint || r.Join != "" || !network.ValidSlug(r.Label) {
		a.t.Fatal("request identity changed")
	}
	a.starts++
	if a.lost {
		return nil, status.Error(codes.Unavailable, "response interrupted")
	}
	return a.response(r, nil), nil
}

func (a *authority) FinishJoin(_ context.Context, packet *envelope.EncryptedMessage, _ ...grpc.CallOption) (*envelope.EncryptedMessage, error) {
	r := a.request("FinishJoin", packet)
	a.finishes++
	if a.onPoll != nil {
		a.onPoll()
	}
	if a.pending {
		return nil, status.Error(codes.FailedPrecondition, "awaiting approval")
	}
	return a.response(r, a.lease(r.Operation)), nil
}

func (a *authority) lease(operation string) *wire.Lease {
	a.lastSerial++
	return &wire.Lease{Session: operation, Serial: a.lastSerial, Generation: 7, Network: a.network,
		MTU: 1380, Issued: time.Now(), Expires: time.Now().Add(5 * time.Minute), RefreshSeconds: 90,
		Self: wire.Peer{Address: "100.64.0.5", Key: a.device, ID: id(a.t), Endpoint: a.endpoint}}
}

type stream struct {
	grpc.ClientStream
	packet *envelope.EncryptedMessage
}

func (s *stream) Recv() (*envelope.EncryptedMessage, error) {
	first := s.packet
	s.packet = nil
	if first != nil {
		return first, nil
	}
	return nil, status.Error(codes.PermissionDenied, "session retired")
}

func (a *authority) Sync(_ context.Context, packet *envelope.EncryptedMessage, _ ...grpc.CallOption) (grpc.ServerStreamingClient[envelope.EncryptedMessage], error) {
	r := a.request("Sync", packet)
	return &stream{packet: a.response(r, a.lease(r.Operation))}, nil
}

func (a *authority) Acknowledge(_ context.Context, packet *envelope.EncryptedMessage, _ ...grpc.CallOption) (*envelope.EncryptedMessage, error) {
	r := a.request("Acknowledge", packet)
	if r.Receipt == nil || !r.Receipt.Applied || r.Receipt.Serial != a.lastSerial || r.Receipt.Generation != 7 {
		a.t.Fatal("invalid acknowledgement")
	}
	a.acked++
	return a.response(r, nil), nil
}

type probeTunnel struct{ applied, closed bool }

func (p *probeTunnel) apply(*state, *wire.Lease) error { p.applied = true; return nil }
func (p *probeTunnel) close()                          { p.closed = true }

func TestResumePendingRequestAndWithdraw(t *testing.T) {
	p, st, api := setup(t)
	// Loss before a successful reply reuses the original identity, even
	// if the foreground Activity and the service both disappear.
	api.lost = true
	if err := NewSession(p).run(api, st); err != errOffline {
		t.Fatal(err)
	}
	before, err := restore(p)
	if err != nil || before.Join != "" || before.Server != api.secret.PublicKey() {
		t.Fatal("operation and key pin were not preserved")
	}
	service := NewSession(p)
	api.lost, api.pending = false, true
	api.onPoll = service.Stop
	events := []string{}
	p.notify = func(state, host, url, display string) {
		events = append(events, state)
		if host != origin || state == "pending" && (url != origin+"/join/"+api.join || display != code(api.join)) ||
			state != "pending" && (display != "" || url != "") {
			t.Fatal("invalid or stale review notification")
		}
	}
	if err = service.run(api, before); err != errConsent {
		t.Fatal(err)
	}
	resumed, err := restore(p)
	if err != nil || resumed.Join != api.join || resumed.Approved || resumed.Secret != st.Secret {
		t.Fatal("lost pending join")
	}
	api.pending, api.onPoll = false, nil
	vpn := &probeTunnel{}
	service = NewSession(p)
	service.vpn = vpn
	if err = service.run(api, resumed); err != errDenied {
		t.Fatal(err)
	}
	service.Stop()
	final, err := restore(p)
	if err != nil || !final.Approved || final.Serial != api.lastSerial || !vpn.applied || !vpn.closed ||
		api.starts != 2 || api.finishes != 2 || api.acked != 1 || strings.Join(events, ",") != "pending,pending,connecting,active" {
		t.Fatal("same-join login, map delivery or withdrawal failed")
	}
	// Process recreation with approval needs fresh Sync, never a second Begin.
	service = NewSession(p)
	service.vpn = &probeTunnel{}
	defer service.Stop()
	if err = service.run(api, final); err != errDenied || api.starts != 2 || api.finishes != 2 || api.acked != 2 {
		t.Fatal("reconnect did not refresh the stream")
	}
}

func TestOneOriginAndAuthenticatedReview(t *testing.T) {
	for _, bad := range []string{"http://host.example", "https://host.example/", "https://host.example:9443",
		"https://a@host.example", "https://[::1]", "https://127.0.0.1", "https://host.example/join/id"} {
		if validOrigin(bad) {
			t.Fatal("accepted an invalid origin")
		}
	}
	for _, mode := range []string{"origin", "echo", "url", "network", "key"} {
		t.Run(mode, func(t *testing.T) {
			p, st, api := setup(t)
			p.notify = func(string, string, string, string) { t.Fatal("unverified browser review") }
			switch mode {
			case "origin":
				api.origin = "https://other.lab.example"
			case "echo":
				api.wrongEcho = true
			case "url":
				api.wrongURL = true
			case "network":
				st.Network, st.Server = id(t), api.secret.PublicKey()
			case "key":
				st.Network, st.Server = api.network, key(t).PublicKey()
			}
			if err := NewSession(p).run(api, st); err != errDenied {
				t.Fatal(err)
			}
		})
	}
}

func TestConsentStorageAndRetirement(t *testing.T) {
	p, st, api := setup(t)
	p.consent = false
	if err := NewSession(p).Run(origin); err != errConsent {
		t.Fatal(err)
	}
	if err := NewSession(p).Retire(); err != nil || len(p.stored) != 0 {
		t.Fatal("cancel did not clear unsubmitted state")
	}
	if _, err := restore(p); err != errNoEnrollment {
		t.Fatal("missing enrollment treated as a storage fault", err)
	}
	if err := NewSession(p).Retire(); err != nil {
		t.Fatal("retiring an empty enrollment should be idempotent", err)
	}
	p.consent = true
	p.stored = []byte("broken")
	if err := NewSession(p).Run(origin); err != errState {
		t.Fatal("lost wrapping state regenerated")
	}
	st.Network, st.Server, st.Join, st.Retiring = api.network, api.secret.PublicKey(), api.join, true
	if err := st.save(p); err != nil {
		t.Fatal(err)
	}
	if err := NewSession(p).Run(""); err != errState {
		t.Fatal("resumed a retiring admission")
	}
	st.Retiring = false
	if err := st.save(p); err != nil {
		t.Fatal(err)
	}
	if err := NewSession(p).Run("https://other.lab.example"); err != errState {
		t.Fatal("changed coordinator")
	}
	p.broken = true
	if err := NewSession(p).Run(""); err != errState {
		t.Fatal("ignored unavailable keystore")
	}
}

func TestLeaseScopeAndOrdering(t *testing.T) {
	_, st, api := setup(t)
	st.Network, st.Approved = api.network, true
	session := id(t)
	l := api.lease(session)
	site := 204
	l.Peers = []wire.Peer{{ID: id(t), Endpoint: "10.77.0.13:51820", Address: "100.64.0.19", Key: key(t).PublicKey(), GatewaySite: &site}}
	if !validLease(st, l, session) {
		t.Fatal("valid gateway refused")
	}
	routes, conf := render(st, l)
	if routes != "100.64.0.0/10;172.16.204.0/24" || !strings.Contains(conf, "allowed_ip=172.16.204.0/24\n") ||
		strings.Contains(conf, "allowed_ip=0.0.0.0/0") {
		t.Fatal("invalid split route")
	}
	for _, change := range []func(*wire.Lease){
		func(x *wire.Lease) { x.Session = id(t) },
		func(x *wire.Lease) { x.Serial = 0 },
		func(x *wire.Lease) { x.Network = id(t) },
		func(x *wire.Lease) { x.Expires = time.Now().Add(-time.Second) },
		func(x *wire.Lease) { x.Expires = time.Now().Add(time.Hour) },
		func(x *wire.Lease) { x.Self.Key = key(t) },
		func(x *wire.Lease) { x.Self.GatewaySite = &site },
		func(x *wire.Lease) { x.Peers[0].Address = "2001:db8::1" },
		func(x *wire.Lease) { x.Peers[0].Endpoint = "[::1]:51820" },
		func(x *wire.Lease) { x.Peers[0].Address = x.Self.Address },
		func(x *wire.Lease) { x.Peers = append(x.Peers, x.Peers[0]) },
	} {
		failed := *l
		failed.Peers = append([]wire.Peer(nil), l.Peers...)
		change(&failed)
		if validLease(st, &failed, session) {
			t.Fatal("accepted invalid map")
		}
	}
	l.Peers = nil
	if routes, _ = render(st, l); routes != pool.String() {
		t.Fatal("stale LAN after policy withdrawal")
	}
	st.Serial = l.Serial
	if validLease(st, l, session) {
		t.Fatal("accepted replayed map")
	}
}

func (a *authority) Logout(_ context.Context, packet *envelope.EncryptedMessage, _ ...grpc.CallOption) (*envelope.EncryptedMessage, error) {
	r := a.request("Logout", packet)
	if a.lost {
		return nil, status.Error(codes.Unavailable, "response interrupted")
	}
	return a.response(r, nil), nil
}

func TestRetireAfterConsentLossRejectsReconnectUntilComplete(t *testing.T) {
	p, st, api := setup(t)
	p.consent = false
	st.Network, st.Server, st.Join, st.Retiring = api.network, api.secret.PublicKey(), api.join, true
	if err := st.save(p); err != nil {
		t.Fatal(err)
	}
	api.lost = true
	if err := NewSession(p).finishRetirement(st, api); err != errOffline {
		t.Fatal(err)
	}
	p.consent = true
	if err := NewSession(p).Run(""); err != errState {
		t.Fatal("retiring admission resumed")
	}
	retry, err := restore(p)
	if err != nil || !retry.Retiring || retry.Secret != st.Secret {
		t.Fatal("identity lost before confirmed logout")
	}
	api.lost = false
	if err = NewSession(p).finishRetirement(retry, api); err != nil || len(p.stored) != 0 {
		t.Fatal("retirement failed")
	}
}
