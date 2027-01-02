// session.go|client/android/mobilejoin/session.go|rev 6.1.1

// Package mobilejoin is the coordinator-only, attended Android v6 binding.
// The VPN service owns one Session, independent of Activity recreation.
package mobilejoin

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Platform is implemented by the private, same-process Android VPN service.
// Load and Save access only authenticated, Keystore-wrapped no-backup state.
// A zero-length Save clears it after retirement. An absent file loads empty.
// OpenTunnel transfers ownership of one fresh TUN descriptor to Go.
type Platform interface {
	Load() ([]byte, error)
	Save(data []byte) error
	Consent() bool
	ExcludeSocket(fd int64) bool
	OpenTunnel(address string, mtu int64, routes string) (int64, error)
	NotifyState(status, origin, reviewURL, displayCode string)
}

var (
	errNoEnrollment = errors.New("no saved enrollment")
	errState        = errors.New("protected enrollment unavailable or belongs to another coordinator")
	errDenied       = errors.New("approval rejected or coordinator identity changed")
	errPending      = errors.New("awaiting approval")
	errOffline      = errors.New("coordinator temporarily unavailable")
	errConsent      = errors.New("VPN permission required")
	errTunnel       = errors.New("VPN could not apply the IPv4 map")
)

type state struct {
	Version                                   int
	Origin, Installation, Operation, Endpoint string
	Network, Join, Address                    string
	Secret, Server                            wgtypes.Key
	Approved, Retiring                        bool
	Generation, Serial                        int64
}

func validOrigin(origin string) bool {
	return network.ValidOrigin(origin) && !strings.Contains(strings.TrimPrefix(origin, "https://"), ":")
}

func (s *state) valid() bool {
	return s.Version == 6 && validOrigin(s.Origin) && network.ValidID(s.Installation) &&
		network.ValidID(s.Operation) && wire.ValidEndpoint(s.Endpoint) && s.Secret != (wgtypes.Key{}) &&
		(s.Network == "" && s.Server == (wgtypes.Key{}) && s.Join == "" ||
			network.ValidID(s.Network) && s.Server != (wgtypes.Key{})) &&
		(s.Join == "" && !s.Approved || network.ValidID(s.Join)) && s.Serial >= 0 && s.Generation >= 0
}

func (s *state) save(p Platform) error {
	data, err := json.Marshal(s)
	defer clear(data)
	if err != nil || !s.valid() || p.Save(data) != nil {
		return errState
	}
	return nil
}

func restore(p Platform) (*state, error) {
	raw, err := p.Load()
	defer clear(raw)
	if err != nil || len(raw) > 8192 {
		return nil, errState
	}
	if len(raw) == 0 {
		return nil, errNoEnrollment
	}
	var s state
	if json.Unmarshal(raw, &s) != nil || !s.valid() {
		return nil, errState
	}
	return &s, nil
}

func create(p Platform, origin, endpoint string) (*state, error) {
	s := state{Version: 6, Origin: origin, Endpoint: endpoint}
	var err error
	if s.Secret, err = wgtypes.GeneratePrivateKey(); err != nil {
		return nil, errState
	}
	if s.Installation, err = network.NewID(); err != nil {
		return nil, errState
	}
	if s.Operation, err = network.NewID(); err != nil {
		return nil, errState
	}
	// Retain the operation and key before sending anything. Reissuing
	// BeginJoin after an interrupted response resumes the same admission.
	return &s, s.save(p)
}

// Session is single-use. Run blocks on a service thread. Stop is safe from
// onRevoke or onDestroy and never requires the Activity to remain alive.
type Session struct {
	p      Platform
	ctx    context.Context
	cancel context.CancelFunc
	worker sync.Mutex
	mu     sync.Mutex
	vpn    tunnel
}

type tunnel interface {
	apply(*state, *wire.Lease) error
	close()
}

func NewSession(platform Platform) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	return &Session{p: platform, ctx: ctx, cancel: cancel}
}

func (s *Session) withdraw() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vpn != nil {
		s.vpn.close()
		s.vpn = nil
	}
}

// Stop withdraws the data plane locally. Retire is the explicit remote logout.
func (s *Session) Stop() {
	s.cancel()
	s.withdraw()
}

// Run starts or resumes an approval. An empty origin only resumes protected
// state. No URI or payload received from a browser is accepted as proof.
func (s *Session) Run(origin string) error {
	s.worker.Lock()
	defer s.worker.Unlock()
	defer s.Stop()
	if s.p == nil || !s.p.Consent() || s.ctx.Err() != nil {
		return errConsent
	}
	st, err := restore(s.p)
	if err != nil && !errors.Is(err, errNoEnrollment) {
		return err
	}
	if errors.Is(err, errNoEnrollment) {
		if !validOrigin(origin) {
			return errState
		}
		// UDP connect selects a local IPv4 address and port without sending
		// an enrollment message or needing a user-supplied endpoint.
		ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		local, err := dialer(s.p).DialContext(ctx, "udp4", serverAddr(origin))
		cancel()
		if err != nil {
			return errOffline
		}
		endpoint := local.LocalAddr().String()
		local.Close()
		st, err = create(s.p, origin, endpoint)
		if err != nil {
			return err
		}
	}
	if st.Retiring || origin != "" && origin != st.Origin {
		return errState
	}
	conn, err := connect(s.p, st.Origin)
	if err != nil {
		return errOffline
	}
	defer conn.Close()
	return s.run(rpc.NewManagementClient(conn), st)
}

func code(join string) string {
	digest := sha256.Sum256([]byte("join:" + join))
	return fmt.Sprintf("%X-%X", digest[:2], digest[2:4])
}

func (s *Session) run(api rpc.ManagementClient, st *state) error {
	c := coordinator{s.p, api, st}
	if st.Join == "" {
		reply, err := c.call(s.ctx, wire.Request{Method: "BeginJoin", Operation: st.Operation,
			Label: "android-" + st.Installation[:8], Endpoint: st.Endpoint})
		if err != nil {
			return err
		}
		if reply.ReviewURL != st.Origin+"/join/"+reply.Join || reply.DisplayCode != code(reply.Join) {
			return errDenied
		}
		st.Join = reply.Join
		if err = st.save(s.p); err != nil {
			return err
		}
	}
	if !st.Approved {
		s.p.NotifyState("pending", st.Origin, st.Origin+"/join/"+st.Join, code(st.Join))
		for {
			if s.ctx.Err() != nil || !s.p.Consent() {
				return errConsent
			}
			_, err := c.call(s.ctx, wire.Request{Method: "FinishJoin", Join: st.Join})
			if err == nil {
				st.Approved = true
				if err = st.save(s.p); err != nil {
					return err
				}
				break
			}
			if err != errPending {
				return err
			}
			select {
			case <-s.ctx.Done():
				return errConsent
			case <-time.After(3 * time.Second):
			}
		}
	}
	// Sync revalidates the active grant on every reconnect. Never apply
	// cached maps while offline or mark enrollment alone as connected.
	s.p.NotifyState("connecting", st.Origin, "", "")
	return s.follow(c)
}

// Retire persists a withdrawal before sending Logout. If offline the next
// explicit Retry reuses the same enrollment and cannot reopen a tunnel.
func (s *Session) Retire() error {
	s.Stop()
	s.worker.Lock()
	defer s.worker.Unlock()
	if s.p == nil {
		return errState
	}
	st, err := restore(s.p)
	if errors.Is(err, errNoEnrollment) {
		return nil
	}
	if err != nil {
		return err
	}
	st.Retiring = true
	if err = st.save(s.p); err != nil {
		return err
	}
	if st.Join != "" {
		conn, err := connect(s.p, st.Origin)
		if err != nil {
			return errOffline
		}
		defer conn.Close()
		return s.finishRetirement(st, rpc.NewManagementClient(conn))
	}
	return s.finishRetirement(st, nil)
}

func (s *Session) finishRetirement(st *state, api rpc.ManagementClient) error {
	if !st.Retiring {
		return errState
	}
	if st.Join != "" {
		c := coordinator{s.p, api, st}
		if _, err := c.call(context.Background(), wire.Request{Method: "Logout", Join: st.Join}); err != nil {
			return err
		}
	}
	if s.p.Save(nil) != nil {
		return errState
	}
	s.p.NotifyState("retired", st.Origin, "", "")
	return nil
}

func serverAddr(origin string) string {
	return net.JoinHostPort(strings.TrimPrefix(origin, "https://"), "443")
}
