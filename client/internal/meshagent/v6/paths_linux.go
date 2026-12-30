// paths_linux.go|client/internal/meshagent/v6/paths_linux.go|rev 6.0.1
//go:build linux && !android

package v6

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	auth "github.com/bitwisexornot/netbranch/shared/relay/auth/hmac"
	relay "github.com/bitwisexornot/netbranch/shared/relay/client"
	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
)

const (
	directProbe = 8 * time.Second
	keepalive   = 10 * time.Second
	stalePath   = 3 * keepalive
	relayDelay  = 7 * time.Second
)

// paths owns the transport sessions for one active device. All peer
// permissions come exclusively from the last encrypted Management map.
// Late Signal traffic, relay subscriptions and ICE cannot add a peer.
type paths struct {
	ctx    context.Context
	cancel context.CancelFunc
	jobs   sync.WaitGroup
	start  sync.Once

	host, network  string
	endpoint       netip.AddrPort
	secret, public wgtypes.Key
	proof          ed25519.PrivateKey
	signal         signal.SignalExchangeClient
	relay          *relay.Client
	tokens         auth.TokenStore
	gatherSlots    chan struct{}

	mu                sync.Mutex
	expires, deadline time.Time
	peers             map[wgtypes.Key]*peerPath
}

func newPaths(ctx context.Context, c config, s *state, conn *grpc.ClientConn) (*paths, error) {
	_, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errConfig
	}
	endpoint, err := netip.ParseAddrPort(c.Endpoint)
	if err != nil {
		return nil, errConfig
	}
	child, cancel := context.WithCancel(ctx)
	t := &paths{ctx: child, cancel: cancel, host: strings.TrimPrefix(c.Origin, "https://"),
		endpoint: endpoint, secret: s.Secret, public: s.Secret.PublicKey(), proof: proof,
		signal: signal.NewSignalExchangeClient(conn), gatherSlots: make(chan struct{}, 16), peers: make(map[wgtypes.Key]*peerPath)}
	t.relay = relay.NewBoundWebSocket4(t.host, t.public.String(), proof, &t.tokens, c.roots)
	return t, nil
}

func (t *paths) close() {
	t.cancel()
	t.jobs.Wait()
	clear(t.proof)
	clear(t.secret[:])
}

// Reject an incomplete map, a token for another device or any change of
// origin. The verification key is authenticated by the pinned Mgmt envelope.
func (t *paths) verify(l *wire.Lease, session string) error {
	if l == nil || l.Session != session || session == "" || l.MTU != 1380 || l.Transport == nil || l.Peers == nil {
		return errAuthority
	}
	a := l.Transport
	if a.Signal != "https://"+t.host || a.Relay != "wss://"+t.host+"/relay" || a.STUN != "stun:"+t.host+":3478" {
		return errAuthority
	}
	keys, e := peerauth.NewEd25519Keys([]ed25519.PublicKey{a.VerificationKey})
	if e != nil {
		return errAuthority
	}
	token, e := peerauth.VerifyToken(a.Ticket, keys, time.Now())
	if e != nil || token.WGPub != t.public || !bytes.Equal(token.AuthPub, t.proof.Public().(ed25519.PublicKey)) || token.Expiry.Unix() != l.Expires.Unix() {
		return errAuthority
	}
	return nil
}

func (t *paths) update(l *wire.Lease) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return errDevice
	}
	if err := t.tokens.UpdateAuthToken(l.Transport.Ticket); err != nil {
		return errAuthority
	}
	if t.network == "" {
		t.network = l.Network
	}
	if t.network != l.Network {
		return errAuthority
	}
	t.expires = l.Expires
	now := time.Now()
	t.deadline = now.Add(l.Expires.Sub(now))
	next := make(map[wgtypes.Key]*peerPath, len(l.Peers))
	for _, p := range l.Peers {
		r := t.peers[p.Key]
		if r == nil || r.peer.ID != p.ID || r.peer.Endpoint != p.Endpoint {
			child, cancel := context.WithCancel(t.ctx)
			r = &peerPath{ctx: child, cancel: cancel, owner: t, peer: p, created: now, signals: make(chan candidates, 4)}
		}
		next[p.Key] = r
	}
	for key, r := range t.peers {
		if next[key] != r {
			r.cancel()
		}
	}
	t.peers = next
	if len(next) > 0 {
		t.start.Do(func() {
			t.jobs.Go(t.monitor)
			t.jobs.Go(func() { t.renew(t.registerSignal) })
			t.jobs.Go(func() { t.renew(t.registerRelay) })
		})
	}
	return nil
}

func (t *paths) validLocked(now time.Time) bool {
	return t.ctx.Err() == nil && now.Before(t.expires) && now.Before(t.deadline)
}

func (t *paths) active() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.validLocked(time.Now())
}
func (t *paths) expired() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	return !t.expires.IsZero() && (!now.Before(t.expires) || !now.Before(t.deadline))
}

func wait(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return true
	}
}

// Re-register the long-lived streams before the ticket used at the last
// handshake expires. Refreshing a map does not tear down healthy ICE links.
func (t *paths) renew(connect func(context.Context, []byte)) {
	for t.ctx.Err() == nil {
		t.mu.Lock()
		until := t.expires.Truncate(time.Second)
		ticket, _ := t.tokens.Credentials()
		live := t.validLocked(time.Now())
		t.mu.Unlock()
		if live && time.Until(until) > time.Second {
			// An active socket is bounded by its own ticket, even if the
			// owner is disconnected from Management during a replacement.
			ctx, cancel := context.WithDeadline(t.ctx, until)
			connect(ctx, ticket)
			cancel()
		}
		if !wait(t.ctx, 2*time.Second) {
			return
		}
	}
}
func (t *paths) registerRelay(ctx context.Context, _ []byte) {
	session, err := t.relay.ConnectSession(ctx)
	if err != nil {
		return
	}
	session.Wait(ctx)
	_ = t.relay.Close()
}

// A peer starts at its fixed endpoint. Only the kernel's authenticated
// receive counter qualifies the direct path. A socket or STUN response alone
// is insufficient. UpdateOnly can never recreate a removed WireGuard peer.
func (t *paths) monitor() {
	for wait(t.ctx, 2*time.Second) {
		t.inspectPaths()
	}
}
func (t *paths) inspectPaths() {
	dev, err := wgctrl.New()
	if err != nil {
		return
	}
	defer dev.Close()
	state, err := dev.Device(iface)
	if err != nil || state.PublicKey != t.public {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if !t.validLocked(now) {
		return
	}
	var updates []wgtypes.PeerConfig
	for _, peer := range state.Peers {
		p := t.peers[peer.PublicKey]
		if p == nil || peer.Endpoint == nil {
			continue
		}
		kernelDirect := !peer.Endpoint.IP.IsLoopback()
		if mode := p.observed(peer); mode != "" {
			if mode == "direct" {
				p.direct = now
			}
			if mode != p.mode {
				log.Printf("Authenticated WireGuard receive peer=%s path=%s", p.peer.Address, mode)
				p.mode = mode
			}
		}
		if kernelDirect && ((!p.direct.IsZero() && now.Sub(p.direct) < stalePath) || now.Sub(p.created) < directProbe) {
			continue
		}
		p.enable()
		dst := p.endpoint()
		if dst != nil && !sameAddr(dst, peer.Endpoint) {
			updates = append(updates, wgtypes.PeerConfig{PublicKey: peer.PublicKey, Endpoint: dst, UpdateOnly: true})
		}
	}
	if len(updates) > 0 {
		// A transient netlink error leaves the current direct configuration
		// in place. The next observation retries only authorized peers.
		_ = dev.ConfigureDevice(iface, wgtypes.Config{Peers: updates})
	}
}
func sameAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

type peerPath struct {
	ctx     context.Context
	cancel  context.CancelFunc
	owner   *paths
	peer    wire.Peer
	signals chan candidates
	once    sync.Once
	// Updated only by the kernel monitor under owner.mu.
	created, direct time.Time
	received        int64
	mode            string

	mu               sync.Mutex
	kernel           *net.UDPConn
	ice, relayed     net.Conn
	viaICE, viaRelay bool
}

// Correlate a kernel-verified packet with the carrier that delivered it.
// An ICE candidate alone or a live WebSocket is not evidence of delivery.
// Omit ambiguous samples during a changeover. The monitor samples again.
func (p *peerPath) observed(peer wgtypes.Peer) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.received
	p.received = peer.ReceiveBytes
	ice, relay := p.viaICE, p.viaRelay
	p.viaICE, p.viaRelay = false, false
	if p.received <= old || peer.Endpoint == nil {
		return ""
	}
	if !peer.Endpoint.IP.IsLoopback() {
		return "direct"
	}
	if p.kernel == nil || !sameAddr(peer.Endpoint, p.kernel.LocalAddr().(*net.UDPAddr)) || ice == relay {
		return ""
	}
	if ice {
		return "ice4"
	}
	return "relay"
}

func (p *peerPath) enable() {
	p.once.Do(func() {
		p.owner.jobs.Go(p.start)
	})
}

// A dedicated loopback UDP socket maps one kernel peer to its selected
// carrier. Connect it to the kernel's actual WireGuard port, never to a LAN
// or an address supplied by a signal. Only encrypted WG datagrams cross it.
func (p *peerPath) start() {
	loop := net.IPv4(127, 0, 0, 1)
	target := &net.UDPAddr{IP: loop, Port: int(p.owner.endpoint.Port())}
	for p.ctx.Err() == nil {
		sock, err := net.DialUDP("udp4", &net.UDPAddr{IP: loop}, target)
		if err != nil {
			if !wait(p.ctx, 3*time.Second) {
				return
			}
			continue
		}
		p.mu.Lock()
		p.kernel = sock
		p.mu.Unlock()
		p.owner.jobs.Go(p.runICE)
		p.owner.jobs.Go(p.runRelay)
		stop := context.AfterFunc(p.ctx, func() { _ = sock.Close() })
		defer stop()
		defer sock.Close()
		buf := make([]byte, 2048)
		for p.ctx.Err() == nil {
			n, e := sock.Read(buf)
			if e != nil {
				if errors.Is(e, net.ErrClosed) {
					return
				}
				if !wait(p.ctx, 100*time.Millisecond) {
					return
				}
				continue
			}
			out := p.carrier()
			if out != nil && n > 0 && n < len(buf) && p.ctx.Err() == nil {
				if _, e = out.Write(buf[:n]); e != nil {
					_ = out.Close()
				}
			}
		}
		return
	}
}

func (p *peerPath) endpoint() *net.UDPAddr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.kernel != nil && (p.ice != nil || p.relayed != nil) {
		return p.kernel.LocalAddr().(*net.UDPAddr)
	}
	addr, _ := netip.ParseAddrPort(p.peer.Endpoint)
	return net.UDPAddrFromAddrPort(addr)
}
func (p *peerPath) carrier() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ice != nil {
		return p.ice
	}
	return p.relayed
}

func (p *peerPath) runRelay() {
	if !wait(p.ctx, relayDelay) {
		return
	}
	for p.ctx.Err() == nil {
		if p.carrier() == nil && p.owner.relay.Ready() {
			ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
			conn, err := p.owner.relay.OpenConn(ctx, p.peer.Key.String())
			cancel()
			if err == nil {
				p.forward(conn, false)
			}
		}
		if !wait(p.ctx, 3*time.Second) {
			return
		}
	}
}

// An ICE path always wins over a warm relay. Both receive loops can deliver
// an in-flight encrypted datagram while the kernel changes endpoints.
func (p *peerPath) forward(conn net.Conn, direct bool) {
	stop := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()
	p.mu.Lock()
	if direct {
		p.ice = conn
	} else {
		p.relayed = conn
	}
	sock := p.kernel
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		if direct {
			p.ice = nil
		} else {
			p.relayed = nil
		}
		p.mu.Unlock()
	}()
	buf := make([]byte, 2048)
	for p.ctx.Err() == nil {
		n, e := conn.Read(buf)
		if e != nil {
			return
		}
		if n > 0 && n < len(buf) && p.ctx.Err() == nil {
			if _, err := sock.Write(buf[:n]); err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			p.mu.Lock()
			if direct {
				p.viaICE = true
			} else {
				p.viaRelay = true
			}
			p.mu.Unlock()
		}
	}
}
