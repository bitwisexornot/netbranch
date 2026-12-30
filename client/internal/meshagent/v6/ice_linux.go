// ice_linux.go|client/internal/meshagent/v6/ice_linux.go|rev 6.0.1
//go:build linux && !android

package v6

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	icemaker "github.com/bitwisexornot/netbranch/client/internal/peer/ice"
	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
	"github.com/netbirdio/ice/v4"
	"github.com/pion/stun/v3"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/metadata"
)

const iceVersion = "netbranch.v6.ice4"

// A bounded batch keeps a loss/retry to a single Signal transaction.
// Credentials are ephemeral, scoped to this pair and encrypted end-to-end.
type candidates struct {
	Network, Exchange string
	Until             int64
	User, Password    string
	List              []string
	kind              signal.Body_Type
}

func (t *paths) signalContext(ctx context.Context, ticket []byte) (context.Context, error) {
	proof, err := peerauth.SignProof(t.proof, peerauth.ServiceSignal, ticket, t.host, time.Now())
	if err != nil {
		return nil, err
	}
	return metadata.AppendToOutgoingContext(ctx, peerauth.MetadataPairs(ticket, proof)...), nil
}

func (t *paths) registerSignal(ctx context.Context, ticket []byte) {
	auth, err := t.signalContext(ctx, ticket)
	if err != nil {
		return
	}
	auth = metadata.AppendToOutgoingContext(auth, signal.HeaderId, t.public.String())
	stream, err := t.signal.ConnectStream(auth)
	if err != nil {
		return
	}
	for ctx.Err() == nil {
		msg, err := stream.Recv()
		if err != nil {
			return
		}
		t.receiveSignal(msg)
	}
}

func (t *paths) receiveSignal(msg *signal.EncryptedMessage) {
	if msg == nil || msg.RemoteKey != t.public.String() || len(msg.Body) > 6144 {
		return
	}
	key, err := wgtypes.ParseKey(msg.Key)
	if err != nil || key.String() != msg.Key {
		return
	}
	t.mu.Lock()
	route := t.peers[key]
	allowed := t.validLocked(time.Now())
	t.mu.Unlock()
	if !allowed || route == nil {
		return
	}
	var body signal.Body
	if encryption.DecryptMessage(key, t.secret, msg.Body, &body) != nil || !bytes.Equal(body.SenderKey, key[:]) || body.NetBranchVersion != iceVersion {
		return
	}
	var candidate candidates
	if json.Unmarshal([]byte(body.Payload), &candidate) != nil || !network.ValidID(candidate.Exchange) || candidate.Network != t.network {
		return
	}
	candidate.kind = body.Type
	seconds := candidate.Until - time.Now().Unix()
	if seconds < 1 || seconds > 35 {
		return
	}
	if route.controlling() {
		if body.Type != signal.Body_ANSWER && body.Type != signal.Body_MODE {
			return
		}
	} else if body.Type != signal.Body_OFFER {
		return
	}
	if body.Type != signal.Body_MODE {
		if len(candidate.User) < 4 || len(candidate.User) > 64 || len(candidate.Password) < 22 || len(candidate.Password) > 128 || len(candidate.List) == 0 || len(candidate.List) > 6 {
			return
		}
	}
	if route.ctx.Err() != nil {
		return
	}
	if body.Type != signal.Body_ANSWER {
		route.enable()
	}
	if body.Type == signal.Body_MODE {
		return
	}
	select {
	case route.signals <- candidate:
	default:
		// Ignore excess updates. The controlling peer retries on timeout.
	}
}

func (p *peerPath) sendSignal(item candidates, kind signal.Body_Type) error {
	t := p.owner
	item.Network = t.network
	item.Until = time.Now().Add(30 * time.Second).Unix()
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	frame, err := encryption.EncryptMessage(p.peer.Key, t.secret, &signal.Body{Type: kind, Payload: string(raw), SenderKey: t.public[:], NetBranchVersion: iceVersion})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	ticket, _ := t.tokens.Credentials()
	auth, err := t.signalContext(ctx, ticket)
	if err != nil {
		return err
	}
	_, err = t.signal.Send(auth, &signal.EncryptedMessage{Key: t.public.String(), RemoteKey: p.peer.Key.String(), Body: frame})
	return err
}

func (p *peerPath) controlling() bool { return bytes.Compare(p.owner.public[:], p.peer.Key[:]) < 0 }

func (p *peerPath) await(kind signal.Body_Type, exchange string) (candidates, bool) {
	timer := time.NewTimer(12 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return candidates{}, false
		case <-timer.C:
			return candidates{}, false
		case item := <-p.signals:
			if item.kind == kind && item.Until > time.Now().Unix() && (exchange == "" || item.Exchange == exchange) {
				return item, true
			}
		}
	}
}

func (p *peerPath) runICE() {
	// The lexically smaller public key always sends the offer. A peer
	// observing one-way loss can request a fresh offer from the other end.
	var last string
	for p.ctx.Err() == nil {
		if p.controlling() {
			id, err := network.NewID()
			if err == nil {
				p.negotiate(candidates{Exchange: id})
			}
		} else {
			id, err := network.NewID()
			if err == nil {
				_ = p.sendSignal(candidates{Exchange: id}, signal.Body_MODE)
			}
			if offer, ok := p.await(signal.Body_OFFER, ""); ok && offer.Exchange != last {
				last = offer.Exchange
				p.negotiate(offer)
			}
		}
		if !wait(p.ctx, time.Duration(5+rand.IntN(6))*time.Second) {
			return
		}
	}
}

// A peer may offer its configured host IPv4 or a STUN mapped address.
// No DNS names, loopback, link-local, overlay or other private LAN targets.
func usableCandidate(c ice.Candidate, host netip.Addr) bool {
	ip, err := netip.ParseAddr(c.Address())
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || pool.Contains(ip) || c.Port() < 1 || c.Port() > 65535 ||
		c.NetworkType() != ice.NetworkTypeUDP4 || c.Component() != ice.ComponentRTP {
		return false
	}
	switch c.Type() {
	case ice.CandidateTypeHost:
		return ip == host
	case ice.CandidateTypeServerReflexive:
		return !ip.IsPrivate() || ip == host
	default:
		return false
	}
}

func (p *peerPath) negotiate(remote candidates) {
	t := p.owner
	// Bound simultaneous candidate gathering during a site outage.
	select {
	case t.gatherSlots <- struct{}{}:
	case <-p.ctx.Done():
		return
	}
	release := func() { <-t.gatherSlots }
	defer func() {
		if release != nil {
			release()
		}
	}()
	url, err := stun.ParseURI("stun:" + t.host + ":3478")
	if err != nil {
		return
	}
	user, pwd, err := icemaker.GenerateICECredentials()
	if err != nil {
		return
	}
	gatherTimeout, disconnected, failed := 3*time.Second, 6*time.Second, 6*time.Second
	a, err := ice.NewAgent(&ice.AgentConfig{
		LocalUfrag: user, LocalPwd: pwd, NetworkTypes: []ice.NetworkType{ice.NetworkTypeUDP4},
		CandidateTypes: icemaker.CandidateTypesP2P(), MulticastDNSMode: ice.MulticastDNSModeDisabled,
		IPFilter: func(ip net.IP) bool { return ip.Equal(net.IP(t.endpoint.Addr().AsSlice())) },
		Urls:     []*stun.URI{url}, STUNGatherTimeout: &gatherTimeout, DisconnectedTimeout: &disconnected, FailedTimeout: &failed,
	})
	if err != nil {
		return
	}
	agent := &icemaker.ThreadSafeAgent{Agent: a}
	defer agent.Close()
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = agent.Close() })
	defer stop()
	if a.OnConnectionStateChange(func(state ice.ConnectionState) {
		switch state {
		case ice.ConnectionStateFailed, ice.ConnectionStateDisconnected, ice.ConnectionStateClosed:
			cancel()
		}
	}) != nil || a.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			close(ready)
		}
	}) != nil || a.GatherCandidates() != nil {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(7 * time.Second):
		return
	case <-ready:
	}
	release()
	release = nil
	gathered, err := a.GetLocalCandidates()
	if err != nil {
		return
	}
	local := candidates{Exchange: remote.Exchange, User: user, Password: pwd}
	for _, c := range gathered {
		if usableCandidate(c, t.endpoint.Addr()) {
			local.List = append(local.List, c.Marshal())
		}
	}
	if len(local.List) == 0 || len(local.List) > 6 {
		return
	}
	if p.controlling() {
		if p.sendSignal(local, signal.Body_OFFER) != nil {
			return
		}
		answer, ok := p.await(signal.Body_ANSWER, local.Exchange)
		if !ok {
			return
		}
		remote = answer
	}
	endpoint, err := netip.ParseAddrPort(p.peer.Endpoint)
	if err != nil {
		return
	}
	accepted := false
	for _, raw := range remote.List {
		if len(raw) > 512 {
			return
		}
		c, err := ice.UnmarshalCandidate(raw)
		if err != nil {
			return
		}
		if usableCandidate(c, endpoint.Addr()) && a.AddRemoteCandidate(c) == nil {
			accepted = true
		}
	}
	if !accepted {
		return
	}
	if !p.controlling() && p.sendSignal(local, signal.Body_ANSWER) != nil {
		return
	}
	attempt, done := context.WithTimeout(ctx, 12*time.Second)
	defer done()
	var conn *ice.Conn
	if p.controlling() {
		conn, err = a.Dial(attempt, remote.User, remote.Password)
	} else {
		conn, err = a.Accept(attempt, remote.User, remote.Password)
	}
	if err == nil {
		p.forward(conn, true)
	}
}
