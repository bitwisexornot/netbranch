// negotiation.go|shared/mesh/transport/negotiation.go|rev 5.0.0

// Package transport negotiates IPv4 host candidates on an already approved
// routed station pair. Candidate agreement cannot authorize a prefix, extend a
// lease or establish data plane health.
package transport

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

// Round belongs to one serialized caller. Both gateways send a fresh
// challenge. Each accepts a candidate only after a peer proves receipt of
// that challenge and repeats its own candidate in the matching answer.
type Round struct {
	pool                     *mesh.Pairs
	assignment               mesh.Assignment
	operation                string
	public, remote           wgtypes.Key
	local, offered           netip.AddrPort
	permitted                netip.Prefix
	challenge, peerChallenge [32]byte
	consumed                 bool
}

type candidate struct {
	Assignment mesh.Assignment
	Operation  string
	Endpoint   netip.AddrPort
	Echo       [32]byte
}

func usable(a netip.AddrPort) bool {
	return a.Addr().Is4() && a.Addr().IsGlobalUnicast() && a.Port() != 0
}

// Begin assumes independently commissioned underlay scope. Keep private keys
// with their caller. No key, lease or peer may change within a round.
func Begin(pool *mesh.Pairs, a mesh.Assignment, operation string, private wgtypes.Key, local netip.AddrPort, permitted netip.Prefix, now time.Time) (*Round, *signal.EncryptedMessage, error) {
	if pool == nil || !pool.Leased(a, operation, now) || !usable(local) || !permitted.IsValid() || !permitted.Addr().Is4() || permitted.Bits() == 0 || permitted != permitted.Masked() {
		return nil, nil, mesh.ErrDenied
	}
	pub := private.PublicKey()
	remote := a.RightKey
	if pub.String() == a.RightKey {
		remote = a.LeftKey
	} else if pub.String() != a.LeftKey {
		return nil, nil, mesh.ErrIdentity
	}
	key, err := wgtypes.ParseKey(remote)
	if err != nil || key == pub {
		return nil, nil, mesh.ErrIdentity
	}
	r := &Round{pool: pool, assignment: a, operation: operation, public: pub, remote: key, local: local, permitted: permitted}
	if _, err := rand.Read(r.challenge[:]); err != nil {
		return nil, nil, err
	}
	offer, err := r.seal(private, signal.Body_OFFER, [32]byte{})
	if err != nil {
		return nil, nil, err
	}
	return r, offer, nil
}

func (r *Round) seal(private wgtypes.Key, kind signal.Body_Type, echo [32]byte) (*signal.EncryptedMessage, error) {
	payload, err := json.Marshal(candidate{r.assignment, r.operation, r.local, echo})
	if err != nil {
		return nil, err
	}
	raw, err := proto.Marshal(&signal.Body{Type: kind, Payload: string(payload), NetBranchVersion: mesh.Contract, WgListenPort: uint32(r.local.Port()), SessionId: r.challenge[:], SenderKey: r.public[:]})
	if err != nil {
		return nil, err
	}
	encrypted, err := mesh.SealPeerBox(raw, r.remote, private)
	if err != nil {
		return nil, err
	}
	return &signal.EncryptedMessage{Key: r.public.String(), RemoteKey: r.remote.String(), Body: encrypted}, nil
}

func (r *Round) open(private wgtypes.Key, msg *signal.EncryptedMessage, kind signal.Body_Type, now time.Time) (candidate, [32]byte, error) {
	var empty candidate
	var challenge [32]byte
	if r.consumed || msg == nil || len(msg.Body) > 4096 || private.PublicKey() != r.public || msg.Key != r.remote.String() || msg.RemoteKey != r.public.String() || !r.pool.Leased(r.assignment, r.operation, now) {
		return empty, challenge, mesh.ErrDenied
	}
	raw, err := mesh.OpenPeerBox(msg.Body, r.remote, private)
	if err != nil {
		return empty, challenge, err
	}
	var body signal.Body
	var c candidate
	if proto.Unmarshal(raw, &body) != nil || body.Type != kind || body.NetBranchVersion != mesh.Contract || !bytes.Equal(body.SenderKey, r.remote[:]) || len(body.SessionId) != len(challenge) ||
		bytes.Equal(body.SessionId, challenge[:]) || bytes.Equal(body.SessionId, r.challenge[:]) || mesh.DecodePeer([]byte(body.Payload), &c) != nil ||
		c.Assignment != r.assignment || c.Operation != r.operation || !usable(c.Endpoint) || c.Endpoint == r.local || !r.permitted.Contains(c.Endpoint.Addr()) || body.WgListenPort != uint32(c.Endpoint.Port()) {
		return empty, challenge, mesh.ErrIdentity
	}
	copy(challenge[:], body.SessionId)
	return c, challenge, nil
}

func (r *Round) Answer(private wgtypes.Key, msg *signal.EncryptedMessage, now time.Time) (*signal.EncryptedMessage, error) {
	c, challenge, err := r.open(private, msg, signal.Body_OFFER, now)
	if err != nil {
		return nil, err
	}
	if r.offered.IsValid() || c.Echo != ([32]byte{}) {
		return nil, mesh.ErrIdentity
	}
	reply, err := r.seal(private, signal.Body_ANSWER, challenge)
	if err == nil {
		r.offered, r.peerChallenge = c.Endpoint, challenge
	}
	return reply, err
}

// Accept returns a probe target, never a route installation decision.
func (r *Round) Accept(private wgtypes.Key, msg *signal.EncryptedMessage, now time.Time) (netip.AddrPort, error) {
	c, challenge, err := r.open(private, msg, signal.Body_ANSWER, now)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if c.Endpoint != r.offered || c.Echo != r.challenge || challenge != r.peerChallenge {
		return netip.AddrPort{}, mesh.ErrIdentity
	}
	r.consumed = true
	return c.Endpoint, nil
}
