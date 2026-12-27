// peer.go|management/server/mesh/peer.go|rev 5.0.0

package mesh

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Each TLS connection can carry a single proof. This is protocol state for
// one HTTP/1.1 stream, never an authorization cache or a reusable grant.
type peerConnKey struct{}
type peerConnection struct {
	private  wgtypes.Key
	identity network.PeerIdentity
	deadline time.Time
}

func withPeerConnection(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, peerConnKey{}, new(peerConnection))
}

type peerExecutor func(context.Context, network.PeerRequest, wgtypes.Key) (any, error)

func (s *Store) peerExchange(w http.ResponseWriter, r *http.Request, execute peerExecutor) {
	s.peerMu.RLock()
	defer s.peerMu.RUnlock()
	if s.closed {
		problem(w, ErrUnavailable)
		return
	}
	conn, ok := r.Context().Value(peerConnKey{}).(*peerConnection)
	if !ok || r.ProtoMajor != 1 || r.ProtoMinor != 1 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Authorization")) != 0 {
		problem(w, ErrInvalid)
		return
	}
	binding, e := network.ConnectionBinding(r.TLS)
	if e != nil {
		problem(w, ErrDenied)
		return
	}
	var reply any
	var request []byte
	if r.URL.Path == network.PeerIdentityPath && r.Method == http.MethodGet && r.ContentLength == 0 && conn.deadline.IsZero() {
		conn.private, e = wgtypes.GeneratePrivateKey()
		if e != nil {
			problem(w, ErrUnavailable)
			return
		}
		conn.deadline = time.Now().Add(5 * time.Second)
		conn.identity = network.PeerIdentity{Contract: network.Contract, Version: network.SchemaVersion, Origin: s.c.Member,
			NetworkID: s.c.NetworkID, ClusterID: s.c.ClusterID, Binding: binding, PublicKey: conn.private.PublicKey().String()}
		reply = conn.identity
	} else {
		w.Header().Set("Connection", "close")
		private := conn.private
		clear(conn.private[:])
		defer clear(private[:])
		if r.URL.Path != network.PeerCommandPath || r.Method != http.MethodPost || r.ContentLength < 1 || r.ContentLength > network.MaxPeerRequest ||
			len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || private == (wgtypes.Key{}) ||
			!time.Now().Before(conn.deadline) || binding != conn.identity.Binding {
			problem(w, ErrDenied)
			return
		}
		request, e = io.ReadAll(http.MaxBytesReader(w, r.Body, network.MaxPeerRequest))
		var envelope network.PeerEnvelope
		if e != nil || network.DecodePeer(request, &envelope) != nil {
			problem(w, ErrInvalid)
			return
		}
		wg, e := wgtypes.ParseKey(envelope.WireGuardKey)
		if e != nil || wg.String() != envelope.WireGuardKey || wg[31]&128 != 0 {
			problem(w, ErrInvalid)
			return
		}
		body, e := network.OpenPeerBox(envelope.Box, wg, private)
		if e != nil {
			problem(w, ErrDenied)
			return
		}
		defer clear(body)
		var in network.PeerRequest
		if network.DecodePeer(body, &in) != nil || in.Identity != conn.identity || in.WireGuardKey != wg.String() ||
			!network.ValidID(in.AuthorityID) || !time.Now().Before(conn.deadline) {
			problem(w, ErrDenied)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
		defer cancel()
		reply, e = execute(ctx, in, wg)
		if e != nil {
			problem(w, e)
			return
		}
	}
	raw, e := json.Marshal(reply)
	if e != nil || len(raw) > network.MaxPeerResponse {
		problem(w, ErrUnavailable)
		return
	}
	sig := ed25519.Sign(s.topologyKey, network.PeerTranscript(request, raw))
	w.Header().Set(network.PeerSignature, base64.RawURLEncoding.EncodeToString(sig))
	_, _ = w.Write(raw)
}

func (s *Store) peerCommand(ctx context.Context, r network.PeerRequest, wg wgtypes.Key) (any, error) {
	switch r.Action {
	case "login":
		l := r.Login
		if l == nil || r.PeerID != "" || r.Generation != "" || r.Machine != nil || r.Session != nil || r.Receipt != nil {
			return nil, ErrInvalid
		}
		// A current wire-key proof starts a fresh session; every subsequent
		// command proves possession again. WAVE may only shorten this ceiling.
		return s.admitCLI(ctx, Login{AuthorityID: r.AuthorityID, SiteID: l.SiteID, InstallationID: l.InstallationID, OperationID: l.OperationID, JWT: l.JWT},
			peerSession{WireGuard: wg, Signal: l.SignalPublic, Until: time.Now().Add(8 * time.Hour)})
	case "credential":
		p := r.Machine
		if p == nil || r.Generation != "" || r.PeerID != p.PeerID || p.AuthorityID != r.AuthorityID || r.Login != nil || r.Session != nil || r.Receipt != nil {
			return nil, ErrInvalid
		}
		return s.peerCredential(ctx, Credential(*p), hex.EncodeToString(wg[:]))
	}
	if !network.ValidID(r.PeerID) || !waveID(r.Generation) || r.Machine != nil || r.Login != nil {
		return nil, ErrInvalid
	}
	if r.Action == "logout" && r.Session == nil && r.Receipt == nil {
		if e := s.Verify(ctx); e != nil {
			return nil, e
		}
		tag, e := s.db.Exec(ctx, `UPDATE mesh.network_grant g SET terminal=true FROM mesh.peer p
  WHERE p.peer_id=g.peer_id AND p.kind='human' AND p.peer_id=$1::text::uuid AND g.authority_id=$2::text::uuid
  AND g.generation=$3::text::uuid AND g.wireguard_key=$4 AND NOT g.terminal`, r.PeerID, r.AuthorityID, r.Generation, hex.EncodeToString(wg[:]))
		if e != nil {
			return nil, dbError(e)
		}
		if tag.RowsAffected() != 1 {
			return nil, ErrDenied
		}
		return struct{}{}, nil
	}
	if r.Session == nil || !r.Session.Valid() {
		return nil, ErrInvalid
	}
	if r.Action == "fetch" && r.Receipt == nil {
		return s.readRoutedPlan(ctx, routeRequest{PeerID: r.PeerID, AuthorityID: r.AuthorityID, GrantGeneration: r.Generation,
			WireGuardKey: r.WireGuardKey, Session: *r.Session})
	}
	if r.Action == "ack" && r.Receipt != nil {
		return struct{}{}, s.ackPlan(ctx, r, hex.EncodeToString(wg[:]))
	}
	return nil, ErrInvalid
}
