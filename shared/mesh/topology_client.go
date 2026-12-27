// topology_client.go|shared/mesh/topology_client.go|rev 5.0.0

package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type TopologyClient struct {
	NetworkID, ClusterID, AuthorityID, PeerID, GrantGeneration string
	BootID, SessionID                                          string
	WireGuardPrivate                                           [32]byte
	ManagementKey                                              ed25519.PublicKey
	Roots                                                      *x509.CertPool
	MTU                                                        int
	// Optional underlay dialer. TLS and management identity remain bound to the configured origin.
	DialContext func(context.Context, string, string) (net.Conn, error)
}

func (c TopologyClient) Identity(ctx context.Context, origin string) (string, error) {
	if e := c.call(ctx, origin, nil, nil); e != nil {
		return "", e
	}
	return base64.StdEncoding.EncodeToString(c.ManagementKey), nil
}

func (c TopologyClient) call(ctx context.Context, origin string, command *PeerRequest, out any) error {
	if !ValidID(c.NetworkID) || !ValidID(c.ClusterID) || !ValidOrigin(origin) || len(c.ManagementKey) != ed25519.PublicKeySize || c.Roots == nil {
		return ErrIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	// One fresh HTTP/1.1 transport per exchange. A connection break always
	// discards the ephemeral key. No redirection or automatic write replay.
	dial := c.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: c.Roots.Clone()},
		DialContext: dial, TLSHandshakeTimeout: 2 * time.Second,
		DisableCompression: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, MaxResponseHeaderBytes: 8192}
	defer tr.CloseIdleConnections()
	get, e := http.NewRequestWithContext(ctx, http.MethodGet, origin+PeerIdentityPath, nil)
	if e != nil {
		return ErrIdentity
	}
	resp, e := tr.RoundTrip(get)
	if e != nil {
		var verification *tls.CertificateVerificationError
		if errors.As(e, &verification) {
			return ErrIdentity
		}
		return ErrUnavailable
	}
	var identity PeerIdentity
	if e = c.readReply(resp, nil, &identity, 2048); e != nil {
		return e
	}
	binding, e := ConnectionBinding(resp.TLS)
	ephemeral, keyErr := wgtypes.ParseKey(identity.PublicKey)
	if e != nil || keyErr != nil || identity.Contract != Contract || identity.Version != SchemaVersion ||
		identity.NetworkID != c.NetworkID || identity.ClusterID != c.ClusterID || identity.Origin != origin || identity.Binding != binding ||
		!validKey(identity.PublicKey) || len(resp.TLS.VerifiedChains) == 0 {
		return ErrIdentity
	}
	if command == nil {
		return nil
	}
	if !ValidID(c.AuthorityID) || c.WireGuardPrivate == [32]byte{} {
		return ErrDenied
	}
	key := wgtypes.Key(c.WireGuardPrivate)
	command.Identity = identity
	command.WireGuardKey = key.PublicKey().String()
	command.AuthorityID = c.AuthorityID
	plain, e := json.Marshal(command)
	if e != nil {
		return ErrPlan
	}
	defer clear(plain)
	sealed, e := SealPeerBox(plain, ephemeral, key)
	if e != nil {
		return ErrIdentity
	}
	data, e := json.Marshal(PeerEnvelope{WireGuardKey: command.WireGuardKey, Box: sealed})
	if e != nil || len(data) > MaxPeerRequest {
		return ErrPlan
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, origin+PeerCommandPath, bytes.NewReader(data))
	if e != nil {
		return ErrIdentity
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = nil
	req.Close = true
	resp, e = tr.RoundTrip(req)
	if e != nil {
		if command.Action == "fetch" {
			return ErrUnavailable
		}
		return ErrReconcile
	}
	e = c.readReply(resp, data, out, MaxPeerResponse)
	if command.Action != "fetch" && errors.Is(e, ErrUnavailable) {
		return ErrReconcile
	}
	return e
}

func (c TopologyClient) readReply(r *http.Response, request []byte, out any, limit int64) error {
	defer r.Body.Close()
	switch r.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrDenied
	case http.StatusConflict:
		return ErrReconcile
	case http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusGatewayTimeout:
		return ErrUnavailable
	default:
		return ErrIdentity
	}
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.ContentLength > limit || len(r.Header.Values(PeerSignature)) != 1 ||
		r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Set-Cookie")) != 0 || len(r.Header.Values("Location")) != 0 {
		return ErrIdentity
	}
	body, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if e != nil {
		return ErrUnavailable
	}
	if int64(len(body)) > limit || !verifyPeerSignature(c.ManagementKey, request, body, r.Header.Get(PeerSignature)) ||
		DecodePeer(body, out) != nil {
		return ErrIdentity
	}
	return nil
}

func (c TopologyClient) session() PlanSession {
	return PlanSession{BootID: c.BootID, SessionID: c.SessionID, MTU: c.MTU}
}
func (c TopologyClient) matches(origin string, t SignedTopology) bool {
	return t.ClusterID == c.ClusterID && t.Plan.NetworkID == c.NetworkID && t.Origin == origin && t.AuthorityID == c.AuthorityID &&
		t.PeerID == c.PeerID && t.GrantGeneration == c.GrantGeneration && t.Session == c.session() &&
		t.Plan.Subject.Key == wgtypes.Key(c.WireGuardPrivate).PublicKey().String() && len(t.Challenge) == 64
}

func (c TopologyClient) Fetch(ctx context.Context, origin string) (SignedTopology, error) {
	session := c.session()
	if !session.Valid() || !ValidID(c.PeerID) || c.GrantGeneration == "" {
		return SignedTopology{}, ErrPlan
	}
	var t SignedTopology
	req := PeerRequest{Action: "fetch", PeerID: c.PeerID, Generation: c.GrantGeneration, Session: &session}
	if e := c.call(ctx, origin, &req, &t); e != nil {
		return SignedTopology{}, e
	}
	if !c.matches(origin, t) || t.CheckEndpoints(time.Now()) != nil {
		return SignedTopology{}, ErrIdentity
	}
	return t, nil
}
func (c TopologyClient) Acknowledge(ctx context.Context, origin string, t SignedTopology, bootID, sessionID string) error {
	if !c.matches(origin, t) || t.CheckEndpoints(time.Now()) != nil || bootID != c.BootID || sessionID != c.SessionID {
		return ErrPlan
	}
	receipt, e := t.Receipt()
	if e != nil {
		return e
	}
	req := PeerRequest{Action: "ack", PeerID: c.PeerID, Generation: c.GrantGeneration, Session: &t.Session, Receipt: &receipt}
	return c.call(ctx, origin, &req, &struct{}{})
}
func (c TopologyClient) Logout(ctx context.Context, origin string) error {
	req := PeerRequest{Action: "logout", PeerID: c.PeerID, Generation: c.GrantGeneration}
	return c.call(ctx, origin, &req, &struct{}{})
}
func (c TopologyClient) grant(ctx context.Context, origin string, request PeerRequest) (PeerGrant, error) {
	var g PeerGrant
	if e := c.call(ctx, origin, &request, &g); e != nil {
		return PeerGrant{}, e
	}
	ip, e := netip.ParseAddr(g.Address)
	if e != nil || !ip.Is4() || !ValidID(g.PeerID) || g.Generation == "" || g.Cutoff <= time.Now().UnixMilli() ||
		request.PeerID != "" && g.PeerID != request.PeerID {
		return PeerGrant{}, ErrIdentity
	}
	return g, nil
}
func (c TopologyClient) Login(ctx context.Context, origin string, p PeerLogin) (PeerGrant, error) {
	if !ValidID(p.SiteID) || !ValidID(p.InstallationID) || !ValidID(p.OperationID) || p.SignalPublic == [32]byte{} || p.JWT == "" || len(p.JWT) > 7168 {
		return PeerGrant{}, ErrDenied
	}
	return c.grant(ctx, origin, PeerRequest{Action: "login", Login: &p})
}
func (c TopologyClient) Credential(ctx context.Context, origin string, p MachineLogin, key ed25519.PrivateKey) (PeerGrant, error) {
	if len(key) != ed25519.PrivateKeySize || !ValidID(c.PeerID) {
		return PeerGrant{}, ErrDenied
	}
	now := time.Now().UnixMilli()
	proof := MachineProof{Action: p.Action, AuthorityID: c.AuthorityID, Contract: Contract,
		CredentialID: p.CredentialID, Expires: now + 30000, Issued: now, MachineID: p.MachineID, NetworkID: c.NetworkID,
		OperationID: p.OperationID, Origin: origin, PeerID: c.PeerID, Revision: p.Revision, SiteID: p.SiteID, Subject: p.Subject}
	b, e := proof.SigningBytes()
	if e != nil {
		return PeerGrant{}, ErrPlan
	}
	proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, b))
	return c.grant(ctx, origin, PeerRequest{Action: "credential", PeerID: c.PeerID, Machine: &proof})
}
