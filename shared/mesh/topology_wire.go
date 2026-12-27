// topology_wire.go|shared/mesh/topology_wire.go|rev 5.0.0

package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"time"
)

const (
	PeerIdentityPath = "/v5/peer/identity"
	PeerCommandPath  = "/v5/peer/command"
	PeerSignature    = "X-NetBranch-Signature"
	MaxPeerRequest   = 32768
	MaxPeerResponse  = MaxPlanSize + 1<<20
)

// PeerIdentity binds a fresh coordinator box key to a single TLS connection.
// Neither this key nor a TLS certificate can replace the installed signing pin.
type PeerIdentity struct {
	Contract  string `json:"contract"`
	Version   int    `json:"schema_version"`
	Origin    string `json:"origin"`
	NetworkID string `json:"network_id"`
	ClusterID string `json:"cluster_id"`
	Binding   string `json:"connection"`
	PublicKey string `json:"ephemeral"`
}

func ConnectionBinding(t *tls.ConnectionState) (string, error) {
	if t == nil || t.Version != tls.VersionTLS13 || t.DidResume {
		return "", ErrIdentity
	}
	b, e := t.ExportKeyingMaterial("EXPORTER-"+Contract+"-peer", nil, 32)
	if e != nil {
		return "", ErrIdentity
	}
	return hex.EncodeToString(b), nil
}

// PeerTranscript separates the public handshake from each command reply.
// The latter signs the original encrypted request and the complete payload.
func PeerTranscript(request, body []byte) []byte {
	kind := "identity"
	if request != nil {
		kind = "reply"
	}
	a, b := sha256.Sum256(request), sha256.Sum256(body)
	return []byte("NETBRANCH-PEER/" + Contract + "\n" + kind + "\n" + hex.EncodeToString(a[:]) + "\n" + hex.EncodeToString(b[:]) + "\n")
}

func DecodePeer(b []byte, v any) error {
	if json.Unmarshal(b, v) != nil {
		return ErrIdentity
	}
	encoded, err := json.Marshal(v)
	if err != nil || !bytes.Equal(b, encoded) {
		return ErrIdentity
	}
	return nil
}

type PeerEnvelope struct {
	WireGuardKey string `json:"wireguard_key"`
	Box          []byte `json:"box"`
}
type PeerRequest struct {
	Identity     PeerIdentity  `json:"identity"`
	WireGuardKey string        `json:"wireguard_key"`
	AuthorityID  string        `json:"authority_id"`
	PeerID       string        `json:"peer_id,omitempty"`
	Generation   string        `json:"grant_generation,omitempty"`
	Action       string        `json:"action"`
	Login        *PeerLogin    `json:"login,omitempty"`
	Machine      *MachineProof `json:"machine,omitempty"`
	Session      *PlanSession  `json:"session,omitempty"`
	Receipt      *PlanReceipt  `json:"receipt,omitempty"`
}
type PeerLogin struct {
	SiteID         string   `json:"site_id"`
	InstallationID string   `json:"installation_id"`
	OperationID    string   `json:"operation_id"`
	SignalPublic   [32]byte `json:"signal_key"`
	JWT            string   `json:"jwt"`
}
type PeerGrant struct {
	PeerID     string `json:"peer_id"`
	Generation string `json:"grant_generation"`
	Address    string `json:"address"`
	Cutoff     int64  `json:"cutoff_ms"`
}
type MachineLogin struct {
	Action, CredentialID, MachineID, SiteID, OperationID, Subject string
	Revision                                                      int64
}

// Sorted to match the station's canonical JSON signature, including final LF.
type MachineProof struct {
	Action       string `json:"action"`
	AuthorityID  string `json:"authority_id"`
	Contract     string `json:"contract"`
	CredentialID string `json:"credential_id"`
	Expires      int64  `json:"expires_ms"`
	Issued       int64  `json:"issued_ms"`
	MachineID    string `json:"machine_id"`
	NetworkID    string `json:"network_id"`
	OperationID  string `json:"operation_id"`
	Origin       string `json:"origin"`
	PeerID       string `json:"peer_id"`
	Revision     int64  `json:"revision"`
	Signature    string `json:"signature"`
	SiteID       string `json:"site_id"`
	Subject      string `json:"subject"`
}

func (p MachineProof) SigningBytes() ([]byte, error) {
	p.Signature = ""
	b, e := json.Marshal(p)
	return append(b, '\n'), e
}

type PlanSession struct {
	BootID    string `json:"boot_id"`
	SessionID string `json:"session_id"`
	MTU       int    `json:"mtu"`
}

func (s PlanSession) Valid() bool {
	return ValidID(s.BootID) && ValidID(s.SessionID) && s.BootID != s.SessionID && s.MTU >= 1280 && s.MTU <= 9000
}

type PlanReceipt struct {
	Serial    uint64 `json:"serial"`
	Digest    string `json:"digest"`
	Challenge string `json:"challenge"`
}
type GatewayEndpoint struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}
type SignedTopology struct {
	Plan            Plan              `json:"plan"`
	ClusterID       string            `json:"cluster_id"`
	Origin          string            `json:"origin"`
	AuthorityID     string            `json:"authority_id"`
	PeerID          string            `json:"peer_id"`
	GrantGeneration string            `json:"grant_generation"`
	Session         PlanSession       `json:"session"`
	Epoch           uint64            `json:"epoch"`
	Cursor          uint64            `json:"cursor"`
	Challenge       string            `json:"challenge"`
	Gateways        []GatewayEndpoint `json:"gateways"`
}

func (s SignedTopology) Receipt() (PlanReceipt, error) {
	b, e := json.Marshal(s)
	if e != nil || len(b) > MaxPeerResponse {
		return PlanReceipt{}, ErrPlan
	}
	hash := sha256.Sum256(b)
	return PlanReceipt{Serial: s.Plan.Serial, Challenge: s.Challenge, Digest: hex.EncodeToString(hash[:])}, nil
}

// CheckEndpoints requires exactly the neighboring gateways from the verified
// forwarding table, in table order. Clients are reachable through return routes.
func (s SignedTopology) CheckEndpoints(now time.Time) error {
	p := s.Plan
	if p.Issued > now.Unix() || now.Unix() >= p.Deadline || !s.Session.Valid() || p.MTU != s.Session.MTU || s.Epoch == 0 || s.Cursor == 0 {
		return ErrPlan
	}
	table, e := p.Table()
	if e != nil {
		return e
	}
	clients := make(map[string]bool, len(p.Clients))
	for _, c := range p.Clients {
		clients[c.ID] = true
	}
	underlay := make([]netip.Addr, 0, len(s.Gateways))
	for _, peer := range table.Neighbors {
		index := len(underlay)
		if clients[peer.ID] {
			continue
		}
		if index >= len(s.Gateways) || s.Gateways[index].ID != peer.ID {
			return ErrPlan
		}
		ip, e := netip.ParseAddr(s.Gateways[index].Address)
		if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || p.Overlay.Contains(ip) {
			return ErrPlan
		}
		underlay = append(underlay, ip)
	}
	if len(underlay) != len(s.Gateways) {
		return ErrPlan
	}
	// Check each disjoint route against the first possible destination
	// address, avoiding a full routing-table scan per neighbor.
	slices.SortFunc(underlay, netip.Addr.Compare)
	for _, d := range p.Destinations {
		for _, block := range d.Blocks {
			i, _ := slices.BinarySearchFunc(underlay, block.Prefix.Addr(), netip.Addr.Compare)
			if i < len(underlay) && block.Prefix.Contains(underlay[i]) {
				return ErrPlan
			}
		}
	}
	return nil
}

func verifyPeerSignature(key ed25519.PublicKey, request, body []byte, value string) bool {
	signature, e := base64.RawURLEncoding.Strict().DecodeString(value)
	return e == nil && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, PeerTranscript(request, body), signature)
}
