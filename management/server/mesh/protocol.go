// protocol.go|management/server/mesh/protocol.go|rev 5.0.0

// Package mesh owns the network coordinator. A WAVE Authority provides each
// administrative decision. This package never authenticates a person's password.
package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/google/uuid"
)

var (
	ErrInvalid     = errors.New("invalid current-contract request")
	ErrDenied      = errors.New("live WAVE administration required")
	ErrConflict    = errors.New("operation, allocation or revision conflict")
	ErrUnavailable = errors.New("authority or coordinator unavailable")
	ErrUnknown     = errors.New("outcome unknown, reconcile the original operation")
	ErrForeign     = errors.New("fresh installation required: foreign or incomplete coordinator state")
)

func waveID(id string) bool {
	u, e := uuid.Parse(id)
	return e == nil && u != uuid.Nil && u.String() == id
}
func digest(s string) bool { return exchange.Digest(s) && s != strings.Repeat("0", 64) }
func label(s string) bool {
	return len(s) > 0 && utf8.RuneCountInString(s) <= 128 && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Canonical encodes the public, integer-only JSON contract. Decode the typed
// input first, then sort object keys recursively without converting to float.
func Canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var obj any
	if d.Decode(&obj) != nil {
		return nil, ErrInvalid
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(obj) != nil {
		return nil, ErrInvalid
	}
	return out.Bytes(), nil
}

type Intent struct {
	Action        string          `json:"action"`
	AuthorityID   string          `json:"authority_id"`
	Contract      string          `json:"contract"`
	NetworkID     string          `json:"network_id"`
	OperationID   string          `json:"operation_id"`
	Payload       json.RawMessage `json:"payload"`
	Resource      string          `json:"resource"`
	Revision      int64           `json:"revision"`
	SchemaVersion int             `json:"schema_version"`
}
type Proof struct {
	Generation string `json:"generation"`
	Nonce      string `json:"nonce"`
	Session    string `json:"session_uuid"`
	Subject    string `json:"subject"`
}

func (p Proof) valid() bool {
	return waveID(p.Generation) && digest(p.Nonce) && waveID(p.Session) && waveID(p.Subject)
}

type Request struct {
	Intent    Intent `json:"intent"`
	Proof     Proof  `json:"proof"`
	JoinProof *Proof `json:"join_proof,omitempty"`
}

type SitePlan struct {
	Slug      string `json:"slug"`
	Label     string `json:"label"`
	Location  string `json:"location_label"`
	Entry     string `json:"entry_origin"`
	Zone      string `json:"private_zone"`
	ResolverA string `json:"resolver_a"`
	ResolverB string `json:"resolver_b"`
}
type Reservation struct {
	Service  string   `json:"service"`
	Return   string   `json:"return"`
	LAN      []string `json:"lan"`
	Reserved []string `json:"reserved"`
}
type Enrollment struct {
	AuthorityID string `json:"authority_id"`
	Trust       string `json:"trust_sha256"`
}
type Rename struct {
	Label    string `json:"label"`
	Location string `json:"location_label"`
}
type List struct {
	After string `json:"after"`
	Limit int    `json:"limit"`
}
type Bootstrap struct {
	SitePlan
	Enrollment
	Installation string `json:"installation_sha256"`
}
type Transition struct {
	Status string `json:"status"`
}

func (i Intent) Digest() (string, error) {
	if err := i.validate(); err != nil {
		return "", err
	}
	raw, e := Canonical(i)
	if e != nil {
		return "", e
	}
	return exchange.SHA256(raw), nil
}
func (p SitePlan) valid() bool {
	a, ea := netip.ParseAddr(p.ResolverA)
	b, eb := netip.ParseAddr(p.ResolverB)
	return network.ValidSlug(p.Slug) && label(p.Label) && label(p.Location) && network.ValidOrigin(p.Entry) &&
		network.ValidOrigin("https://"+p.Zone) && !strings.Contains(p.Zone, ":") &&
		ea == nil && eb == nil && a != b && a.Is4() && b.Is4() && a.IsPrivate() && b.IsPrivate()
}

func (r Reservation) ranges() ([]netip.Prefix, error) {
	if len(r.LAN)+len(r.Reserved) > 256 {
		return nil, ErrInvalid
	}
	var out []netip.Prefix
	all := append([]string{r.Service, r.Return}, r.LAN...)
	for n, s := range append(all, r.Reserved...) {
		p, err := netip.ParsePrefix(s)
		if err != nil || s != p.String() || n < len(all) && network.ValidatePrefix(p) != nil || n == 0 && p.Bits() > 29 || n == 1 && p.Bits() > 30 {
			return nil, ErrInvalid
		}
		out = append(out, p)
	}
	if network.ValidateReservations(out) != nil {
		return nil, ErrConflict
	}
	return out, nil
}

func (i Intent) validate() error {
	if i.Contract != network.Contract || i.SchemaVersion != network.SchemaVersion || !network.ValidID(i.NetworkID) || !network.ValidID(i.AuthorityID) ||
		!network.ValidID(i.OperationID) || !network.ValidID(i.Resource) || i.Revision < 0 || i.Revision > 9007199254740991 ||
		len(i.Payload) == 0 || i.Payload[0] != '{' {
		return ErrInvalid
	}
	if (i.Revision == 0) != (i.Action == "network.bootstrap" || i.Action == "site.plan" || i.Action == "site.list" || i.Action == "operation.status") {
		return ErrInvalid
	}
	parse := func(v any) bool { return exchange.Decode(i.Payload, v) == nil }
	switch i.Action {
	case "network.bootstrap":
		var p Bootstrap
		if parse(&p) && p.valid() && p.AuthorityID == i.AuthorityID && digest(p.Trust) && digest(p.Installation) {
			return nil
		}
	case "site.plan":
		var p SitePlan
		if parse(&p) && p.valid() {
			return nil
		}
	case "site.reserve":
		var r Reservation
		if parse(&r) {
			_, e := r.ranges()
			return e
		}
	case "site.enroll":
		var p Enrollment
		if parse(&p) && network.ValidID(p.AuthorityID) && p.AuthorityID != i.AuthorityID && digest(p.Trust) {
			return nil
		}
	case "site.rename":
		var p Rename
		if parse(&p) && label(p.Label) && label(p.Location) {
			return nil
		}
	case "site.transition":
		var p Transition
		if parse(&p) && transitions[p.Status] != "" {
			return nil
		}
	case "site.list":
		var p List
		if parse(&p) && i.Resource == i.NetworkID && (p.After == "" || network.ValidSlug(p.After)) && p.Limit > 0 && p.Limit <= 100 {
			return nil
		}
	case "operation.status", "authority.suspend":
		if parse(&struct{}{}) {
			return nil
		}
	case "service.publish", "service.withdraw":
		var p Service
		if parse(&p) && p.valid() {
			return nil
		}
	case "gateway.register", "gateway.verify", "gateway.isolate":
		var p Gateway
		if parse(&p) && p.valid(i.Action) {
			return nil
		}
	case "machine.register":
		var p MachineRegistration
		if parse(&p) && p.valid() {
			return nil
		}
	}
	return ErrInvalid
}

type parameters struct {
	Proof
	Action        string `json:"action"`
	AuthorityID   string `json:"authority_id"`
	NetworkID     string `json:"network_id"`
	OperationID   string `json:"operation_id"`
	Origin        string `json:"origin"`
	ProofDigest   string `json:"proof_sha256"`
	RequestDigest string `json:"request_sha256"`
	Resource      string `json:"resource"`
	Revision      int64  `json:"revision"`
}
type decisionRequest struct {
	Audience     string     `json:"audience"`
	Contract     string     `json:"contract"`
	DeploymentID string     `json:"deployment_id"`
	Epoch        int64      `json:"epoch"`
	Issuer       string     `json:"issuer"`
	OrgID        string     `json:"org_id"`
	Params       parameters `json:"params"`
	Protocol     int        `json:"protocol"`
	StreamID     string     `json:"stream_id"`
}
type decisionReply struct {
	decisionRequest
	Approved   bool   `json:"approved"`
	DecisionID string `json:"decision_id"`
	Issued     int64  `json:"issued_ms"`
	Expires    int64  `json:"expires_ms"`
}

type approval struct {
	decisionReply
	Evidence string
	Actor    string
}

func checkDecision(raw []byte, want decisionRequest, now int64) (decisionReply, error) {
	var got decisionReply
	if exchange.Decode(raw, &got) != nil || got.decisionRequest != want || !got.Approved || !waveID(got.DecisionID) ||
		got.Issued <= 0 || got.Issued > now || got.Expires <= now || got.Expires-got.Issued > 4000 {
		return decisionReply{}, ErrDenied
	}
	canonical, err := Canonical(got)
	if err != nil || !bytes.Equal(canonical, raw) {
		return decisionReply{}, ErrDenied
	}
	return got, nil
}

func (a *Authority) authorize(ctx context.Context, origin string, i Intent, p Proof, token string) (approval, error) {
	h, err := i.Digest()
	if err != nil || !p.valid() || !digest(token) || !network.ValidOrigin(origin) {
		return approval{}, ErrInvalid
	}
	request := decisionRequest{
		Audience: "netbranch-admin", Contract: network.Contract, DeploymentID: a.DeploymentID, Epoch: a.AdminEpoch, Issuer: a.Issuer,
		OrgID: a.OrgID, Protocol: network.SchemaVersion, StreamID: a.AdminStream,
		Params: parameters{Proof: p, Action: i.Action, AuthorityID: a.ID, NetworkID: i.NetworkID, OperationID: i.OperationID,
			Origin: origin, ProofDigest: exchange.SHA256([]byte(token)), RequestDigest: h, Resource: i.Resource, Revision: i.Revision}}
	raw, e := Canonical(request)
	if e != nil || len(raw) > 4096 {
		return approval{}, ErrInvalid
	}
	client, e := exchange.New(a.Decision)
	if e != nil {
		return approval{}, ErrUnavailable
	}
	start := time.Now()
	body, evidence, e := client.PostEvidence(ctx, "/private/admin-decision", raw)
	if e != nil {
		return approval{}, e
	}
	now := time.Now()
	drift := now.UnixMilli() - start.UnixMilli() - now.Sub(start).Milliseconds()
	result, e := checkDecision(body, request, now.UnixMilli())
	if e != nil || drift < -200 || drift > 200 || result.Expires > a.ValidUntil {
		return approval{}, ErrDenied
	}
	return approval{result, exchange.Hash(network.Contract, evidence.Signature, evidence.SigningSHA256, evidence.ClientSHA256, exchange.SHA256(raw), exchange.SHA256(body)),
		exchange.Hash(a.ID, a.OrgID, p.Subject)}, nil
}
