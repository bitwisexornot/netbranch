// machine.go|management/server/mesh/machine.go|rev 5.0.0
package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

// Credential carries a proof from a preregistered endpoint. Only public
// commitments, never the machine secret or a human JWT, go to WAVE.
type Credential struct {
	Action       string `json:"action"`
	AuthorityID  string `json:"authority_id"`
	Contract     string `json:"contract"`
	CredentialID string `json:"credential_id"`
	MachineID    string `json:"machine_id"`
	SiteID       string `json:"site_id"`
	PeerID       string `json:"peer_id"`
	NetworkID    string `json:"network_id"`
	OperationID  string `json:"operation_id"`
	Origin       string `json:"origin"`
	Subject      string `json:"subject"`
	Revision     int64  `json:"revision"`
	Issued       int64  `json:"issued_ms"`
	Expires      int64  `json:"expires_ms"`
	Signature    string `json:"signature"`
}

func (p Credential) valid(c Config, now int64) bool {
	return p.Contract == network.Contract && p.Origin == c.Member && p.NetworkID == c.NetworkID && network.ValidID(p.AuthorityID) &&
		network.ValidID(p.MachineID) && network.ValidID(p.PeerID) && network.ValidID(p.SiteID) && network.ValidID(p.OperationID) &&
		waveID(p.CredentialID) && waveID(p.Subject) && p.Revision > 0 && (p.Action == "machine_enroll" || p.Action == "machine_connect") &&
		p.Issued > 0 && p.Issued <= now && p.Expires > now && p.Expires-p.Issued <= 60000 && len(segment(p.Signature)) == 64
}

type binding struct {
	Audience     string `json:"audience"`
	Contract     string `json:"contract"`
	DeploymentID string `json:"deployment_id"`
	Epoch        int64  `json:"epoch"`
	Issuer       string `json:"issuer"`
	OrgID        string `json:"org_id"`
	Protocol     int    `json:"protocol"`
	StreamID     string `json:"stream_id"`
}
type machineRequest struct {
	binding
	Action       string `json:"action"`
	Type         string `json:"credential_type"`
	CredentialID string `json:"credential_id"`
	Subject      string `json:"subject"`
	OperationID  string `json:"operation_id"`
	Revision     int64  `json:"revision"`
	Proof        string `json:"proof_sha256"`
	Scope        string `json:"scope_sha256"`
	Intent       string `json:"intent_sha256"`
	Nonce        string `json:"nonce"`
	Cursor       int64  `json:"management_cursor"`
	Digest       string `json:"management_digest"`
	Issued       int64  `json:"management_issued_ms"`
	Expires      int64  `json:"management_expires_ms"`
	Pin          string `json:"management_key_sha256"`
}
type machineDecision struct {
	machineRequest
	Approved bool   `json:"approved"`
	Decision string `json:"decision_id"`
	Hash     string `json:"request_sha256"`
	Start    int64  `json:"issued_ms"`
	End      int64  `json:"expires_ms"`
}
type reference struct {
	binding
	CredentialID string `json:"credential_id"`
	OperationID  string `json:"operation_id"`
	Hash         string `json:"request_sha256"`
	Nonce        string `json:"nonce"`
	Intent       string `json:"intent_sha256,omitempty"`
}
type machineState struct {
	reference
	Decision string `json:"decision_id"`
	Revision int64  `json:"revision"`
	Issued   int64  `json:"issued_ms"`
	Expires  int64  `json:"expires_ms"`
	Active   bool   `json:"active"`
	Terminal bool   `json:"terminal"`
	Sequence int64  `json:"sequence"`
}
type machineStatus struct {
	reference
	Decision    string `json:"decision_id"`
	Revision    int64  `json:"revision"`
	Issued      int64  `json:"issued_ms"`
	Expires     int64  `json:"expires_ms"`
	Audit       string `json:"audit_sha256"`
	Recorded    int64  `json:"recorded_ms"`
	Disposition string `json:"disposition"`
}

func nonce() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", ErrUnavailable
	}
	return hex.EncodeToString(b), nil
}
func machineEnvelope(a Authority, r machineRequest) ([]byte, []byte, error) {
	raw, e := exchange.ReadFile(a.ManagementKeyFile, true)
	if e != nil {
		return nil, nil, ErrInvalid
	}
	defer clear(raw)
	seed := segment(strings.TrimSuffix(string(raw), "\n"))
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, nil, ErrInvalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	public := key.Public().(ed25519.PublicKey)
	if exchange.SHA256(public) != r.Pin {
		return nil, nil, ErrDenied
	}
	reduced, e := Canonical(r)
	if e != nil {
		return nil, nil, e
	}
	var values map[string]any
	decoder := json.NewDecoder(bytes.NewReader(reduced))
	decoder.UseNumber()
	if decoder.Decode(&values) != nil {
		return nil, nil, ErrInvalid
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var signed strings.Builder
	fmt.Fprintf(&signed, "WAVE-CREDENTIAL-MANAGEMENT/%s\n%s\n", network.Contract, a.Machine.ClientSHA256)
	for _, k := range keys {
		fmt.Fprintf(&signed, "%s=%v\n", k, values[k])
	}
	delete(values, "management_key_sha256")
	values["management_key"] = base64.RawURLEncoding.EncodeToString(public)
	values["management_signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed.String())))
	wire, e := Canonical(values)
	return reduced, wire, e
}

func current(issued, expires, limit int64) bool {
	now := time.Now().UnixMilli()
	return issued > 0 && issued <= now && expires > now && expires-issued <= limit
}

// Resolve only a previously journaled intent. A status receipt is never an
// authorization. A separate signed current check must still succeed.
func machineCheck(ctx context.Context, client *exchange.Client, r machineRequest, hash string, wire []byte, first bool) (machineState, string, error) {
	var state machineState
	n, e := nonce()
	if e != nil {
		return state, "", e
	}
	ref := reference{r.binding, r.CredentialID, r.OperationID, hash, n, ""}
	var id string
	if first {
		body, e := client.Post(ctx, "/private/credential", wire)
		if e != nil {
			return state, "", ErrUnknown
		}
		var d machineDecision
		if exchange.Decode(body, &d) != nil || d.machineRequest != r || !d.Approved || d.Hash != hash || !waveID(d.Decision) ||
			!current(d.Start, d.End, 4000) || d.End > r.Expires {
			return state, "", ErrDenied
		}
		id = d.Decision
	} else {
		query, _ := Canonical(ref)
		body, e := client.Post(ctx, "/private/credential-status", query)
		if e != nil {
			return state, "", ErrUnknown
		}
		var d machineStatus
		if exchange.Decode(body, &d) != nil || d.reference != ref || d.Revision != r.Revision || !waveID(d.Decision) ||
			d.Disposition != "approved" || !digest(d.Audit) || d.Recorded <= 0 || d.Recorded > d.Issued || !current(d.Issued, d.Expires, 4000) {
			return state, "", ErrDenied
		}
		id = d.Decision
	}
	ref.Intent = r.Intent
	if ref.Nonce, e = nonce(); e != nil {
		return state, "", e
	}
	query, _ := Canonical(ref)
	body, proof, e := client.PostEvidence(ctx, "/private/credential-check", query)
	if e != nil {
		return state, "", ErrUnknown
	}
	if exchange.Decode(body, &state) != nil || state.reference != ref || state.Decision != id ||
		state.Revision != r.Revision || !state.Active || state.Terminal || state.Sequence <= 0 || !current(state.Issued, state.Expires, 2000) {
		return state, "", ErrDenied
	}
	return state, exchange.Hash(proof.Signature, proof.ClientSHA256, proof.SigningSHA256, exchange.SHA256(body)), nil
}

func (s *Store) Credential(ctx context.Context, p Credential) (json.RawMessage, error) {
	if !p.valid(s.c, time.Now().UnixMilli()) {
		return nil, ErrInvalid
	}
	if e := s.Verify(ctx); e != nil {
		return nil, e
	}
	var pin, attest, install, wg, signal string
	r := machineRequest{Action: p.Action, CredentialID: p.CredentialID, OperationID: p.OperationID, Type: "machine", Subject: p.Subject, Revision: p.Revision}
	e := s.db.QueryRow(ctx, `SELECT a.trust_sha256::text,g.attestation_key::text,g.installation_id::text,g.wireguard_key::text,g.signal_key::text,
 m.cursor,m.digest::text,m.expires_ms FROM mesh.authority a JOIN mesh.stream m USING(authority_id)
 JOIN mesh.gateway g USING(site_id) JOIN mesh.peer p USING(peer_id,site_id) JOIN mesh.site s USING(site_id)
 WHERE a.authority_id=$1::text::uuid AND a.site_id=$2::text::uuid AND p.peer_id=$3::text::uuid
 AND a.active AND NOT p.revoked AND a.valid_until>clock_timestamp() AND g.isolated_at IS NULL
 AND s.status IN('enrollment_pending','installed','verified','active','degraded','suspended')
 AND m.audience='netbranch-cli' AND NOT m.blocked AND NOT m.terminal AND m.cursor=m.acknowledged
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN m.issued_ms AND m.expires_ms-1`,
		p.AuthorityID, p.SiteID, p.PeerID).Scan(&pin, &attest, &install, &wg, &signal, &r.Cursor, &r.Digest, &r.Expires)
	if e != nil {
		return nil, ErrDenied
	}
	sig := segment(p.Signature)
	p.Signature = ""
	payload, e := Canonical(p)
	key, _ := hex.DecodeString(attest)
	if e != nil || !ed25519.Verify(key, payload, sig) {
		return nil, ErrDenied
	}
	a, e := s.c.authority(p.AuthorityID, pin)
	if e != nil || a.Machine == nil {
		return nil, ErrDenied
	}
	client, e := exchange.New(*a.Machine)
	if e != nil {
		return nil, ErrUnavailable
	}
	r.binding = binding{"netbranch-cli", network.Contract, a.DeploymentID, a.CLIEpoch, a.Issuer, a.OrgID, 5, a.CLIStream}
	r.Pin = a.ManagementSHA256
	r.Issued = time.Now().UnixMilli()
	r.Expires = min(r.Expires, r.Issued+5000, p.Expires, a.ValidUntil)
	r.Scope = exchange.Hash(network.Contract, "machine", p.NetworkID, p.AuthorityID, p.SiteID, p.PeerID, p.MachineID, install, wg, signal)
	r.Proof = exchange.SHA256(key)
	r.Intent = exchange.SHA256(payload)
	if r.Nonce, e = nonce(); e != nil {
		return nil, e
	}
	reduced, wire, e := machineEnvelope(a, r)
	if e != nil {
		return nil, e
	}
	// Use the same jsonb representation as the WAVE SQL owner.
	var hash string
	e = s.db.QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array('credential/netbranch-5.0',$1::text,$2::text::jsonb)::text,'UTF8')),'hex')`, a.Machine.ClientSHA256, string(reduced)).Scan(&hash)
	if e != nil {
		return nil, dbError(e)
	}
	row, e := s.db.Exec(ctx, `INSERT INTO mesh.machine_attempt(operation_id,authority_id,peer_id,intent_sha256,request_sha256)
 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5) ON CONFLICT(operation_id) DO NOTHING`, p.OperationID, p.AuthorityID, p.PeerID, r.Intent, hash)
	if e != nil {
		return nil, dbError(e)
	}
	first := row.RowsAffected() == 1
	if !first {
		e = s.db.QueryRow(ctx, `SELECT request_sha256::text FROM mesh.machine_attempt WHERE operation_id=$1::text::uuid AND intent_sha256=$2`, p.OperationID, r.Intent).Scan(&hash)
		if e != nil {
			return nil, dbError(e)
		}
	}
	check, evidence, e := machineCheck(ctx, client, r, hash, wire, first)
	if e != nil {
		return nil, e
	}
	return s.bindMachine(ctx, p, a, r, check, evidence, wg)
}

func (s *Store) bindMachine(ctx context.Context, p Credential, a Authority, r machineRequest, state machineState, evidence, wg string) (json.RawMessage, error) {
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer tx.Rollback(ctx)
	var generation, until int64
	e = tx.QueryRow(ctx, `SELECT generation FROM mesh.network WHERE singleton FOR UPDATE`).Scan(&generation)
	if e != nil {
		return nil, dbError(e)
	}
	e = tx.QueryRow(ctx, `SELECT m.expires_ms FROM mesh.authority a JOIN mesh.stream m USING(authority_id)
 JOIN mesh.peer p USING(site_id) JOIN mesh.site s USING(site_id)
 WHERE a.authority_id=$1::text::uuid AND a.active AND a.valid_until>clock_timestamp() AND a.trust_sha256=$2
 AND p.peer_id=$3::text::uuid AND NOT p.revoked AND m.audience='netbranch-cli' AND NOT m.blocked AND NOT m.terminal
 AND m.cursor=$4 AND m.digest=$5 AND m.acknowledged=m.cursor AND s.status IN ('enrollment_pending','installed','verified','active','degraded','suspended')
 FOR SHARE OF a,m,p,s`, p.AuthorityID, a.Digest(), p.PeerID, r.Cursor, r.Digest).Scan(&until)
	if e != nil {
		return nil, ErrDenied
	}
	cutoff := min(until, state.Expires, p.Expires, a.ValidUntil)
	if cutoff <= time.Now().UnixMilli() {
		return nil, ErrDenied
	}
	cred := exchange.Hash(a.ID, p.CredentialID, p.Subject, r.Proof, r.Scope)
	args := []any{p.MachineID, a.ID, p.SiteID, p.PeerID, cred, evidence, state.Sequence, time.UnixMilli(cutoff), p.Revision}
	if p.Action == "machine_enroll" {
		_, e = tx.Exec(ctx, `INSERT INTO mesh.machine(machine_id,authority_id,site_id,peer_id,credential_sha256,approval_sha256,sequence,cutoff,generation)
  VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5,$6,$7,$8,$9)`, args...)
		if e != nil {
			return nil, dbError(e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO mesh.credential_history(credential_sha256,machine_id,generation) VALUES($1,$2::text::uuid,$3)`, cred, p.MachineID, p.Revision)
		if e != nil {
			return nil, dbError(e)
		}
	}
	row, e := tx.Exec(ctx, `UPDATE mesh.machine SET enabled=true,approval_sha256=$6,sequence=$7,cutoff=$8 WHERE
 machine_id=$1::text::uuid AND authority_id=$2::text::uuid AND site_id=$3::text::uuid AND peer_id=$4::text::uuid
 AND credential_sha256=$5 AND generation=$9 AND revocation_floor<$9 AND ((NOT enabled AND sequence=$7 AND $10::boolean)
 OR (enabled AND sequence<$7 AND NOT $10::boolean))`, append(args, p.Action == "machine_enroll")...)
	if e != nil {
		return nil, dbError(e)
	}
	if row.RowsAffected() != 1 {
		return nil, ErrConflict
	}
	_, e = tx.Exec(ctx, `UPDATE mesh.network_grant SET terminal=true WHERE peer_id=$1::text::uuid AND NOT terminal`, p.PeerID)
	if e != nil {
		return nil, dbError(e)
	}
	actor := exchange.Hash(a.ID, a.OrgID, p.Subject)
	_, e = tx.Exec(ctx, `INSERT INTO mesh.network_grant(authority_id,org_id,actor_ref,generation,peer_id,wireguard_key,issued_at,cutoff,operation_id)
 VALUES($1::text::uuid,$2::text::uuid,$3,$4::text::uuid,$5::text::uuid,$6,$7,$8,$9::text::uuid)`,
		a.ID, a.OrgID, actor, state.Decision, p.PeerID, wg, time.UnixMilli(state.Issued), time.UnixMilli(cutoff), p.OperationID)
	if e != nil {
		return nil, dbError(e)
	}
	b, _ := Canonical(map[string]any{"operation_id": p.OperationID, "grant_generation": state.Decision, "cutoff_ms": cutoff, "machine_id": p.MachineID})
	i := Intent{Action: p.Action, AuthorityID: a.ID, OperationID: p.OperationID, Resource: p.MachineID, Revision: p.Revision}
	approved := approval{Actor: actor, Evidence: evidence}
	approved.Issued = state.Issued
	approved.Expires = cutoff
	approved.DecisionID = state.Decision
	approved.Params.RequestDigest = r.Intent
	approved.Params.ProofDigest = state.Hash
	if e = receipt(ctx, tx, i, approved, nil, generation, b); e != nil {
		return nil, e
	}
	if e = commit(ctx, tx); e != nil {
		return nil, e
	}
	return b, nil
}
