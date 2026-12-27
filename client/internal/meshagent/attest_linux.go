// attest_linux.go|client/internal/meshagent/attest_linux.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/pelletier/go-toml/v2"
)

type registration struct {
	Action      string `toml:"action"`
	Revision    int64  `toml:"revision"`
	OperationID string `toml:"operation_id"`
	Overlay     string `toml:"overlay_address"`
	Public      string `toml:"public_address"`
	Arm         string `toml:"arm"`
	Domain      string `toml:"fault_domain"`
	Evidence    string `toml:"evidence_sha256"`
}

func (p paths) attest(d device, in io.Reader, out io.Writer) error {
	if p.role == mesh.Human {
		return errCommand
	}
	c, _, e := p.load()
	if e != nil {
		return e
	}
	raw, e := io.ReadAll(io.LimitReader(in, 8193))
	var r registration
	if e != nil || len(raw) > 8192 || toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&r) != nil {
		return errCommand
	}
	if r.OperationID == "" {
		if r.OperationID, e = mesh.NewID(); e != nil {
			return e
		}
	}
	ip, e := netip.ParseAddr(r.Overlay)
	evidence, err := hex.DecodeString(r.Evidence)
	if e != nil || !ip.Is4() || mesh.ValidatePrefix(netip.PrefixFrom(ip, 32)) != nil || r.Revision <= 0 || !mesh.ValidID(r.OperationID) ||
		err != nil || len(evidence) != 32 || hex.EncodeToString(evidence) != r.Evidence || [32]byte(evidence) == [32]byte{} {
		return errCommand
	}
	now := time.Now().UnixMilli()
	fields := d.public()
	body := map[string]any{"peer_id": d.id.Peer, "installation_id": d.id.Installation, "overlay_address": r.Overlay,
		"wireguard_key": fields["wireguard_key"], "signal_key": fields["signal_key"], "attestation_key": fields["attestation_key"],
		"issued_ms": now, "expires_ms": now + 60000, "evidence_sha256": r.Evidence, "signature": ""}
	if p.role == mesh.Station {
		switch r.Action {
		case "gateway.register", "gateway.verify", "gateway.isolate":
		default:
			return errCommand
		}
		addr, e := netip.ParseAddr(r.Public)
		if e != nil || !addr.Is4() || !addr.IsGlobalUnicast() || r.Arm != "A" && r.Arm != "B" || r.Domain == "" || len([]rune(r.Domain)) > 128 || strings.TrimSpace(r.Domain) != r.Domain || strings.IndexFunc(r.Domain, unicode.IsControl) >= 0 {
			return errCommand
		}
		body["gateway_id"], body["public_address"], body["arm"], body["fault_domain"] = d.id.Gateway, r.Public, r.Arm, r.Domain
	} else {
		if r.Action != "machine.register" || r.Public != "" || r.Arm != "" || r.Domain != "" {
			return errCommand
		}
		body["machine_id"] = d.id.Machine
	}
	// The canonical coordinator format recursively sorts object keys, keeps
	// integer precision, disables HTML escaping and includes the final LF.
	var signing bytes.Buffer
	enc := json.NewEncoder(&signing)
	enc.SetEscapeHTML(false)
	if enc.Encode([]any{"station/" + mesh.Contract, c.Network, c.Site, r.OperationID, r.Revision, r.Action, body}) != nil {
		return errState
	}
	body["signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(d.attest, signing.Bytes()))
	response := json.NewEncoder(out)
	response.SetEscapeHTML(false)
	return response.Encode(map[string]any{"contract": mesh.Contract, "schema_version": mesh.SchemaVersion, "authority_id": c.Authority,
		"network_id": c.Network, "operation_id": r.OperationID, "resource": c.Site, "revision": r.Revision, "action": r.Action, "payload": body})
}
