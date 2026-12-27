// station.go|management/server/mesh/station.go|rev 5.0.1
package mesh

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// The expected revision covers all child objects, including service changes.
// A retired record has no outbound edges. Prefix and key reservations outlive it.
var transitions = map[string]string{
	"enrollment_pending": "reserved",
	"installed":          "enrollment_pending",
	"verified":           "installed degraded suspended",
	"active":             "verified",
	"degraded":           "active verified",
	"suspended":          "verified active degraded",
	"draining":           "planned reserved enrollment_pending installed verified active degraded suspended",
	"pending_isolation":  "draining",
	"retired":            "pending_isolation",
}

func allows(from, to string) bool {
	for state := range strings.FieldsSeq(transitions[to]) {
		if state == from {
			return true
		}
	}
	return false
}

type Gateway struct {
	ID           string `json:"gateway_id"`
	Peer         string `json:"peer_id"`
	Installation string `json:"installation_id"`
	Arm          string `json:"arm"`
	Domain       string `json:"fault_domain"`
	Address      string `json:"public_address"`
	Overlay      string `json:"overlay_address"`
	Wireguard    string `json:"wireguard_key"`
	Signal       string `json:"signal_key"`
	Attestation  string `json:"attestation_key"`
	Issued       int64  `json:"issued_ms"`
	Expires      int64  `json:"expires_ms"`
	Evidence     string `json:"evidence_sha256"`
	Signature    string `json:"signature"`
}

func (g Gateway) valid(action string) bool {
	a, e1 := netip.ParseAddr(g.Address)
	b, e2 := netip.ParseAddr(g.Overlay)
	return network.ValidID(g.ID) && network.ValidID(g.Peer) && network.ValidID(g.Installation) &&
		(g.Arm == "A" || g.Arm == "B") && label(g.Domain) && e1 == nil && a.Is4() && a.IsGlobalUnicast() && e2 == nil && b.Is4() &&
		digest(g.Wireguard) && digest(g.Signal) && digest(g.Attestation) && g.Attestation != g.Signal &&
		g.Attestation != g.Wireguard && g.Signal != g.Wireguard && g.Issued > 0 && g.Expires > g.Issued && g.Expires-g.Issued <= 60000 &&
		digest(g.Evidence) && len(segment(g.Signature)) == ed25519.SignatureSize
}

// Only a WAVE administrator can reserve a machine's keys and return
// address. Registration does not issue or enable a machine grant.
type MachineRegistration struct {
	ID           string `json:"machine_id"`
	Peer         string `json:"peer_id"`
	Installation string `json:"installation_id"`
	Overlay      string `json:"overlay_address"`
	Wireguard    string `json:"wireguard_key"`
	Signal       string `json:"signal_key"`
	Attestation  string `json:"attestation_key"`
	Issued       int64  `json:"issued_ms"`
	Expires      int64  `json:"expires_ms"`
	Evidence     string `json:"evidence_sha256"`
	Signature    string `json:"signature"`
}

func (p MachineRegistration) valid() bool {
	ip, err := netip.ParseAddr(p.Overlay)
	return network.ValidID(p.ID) && network.ValidID(p.Peer) && network.ValidID(p.Installation) && err == nil && ip.Is4() &&
		digest(p.Wireguard) && digest(p.Signal) && digest(p.Attestation) && p.Wireguard != p.Signal && p.Signal != p.Attestation && p.Attestation != p.Wireguard &&
		p.Issued > 0 && p.Expires > p.Issued && p.Expires-p.Issued <= 60000 && digest(p.Evidence) && len(segment(p.Signature)) == ed25519.SignatureSize
}
func stationSignature(i Intent, body any, keyHex, signature string, issued, expires int64) bool {
	key, e := hex.DecodeString(keyHex)
	if e != nil || len(key) != ed25519.PublicKeySize || !current(issued, expires, 60000) {
		return false
	}
	raw, e := Canonical([]any{"station/netbranch-5.0", i.NetworkID, i.Resource, i.OperationID, i.Revision, i.Action, body})
	return e == nil && ed25519.Verify(key, raw, segment(signature))
}
func registerMachine(ctx context.Context, tx pgx.Tx, i Intent, from string) error {
	if from != "active" {
		return ErrConflict
	}
	var p MachineRegistration
	if exchange.Decode(i.Payload, &p) != nil || !p.valid() {
		return ErrInvalid
	}
	signature := p.Signature
	p.Signature = ""
	if !stationSignature(i, p, p.Attestation, signature, p.Issued, p.Expires) {
		return ErrDenied
	}
	_, err := tx.Exec(ctx, `INSERT INTO mesh.peer(peer_id,site_id,installation_id,kind,overlay_address,wireguard_key,signal_key)
 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'machine',$4::text::inet,$5,$6)`, p.Peer, i.Resource, p.Installation, p.Overlay, p.Wireguard, p.Signal)
	if err != nil {
		return dbError(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO mesh.machine_registration(peer_id,machine_id,attestation_key)
 VALUES($1::text::uuid,$2::text::uuid,$3)`, p.Peer, p.ID, p.Attestation)
	return dbError(err)
}

// An admin can stage a station, but cannot authorize unattended forwarding.
// The independent machine binding must additionally be live for verification.
func gateway(ctx context.Context, tx pgx.Tx, i Intent, from string) error {
	var g Gateway
	if exchange.Decode(i.Payload, &g) != nil {
		return ErrInvalid
	}
	signature := g.Signature
	g.Signature = ""
	if !stationSignature(i, g, g.Attestation, signature, g.Issued, g.Expires) {
		return ErrDenied
	}
	if i.Action == "gateway.register" {
		if from != "enrollment_pending" {
			return ErrConflict
		}
		_, e := tx.Exec(ctx, `INSERT INTO mesh.peer(peer_id,site_id,installation_id,kind,overlay_address,wireguard_key,signal_key)
   VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,'gateway',$4::text::inet,$5,$6)`,
			g.Peer, i.Resource, g.Installation, g.Overlay, g.Wireguard, g.Signal)
		if e != nil {
			return dbError(e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO mesh.gateway_member(gateway_id,site_id,peer_id,arm,fault_domain,public_address,attestation_key)
   VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6::text::inet,$7)`, g.ID, i.Resource, g.Peer, g.Arm, g.Domain, g.Address, g.Attestation)
		return dbError(e)
	}
	isolate := i.Action == "gateway.isolate"
	if isolate && from != "pending_isolation" || !isolate && from != "installed" && from != "verified" && from != "degraded" && from != "active" && from != "suspended" {
		return ErrConflict
	}
	row, e := tx.Exec(ctx, `UPDATE mesh.gateway_member g SET enabled=NOT $11::boolean, generation=generation+1,
 health_until=CASE WHEN $11 THEN NULL ELSE $12::timestamptz END, observed_revision=$13,
 verified_machine_generation=CASE WHEN $11 THEN NULL ELSE
   (SELECT m.generation FROM mesh.machine m WHERE m.peer_id=g.peer_id AND m.site_id=g.site_id) END,
 isolated_at=CASE WHEN $11 THEN clock_timestamp() ELSE NULL END
 FROM mesh.peer p WHERE p.peer_id=g.peer_id AND p.site_id=g.site_id
 AND g.gateway_id=$1::text::uuid AND g.site_id=$2::text::uuid AND p.peer_id=$3::text::uuid
 AND p.installation_id=$4::text::uuid AND g.arm=$5 AND g.fault_domain=$6 AND g.public_address=$7::text::inet
 AND p.overlay_address=$8::text::inet AND p.wireguard_key=$9 AND p.signal_key=$10 AND g.attestation_key=$14
 AND g.isolated_at IS NULL AND $12::timestamptz>clock_timestamp()
 AND ($11 OR (NOT p.revoked AND EXISTS(SELECT FROM mesh.machine m WHERE m.peer_id=p.peer_id
 AND m.site_id=p.site_id AND m.enabled AND m.cutoff>clock_timestamp())))`, g.ID, i.Resource, g.Peer, g.Installation, g.Arm, g.Domain,
		g.Address, g.Overlay, g.Wireguard, g.Signal, isolate, time.UnixMilli(g.Expires), i.Revision+1, g.Attestation)
	if e != nil {
		return dbError(e)
	}
	if row.RowsAffected() != 1 {
		return ErrDenied
	}
	return nil
}

type Service struct {
	Instance    string `json:"instance_id"`
	Type        string `json:"service_type"`
	Destination string `json:"destination"`
	Name        string `json:"dns_name"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Direction   string `json:"direction"`
	Certificate string `json:"certificate_id"`
}

func (s Service) valid() bool {
	a, e := netip.ParseAddr(s.Destination)
	if !network.ValidID(s.Instance) || e != nil || !a.Is4() || !network.ValidOrigin("https://"+s.Name) || strings.Contains(s.Name, ":") ||
		!network.ValidSlug(s.Type) || s.Port < 1 || s.Port > 65535 || s.Direction != "ingress" && s.Direction != "egress" || s.Protocol != "tcp" && s.Protocol != "udp" {
		return false
	}
	if s.Type == "openssh" || s.Port == 22 {
		return s.Type == "openssh" && s.Port == 22 && s.Protocol == "tcp" && s.Certificate == "" && s.Direction == "ingress"
	}
	return waveID(s.Certificate)
}

func service(ctx context.Context, tx pgx.Tx, i Intent, from string) error {
	var p Service
	if exchange.Decode(i.Payload, &p) != nil {
		return ErrInvalid
	}
	args := []any{p.Instance, i.Resource, p.Type, p.Destination, p.Name, p.Port, p.Protocol, p.Direction, p.Certificate}
	q := `UPDATE mesh.service SET exposed=false,revision=revision+1
 WHERE instance_id=$1::text::uuid AND site_id=$2::text::uuid AND service_type=$3 AND destination=$4::text::inet
 AND dns_name=$5 AND port=$6 AND protocol=$7 AND direction=$8 AND certificate_id IS NOT DISTINCT FROM NULLIF($9::text,'')::uuid AND exposed`
	if i.Action == "service.publish" {
		if from != "active" {
			return ErrConflict
		}
		q = `INSERT INTO mesh.service(instance_id,site_id,service_type,destination,dns_name,port,protocol,direction,certificate_id,exposed)
   SELECT $1::text::uuid,s.site_id,$3::text,$4::text::inet,$5::text,$6::int,$7::text,$8::text,NULLIF($9::text,'')::uuid,true
   FROM mesh.site s JOIN mesh.prefix p USING(site_id)
   WHERE s.site_id=$2::text::uuid AND p.purpose='service' AND NOT p.retired AND $4::text::inet << p.network
   AND host($4::text::inet) NOT IN (host(p.network),host(broadcast(p.network)))
   AND right($5::text,length(s.private_zone)+1)='.'||s.private_zone
   AND EXISTS(SELECT FROM mesh.gateway_member g JOIN mesh.machine m USING(peer_id,site_id)
     WHERE g.site_id=s.site_id AND g.enabled AND g.health_until>clock_timestamp()
       AND m.enabled AND m.cutoff>clock_timestamp() AND m.generation=g.verified_machine_generation)
   AND ($3::text<>'openssh' OR (SELECT count(*) FROM mesh.service x
     WHERE x.site_id=s.site_id AND x.service_type='openssh' AND x.exposed)<4096)
   ON CONFLICT (instance_id) DO UPDATE SET exposed=true, revision=mesh.service.revision+1
   WHERE NOT mesh.service.exposed AND mesh.service.site_id=excluded.site_id
     AND mesh.service.service_type=excluded.service_type AND mesh.service.destination=excluded.destination
     AND mesh.service.dns_name=excluded.dns_name AND mesh.service.port=excluded.port
     AND mesh.service.protocol=excluded.protocol AND mesh.service.direction=excluded.direction
     AND mesh.service.certificate_id IS NOT DISTINCT FROM excluded.certificate_id`
	}
	row, e := tx.Exec(ctx, q, args...)
	if e != nil {
		return dbError(e)
	}
	if row.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

func stationPlan(ctx context.Context, tx pgx.Tx, i Intent, p SitePlan) error {
	row, e := tx.Exec(ctx, `INSERT INTO mesh.site(site_id,network_id,slug,label,location_label,entry_origin,
 private_zone,resolver_a,resolver_b,status,revision,last_operation)
 SELECT $1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8::text::inet,$9::text::inet,'planned',1,$10::text::uuid
 WHERE NOT EXISTS(SELECT FROM mesh.site WHERE right(private_zone,length($7::text)+1)='.'||$7
 OR right($7,length(private_zone)+1)='.'||private_zone)`, i.Resource, i.NetworkID, p.Slug, p.Label, p.Location, p.Entry, p.Zone, p.ResolverA, p.ResolverB, i.OperationID)
	if e != nil {
		return dbError(e)
	}
	if row.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}
func reserve(ctx context.Context, tx pgx.Tx, i Intent) error {
	var p Reservation
	if exchange.Decode(i.Payload, &p) != nil {
		return ErrInvalid
	}
	ranges, e := p.ranges()
	if e != nil {
		return e
	}
	for n, prefix := range ranges {
		purpose := "reserved"
		switch {
		case n == 0:
			purpose = "service"
		case n == 1:
			purpose = "return"
		case n < 2+len(p.LAN):
			purpose = "lan"
		}
		row, e := tx.Exec(ctx, `INSERT INTO mesh.prefix(site_id,purpose,network)
   SELECT s.site_id,$2,$3::text::cidr FROM mesh.site s JOIN mesh.network n USING(network_id)
   WHERE s.site_id=$1::text::uuid AND NOT n.overlay && $3::text::cidr
   AND ($2::text<>'service' OR (s.resolver_a << $3::text::cidr AND s.resolver_b << $3::text::cidr
   AND host(s.resolver_a) NOT IN (host($3::text::cidr),host(broadcast($3::text::cidr)))
   AND host(s.resolver_b) NOT IN (host($3::text::cidr),host(broadcast($3::text::cidr)))))`, i.Resource, purpose, prefix.String())
		if e != nil {
			return dbError(e)
		}
		if row.RowsAffected() != 1 {
			return ErrConflict
		}
	}
	return nil
}

func suspendIssuer(ctx context.Context, tx pgx.Tx, siteID string) error {
	// A fresh administrator at another commissioned Authority must be able to
	// recover the network before removing this trust anchor.
	var safe bool
	e := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM mesh.authority WHERE site_id=$1::text::uuid AND active)
 OR EXISTS(SELECT FROM mesh.authority a JOIN mesh.stream m USING(authority_id) JOIN mesh.site s USING(site_id)
 WHERE a.site_id<>$1::text::uuid AND a.active AND a.valid_until>clock_timestamp() AND s.status='active'
 AND m.audience='netbranch-admin' AND NOT m.blocked AND NOT m.terminal
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN m.issued_ms AND m.expires_ms-1)`, siteID).Scan(&safe)
	if e != nil {
		return dbError(e)
	}
	if !safe {
		return ErrDenied
	}
	for _, q := range []string{
		`UPDATE mesh.authority SET active=false,revision=revision+1 WHERE site_id=$1::text::uuid AND active`,
		`UPDATE mesh.stream SET terminal=true,blocked=true WHERE authority_id IN(SELECT authority_id FROM mesh.authority WHERE site_id=$1::text::uuid)`,
		`UPDATE mesh.network_grant SET terminal=true WHERE authority_id IN(SELECT authority_id FROM mesh.authority WHERE site_id=$1::text::uuid)`,
		`UPDATE mesh.machine SET enabled=false WHERE authority_id IN(SELECT authority_id FROM mesh.authority WHERE site_id=$1::text::uuid)`,
	} {
		if _, e = tx.Exec(ctx, q, siteID); e != nil {
			return dbError(e)
		}
	}
	return nil
}

func (s *Store) transition(ctx context.Context, tx pgx.Tx, i Intent, from, to string) error {
	if !allows(from, to) {
		return ErrConflict
	}
	required := 1
	if s.c.HA && s.c.BootstrapSite == i.Resource {
		required = 2
	}
	var condition string
	switch to {
	case "enrollment_pending":
		if s.c.BootstrapSite != i.Resource {
			return ErrConflict
		}
		condition = `EXISTS(SELECT FROM mesh.authority WHERE site_id=$1::text::uuid AND active)`
	case "installed":
		condition = `(SELECT count(*) FROM mesh.gateway_member WHERE site_id=$1::text::uuid AND isolated_at IS NULL)>=$2`
	case "verified", "active":
		condition = `(SELECT count(*) FROM mesh.gateway_member g JOIN mesh.machine m USING(peer_id,site_id)
   JOIN mesh.authority a ON a.authority_id=m.authority_id AND a.site_id=m.site_id
   WHERE g.site_id=$1::text::uuid AND g.enabled AND g.verified_machine_generation=m.generation AND m.enabled AND a.active AND a.valid_until>clock_timestamp()
   AND m.cutoff>clock_timestamp() AND g.health_until>clock_timestamp())>=$2`
	case "pending_isolation":
		condition = `NOT EXISTS(SELECT FROM mesh.device WHERE $1::text::uuid IN(home_site_id,serving_site_id,pending_site_id) AND NOT revoked)
   AND NOT EXISTS(SELECT FROM mesh.service WHERE site_id=$1::text::uuid AND exposed)`
	case "retired":
		condition = `NOT EXISTS(SELECT FROM mesh.gateway_member WHERE site_id=$1::text::uuid AND isolated_at IS NULL)
   AND NOT EXISTS(SELECT FROM mesh.authority WHERE site_id=$1::text::uuid AND active)`
	}
	if condition != "" {
		args := []any{i.Resource}
		if strings.Contains(condition, "$2") {
			args = append(args, required)
		}
		var ok bool
		if e := tx.QueryRow(ctx, "SELECT "+condition, args...).Scan(&ok); e != nil {
			return dbError(e)
		}
		if !ok {
			return ErrConflict
		}
	}
	if to == "draining" || to == "suspended" {
		if _, e := tx.Exec(ctx, `UPDATE mesh.gateway_member SET enabled=false WHERE site_id=$1::text::uuid`, i.Resource); e != nil {
			return dbError(e)
		}
	}
	if to == "pending_isolation" {
		if e := suspendIssuer(ctx, tx, i.Resource); e != nil {
			return e
		}
		for _, q := range []string{
			`UPDATE mesh.machine SET enabled=false WHERE site_id=$1::text::uuid`,
			`UPDATE mesh.network_grant SET terminal=true WHERE peer_id IN(SELECT peer_id FROM mesh.peer WHERE site_id=$1::text::uuid)`,
			`UPDATE mesh.peer SET revoked=true WHERE site_id=$1::text::uuid`,
		} {
			if _, e := tx.Exec(ctx, q, i.Resource); e != nil {
				return dbError(e)
			}
		}
	}
	if to == "retired" {
		_, e := tx.Exec(ctx, `UPDATE mesh.prefix SET retired=true WHERE site_id=$1::text::uuid`, i.Resource)
		return dbError(e)
	}
	return nil
}
