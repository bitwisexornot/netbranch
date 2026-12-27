// plan.go|shared/mesh/plan.go|rev 5.0.1

package mesh

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Plan is carried inside the authenticated map. All times are exclusive UTC
// UNIX seconds. Its lifetime can only shorten a WAVE grant, never extend it.
type Plan struct {
	Contract      string        `json:"contract"`
	SchemaVersion int           `json:"schema_version"`
	NetworkID     string        `json:"network_id"`
	CentralSiteID string        `json:"central_site_id"`
	Generation    uint64        `json:"generation"`
	Serial        uint64        `json:"serial"`
	Issued        int64         `json:"issued"`
	Deadline      int64         `json:"deadline"`
	MTU           int           `json:"mtu"`
	Overlay       netip.Prefix  `json:"overlay"`
	Role          Role          `json:"role"`
	Subject       Member        `json:"subject"`
	Destinations  []Destination `json:"destinations"`
	Clients       []Member      `json:"clients,omitempty"`
	// OpenSSH contains only approved ingress TCP/22 destinations for the
	// elected station. Omitting this field grants no such transit.
	OpenSSH []netip.Addr `json:"openssh_ingress,omitempty"`
}

type Member struct {
	ID      string     `json:"id"`
	SiteID  string     `json:"site_id"`
	Key     string     `json:"wireguard_key"`
	Address netip.Addr `json:"address"`
	Until   int64      `json:"until"`
}

type Block struct {
	RouteID string       `json:"route_id"`
	Prefix  netip.Prefix `json:"prefix"`
	Purpose string       `json:"purpose"`
}

// The elected owner is first. Ordinary clients see only their entry keys.
// A zero Until marks a withdrawn zone and its negative route policy.
type Destination struct {
	Until      int64        `json:"until"`
	SiteID     string       `json:"site_id"`
	Zone       string       `json:"private_zone"`
	Resolvers  []netip.Addr `json:"resolvers,omitempty"`
	Blocks     []Block      `json:"blocks"`
	Candidates []Member     `json:"candidates,omitempty"`
}

// PolicyHorizon is also the maximum autonomous kernel admission interval.
// The shorter of the configured period, this cap and all grant limits wins.
const PolicyHorizon = 15 * time.Second

func (a Attachment) member(end int64) Member {
	return Member{ID: a.ID, SiteID: a.SiteID, Key: a.Key, Address: a.Address, Until: min(end, a.GrantUntil.Unix(), a.CertificateUntil.Unix())}
}

// Plan compiles both directions from one inventory generation. Ordinary
// endpoints see only service routes behind the selected entry. A station
// receives return routes and the exact /32 assignments it serves locally.
func (n *Network) Plan(now time.Time, serial uint64, mtu int, cutoff time.Time, subject Attachment, localClients []Attachment) (Plan, error) {
	if n == nil || now.IsZero() {
		return Plan{}, ErrPlan
	}
	self := subject.member(min(cutoff.Unix(), now.Add(PolicyHorizon).Unix()))
	p := Plan{Contract: Contract, SchemaVersion: SchemaVersion, NetworkID: n.id, CentralSiteID: n.central,
		Generation: n.generation, Serial: serial, MTU: mtu, Issued: now.Unix(), Deadline: self.Until,
		Subject: self, Role: subject.Role, Overlay: n.overlay}
	if p.Role != Station && (n.keys[self.Key] || n.addresses[self.Address]) {
		return Plan{}, ErrPlan
	}
	for _, s := range n.sites {
		d := Destination{SiteID: s.ID, Zone: s.PrivateZone}
		for _, a := range s.Prefixes {
			if a.Purpose == "reserved" {
				continue
			}
			purpose := a.Purpose
			if a.Retired || s.Status != "active" {
				purpose = "withdrawn"
			}
			d.Blocks = append(d.Blocks, Block{a.RouteID, a.Prefix, purpose})
		}
		eligible := n.eligible(s, now)
		if len(eligible) > 0 {
			d.Until = min(p.Deadline, eligible[0].HealthUntil.Unix())
			d.Resolvers = slices.Clone(s.Resolvers[:])
			if p.Role == Station || s.ID == self.SiteID {
				for _, g := range eligible {
					m := Member{ID: g.ID, SiteID: s.ID, Key: g.WireGuardKey, Address: g.OverlayAddress, Until: min(p.Deadline, g.HealthUntil.Unix())}
					if p.Role == Station && g.ID == self.ID {
						p.Deadline = m.Until
						p.Subject.Until = m.Until
					}
					d.Candidates = append(d.Candidates, m)
				}
			}
		}
		p.Destinations = append(p.Destinations, d)
	}
	for i := range p.Destinations {
		p.Destinations[i].Until = min(p.Destinations[i].Until, p.Deadline)
		for j := range p.Destinations[i].Candidates {
			m := &p.Destinations[i].Candidates[j]
			m.Until = min(m.Until, p.Deadline)
		}
	}
	for _, c := range localClients {
		if c.Role != Machine && c.Role != Human || n.keys[c.Key] || n.addresses[c.Address] {
			return Plan{}, ErrPlan
		}
		m := c.member(p.Deadline)
		if m.Until > p.Issued {
			p.Clients = append(p.Clients, m)
		}
	}
	slices.SortFunc(p.Clients, func(a, b Member) int { return strings.Compare(a.ID, b.ID) })
	if err := p.Validate(); err != nil {
		return Plan{}, err
	}
	return p, nil
}

func (d Destination) block(kind string) netip.Prefix {
	for _, b := range d.Blocks {
		if b.Purpose == kind {
			return b.Prefix
		}
	}
	return netip.Prefix{}
}

func (p Plan) Entry() Destination {
	for _, d := range p.Destinations {
		if d.SiteID == p.Subject.SiteID {
			return d
		}
	}
	return Destination{}
}

// Forwarding is derived, never a privilege requested by the client.
// Standby stations can keep their control links up but may not forward.
func (p Plan) Forwarding() bool {
	d := p.Entry()
	return p.Role == Station && len(d.Candidates) > 0 && p.Subject == d.Candidates[0]
}

func (p Plan) Validate() error {
	if p.Contract != Contract || p.SchemaVersion != SchemaVersion || !ValidID(p.NetworkID) || !ValidID(p.CentralSiteID) ||
		p.Generation == 0 || p.Serial == 0 || p.Issued <= 0 || p.Deadline <= p.Issued || p.Deadline-p.Issued > int64(PolicyHorizon/time.Second) ||
		p.MTU < 1280 || p.MTU > 9000 || ValidatePrefix(p.Overlay) != nil ||
		p.Role != Station && p.Role != Machine && p.Role != Human || p.Subject.Until != p.Deadline ||
		len(p.Destinations) == 0 || len(p.Destinations) > 4096 || len(p.Clients) > 4096 || len(p.OpenSSH) > 4096 {
		return ErrPlan
	}
	seen := map[string]bool{p.NetworkID: true}
	id := func(s string) bool {
		if !ValidID(s) || seen[s] {
			return false
		}
		seen[s] = true
		return true
	}
	keys := map[string]bool{}
	addrs := map[netip.Addr]bool{}
	member := func(m Member, site string, pool netip.Prefix) bool {
		if !id(m.ID) || m.SiteID != site || !validKey(m.Key) || keys[m.Key] || addrs[m.Address] ||
			!hostIn(pool, m.Address) || m.Until <= p.Issued || m.Until > p.Deadline {
			return false
		}
		keys[m.Key], addrs[m.Address] = true, true
		return true
	}
	self := p.Entry()
	if len(self.Candidates) == 0 {
		return ErrUnavailable
	}
	prefixes := []netip.Prefix{p.Overlay}
	found, central := false, false
	zones := map[string]bool{}
	for i, d := range p.Destinations {
		if !id(d.SiteID) || !validName(d.Zone) || zones[d.Zone] || i > 0 && p.Destinations[i-1].SiteID >= d.SiteID || len(d.Candidates) > 2 {
			return ErrPlan
		}
		zones[d.Zone] = true
		central = central || d.SiteID == p.CentralSiteID
		counts := map[string]int{}
		for j, b := range d.Blocks {
			if !id(b.RouteID) || ValidatePrefix(b.Prefix) != nil || j > 0 && !d.Blocks[j-1].Prefix.Addr().Less(b.Prefix.Addr()) {
				return ErrPlan
			}
			switch b.Purpose {
			case "service", "lan", "return", "withdrawn":
			default:
				return ErrPlan
			}
			counts[b.Purpose]++
			prefixes = append(prefixes, b.Prefix)
		}
		if counts["service"] > 1 || counts["return"] > 1 {
			return ErrPlan
		}
		if len(d.Resolvers) > 0 {
			if d.Until <= p.Issued || d.Until > p.Deadline || len(d.Candidates) > 0 && d.Candidates[0].Until != d.Until {
				return ErrPlan
			}
			services := d.block("service")
			if counts["service"] != 1 || counts["return"] != 1 || len(d.Resolvers) != 2 || d.Resolvers[0] == d.Resolvers[1] ||
				!hostIn(services, d.Resolvers[0]) || !hostIn(services, d.Resolvers[1]) ||
				(p.Role == Station || d.SiteID == self.SiteID) != (len(d.Candidates) > 0) {
				return ErrPlan
			}
		} else if len(d.Candidates) > 0 || d.Until != 0 {
			return ErrPlan
		}
		for _, m := range d.Candidates {
			if !member(m, d.SiteID, p.Overlay) {
				return ErrPlan
			}
			found = found || m == p.Subject
		}
	}
	for zone := range zones {
		for suffix := zone; ; {
			_, rest, ok := strings.Cut(suffix, ".")
			if !ok {
				break
			}
			if zones[rest] {
				return ErrPlan
			}
			suffix = rest
		}
	}
	if !central || ValidateReservations(prefixes) != nil || (len(p.Clients) > 0 || len(p.OpenSSH) > 0) && !p.Forwarding() {
		return ErrPlan
	}
	services := self.block("service")
	for i, a := range p.OpenSSH {
		if !hostIn(services, a) || i > 0 && !p.OpenSSH[i-1].Less(a) {
			return ErrPlan
		}
	}
	returns := self.block("return")
	if p.Role == Station {
		if !found {
			return ErrUnavailable
		}
	} else if !member(p.Subject, self.SiteID, returns) {
		return ErrPlan
	}
	for i, m := range p.Clients {
		if !member(m, self.SiteID, returns) || i > 0 && p.Clients[i-1].ID >= m.ID {
			return ErrPlan
		}
	}
	return nil
}

const MaxPlanSize = 4 << 20

func (p Plan) Encode() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(p)
	if err != nil || len(b) > MaxPlanSize {
		return nil, ErrPlan
	}
	return b, nil
}

// Decode rejects duplicate fields, aliases, unknown fields, alternate forms
// and whitespace. The exact bytes are included in the authenticated map.
func Decode(raw []byte) (Plan, error) {
	var p Plan
	if len(raw) == 0 || len(raw) > MaxPlanSize || json.Unmarshal(raw, &p) != nil {
		return Plan{}, ErrPlan
	}
	b, err := p.Encode()
	if err != nil || !bytes.Equal(raw, b) {
		return Plan{}, ErrPlan
	}
	return p, nil
}

func (p Plan) Digest() ([32]byte, error) {
	b, err := p.Encode()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// SameRoutes compares the forwarding and resolver layout of two verified
// plans, ignoring serial and renewed deadlines. It never grants access or
// replaces either signature, deadline or the kernel readback.
func (a Plan) SameRoutes(b Plan, now time.Time) bool {
	if a.Role != b.Role || a.NetworkID != b.NetworkID || a.CentralSiteID != b.CentralSiteID ||
		a.Generation != b.Generation || a.Overlay != b.Overlay || a.MTU != b.MTU || len(a.Destinations) != len(b.Destinations) ||
		a.Deadline <= now.Unix() || b.Deadline <= now.Unix() {
		return false
	}
	same := func(x, y Member) bool {
		return x.ID == y.ID && x.SiteID == y.SiteID && x.Key == y.Key && x.Address == y.Address && x.Until > now.Unix() && y.Until > now.Unix()
	}
	if !same(a.Subject, b.Subject) || !slices.EqualFunc(a.Clients, b.Clients, same) || !slices.Equal(a.OpenSSH, b.OpenSSH) {
		return false
	}
	for i, x := range a.Destinations {
		y := b.Destinations[i]
		if x.SiteID != y.SiteID || x.Zone != y.Zone || !slices.Equal(x.Resolvers, y.Resolvers) || !slices.Equal(x.Blocks, y.Blocks) ||
			!slices.EqualFunc(x.Candidates, y.Candidates, same) || (x.Until == 0) != (y.Until == 0) || x.Until != 0 && (x.Until <= now.Unix() || y.Until <= now.Unix()) {
			return false
		}
	}
	return true
}
