// agent_linux_test.go|client/internal/meshagent/agent_linux_test.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/pelletier/go-toml/v2"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestProtectedCheckpointEncoding(t *testing.T) {
	v := checkpoint{Contract: mesh.Contract, Installation: "00000000-0000-4000-a000-000000000005", Epoch: 1, Serial: 81, Cursor: 176, Generation: 9,
		Protected: []netip.Prefix{netip.MustParsePrefix("100.90.0.0/16"), netip.MustParsePrefix("172.22.10.0/24")},
		Grant:     mesh.PeerGrant{PeerID: "00000000-0000-4000-a000-000000000006", Generation: "11111111-1111-8111-8111-111111111111", Address: "10.44.10.2", Cutoff: 1900000000000}}
	for _, state := range []checkpoint{v, {Contract: mesh.Contract, Installation: v.Installation}} {
		b, e := toml.Marshal(state)
		if e != nil {
			t.Fatal(e)
		}
		var decoded checkpoint
		if e = toml.NewDecoder(bytes.NewReader(b)).DisallowUnknownFields().Decode(&decoded); e != nil {
			t.Fatal(e)
		}
		if len(decoded.Protected) == 0 {
			decoded.Protected = nil
		}
		if !reflect.DeepEqual(decoded, state) {
			t.Fatal("checkpoint lost its grant or replay floors")
		}
	}
}

func TestHumanProfileAndPeerPin(t *testing.T) {
	h, e := locations("/etc/netbranch/human-client.toml")
	if e != nil {
		t.Fatal(e)
	}
	c := profile{Contract: mesh.Contract, Version: 5, Role: h.name, Network: "00000000-0000-4000-a000-000000000001",
		Authority: "00000000-0000-4000-a000-000000000002", Site: "00000000-0000-4000-a000-000000000003",
		Cluster: "00000000-0000-4000-a000-000000000004", Origins: []string{"https://a.example.net", "https://b.example.net"}, HA: true,
		Location: "Austin", Interface: "nb5user", UID: 1000, MTU: 1380, Port: 51820, Attempt: 2000, Refresh: 4000}
	if !c.valid(h) {
		t.Fatal("valid profile refused")
	}
	for _, change := range []func(*profile){
		func(p *profile) { p.Version = 4 }, func(p *profile) { p.Interface = "eth0" }, func(p *profile) { p.HA = false },
		func(p *profile) { p.UID = 0 }, func(p *profile) { p.Subject = "11111111-1111-8111-8111-111111111111" },
		func(p *profile) { p.Role = "machine-client" },
	} {
		altered := c
		change(&altered)
		if altered.valid(h) {
			t.Fatal("mixed role or invalid profile admitted")
		}
	}
	private, e := wgtypes.GeneratePrivateKey()
	if e != nil {
		t.Fatal(e)
	}
	key := private.PublicKey()
	hash := sha256.Sum256(append([]byte("netbranch/resource-peer\x00"), key[:]...))
	fields := (device{wg: private}).public()
	if fields["peer_sha256"] != hex.EncodeToString(hash[:]) || fields["wireguard_key"] != hex.EncodeToString(key[:]) {
		t.Fatal("wrong WAVE key binding")
	}
	for _, s := range []string{"", "x.y.z\n", "x y.z.a", "Bearer x.y.z", "x.y", "x.y.z."} {
		if validToken([]byte(s)) {
			t.Fatal("invalid local credential envelope")
		}
	}
}

func TestPublicationContinuity(t *testing.T) {
	now := time.Unix(1700000000, 0)
	sample := func() mesh.SignedTopology {
		return mesh.SignedTopology{GrantGeneration: "issuer-generation", Plan: mesh.Plan{
			Role: mesh.Human, Deadline: now.Unix() + 8, Subject: mesh.Member{ID: "member", SiteID: "entry", Address: netip.MustParseAddr("10.44.0.5"), Until: now.Unix() + 8},
			Destinations: []mesh.Destination{{SiteID: "entry", Zone: "private.example", Until: now.Unix() + 7,
				Resolvers:  []netip.Addr{netip.MustParseAddr("172.22.0.2"), netip.MustParseAddr("172.22.0.3")},
				Candidates: []mesh.Member{{ID: "gateway", Key: "pinned", Until: now.Unix() + 7}},
				Blocks:     []mesh.Block{{Prefix: netip.MustParsePrefix("172.22.0.0/24"), Purpose: "service"}}}}},
			Gateways: []mesh.GatewayEndpoint{{ID: "gateway", Address: "192.0.2.10"}}}
	}
	old, next := sample(), sample()
	next.Plan.Serial++
	next.Plan.Deadline++
	next.Plan.Subject.Until++
	if !continuousMap(old, next, now) {
		t.Fatal("ordinary lease refresh removed active view")
	}
	for _, change := range []func(*mesh.SignedTopology){
		func(s *mesh.SignedTopology) { s.GrantGeneration = "rotated" },
		func(s *mesh.SignedTopology) { s.Plan.Role = mesh.Station },
		func(s *mesh.SignedTopology) { s.Plan.Generation++ },
		func(s *mesh.SignedTopology) { s.Plan.Subject.Address = netip.MustParseAddr("10.44.0.6") },
		func(s *mesh.SignedTopology) { s.Plan.Destinations[0].Zone = "changed.example" },
		func(s *mesh.SignedTopology) { s.Plan.Destinations[0].Blocks[0].Purpose = "withdrawn" },
		func(s *mesh.SignedTopology) { s.Plan.Destinations[0].Resolvers[1] = netip.MustParseAddr("172.22.0.4") },
		func(s *mesh.SignedTopology) { s.Plan.Destinations[0].Candidates[0].Key = "different" },
		func(s *mesh.SignedTopology) { s.Gateways[0].Address = "192.0.2.11" },
	} {
		m := sample()
		change(&m)
		if continuousMap(old, m, now) {
			t.Fatal("visible state retained across a topology change")
		}
	}
	if continuousMap(old, next, now.Add(8*time.Second)) {
		t.Fatal("expired map treated as renewed")
	}
}

func TestOutageAdmission(t *testing.T) {
	c := mesh.Cluster{NetworkID: "00000000-0000-4000-a000-000000000001", ClusterID: "00000000-0000-4000-a000-000000000002", ManagementKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), Origins: []string{"https://a.example.org", "https://b.example.org"}, HA: true, Attempt: time.Second, Recovery: 2 * time.Second}
	s, e := mesh.NewCoordinator(c, x509.NewCertPool(), func(context.Context, string) (string, error) { t.Fatal("unexpected probe"); return "", nil })
	if e != nil {
		t.Fatal(e)
	}
	a := agent{coordinator: s, want: true, deadline: time.Now().Add(10 * time.Second).Unix()}
	deadline := a.deadline
	for i, name := range c.Origins {
		e = s.Interrupted(name, mesh.ErrUnavailable, true)
		if err := a.failure(e); err != nil || a.deadline != deadline || !a.want {
			t.Fatal("lost or extended valid lease")
		}
		if i == 0 && (!s.NextProbe().IsZero() || a.next.After(time.Now())) {
			t.Fatal("delayed alternate")
		}
	}
	if s.NextProbe().IsZero() || a.next != s.NextProbe() {
		t.Fatal("retry was not paced")
	}
	if !confirmable("logout") || confirmable("init") {
		t.Fatal("operator pin scope")
	}
	a.deadline = 0
	if a.failure(mesh.ErrDenied) != nil || a.want {
		t.Fatal("retry on denial")
	}
}

func TestStationRecoveryFloor(t *testing.T) {
	const first = "00000000-0000-4000-a000-000000000001"
	const second = "00000000-0000-4000-a000-000000000002"
	c := profile{Credential: first, Subject: second, Revision: 3}
	d := device{id: identity{Peer: first}}
	current := checkpoint{CredentialRevision: 3, CredentialBinding: c.credentialBinding()}
	valid := func(v checkpoint, c profile) bool { return v.consistent(c, d, mesh.Station) }
	if !valid(current, c) {
		t.Fatal("fresh assignment refused")
	}
	current.Kind, current.Pending, current.PendingUntil = "machine_enroll", second, 100
	if !valid(current, c) {
		t.Fatal("interrupted enrollment refused")
	}
	changed := c
	changed.Subject = first
	if valid(current, changed) {
		t.Fatal("pending enrollment changed subject")
	}
	current.Recovery = second
	current.Pending, current.Kind, current.PendingUntil = "", "", 0
	if !valid(current, c) {
		t.Fatal("enrollment reconciliation refused")
	}
	current.Pending, current.Kind, current.PendingUntil = first, "machine_connect", 120
	if !valid(current, c) {
		t.Fatal("recovery connect refused")
	}
	current.Pending, current.Kind, current.PendingUntil, current.Recovery = "", "", 0, ""
	current.Enrolled = 3
	current.Grant = mesh.PeerGrant{PeerID: first, Generation: second, Cutoff: 200, Address: "100.90.0.1"}
	if !valid(current, c) || valid(current, changed) {
		t.Fatal("enrolled identity binding")
	}
	changed.Revision++
	if !valid(current, changed) {
		t.Fatal("new revision refused")
	}
	for _, change := range []func(*checkpoint){
		func(v *checkpoint) { v.Grant.PeerID = second },
		func(v *checkpoint) { v.Grant.Address = "203.0.113.1" },
		func(v *checkpoint) { v.Pending = second },
		func(v *checkpoint) { v.Kind = "machine_connect" },
		func(v *checkpoint) { v.Pending, v.Kind, v.PendingUntil = second, "machine_enroll", 100 },
		func(v *checkpoint) { v.Enrolled = 0 },
		func(v *checkpoint) { v.Serial = 1 },
		func(v *checkpoint) { v.Epoch = 1 },
		func(v *checkpoint) { v.CredentialRevision++ },
		func(v *checkpoint) { v.CredentialBinding = "" },
	} {
		v := current
		change(&v)
		if valid(v, c) {
			t.Fatal("inconsistent station state accepted")
		}
	}
	current.Kind, current.Pending, current.PendingUntil = "machine_connect", second, 100
	if !valid(current, c) || valid(current, changed) {
		t.Fatal("uncertain outcome crossed a rotation")
	}
	current.CredentialRevision, current.CredentialBinding = changed.Revision, changed.credentialBinding()
	if valid(current, c) || !valid(current, changed) {
		t.Fatal("lost attempted revision floor")
	}
	next := current.Grant
	next.Cutoff++
	if successor(current.Grant, next) {
		t.Fatal("extended old decision")
	}
	next.Generation = first
	if !successor(current.Grant, next) {
		t.Fatal("valid successor rejected")
	}
	next.Address = "100.90.0.2"
	if successor(current.Grant, next) {
		t.Fatal("accepted reassignment")
	}
}
