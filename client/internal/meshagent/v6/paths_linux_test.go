// paths_linux_test.go|client/internal/meshagent/v6/paths_linux_test.go|rev 6.0.1
//go:build linux && !android

package v6

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/netbirdio/ice/v4"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestSessionTicket(t *testing.T) {
	host := "connect.example.org"
	device, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	id, err := network.NewID()
	if err != nil {
		t.Fatal(err)
	}
	verify, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := paths{public: device.PublicKey(), host: host, proof: proof}
	lease := wire.Lease{Session: id, MTU: 1380, Expires: time.Now().Add(time.Minute), Peers: []wire.Peer{}, Transport: &wire.Transport{
		Signal: "https://" + host, STUN: "stun:" + host + ":3478", Relay: "wss://" + host + "/relay", VerificationKey: verify}}
	ticket, err := peerauth.IssueEd25519Token(signer, peerauth.Token{WGPub: c.public, AuthPub: pub, Expiry: lease.Expires})
	if err != nil {
		t.Fatal(err)
	}
	lease.Transport.Ticket = ticket
	if e := c.verify(&lease, id); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(l *wire.Lease){
		func(l *wire.Lease) { l.Session = "old" },
		func(l *wire.Lease) { l.Peers = nil },
		func(l *wire.Lease) { l.MTU = 1 },
		func(l *wire.Lease) { l.Expires = l.Expires.Add(time.Minute) },
		func(l *wire.Lease) { l.Transport.STUN = "stun:other.example.org:3478" },
		func(l *wire.Lease) { l.Transport.Signal = "http://" + host },
		func(l *wire.Lease) { l.Transport.Relay += "?redirect=other" },
		func(l *wire.Lease) { l.Transport.VerificationKey = pub },
		func(l *wire.Lease) { l.Transport.Ticket = bytes.Clone(ticket); l.Transport.Ticket[2] ^= 1 },
	} {
		bad := lease
		transport := *lease.Transport
		bad.Transport = &transport
		mutate(&bad)
		if c.verify(&bad, id) == nil {
			t.Fatal("accepted inconsistent ticket")
		}
	}
	t.Log("PASS authenticated session, explicit empty peers, ticket and transport origins")
}

func TestMapCutoffs(t *testing.T) {
	now := time.Now()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &paths{ctx: ctx, expires: now.Add(time.Minute), deadline: now.Add(time.Minute)}
	if p.expired() || !p.active() {
		t.Fatal("live lease unavailable")
	}
	stale := now.Add(-time.Second)
	p.deadline = stale
	if !p.expired() || p.active() {
		t.Fatal("ignored elapsed cutoff")
	}
	p.expires, p.deadline = stale, now.Add(time.Minute)
	if !p.expired() || p.active() {
		t.Fatal("ignored absolute cutoff")
	}
	p.expires = p.deadline
	cancel()
	if p.active() {
		t.Fatal("active after cancellation")
	}
}

func TestOnlyIPv4Candidates(t *testing.T) {
	remote := netip.MustParseAddr("10.77.0.11")
	for _, row := range []struct {
		addr, kind string
		want       bool
	}{
		{"10.77.0.11", "host", true}, {"192.0.2.33", "srflx", true}, {"10.77.0.13", "host", false},
		{"127.0.0.1", "host", false}, {"172.16.1.1", "srflx", false}, {"100.64.1.1", "srflx", false},
		{"2001:db8::1", "host", false}, {"169.254.1.254", "host", false},
	} {
		c, err := ice.UnmarshalCandidate("1 1 udp 2130706431 " + row.addr + " 34567 typ " + row.kind)
		if err != nil {
			t.Fatal("candidate fixture", err)
		}
		if usableCandidate(c, remote) != row.want {
			t.Fatal("candidate policy", row)
		}
	}
}

func TestUserBinding(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned guest identity directories required")
	}
	inst, err := network.NewID()
	if err != nil {
		t.Fatal(err)
	}
	base := config{Installation: inst, Role: "human", Endpoint: "10.77.0.11:51820", Directory: t.TempDir(), Label: "operator", Origin: "https://connect.example.org"}
	first, err := userConfig(base, 1001, "boot:1001:first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := userConfig(base, 1002, "boot:1002:second")
	if err != nil {
		t.Fatal(err)
	}
	a, err := first.load(true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.load(true)
	if err != nil {
		t.Fatal(err)
	}
	if a.Secret == b.Secret || a.Enrollment == b.Enrollment || a.Owner == b.Owner {
		t.Fatal("shared attended enrollment")
	}
	old := a.Secret
	if first.retire(t.Context(), a) != nil || a.Secret == old || a.Join != "" {
		t.Fatal("fresh identity on local withdrawal")
	}
	if _, e := userConfig(base, 0, "boot:root"); e == nil {
		t.Fatal("accepted root desktop")
	}
	if err := os.Chmod(first.Directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, e := userConfig(base, 1001, "boot:1001:first"); e == nil {
		t.Fatal("accepted unprotected user directory")
	}
}

func TestControlStatusContract(t *testing.T) {
	r := localStatus{State: "active", Address: "100.64.0.2", Generation: 3, Serial: 4, Expires: "2027-01-01T00:00:00Z"}
	var b bytes.Buffer
	if show(r, &b) != nil || strings.TrimSpace(b.String()) != "Active 100.64.0.2 generation=3 serial=4 expires=2027-01-01T00:00:00Z" {
		t.Fatal("changed administrator status format")
	}
	for _, args := range [][]string{{"up", "--json"}, {"logout", "1000"}, {"status", "--all"}, {"doctor", "/tmp/profile"}, {"unknown"}} {
		if e := LocalCommand(args, &b); e == nil || !strings.Contains(e.Error(), "usage") {
			t.Fatal("expected exact local command", args)
		}
	}
}

func TestProxyCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	proxy, err := net.DialUDP("udp4", nil, recv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	p := &peerPath{kernel: proxy, ctx: ctx}
	c, remote := net.Pipe()
	defer remote.Close()
	done := make(chan struct{})
	go func() { p.forward(c, false); close(done) }()
	if err := recv.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	sample := bytes.Repeat([]byte("w"), 1432)
	if _, err = remote.Write(sample); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := recv.ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[:n], sample) || p.carrier() != c {
		t.Fatal("broken relay forwarding", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop carrier")
	}
	if p.carrier() != nil {
		t.Fatal("retained withdrawn carrier")
	}
}

// During fallback a live ICE session can still overlap a relayed packet.
// Report only a matching carrier and a kernel-authenticated receive.
func TestTransportEvidence(t *testing.T) {
	k, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	p := peerPath{kernel: k}
	peer := wgtypes.Peer{Endpoint: k.LocalAddr().(*net.UDPAddr)}
	p.viaICE = true
	if p.observed(peer) != "" {
		t.Fatal("carrier activity without kernel receive")
	}
	peer.ReceiveBytes += 128
	p.viaICE, p.viaRelay = true, true
	if p.observed(peer) != "" {
		t.Fatal("ambiguous observation")
	}
	for _, path := range []string{"relay", "ice4", "direct"} {
		peer.ReceiveBytes += 128
		p.viaRelay, p.viaICE = path == "relay", path == "ice4"
		if path == "direct" {
			peer.Endpoint = &net.UDPAddr{IP: net.IPv4(10, 77, 0, 12), Port: 51820}
		}
		if p.observed(peer) != path {
			t.Fatal(path)
		}
	}
}
