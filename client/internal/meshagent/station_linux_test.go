// station_linux_test.go|client/internal/meshagent/station_linux_test.go|rev 5.0.3
//go:build linux && !android && integration

package meshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	control "github.com/bitwisexornot/netbranch/management/server/mesh"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var stationGuest = flag.Bool("mesh-station-guest", false, "run installed station in a marked, disposable QEMU guest")

const (
	stationUnit   = "netbranch-station-agent.service"
	stationConfig = "/etc/netbranch/station-agent.toml"
	overlayLocal  = "100.123.4.1"
	overlayPeer   = "100.123.4.2"
	stationPort   = 55184
)

func stationMust(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func stationID(t *testing.T) string {
	t.Helper()
	id, e := mesh.NewID()
	stationMust(t, e)
	return id
}

// The test substitutes only the decision store and readiness. Dispatch,
// TLS-bound peer proof, topology signature and receipt computation use the
// production protocol. Every successful request uses a fresh decision.
type stationDecisions struct {
	mu               sync.Mutex
	c                profile
	registration     map[string]string
	attestation      ed25519.PublicKey
	caller           wgtypes.Key
	network          *mesh.Network
	remoteID         string
	attempts         map[string]bool
	enrolled, denied bool
	grant            mesh.PeerGrant
	origin           string
	serial           uint64
	pending          mesh.SignedTopology
	applied          map[uint64]mesh.SignedTopology
	leaves           map[int]stationLeaf
	lan              *stationLAN
	manager          func(string, http.Handler) http.Handler
	policy           func(*mesh.Plan) error
	deliver          func(mesh.SignedTopology, mesh.PeerGrant) error
	acknowledge      func(mesh.SignedTopology, mesh.PlanReceipt) error
}

func (s *stationDecisions) execute(_ context.Context, r mesh.PeerRequest, k wgtypes.Key) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.caller != k || r.AuthorityID != s.c.Authority || r.PeerID != s.registration["peer_id"] || r.Login != nil {
		return nil, control.ErrDenied
	}
	now := time.Now()
	if r.Action == "credential" {
		p := r.Machine
		if p == nil || p.Contract != mesh.Contract || p.Origin != r.Identity.Origin || p.NetworkID != s.c.Network ||
			p.AuthorityID != s.c.Authority || p.CredentialID != s.c.Credential || p.Subject != s.c.Subject ||
			p.Revision != s.c.Revision || p.SiteID != s.c.Site || p.MachineID != s.registration["machine_id"] ||
			p.PeerID != r.PeerID || !mesh.ValidID(p.OperationID) || s.attempts[p.OperationID] ||
			p.Issued > now.UnixMilli() || p.Expires <= now.UnixMilli() || p.Expires-p.Issued != 30000 ||
			!s.enrolled && p.Action != "machine_enroll" || s.enrolled && p.Action != "machine_connect" {
			return nil, control.ErrDenied
		}
		raw, e := p.SigningBytes()
		sig, err := base64.RawURLEncoding.Strict().DecodeString(p.Signature)
		if e != nil || err != nil || !ed25519.Verify(s.attestation, raw, sig) {
			return nil, control.ErrDenied
		}
		s.attempts[p.OperationID] = true
		if s.denied {
			return nil, control.ErrDenied
		}
		generation, e := mesh.NewID()
		if e != nil {
			return nil, e
		}
		s.enrolled = true
		s.origin = p.Origin
		s.grant = mesh.PeerGrant{PeerID: p.PeerID, Generation: generation, Address: overlayLocal, Cutoff: now.Add(mesh.PolicyHorizon).UnixMilli()}
		return s.grant, nil
	}
	if s.denied || r.Machine != nil || r.Session == nil || !r.Session.Valid() ||
		s.origin != r.Identity.Origin || s.grant.Generation != r.Generation || now.UnixMilli() >= s.grant.Cutoff {
		return nil, control.ErrDenied
	}
	switch r.Action {
	case "fetch":
		s.serial++
		cutoff := time.UnixMilli(s.grant.Cutoff)
		self := mesh.Attachment{ID: s.registration["gateway_id"], SiteID: s.c.Site, Key: k.String(), Address: netip.MustParseAddr(overlayLocal), Role: mesh.Station, GrantUntil: cutoff, CertificateUntil: cutoff}
		plan, e := s.network.Plan(now, s.serial, r.Session.MTU, cutoff, self, nil)
		if e != nil {
			return nil, e
		}
		if s.policy != nil {
			if err := s.policy(&plan); err != nil {
				return nil, err
			}
		}
		var challenge [32]byte
		rand.Read(challenge[:])
		s.pending = mesh.SignedTopology{Plan: plan, ClusterID: s.c.Cluster, Origin: s.origin, AuthorityID: s.c.Authority, PeerID: r.PeerID, GrantGeneration: r.Generation, Session: *r.Session, Epoch: 1, Cursor: s.serial,
			Challenge: hex.EncodeToString(challenge[:]), Gateways: []mesh.GatewayEndpoint{{ID: s.remoteID, Address: "192.0.2.66"}}}
		if s.deliver != nil {
			if err := s.deliver(s.pending, s.grant); err != nil {
				return nil, err
			}
		}
		return s.pending, nil
	case "ack":
		snap := s.pending
		receipt, e := snap.Receipt()
		if e != nil || r.Receipt == nil || receipt != *r.Receipt || snap.GrantGeneration != r.Generation || snap.Session != *r.Session ||
			snap.Origin != r.Identity.Origin || now.Unix() >= snap.Plan.Deadline || !snap.Plan.Forwarding() {
			return nil, control.ErrDenied
		}
		if s.acknowledge != nil {
			if err := s.acknowledge(snap, receipt); err != nil {
				return nil, err
			}
		}
		s.applied[s.serial] = snap
		s.pending = mesh.SignedTopology{}
		return struct{}{}, nil
	}
	return nil, control.ErrDenied
}

// Use different leaf keys and host names, both pinned in the protected profile.
func stationMember(t *testing.T, host string, port int, c profile, signer ed25519.PrivateKey, s *stationDecisions) ([]byte, func() func()) {
	t.Helper()
	if s.leaves == nil {
		s.leaves = map[int]stationLeaf{}
	}
	saved, exists := s.leaves[port]
	if !exists {
		public, key, e := ed25519.GenerateKey(rand.Reader)
		stationMust(t, e)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(port)), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, public, key)
		stationMust(t, e)
		saved = stationLeaf{key, der}
		s.leaves[port] = saved
	}
	key, der := saved.Key, saved.DER
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), func() func() {
		l, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		stationMust(t, e)
		origin := fmt.Sprintf("https://%s:%d", host, port)
		handler := control.FixturePeerHandler(origin, c.Network, c.Cluster, signer, s.execute)
		if s.manager != nil {
			handler = s.manager(origin, handler)
		}
		srv := &http.Server{Handler: handler, ConnContext: control.FixturePeerConnection,
			ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 5 * time.Second}
		listener := tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		go func() {
			if err := srv.Serve(listener); err != http.ErrServerClosed {
				t.Errorf("fixture member: %v", err)
			}
		}()
		closeMember := func() { _ = srv.Close() }
		t.Cleanup(closeMember)
		return closeMember
	}
}

// The remote peer is a separate Linux network namespace with one veth
// underlay and one WireGuard endpoint. Neither side needs a default route.
func stationRemote(t *testing.T, local wgtypes.Key, lan *stationLAN) (wgtypes.Key, *net.UDPConn) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	parent, e := netns.Get()
	stationMust(t, e)
	defer parent.Close()
	child, e := netns.New()
	stationMust(t, e)
	t.Cleanup(func() { child.Close() })
	stationMust(t, netns.Set(parent))
	edge := netlink.NewVeth(netlink.LinkAttrs{Name: "nb4test"})
	edge.PeerName = "uplink"
	edge.PeerNamespace = netlink.NsFd(child)
	stationMust(t, netlink.LinkAdd(edge))
	t.Cleanup(func() { _ = netlink.LinkDel(edge) })
	address := func(ip string, bits int) *net.IPNet {
		return &net.IPNet{IP: net.ParseIP(ip).To4(), Mask: net.CIDRMask(bits, 32)}
	}
	stationMust(t, netlink.AddrAdd(edge, &netlink.Addr{IPNet: address("192.0.2.65", 30)}))
	stationMust(t, netlink.LinkSetUp(edge))
	stationMust(t, netns.Set(child))
	defer func() { stationMust(t, netns.Set(parent)) }()
	h, e := netlink.NewHandle(unix.NETLINK_ROUTE)
	stationMust(t, e)
	defer h.Close()
	uplink, e := h.LinkByName("uplink")
	stationMust(t, e)
	stationMust(t, h.AddrAdd(uplink, &netlink.Addr{IPNet: address("192.0.2.66", 30)}))
	stationMust(t, h.LinkSetUp(uplink))
	stationMust(t, h.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "nb4peer", MTU: 1380}}))
	link, e := h.LinkByName("nb4peer")
	stationMust(t, e)
	stationMust(t, h.AddrAdd(link, &netlink.Addr{IPNet: address(overlayPeer, 32)}))
	private, e := wgtypes.GeneratePrivateKey()
	stationMust(t, e)
	defer clear(private[:])
	wg, e := wgctrl.New()
	stationMust(t, e)
	defer wg.Close()
	allowed := []net.IPNet{*address(overlayLocal, 32)}
	if lan != nil {
		allowed = append(allowed, *address("172.29.1.0", 24))
	}
	port := stationPort
	stationMust(t, wg.ConfigureDevice("nb4peer", wgtypes.Config{PrivateKey: &private, ListenPort: &port, Peers: []wgtypes.PeerConfig{{PublicKey: local, AllowedIPs: allowed}}}))
	stationMust(t, h.LinkSetUp(link))
	stationMust(t, h.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: address(overlayLocal, 32), Scope: netlink.SCOPE_LINK}))
	if lan != nil {
		lan.remote(t, h, link)
	}
	listener, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(overlayPeer)})
	stationMust(t, e)
	t.Cleanup(func() { _ = listener.Close() })
	return private.PublicKey(), listener
}

func (s *stationDecisions) setup(t *testing.T) *net.UDPConn {
	t.Helper()
	if s.registration == nil {
		raw, e := exec.Command("/usr/bin/netbranch-mesh-agent", "-config", stationConfig, "-action", "init").Output()
		stationMust(t, e)
		stationMust(t, json.Unmarshal(raw, &s.registration))
	}
	key, e := hex.DecodeString(s.registration["wireguard_key"])
	stationMust(t, e)
	if len(key) != 32 {
		t.Fatal("bad registration")
	}
	s.caller = wgtypes.Key(key)
	s.attestation, e = hex.DecodeString(s.registration["attestation_key"])
	stationMust(t, e)
	if len(s.attestation) != ed25519.PublicKeySize {
		t.Fatal("bad attestation key")
	}
	s.attempts = map[string]bool{}
	s.applied = map[uint64]mesh.SignedTopology{}
	s.remoteID = stationID(t)
	remote, listener := stationRemote(t, s.caller, s.lan)
	site := func(i int, id, gateway, installation, overlay string, wire wgtypes.Key) mesh.Site {
		slug := fmt.Sprintf("station%d", i)
		return mesh.Site{ID: id, Slug: slug, Label: slug, LocationLabel: "synthetic", EntryOrigin: "https://" + slug + ".example.org",
			PrivateZone: slug + ".wavenet.lan", Status: "active", Revision: 1, Resolvers: [2]netip.Addr{netip.MustParseAddr(fmt.Sprintf("172.29.%d.2", i)), netip.MustParseAddr(fmt.Sprintf("172.29.%d.3", i))},
			Prefixes: []mesh.Allocation{{RouteID: stationID(t), Purpose: "service", Prefix: netip.MustParsePrefix(fmt.Sprintf("172.29.%d.0/24", i))},
				{RouteID: stationID(t), Purpose: "return", Prefix: netip.MustParsePrefix(fmt.Sprintf("10.123.%d.0/24", i))}},
			Gateways: []mesh.Gateway{{ID: gateway, InstallationID: installation, Arm: "A", FaultDomain: "main", WireGuardKey: wire.String(),
				OverlayAddress: netip.MustParseAddr(overlay), HealthUntil: time.Now().Add(time.Hour), ObservedRevision: 1, Generation: 1, Enabled: true}}}
	}
	s.network, e = mesh.Compile(mesh.Inventory{NetworkID: s.c.Network, Generation: 1, CentralSiteID: s.c.Site, SingleCentral: true, Overlay: netip.MustParsePrefix("100.123.0.0/16"),
		Sites: []mesh.Site{site(1, s.c.Site, s.registration["gateway_id"], s.registration["installation_id"], overlayLocal, s.caller), site(2, stationID(t), s.remoteID, stationID(t), overlayPeer, remote)}})
	stationMust(t, e)
	return listener
}

func TestInstalledStation(t *testing.T) {
	if !*stationGuest {
		t.Skip("requires -mesh-station-guest")
	}
	marker, e := os.Lstat("/run/netbranch-qemu-stage01")
	if os.Geteuid() != 0 || e != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 || marker.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("requires marked disposable root guest")
	}
	vm, e := exec.Command("systemd-detect-virt", "--vm").Output()
	stationMust(t, e)
	if strings.TrimSpace(string(vm)) != "qemu" && strings.TrimSpace(string(vm)) != "kvm" {
		t.Fatal("requires QEMU")
	}
	p, e := locations(stationConfig)
	stationMust(t, e)
	public, signer, e := ed25519.GenerateKey(rand.Reader)
	stationMust(t, e)
	c := profile{Contract: mesh.Contract, Version: mesh.SchemaVersion, Role: p.name, Location: "station test", Network: stationID(t), Cluster: stationID(t), Authority: stationID(t), Site: stationID(t),
		HA: true, Origins: []string{"https://arm-a.mesh.test:54001", "https://arm-b.mesh.test:54002"}, CA: "/etc/netbranch/station-test.pem", Management: base64.StdEncoding.EncodeToString(public), Interface: "nb4station", MTU: 1380, Port: stationPort, Attempt: 5000, Refresh: 8000, Credential: stationID(t), Subject: stationID(t), Revision: 1}

	stage := *stationBoot
	if stage != "" && stage != "prepare" && stage != "resume" {
		t.Fatal("unknown station boot stage")
	}
	var prior stationRecord
	if stage == "resume" {
		prior = loadStationRecord(t)
		c, _, e = p.load()
		stationMust(t, e)
		signer = prior.Signer
		if c.CA != "/etc/netbranch/station-test.pem" || c.Interface != "nb4station" || c.Management != base64.StdEncoding.EncodeToString(signer.Public().(ed25519.PublicKey)) {
			t.Fatal("different coordinator")
		}
	} else {
		for _, path := range []string{stationConfig, p.state, p.runtime, c.CA} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatal("refusing occupied station", path)
			}
		}
	}
	for _, host := range []string{"arm-a.mesh.test", "arm-b.mesh.test"} {
		ips, e := net.LookupHost(host)
		if e != nil || len(ips) != 1 || ips[0] != "127.0.0.1" {
			t.Fatal("fixture names must point to guest loopback")
		}
	}
	s := &stationDecisions{c: c}
	if stage == "resume" {
		s.registration = prior.Registration
		s.leaves = prior.Leaves
		s.serial = prior.Serial
		s.enrolled = true
		s.lan = newStationLAN(t)
	}
	remote := s.setup(t)
	if stage == "prepare" {
		s.measureMargin(t)
	}
	if stage == "resume" {
		// Both coordinators are still offline. A positive map, route or
		// forwarded answer here would have survived a machine restart.
		for _, path := range []string{p.runtime + "/network.json", "/run/netbranch-dns/active.conf", "/sys/class/net/" + c.Interface} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("positive publication before admission", path)
			}
		}
		s.lan.resolve(t, false)
		t.Log("STATION_COLD isolated before coordinator startup, private name denied")
	}
	caA, startA := stationMember(t, "arm-a.mesh.test", 54001, c, signer, s)
	caB, startB := stationMember(t, "arm-b.mesh.test", 54002, c, signer, s)
	if stage != "resume" {
		stationMust(t, write(c.CA, append(caA, caB...), 0644, true, 0))
		stationMust(t, save(stationConfig, c, true))
	}
	// Remove only the two files we created. The stopped unit leaves its
	// checkpoint intact for inspection. Another role may then be tested.
	t.Cleanup(func() {
		if stage == "prepare" && !t.Failed() {
			return
		}
		stationMust(t, os.Remove(stationConfig))
		stationMust(t, os.Remove(c.CA))
	})
	stopA, stopB := startA(), startB()
	service := func(args ...string) {
		t.Helper()
		out, err := exec.Command("systemctl", append(args, stationUnit)...).CombinedOutput()
		if err != nil {
			t.Fatal("station unit", args, err, string(out))
		}
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "kill", "--signal=CONT", stationUnit).Run()
		_ = exec.Command("systemctl", "stop", stationUnit).Run()
		if t.Failed() {
			log, _ := exec.Command("journalctl", "-u", stationUnit, "-n", "12", "--no-pager").Output()
			t.Log(string(log))
		}
	})
	readStatus := func() status {
		var b bytes.Buffer
		var v status
		if p.control("status", "", "", nil, &b) == nil {
			stationMust(t, json.Unmarshal(b.Bytes(), &v))
		}
		return v
	}
	wait := func(label string, ready func(status) bool) status {
		t.Helper()
		var v status
		end := time.Now().Add(25 * time.Second)
		for time.Now().Before(end) {
			v = readStatus()
			if v.OK && ready(v) {
				t.Logf("STATION phase=%s serial=%d installed=%v state=%s continuity=%s", label, v.Serial, v.Installed, v.State, v.Continuity)
				return v
			}
			if v.State == "authorization_denied" || v.State == "identity_mismatch" || v.State == "outcome_unknown" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s stalled state=%s installed=%v serial=%d", label, v.State, v.Installed, v.Serial)
		return status{}
	}
	installed := func(label string, member int, floor uint64) (mesh.SignedTopology, int) {
		t.Helper()
		v := wait(label, func(v status) bool {
			return v.Installed && v.State == "installed" && v.Origin == c.Origins[member] && v.Serial > floor && v.Pending == ""
		})
		s.mu.Lock()
		snap := s.applied[v.Serial]
		s.mu.Unlock()
		b, e := read(p.runtime+"/network.json", false)
		stationMust(t, e)
		var view view
		stationMust(t, json.Unmarshal(b, &view))
		if snap.Plan.Serial != v.Serial || snap.Origin != v.Origin || snap.Plan.Deadline != v.Deadline ||
			view.Serial != v.Serial || view.Deadline != v.Deadline || len(view.Sites) != 2 || view.Address != overlayLocal ||
			view.Network != c.Network || view.Interface != c.Interface || v.GrantUntil < v.Deadline*1000 {
			t.Fatal("receipt/view mismatch")
		}
		link, e := net.InterfaceByName(c.Interface)
		stationMust(t, e)
		return snap, link.Index
	}
	if stage == "resume" {
		service("is-enabled")
		service("is-active")
	} else {
		service("start")
	}
	a, index := installed("A", 0, prior.Serial)
	if stage == "resume" {
		id, e := bootID(s.registration["installation_id"])
		stationMust(t, e)
		if a.Session.BootID != id || id == prior.Boot || a.Session.SessionID == prior.Session || a.GrantGeneration == prior.Grant {
			t.Fatal("reused authority on reboot")
		}
		t.Log("STATION_BOOT_PASS enabled service, same identity, new boot, session and grant")
	}
	client, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(overlayLocal)}, remote.LocalAddr().(*net.UDPAddr))
	stationMust(t, e)
	defer client.Close()
	exchange := func(label string, expected bool) {
		t.Helper()
		wait := 3 * time.Second
		if !expected {
			wait = 750 * time.Millisecond
		}
		end := time.Now().Add(wait)
		stationMust(t, client.SetDeadline(end))
		stationMust(t, remote.SetDeadline(end))
		var packet, received [64]byte
		rand.Read(packet[:])
		_, err := client.Write(packet[:])
		// Linux may report a local nftables drop synchronously as EPERM.
		// In either case the remote receiver must time out.
		if expected || !errors.Is(err, syscall.EPERM) {
			stationMust(t, err)
		}
		n, from, err := remote.ReadFromUDP(received[:])
		if !expected {
			if !os.IsTimeout(err) {
				t.Fatal("expired path delivered a datagram or failed unexpectedly", err)
			}
			t.Log("STATION expired packet blocked with daemon stopped")
			return
		}
		stationMust(t, err)
		if n != len(packet) || packet != received || from.String() != client.LocalAddr().String() {
			t.Fatal("request mismatch")
		}
		_, err = remote.WriteToUDP(received[:], from)
		stationMust(t, err)
		clear(received[:])
		n, err = client.Read(received[:])
		stationMust(t, err)
		if n != len(packet) || packet != received {
			t.Fatal("reply mismatch")
		}
		t.Log("STATION UDP round trip", label)
	}
	exchange("A", true)
	if stage == "prepare" {
		service("stop")
		service("enable")
		saveStationRecord(t, stationRecord{Registration: s.registration, Leaves: s.leaves, Signer: signer, Serial: a.Plan.Serial, Boot: a.Session.BootID, Session: a.Session.SessionID, Grant: a.GrantGeneration})
		t.Log("STATION_ENROLLED boot fixture ready")
		return
	}
	if s.lan != nil {
		s.lan.check(t, "A")
	}
	stopA()
	exchange("A-down", true)
	b, nextIndex := installed("B", 1, a.Plan.Serial)
	if b.Session != a.Session || b.GrantGeneration == a.GrantGeneration || index != nextIndex {
		t.Fatal("incorrect handoff")
	}
	exchange("B", true)
	if s.lan != nil {
		s.lan.check(t, "B")
	}
	stopB()
	// Trigger a fresh attempt explicitly while the current lease has time left.
	var response bytes.Buffer
	_ = p.control("connect", "", "", nil, &response)
	paused := wait("both-down", func(v status) bool { return v.NextProbe != 0 && v.Continuity == "existing_lease" })
	if paused.Deadline != b.Plan.Deadline || paused.Serial != b.Plan.Serial {
		t.Fatal("outage changed authority")
	}
	response.Reset()
	if p.control("connect", "", "", nil, &response) == nil || readStatus().NextProbe != paused.NextProbe {
		t.Fatal("early probe allowed")
	}
	exchange("both-down", true)
	service("kill", "--kill-whom=main", "--signal=STOP")
	time.Sleep(time.Until(time.Unix(paused.Deadline, 0).Add(150 * time.Millisecond)))
	if _, e := net.InterfaceByName(c.Interface); e != nil {
		t.Fatal("missing link during kernel cutoff")
	}
	exchange("expired", false)
	service("kill", "--kill-whom=main", "--signal=CONT")
	wait("expired", func(v status) bool { return !v.Installed && v.Deadline == 0 && v.NextProbe != 0 })
	withdrawn := func() {
		t.Helper()
		if _, e := net.InterfaceByName(c.Interface); e == nil {
			t.Fatal("station link retained")
		}
		for _, path := range []string{p.runtime + "/network.json", "/run/netbranch-dns/active.conf"} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatal("stale publication", path)
			}
		}
	}
	withdrawn()
	if s.lan != nil {
		s.lan.denied(t, "expiry")
	}
	startA()
	recovered, _ := installed("recovered-A", 0, b.Plan.Serial)
	if recovered.Session != b.Session || recovered.GrantGeneration == b.GrantGeneration {
		t.Fatal("incorrect recovery")
	}
	exchange("recovered-A", true)
	service("stop")
	withdrawn()
	if s.lan != nil {
		stationQuota(t, p.state)
	}
	c.Revision++
	c.Credential = stationID(t)
	s.mu.Lock()
	s.c = c
	s.mu.Unlock()
	stationMust(t, save(stationConfig, c, false))
	service("start")
	rotated, _ := installed("restart-rotated", 0, recovered.Plan.Serial)
	if rotated.Session.BootID != recovered.Session.BootID || rotated.Session.SessionID == recovered.Session.SessionID ||
		rotated.GrantGeneration == recovered.GrantGeneration {
		t.Fatal("restart reused authority or lost boot binding")
	}
	exchange("rotated", true)
	if s.lan != nil {
		s.lan.check(t, "rotated")
		free := stationFill(t, p.state)
		s.mu.Lock()
		count := len(s.attempts)
		s.mu.Unlock()
		response.Reset()
		if p.control("connect", "", "", nil, &response) == nil {
			t.Fatal("renewal succeeded without storage")
		}
		end := time.Now().Add(8 * time.Second)
		for {
			result, e := exec.Command("systemctl", "show", stationUnit, "-p", "Result", "--value").Output()
			stationMust(t, e)
			if strings.TrimSpace(string(result)) == "exit-code" {
				break
			}
			if time.Now().After(end) {
				t.Fatal("storage failure did not stop service", string(result))
			}
			time.Sleep(100 * time.Millisecond)
		}
		withdrawn()
		s.lan.denied(t, "ENOSPC")
		service("stop")
		s.mu.Lock()
		observed := len(s.attempts)
		s.mu.Unlock()
		if count != observed {
			t.Fatal("sent proof before persisting operation")
		}
		free()
		service("start")
		installed("storage-recovered", 0, rotated.Plan.Serial)
		exchange("storage-recovered", true)
		t.Log("STATION_STORAGE_PASS ENOSPC before proof, service failed closed and recovered")
	}
	s.mu.Lock()
	s.denied = true
	attempts := len(s.attempts)
	s.mu.Unlock()
	response.Reset()
	if p.control("connect", "", "", nil, &response) == nil {
		t.Fatal("accepted revoked credential")
	}
	wait("revoked", func(v status) bool {
		return !v.Installed && v.State == "authorization_denied" && v.NextProbe == 0 && v.Pending == ""
	})
	withdrawn()
	if s.lan != nil {
		s.lan.denied(t, "revocation")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.attempts) != attempts+1 || len(s.applied) != attempts {
		t.Fatal("attempt or receipt mismatch")
	}
	t.Logf("STATION_PASS receipts=%d attempts=%d", len(s.applied), len(s.attempts))
}

// Sweep every possible millisecond of a one-second plan timestamp
// for a two-second machine decision. This is a deterministic bound on
// usable time, separate from the longer emulated network exercise.
func (s *stationDecisions) measureMargin(t *testing.T) {
	t.Helper()
	floor := time.Now().Truncate(time.Second)
	shortest, longest := 2*time.Second, time.Duration(0)
	var before, after int
	for i := 0; i < 1000; i++ {
		issued := floor.Add(time.Duration(i) * time.Millisecond)
		expires := issued.Add(2 * time.Second)
		self := mesh.Attachment{ID: s.registration["gateway_id"], SiteID: s.c.Site, Key: s.caller.String(), Address: netip.MustParseAddr(overlayLocal), Role: mesh.Station, GrantUntil: expires, CertificateUntil: expires}
		p, e := s.network.Plan(issued, uint64(i+1), s.c.MTU, expires, self, nil)
		stationMust(t, e)
		stop := time.Unix(refreshCutoff(p), 0).Add(-250 * time.Millisecond)
		remaining := stop.Sub(issued)
		if remaining <= 0 || stop.After(expires) || p.Deadline != expires.Unix() {
			t.Fatal("decision exceeded or lost its cutoff")
		}
		shortest = min(shortest, remaining)
		longest = max(longest, remaining)
		// Compare a fixed one-second install cost at every phase. Equality
		// with the cutoff is outside the admissible interval.
		if issued.Add(time.Second).Before(stop) {
			before++
		} else {
			after++
		}
	}
	if shortest != 751*time.Millisecond || longest != 1750*time.Millisecond || before != 750 || after != 250 {
		t.Fatal("unexpected two-second decision margins", shortest, longest, before, after)
	}
	t.Logf("STATION_MARGIN samples=1000 budget=2s usable=%v..%v after_1s=%d expired_by_1s=%d", shortest, longest, before, after)
}
