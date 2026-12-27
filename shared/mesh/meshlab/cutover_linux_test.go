// cutover_linux_test.go|shared/mesh/meshlab/cutover_linux_test.go|rev 5.0.0
//go:build linux && !android && integration

package meshlab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

// The two synthetic HTTPS members serve only readiness and the signed,
// channel-bound identity. They cannot enroll a device or issue a new grant.
type memberServer struct {
	node       *station
	host       string
	cert       tls.Certificate
	srv        *http.Server
	probes     atomic.Uint64
	identities atomic.Uint64
}

func newMember(t *testing.T, s *station, host string, roots *x509.CertPool) *memberServer {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	must(t, e)
	c, e := x509.ParseCertificate(der)
	must(t, e)
	roots.AddCert(c)
	m := &memberServer{node: s, host: host, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
	t.Cleanup(func() { m.stop(); clear(key) })
	return m
}

func (m *memberServer) stop() {
	if m.srv != nil {
		m.srv.Close()
		m.srv = nil
	}
}

func (m *memberServer) start(t *testing.T, parent netns.NsHandle, c mesh.Cluster, signer ed25519.PrivateKey) {
	t.Helper()
	must(t, netns.Set(m.node.ns))
	listener, e := net.Listen("tcp4", net.JoinHostPort(m.node.underlay.String(), "443"))
	must(t, netns.Set(parent))
	must(t, e)
	srv := &http.Server{ReadHeaderTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Host != m.host || r.TLS == nil || r.TLS.ServerName != m.host || r.TLS.Version != tls.VersionTLS13 {
				http.Error(w, "wrong member", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v5/ready":
				m.probes.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"cluster_id": c.ClusterID, "network_id": c.NetworkID,
					"contract": mesh.Contract, "schema_version": mesh.SchemaVersion, "ready": true})
			case mesh.PeerIdentityPath:
				binding, err := mesh.ConnectionBinding(r.TLS)
				key, keyErr := wgtypes.GeneratePrivateKey()
				if err != nil || keyErr != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				body, err := json.Marshal(mesh.PeerIdentity{Contract: mesh.Contract, Version: mesh.SchemaVersion, Origin: "https://" + m.host, NetworkID: c.NetworkID,
					ClusterID: c.ClusterID, Binding: binding, PublicKey: key.PublicKey().String()})
				clear(key[:])
				if err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				m.identities.Add(1)
				w.Header().Set(mesh.PeerSignature, base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, mesh.PeerTranscript(nil, body))))
				_, _ = w.Write(body)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})}
	m.srv = srv
	socket := tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.cert}})
	go func() { _ = srv.Serve(socket) }()
}

// Bind a fixture file only in the test's private mount namespace. The test
// has no uplink, external resolver or default route.
func localNames(t *testing.T, a, b *memberServer) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hosts")
	data := fmt.Sprintf("127.0.0.1 localhost\n%s %s\n%s %s\n", a.node.underlay, a.host, b.node.underlay, b.host)
	must(t, os.WriteFile(path, []byte(data), 0600))
	must(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	must(t, unix.Mount(path, "/etc/hosts", "", unix.MS_BIND, ""))
	t.Cleanup(func() { must(t, unix.Unmount("/etc/hosts", 0)) })
}

// Keep the same TCP connection from start to finish. An error is terminal:
// no retry, redial or second socket can hide loss of continuity.
type liveStream struct {
	out, in             net.Conn
	source, target      *net.UDPConn
	packets             atomic.Uint64
	attempts, acks      atomic.Uint64
	maxRTT, maxDatagram time.Duration
	done                chan struct{}
	err                 error
}

func openStream(t *testing.T, parent netns.NsHandle, ctx context.Context, a, b *station) *liveStream {
	t.Helper()
	s := connectStream(t, parent, a, b)
	go s.monitor(ctx)
	return s
}

func connectStream(t *testing.T, parent netns.NsHandle, a, b *station) *liveStream {
	t.Helper()
	must(t, netns.Set(a.ns))
	dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(a.service.AsSlice())}, Timeout: 5 * time.Second}
	out, e := dial.Dial("tcp4", b.listener.Addr().String())
	must(t, netns.Set(parent))
	must(t, e)
	t.Cleanup(func() { out.Close() })
	must(t, b.listener.SetDeadline(time.Now().Add(3*time.Second)))
	in, e := b.listener.AcceptTCP()
	must(t, e)
	t.Cleanup(func() { in.Close() })
	if in.RemoteAddr().String() != out.LocalAddr().String() || in.LocalAddr().String() != out.RemoteAddr().String() {
		t.Fatal("TCP peer changed")
	}
	return &liveStream{out: out, in: in, source: a.clientUDP, target: b.serviceUDP, done: make(chan struct{})}
}

func (s *liveStream) monitor(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		seq := s.attempts.Add(1)
		start := time.Now()
		s.err = s.exchange(seq, start.Add(2*time.Second))
		if s.err != nil {
			return
		}
		s.maxRTT = max(s.maxRTT, time.Since(start))
		s.acks.Add(1)
		start = time.Now()
		s.err = udpRoundTrip(s.source, s.target, start.Add(2*time.Second))
		if s.err != nil {
			return
		}
		s.maxDatagram = max(s.maxDatagram, time.Since(start))
		s.packets.Add(1)
	}
}

func (s *liveStream) exchange(seq uint64, deadline time.Time) error {
	if e := s.out.SetDeadline(deadline); e != nil {
		return e
	}
	if e := s.in.SetDeadline(deadline); e != nil {
		return e
	}
	var packet, received, reply [64]byte
	binary.BigEndian.PutUint64(packet[:], seq)
	if _, e := rand.Read(packet[8:]); e != nil {
		return e
	}
	if _, e := s.out.Write(packet[:]); e != nil {
		return e
	}
	if _, e := io.ReadFull(s.in, received[:]); e != nil {
		return e
	}
	if binary.BigEndian.Uint64(received[:]) != s.acks.Load()+1 || !bytes.Equal(packet[:], received[:]) {
		return errors.New("TCP record sequence or content mismatch")
	}
	if _, e := s.in.Write(received[:]); e != nil {
		return e
	}
	if _, e := io.ReadFull(s.out, reply[:]); e != nil {
		return e
	}
	if packet != reply {
		return errors.New("TCP acknowledgment mismatch")
	}
	return nil
}

type cutoverLab struct {
	parent netns.NsHandle
	in     mesh.Inventory
	nodes  []*station
}

func withCutover(t *testing.T, run func(cutoverLab)) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	guest(t)
	parent, e := netns.Get()
	must(t, e)
	defer parent.Close()
	defer func() { must(t, netns.Set(parent)) }()
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "nbfixture"}}
	must(t, netlink.LinkAdd(bridge))
	defer netlink.LinkDel(bridge)
	must(t, netlink.LinkSetUp(bridge))
	must(t, netlink.AddrAdd(bridge, &netlink.Addr{IPNet: ipnet(addr(192, 0, 2, 254), 24)}))
	nodes := make([]*station, 4)
	for i := range nodes {
		nodes[i] = build(t, parent, bridge, i, time.Now().Add(time.Hour))
	}
	// A and B are distinct kernel endpoints for one HA central site.
	// Each remote site is its own station and owns a different service LAN.
	left, right := nodes[2], nodes[3]
	central := nodes[0].site
	nodes[1].site.ID = central.ID
	spare := &nodes[1].site.Gateways[0]
	spare.Arm, spare.FaultDomain = "B", "B"
	central.Gateways = append(central.Gateways, *spare)
	in := mesh.Inventory{NetworkID: id(t), CentralSiteID: central.ID, Generation: 1, Overlay: netip.MustParsePrefix("100.90.0.0/16"),
		Exclusions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Sites: []mesh.Site{central, left.site, right.site}}
	run(cutoverLab{parent, in, nodes})
}

type checkStage func(label string, elapsed time.Duration)

// Both monitoring goroutines use previously opened, disjoint sockets.
// Join them before emitting success, including on the final test record.
func (l cutoverLab) monitor(t *testing.T, run func(checkStage)) {
	t.Helper()
	parent := l.parent
	left, right := l.nodes[2], l.nodes[3]
	materialize(t, l.in, l.nodes)
	settle(t, parent, left, right, nil)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	streams := []*liveStream{openStream(t, parent, ctx, left, right), openStream(t, parent, ctx, right, left)}
	defer func() {
		stop()
		for i, s := range streams {
			<-s.done
			fmt.Printf("CUTOVER_STREAM direction=%d attempted=%d acknowledged=%d udp_roundtrips=%d max_rtt_us=%d max_udp_us=%d\n", i, s.attempts.Load(), s.acks.Load(), s.packets.Load(), s.maxRTT.Microseconds(), s.maxDatagram.Microseconds())
			if s.err != nil || s.acks.Load() == 0 || s.attempts.Load() != s.acks.Load() || s.packets.Load() != s.acks.Load() {
				t.Errorf("stream %d failed: %v", i, s.err)
			}
		}
	}()
	stage := func(label string, elapsed time.Duration) {
		t.Helper()
		previous := [2]uint64{streams[0].acks.Load(), streams[1].acks.Load()}
		end := time.Now().Add(3 * time.Second)
		for i, s := range streams {
			for s.packets.Load() <= previous[i] {
				if time.Now().After(end) {
					t.Fatal(label, "no TCP/UDP progress", i)
				}
				select {
				case <-s.done:
					t.Fatal(label, "stream ended", i, s.err)
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		datagrams := streams[0].packets.Load() + streams[1].packets.Load()
		verifyPeer(t, left, right)
		verifyPeer(t, right, left)
		fmt.Printf("CUTOVER_STAGE phase=%s select_us=%d tcp_forward=%d tcp_reverse=%d udp_roundtrips=%d\n", label, elapsed.Microseconds(), streams[0].acks.Load(), streams[1].acks.Load(), datagrams)
	}
	run(stage)
}

func TestCoordinatorCutover(t *testing.T) {
	withCutover(t, func(l cutoverLab) {
		parent, in, nodes := l.parent, l.in, l.nodes
		roots := x509.NewCertPool()
		a := newMember(t, nodes[0], "central-a.mesh.test", roots)
		b := newMember(t, nodes[1], "central-b.mesh.test", roots)
		localNames(t, a, b)
		public, key, e := ed25519.GenerateKey(rand.Reader)
		must(t, e)
		defer clear(key)
		c := mesh.Cluster{NetworkID: in.NetworkID, ClusterID: id(t), HA: true, Origins: []string{"https://" + a.host, "https://" + b.host},
			ManagementKey: base64.StdEncoding.EncodeToString(public), Attempt: 2 * time.Second, Recovery: 2 * time.Second}
		client := mesh.TopologyClient{NetworkID: in.NetworkID, ClusterID: c.ClusterID, ManagementKey: public, Roots: roots}
		ctrl, e := mesh.NewCoordinator(c, roots, client.Identity)
		must(t, e)
		a.start(t, parent, c, key)
		b.start(t, parent, c, key)
		defer a.stop()
		defer b.stop()
		selectMember := func(target *memberServer) time.Duration {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ready, identity := target.probes.Load(), target.identities.Load()
			start := time.Now()
			origin, err := ctrl.Select(ctx)
			elapsed := time.Since(start)
			must(t, err)
			active, _ := ctrl.Status()
			if origin != "https://"+target.host || active != origin || target.probes.Load() != ready+1 ||
				target.identities.Load() != identity+1 || !ctrl.NextProbe().IsZero() {
				t.Fatal("unexpected selected member, request count or recovery deadline", origin)
			}
			return elapsed
		}
		first := selectMember(a)
		l.monitor(t, func(stage checkStage) {
			stage("A", first)
			a.stop()
			stage("B", selectMember(b))
			b.stop()
			start := time.Now()
			origin, err := ctrl.Select(t.Context())
			lost := time.Now()
			next := ctrl.NextProbe()
			active, _ := ctrl.Status()
			if !errors.Is(err, mesh.ErrUnavailable) || origin != "" || active != "" || next.Before(start.Add(5*time.Second)) || next.After(lost.Add(10*time.Second)) {
				t.Fatalf("total outage: origin=%q active=%q error=%v delay=%s", origin, active, err, next.Sub(start))
			}
			stage("offline", lost.Sub(start))
			time.Sleep(time.Until(next.Add(-time.Second)))
			stage("offline-held", 0)
			a.start(t, parent, c, key)
			// The newly listening A must receive no request until the sampled time.
			before := a.probes.Load()
			if !time.Now().Before(next) {
				t.Fatal("no time left for early retry assertion")
			}
			if got, err := ctrl.Select(t.Context()); got != "" || !errors.Is(err, mesh.ErrUnavailable) ||
				ctrl.NextProbe() != next || a.probes.Load() != before {
				t.Fatal("retry was not suppressed", got, err)
			}
			time.Sleep(time.Until(next))
			recovered := selectMember(a)
			stage("recovered-A", recovered)
			fmt.Printf("CUTOVER_RECOVERY first_probe_us=%d outage_to_recovery_us=%d ready_a=%d ready_b=%d identity_a=%d identity_b=%d\n",
				next.Sub(start).Microseconds(), time.Since(start).Microseconds(), a.probes.Load(), b.probes.Load(), a.identities.Load(), b.identities.Load())
		})
	})
	if !t.Failed() {
		fmt.Println("COORDINATOR_CUTOVER_PASS")
	}
}

// TestInstalledCutover is launched by a separate, guest-local A/B driver.
// Its markers synchronize the data-plane check with actual process changes.
// No marker by itself proves a coordinator, reader or datastore was promoted.
func TestInstalledCutover(t *testing.T) {
	if !*installedCutover {
		t.Skip("requires coordinated guest driver")
	}
	const ready = "/run/nb-lab-ready"
	const down = "/run/nb-lab-a-down"
	const between = "/run/nb-lab-between"
	const recovered = "/run/nb-lab-b-done"
	exists := func(path string) bool {
		t.Helper()
		info, e := os.Lstat(path)
		if os.IsNotExist(e) {
			return false
		}
		must(t, e)
		if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			t.Fatal("unexpected marker owner or type", path)
		}
		return true
	}
	for _, path := range []string{ready, down, between, recovered} {
		if exists(path) {
			t.Fatal("stale phase marker", path)
		}
	}
	signal := func(path string) {
		t.Helper()
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		must(t, e)
		must(t, f.Close())
	}
	end := time.Now().Add(100 * time.Second)
	wait := func(path string) {
		t.Helper()
		for !exists(path) {
			if time.Now().After(end) {
				t.Fatal("no driver progress", path)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	withCutover(t, func(l cutoverLab) {
		l.monitor(t, func(stage checkStage) {
			stage("installed-A", 0)
			if exists(down) || exists(recovered) {
				t.Fatal("driver moved before ready")
			}
			signal(ready)
			wait(down)
			stage("installed-A-down", 0)
			if exists(recovered) {
				t.Fatal("driver recovered before the interruption check")
			}
			signal(between)
			wait(recovered)
			stage("installed-B", 0)
		})
	})
	if !t.Failed() {
		fmt.Println("INSTALLED_CUTOVER_PASS")
	}
}

var installedCutover = flag.Bool("mesh-installed-cutover", false, "coordinate with the isolated installed A/B lab")
