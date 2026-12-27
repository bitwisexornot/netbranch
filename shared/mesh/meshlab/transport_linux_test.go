// transport_linux_test.go|shared/mesh/meshlab/transport_linux_test.go|rev 5.0.0
//go:build linux && !android && integration

package meshlab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/bitwisexornot/netbranch/shared/mesh/transport"
	"github.com/bitwisexornot/netbranch/shared/relay/messages"
	signal "github.com/bitwisexornot/netbranch/shared/signal/proto"
)

// A two-peer Signal fixture routes opaque envelopes on the existing gRPC
// stream. Only the two isolated stations have the keys to open a candidate.
type exchange struct {
	signal.UnimplementedSignalExchangeServer
	mu      sync.Mutex
	keys    [2]string
	streams [2]signal.SignalExchange_ConnectStreamServer
}

func (x *exchange) ConnectStream(s signal.SignalExchange_ConnectStreamServer) error {
	ids := metadata.ValueFromIncomingContext(s.Context(), signal.HeaderId)
	if len(ids) != 1 {
		return mesh.ErrDenied
	}
	i := 0
	if ids[0] == x.keys[1] {
		i = 1
	}
	x.mu.Lock()
	if ids[0] != x.keys[i] || x.streams[i] != nil {
		x.mu.Unlock()
		return mesh.ErrDenied
	}
	x.streams[i] = s
	x.mu.Unlock()
	if err := s.SendHeader(metadata.Pairs(signal.HeaderRegistered, "true")); err != nil {
		return err
	}
	for {
		m, err := s.Recv()
		if err != nil {
			return err
		}
		x.mu.Lock()
		remote := x.streams[1-i]
		x.mu.Unlock()
		if remote == nil || m.Key != x.keys[i] || m.RemoteKey != x.keys[1-i] || len(m.Body) > 4096 {
			return mesh.ErrDenied
		}
		if err = remote.Send(m); err != nil {
			return err
		}
	}
}

type signalMember struct {
	server  *grpc.Server
	streams [2]signal.SignalExchange_ConnectStreamClient
}

func openSignal(t *testing.T, l cutoverLab, index int) *signalMember {
	roots := x509.NewCertPool()
	cert := newMember(t, l.nodes[index], fmt.Sprintf("signal%d.mesh.test", index), roots)
	must(t, netns.Set(cert.node.ns))
	listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP(cert.node.underlay.AsSlice())})
	must(t, netns.Set(l.parent))
	must(t, e)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert.cert}, MinVersion: tls.VersionTLS13})))
	x := &exchange{keys: [2]string{l.nodes[2].pub.String(), l.nodes[3].pub.String()}}
	signal.RegisterSignalExchangeServer(srv, x)
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(srv.Stop)
	member := &signalMember{server: srv}
	for i := range 2 {
		must(t, netns.Set(l.nodes[i+2].ns))
		socket, e := net.DialTimeout("tcp4", listener.Addr().String(), 4*time.Second)
		must(t, netns.Set(l.parent))
		must(t, e)
		t.Cleanup(func() { socket.Close() })
		var used atomic.Bool
		client, e := grpc.NewClient("passthrough:///signal", grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: cert.host, MinVersion: tls.VersionTLS13})), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, net.ErrClosed
			}
			return socket, nil
		}))
		must(t, e)
		t.Cleanup(func() { client.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		t.Cleanup(cancel)
		member.streams[i], e = signal.NewSignalExchangeClient(client).ConnectStream(metadata.AppendToOutgoingContext(ctx, signal.HeaderId, x.keys[i]))
		must(t, e)
		headers, e := member.streams[i].Header()
		must(t, e)
		if len(headers.Get(signal.HeaderRegistered)) != 1 {
			t.Fatal("missing Signal registration")
		}
	}
	return member
}

func (s *signalMember) negotiate(t *testing.T, stations []*station, pool *mesh.Pairs, link mesh.Assignment, op string, stale *signal.EncryptedMessage) *signal.EncryptedMessage {
	var keys [2]wgtypes.Key
	defer clear(keys[:])
	var rounds [2]*transport.Round
	var answers [2]*signal.EncryptedMessage
	for i, node := range stations {
		d, e := node.wg.Device(device)
		must(t, e)
		keys[i] = d.PrivateKey
		round, offer, e := transport.Begin(pool, link, op, keys[i], netip.AddrPortFrom(node.underlay, port), netip.MustParsePrefix("192.0.2.0/24"), time.Now())
		must(t, e)
		rounds[i] = round
		must(t, s.streams[i].Send(offer))
	}
	for i, stream := range s.streams {
		offer, e := stream.Recv()
		must(t, e)
		answer, e := rounds[i].Answer(keys[i], offer, time.Now())
		must(t, e)
		must(t, stream.Send(answer))
	}
	var targets [2]netip.AddrPort
	for i, stream := range s.streams {
		if i == 0 && stale != nil {
			if _, e := rounds[i].Accept(keys[i], stale, time.Now()); e == nil {
				t.Fatal("stale Signal answer")
			}
		}
		answer, e := stream.Recv()
		must(t, e)
		answers[i] = answer
		targets[i], e = rounds[i].Accept(keys[i], answer, time.Now())
		must(t, e)
		if _, e := rounds[i].Accept(keys[i], answer, time.Now()); e == nil {
			t.Fatal("duplicate Signal answer")
		}
	}
	for i, node := range stations {
		point(t, node, stations[1-i], net.UDPAddrFromAddrPort(targets[i]))
	}
	return answers[0]
}

// The gateway sockets wrap only datagrams from their local WireGuard port.
// The fixture Relay rewrites the peer ID using the production framing code.
// It never receives a private key and has exactly two permitted destinations.
type framedRelay struct {
	server *net.UDPConn
	sides  [2]*net.UDPConn
	wg     sync.WaitGroup
	count  [2]atomic.Uint64
}

func labSocket(t *testing.T, l cutoverLab, node *station, ip netip.Addr) *net.UDPConn {
	must(t, netns.Set(node.ns))
	conn, e := net.ListenUDP("udp4", endpoint(ip, 0))
	must(t, netns.Set(l.parent))
	must(t, e)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func openRelay(t *testing.T, l cutoverLab, index int) *framedRelay {
	r := &framedRelay{server: labSocket(t, l, l.nodes[index], l.nodes[index].underlay)}
	server := r.server.LocalAddr().(*net.UDPAddr).AddrPort()
	var sides, peers [2]netip.AddrPort
	var ids [2]messages.PeerID
	for i, s := range l.nodes[2:] {
		r.sides[i] = labSocket(t, l, s, s.underlay)
		sides[i] = r.sides[i].LocalAddr().(*net.UDPAddr).AddrPort()
		peers[i] = netip.AddrPortFrom(s.underlay, port)
		ids[i] = messages.HashID(s.pub.String())
	}
	for i, socket := range r.sides {
		r.wg.Go(func() {
			var b [2048]byte
			for {
				n, from, e := socket.ReadFromUDPAddrPort(b[:])
				if e != nil {
					return
				}
				switch from {
				case peers[i]:
					frame, e := messages.MarshalTransportMsg(messages.ProtocolV2, ids[1-i], b[:n])
					if e != nil {
						return
					}
					if _, e = socket.WriteToUDPAddrPort(frame, server); e != nil {
						return
					}
				case server:
					id, payload, e := messages.UnmarshalTransportMsg(b[:n])
					if e != nil || *id != ids[1-i] {
						return
					}
					if _, e = socket.WriteToUDPAddrPort(payload, peers[i]); e != nil {
						return
					}
				}
			}
		})
	}
	r.wg.Go(func() {
		var b [2048]byte
		for {
			n, from, e := r.server.ReadFromUDPAddrPort(b[:])
			if e != nil {
				return
			}
			i := 0
			if from == sides[1] {
				i = 1
			}
			if from != sides[i] {
				continue
			}
			kind, e := messages.DetermineClientMessageType(b[:n])
			if e != nil || kind != messages.MsgTypeTransport {
				return
			}
			target, payload, e := messages.UnmarshalTransportMsg(b[:n])
			if e != nil || *target != ids[1-i] {
				return
			}
			if len(payload) > 1200 && binary.LittleEndian.Uint32(payload) == 4 {
				r.count[i].Add(1)
			}
			if messages.UpdateTransportMsg(b[:n], messages.ProtocolV2, ids[i]) != nil {
				return
			}
			if _, e = r.server.WriteToUDPAddrPort(b[:n], sides[1-i]); e != nil {
				return
			}
		}
	})
	t.Cleanup(r.stop)
	return r
}
func (r *framedRelay) stop() {
	r.server.Close()
	for _, c := range r.sides {
		c.Close()
	}
	r.wg.Wait()
}
func (r *framedRelay) selectPair(t *testing.T, nodes []*station) {
	for i, s := range nodes {
		point(t, s, nodes[1-i], r.sides[i].LocalAddr().(*net.UDPAddr))
	}
}
func (r *framedRelay) counts() [2]uint64 { return [2]uint64{r.count[0].Load(), r.count[1].Load()} }

func checkLoss(t *testing.T, l cutoverLab) {
	t.Helper()
	for i, node := range l.nodes[2:] {
		a := labSocket(t, l, node, node.service)
		b := labSocket(t, l, l.nodes[3-i], l.nodes[3-i].service)
		must(t, b.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
		if _, err := a.WriteToUDP([]byte("withdrawn"), b.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		var buf [64]byte
		if _, _, err := b.ReadFromUDP(buf[:]); !os.IsTimeout(err) {
			t.Fatal("unexpected delivery during outage", err)
		}
	}
}

func TestNegotiatedTransport(t *testing.T) {
	withCutover(t, func(l cutoverLab) {
		nodes := l.nodes[2:]
		a, b := nodes[0], nodes[1]
		materialize(t, l.in, l.nodes)
		first, second := openSignal(t, l, 0), openSignal(t, l, 1)
		one, two := openRelay(t, l, 0), openRelay(t, l, 1)
		one.selectPair(t, nodes)
		udp(t, a.serviceUDP, b.serviceUDP)
		connections := []*liveStream{connectStream(t, l.parent, a, b), connectStream(t, l.parent, b, a)}
		network, err := mesh.Compile(l.in)
		must(t, err)
		pool, err := mesh.NewPairs(l.in.NetworkID, l.in.Generation, 1, mesh.PolicyHorizon, 20*time.Millisecond)
		must(t, err)
		start := time.Now()
		var plans [2]mesh.Plan
		for i, node := range nodes {
			g := node.site.Gateways[0]
			subject := mesh.Attachment{ID: g.ID, SiteID: node.site.ID, Address: g.OverlayAddress, Key: g.WireGuardKey, Role: mesh.Station, GrantUntil: g.HealthUntil, CertificateUntil: g.HealthUntil}
			plans[i], err = network.Plan(start, 1, 1380, g.HealthUntil, subject, nil)
			must(t, err)
		}
		var ops [16]string
		var links [16]mesh.Assignment
		var wg sync.WaitGroup
		var starts atomic.Int32
		for i := range ops {
			ops[i] = id(t)
			wg.Go(func() {
				assignment, started, e := pool.Acquire(plans[i%2], plans[1-i%2], ops[i], start)
				if e != nil {
					t.Error(e)
				}
				if started {
					starts.Add(1)
				}
				links[i] = assignment
			})
		}
		wg.Wait()
		link := links[0]
		if starts.Load() != 1 {
			t.Fatal("duplicate negotiation")
		}
		for i, op := range ops {
			if links[i] != link || !pool.Leased(link, op, time.Now()) {
				t.Fatal("missing concurrent lease")
			}
		}
		if pool.Release(link, ops[1]) || pool.Leased(link, ops[1], time.Now()) {
			t.Fatal("user release changed pair")
		}
		op := ops[0]
		var sequence uint64
		check := func(stage string, via *framedRelay) {
			t.Helper()
			sequence++
			before, other := one.counts(), two.counts()
			for _, c := range connections {
				must(t, c.exchange(sequence, time.Now().Add(3*time.Second)))
				c.acks.Add(1)
				udp(t, c.source, c.target)
			}
			for i, node := range nodes {
				if via == nil {
					verifyPeer(t, node, nodes[1-i])
				} else {
					d, e := node.wg.Device(device)
					must(t, e)
					ok := false
					for _, peer := range d.Peers {
						if peer.PublicKey == nodes[1-i].pub && peer.Endpoint != nil && peer.Endpoint.String() == via.sides[i].LocalAddr().String() {
							ok = true
						}
					}
					if !ok {
						t.Fatal("wrong relay endpoint")
					}
				}
				if (one.counts()[i] > before[i]) != (via == one && via != nil) || (two.counts()[i] > other[i]) != (via == two && via != nil) {
					t.Fatal("relay traffic mismatch", stage, i)
				}
			}
			if !pool.Leased(link, op, time.Now()) {
				t.Fatal("lease expired", stage)
			}
			t.Logf("TRANSPORT_STAGE %s seq=%d relay_a=%v relay_b=%v", stage, sequence, one.counts(), two.counts())
		}
		promote := func() {
			for i := range 2 {
				before, other := one.counts(), two.counts()
				since := time.Now()
				udp(t, a.serviceUDP, b.serviceUDP)
				udp(t, b.serviceUDP, a.serviceUDP)
				now := time.Now()
				verifyPeer(t, a, b)
				verifyPeer(t, b, a)
				if before != one.counts() || other != two.counts() {
					t.Fatal("probe crossed relay")
				}
				state := pool.Observe(mesh.LinkEvidence{Assignment: link, At: now, RTT: now.Sub(since) / 2, MTU: 1380, VerifiedSources: true, Ready: true, Sent: 2, Received: 2}, now)
				if i == 0 {
					if state != mesh.Relayed {
						t.Fatal("premature promotion")
					}
					time.Sleep(25 * time.Millisecond)
				} else if state != mesh.Direct {
					t.Fatal("direct not promoted", state)
				}
			}
		}
		check("initial-relay", one)
		stale := first.negotiate(t, nodes, pool, link, op, nil)
		promote()
		check("negotiated-direct", nil)
		first.server.Stop()
		for _, stream := range first.streams {
			if _, e := stream.Recv(); e == nil {
				t.Fatal("Signal member survived shutdown")
			}
		}
		check("signal-loss", nil)
		// Drop the exact underlay peer routes on both stations, preserving
		// access to both central members and the existing logical assignment.
		var drops [2]netlink.Route
		for i, node := range nodes {
			drops[i] = netlink.Route{Dst: ipnet(nodes[1-i].underlay, 32), Type: unix.RTN_BLACKHOLE}
			must(t, node.handle.RouteAdd(&drops[i]))
		}
		checkLoss(t, l)
		now := time.Now()
		if pool.Observe(mesh.LinkEvidence{Assignment: link, At: now}, now) != mesh.Relayed {
			t.Fatal("failed to demote")
		}
		one.selectPair(t, nodes)
		check("udp-loss-fallback", one)
		one.stop()
		checkLoss(t, l)
		two.selectPair(t, nodes)
		check("relay-loss-reconciled", two)
		for i, node := range nodes {
			must(t, node.handle.RouteDel(&drops[i]))
		}
		second.negotiate(t, nodes, pool, link, op, stale)
		promote()
		check("direct-restored", nil)
		if pool.Release(link, op) || pool.Leased(link, op, time.Now()) || !pool.Leased(link, ops[2], time.Now()) {
			t.Fatal("release revoked other leases")
		}
		l.in.Sites[2].Status = "pending_isolation"
		l.in.Generation++
		must(t, pool.Advance(l.in.Generation))
		if _, _, e := pool.Acquire(plans[0], plans[1], ops[2], time.Now()); e == nil {
			t.Fatal("retired assignment reacquired")
		}
		if pool.Path(link, time.Now()) != mesh.Unavailable || pool.Leased(link, ops[2], time.Now()) {
			t.Fatal("retired pair remained active")
		}
		materialize(t, l.in, l.nodes)
		for _, node := range l.nodes[:3] {
			if routes, e := node.handle.RouteGet(net.IP(b.service.AsSlice())); e == nil && len(routes) > 0 {
				t.Fatal("retired route retained")
			}
		}
		if _, e := a.serviceUDP.WriteToUDP([]byte("retired"), b.serviceUDP.LocalAddr().(*net.UDPAddr)); e == nil {
			t.Fatal("retired site reachable")
		}
		udp(t, a.clientUDP, l.nodes[0].serviceUDP)
		udp(t, l.nodes[0].clientUDP, a.serviceUDP)
		t.Logf("TRANSPORT_PASS users=%d starts=1 stages=%d independent_outages=2 tcp_records=%d survivor_roundtrips=2 retired_refused=1 elapsed=%v", len(ops), sequence, sequence*2, time.Since(start))
	})
}
