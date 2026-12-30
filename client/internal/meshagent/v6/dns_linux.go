// dns_linux.go|client/internal/meshagent/v6/dns_linux.go|rev 6.0.2
//go:build linux && !android

package v6

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/godbus/dbus/v5"
	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// This /32 is permanently excluded from the address allocator. Keep the
// resolver on its own link across brief disconnects, locks and user switches.
// It neither forwards queries nor changes the existing default DNS servers.
const dnsInterface = "nb6peer-dns"
const dnsAddress = "100.127.255.254"

var errDNS = errors.New("cannot activate the reserved local IPv4 peer resolver")

type peerDNS struct {
	suffix            string
	link              netlink.Link
	udp, tcp          *dns.Server
	mu                sync.RWMutex
	names             map[string]net.IP
	expires, deadline time.Time
}

func (d *peerDNS) clear() {
	d.mu.Lock()
	d.names = nil
	d.mu.Unlock()
}

func (d *peerDNS) publish(l *wire.Lease) error {
	records := make(map[string]net.IP, len(l.Peers)+1)
	for _, peer := range append([]wire.Peer{l.Self}, l.Peers...) {
		label, ok := strings.CutSuffix(peer.Name, "."+d.suffix)
		addr := net.ParseIP(peer.Address).To4()
		if !ok || !network.ValidSlug(label) || len(peer.Name) > 253 || addr == nil || records[peer.Name] != nil {
			return errAuthority
		}
		records[peer.Name] = addr
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	d.names = records
	d.expires = l.Expires
	d.deadline = now.Add(l.Expires.Sub(now))
	return nil
}

func (d *peerDNS) answer(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET {
		m.Rcode = dns.RcodeRefused
		return m
	}
	q := req.Question[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	if !strings.HasSuffix(name, "."+d.suffix) && name != d.suffix {
		m.Rcode = dns.RcodeRefused
		return m
	}
	m.Authoritative = true
	d.mu.RLock()
	defer d.mu.RUnlock()
	now := time.Now()
	ip := d.names[name]
	if ip == nil || !now.Before(d.expires) || !now.Before(d.deadline) {
		m.Rcode = dns.RcodeNameError
	} else if q.Qtype == dns.TypeA {
		// Zero TTL ensures that a withdrawn name does not outlive the map.
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: ip}}
	}
	return m
}
func (d *peerDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) { _ = w.WriteMsg(d.answer(r)) }

func (c config) removeDNS() error {
	l, e := netlink.LinkByName(dnsInterface)
	var absent netlink.LinkNotFoundError
	if errors.As(e, &absent) {
		return nil
	}
	if e != nil || l.Type() != "dummy" || l.Attrs().Alias != marker+":dns:"+c.Installation {
		return errDNS
	}
	if netlink.LinkDel(l) != nil {
		return errDNS
	}
	return nil
}

func (c config) startDNS(ctx context.Context, cancel context.CancelFunc) (*peerDNS, error) {
	l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: dnsInterface}}
	if netlink.LinkAdd(l) != nil {
		return nil, errDNS
	}
	if netlink.LinkSetAlias(l, marker+":dns:"+c.Installation) != nil {
		_ = netlink.LinkDel(l)
		return nil, errDNS
	}
	d := &peerDNS{suffix: "nb." + strings.TrimPrefix(c.Origin, "https://"), link: l}
	ok := false
	defer func() {
		if !ok {
			d.close()
		}
	}()
	if err := disableIPv6(dnsInterface); err != nil {
		return nil, err
	}
	if netlink.AddrAdd(l, &netlink.Addr{IPNet: hostNet(dnsAddress)}) != nil || netlink.LinkSetUp(l) != nil {
		return nil, errDNS
	}
	// Bind only to the owned dummy interface. Linux reports this incoming
	// device for locally delivered packets to its /32 even when route lookup
	// shows "dev lo". The dummy has no external link or forwarding peer.
	lc := net.ListenConfig{Control: func(_, _ string, fd syscall.RawConn) error {
		var bind error
		if err := fd.Control(func(f uintptr) {
			bind = unix.SetsockoptString(int(f), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dnsInterface)
		}); err != nil {
			return err
		}
		return bind
	}}
	addr := net.JoinHostPort(dnsAddress, "53")
	udp, e := lc.ListenPacket(ctx, "udp4", addr)
	if e != nil {
		return nil, fmt.Errorf("%w (UDP)", errDNS)
	}
	tcp, e := lc.Listen(ctx, "tcp4", addr)
	if e != nil {
		udp.Close()
		return nil, fmt.Errorf("%w (TCP)", errDNS)
	}
	d.udp = &dns.Server{PacketConn: udp, Handler: d}
	d.tcp = &dns.Server{Listener: tcp, Handler: d}
	for _, srv := range []*dns.Server{d.udp, d.tcp} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() {
			if err := srv.ActivateAndServe(); err != nil && ctx.Err() == nil {
				cancel()
			}
		}()
		select {
		case <-ctx.Done():
			return nil, errDNS
		case <-ready:
		}
	}
	d.bindResolver(ctx)
	ok = true
	return d, nil
}

func (d *peerDNS) close() {
	d.clear()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if d.udp != nil {
		_ = d.udp.ShutdownContext(ctx)
		_ = d.udp.PacketConn.Close()
	}
	if d.tcp != nil {
		_ = d.tcp.ShutdownContext(ctx)
		_ = d.tcp.Listener.Close()
	}
	_ = netlink.LinkDel(d.link)
}

func (d *peerDNS) bindResolver(ctx context.Context) {
	self, e1 := os.Readlink("/proc/self/ns/net")
	init, e2 := os.Readlink("/proc/1/ns/net")
	// Never edit the host's resolver through a bind-mounted system bus
	// when running in an isolated network namespace.
	if e1 != nil || e2 != nil || self != init {
		return
	}
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, e := dbus.Connect("unix:path=/run/dbus/system_bus_socket", dbus.WithContext(bounded))
	if e == nil {
		defer conn.Close()
		for range 6 {
			if d.configureLink(bounded, conn) == nil {
				return
			}
			if !wait(bounded, 200*time.Millisecond) {
				break
			}
		}
	}
	log.Printf("Peer DNS is listening locally. Configure the active resolver to send only %s to %s", d.suffix, dnsAddress)
}

func (d *peerDNS) configureLink(ctx context.Context, conn *dbus.Conn) error {
	const dest = "org.freedesktop.resolve1"
	const link = dest + ".Link."
	manager := conn.Object(dest, "/org/freedesktop/resolve1")
	var path dbus.ObjectPath
	if manager.CallWithContext(ctx, dest+".Manager.GetLink", 0, int32(d.link.Attrs().Index)).Store(&path) != nil || !path.IsValid() {
		return errDNS
	}
	obj := conn.Object(dest, path)
	domains := []struct {
		Name      string
		RouteOnly bool
	}{{d.suffix, true}}
	address := []struct {
		Family int32
		IP     []byte
	}{{unix.AF_INET, net.ParseIP(dnsAddress).To4()}}
	for _, s := range []struct {
		method string
		value  any
	}{
		{"SetDefaultRoute", false}, {"SetDomains", domains}, {"SetDNSOverTLS", "no"}, {"SetDNSSEC", "no"}, {"SetDNS", address},
	} {
		if err := obj.CallWithContext(ctx, link+s.method, 0, s.value).Err; err != nil {
			return err
		}
	}
	return nil
}
