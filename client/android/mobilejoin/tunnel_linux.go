// tunnel_linux.go|client/android/mobilejoin/tunnel_linux.go|rev 6.1.0
//go:build linux

package mobilejoin

import (
	"crypto/sha256"
	"net"
	"net/netip"
	"sync"
	"syscall"

	wg "github.com/bitwisexornot/netbranch/client/iface/wgbackend"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
)

// Android satisfies the Linux build constraint. VpnService hands the fd
// directly to the existing WireGuard backend, never to a userspace socket.
type vpnDevice struct {
	platform Platform
	device   *wg.Device
	digest   [32]byte
}

func newTunnel(p Platform) tunnel { return &vpnDevice{platform: p} }

func (v *vpnDevice) close() {
	if v.device != nil {
		v.device.Close()
		v.device = nil
	}
}

func (v *vpnDevice) apply(st *state, lease *wire.Lease) error {
	routes, config := render(st, lease)
	digest := sha256.Sum256([]byte(config))
	if v.device != nil && digest == v.digest {
		return nil
	}
	v.close()
	fd, err := v.platform.OpenTunnel(lease.Self.Address, int64(lease.MTU), routes)
	if err != nil || fd < 0 {
		return errTunnel
	}
	tun, _, err := wg.CreateUnmonitoredTUNFromFD(int(fd))
	if err != nil {
		_ = syscall.Close(int(fd))
		return errTunnel
	}
	device := wg.NewDevice(tun, &udp4Bind{p: v.platform}, wg.NewLogger(wg.LogLevelSilent, ""))
	if device.IpcSet(config) != nil || device.Up() != nil {
		device.Close()
		return errTunnel
	}
	v.device, v.digest = device, digest
	return nil
}

// Do not create an IPv6 socket, even when the handset supports dual stack.
// Exclude the UDP socket from VpnService routing before handing it to WG.
type udp4Bind struct {
	p    Platform
	mu   sync.Mutex
	conn *net.UDPConn
}

func (b *udp4Bind) Open(port uint16) ([]wg.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, errTunnel
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	raw, err := socket.SyscallConn()
	if err != nil || exclude(b.p, raw) != nil {
		socket.Close()
		return nil, 0, errTunnel
	}
	b.conn = socket
	read := func(packets [][]byte, sizes []int, eps []wg.Endpoint) (int, error) {
		n, remote, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &wg.StdNetEndpoint{AddrPort: remote}
		return 1, nil
	}
	return []wg.ReceiveFunc{read}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}

func (b *udp4Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil {
		return nil
	}
	sock := b.conn
	b.conn = nil
	return sock.Close()
}

func (*udp4Bind) BatchSize() int { return 1 }
func (*udp4Bind) SetMark(mark uint32) error {
	if mark != 0 {
		return errTunnel
	}
	return nil
}

func (*udp4Bind) ParseEndpoint(value string) (wg.Endpoint, error) {
	if !wire.ValidEndpoint(value) {
		return nil, errTunnel
	}
	addr, err := netip.ParseAddrPort(value)
	return &wg.StdNetEndpoint{AddrPort: addr}, err
}

func (b *udp4Bind) Send(bufs [][]byte, ep wg.Endpoint) error {
	b.mu.Lock()
	socket := b.conn
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	remote, ok := ep.(*wg.StdNetEndpoint)
	if !ok || !remote.Addr().Is4() {
		return errTunnel
	}
	for _, payload := range bufs {
		if _, err := socket.WriteToUDPAddrPort(payload, remote.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
