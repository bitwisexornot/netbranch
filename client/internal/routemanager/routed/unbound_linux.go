// unbound_linux.go|client/internal/routemanager/routed/unbound_linux.go|rev 5.0.1
//go:build linux && !android

package routed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

const (
	dnsRoot  = "/run/netbranch-dns"
	dnsRules = dnsRoot + "/active.conf"
	dnsGuard = "/etc/unbound/unbound.conf.d/netbranch.conf"
)

var errDNS = errors.New("private DNS policy unavailable or inconsistent")

// ResolvedDNS owns one dedicated Unbound namespace per host. The protected
// parent zones are static and survive a crash, power cycle or withdrawal.
// Files in /run only open specific children of these parents. No zone ever
// uses forward-first. An absent child receives the parent's negative answer.
type ResolvedDNS struct {
	mu      sync.Mutex
	lock    net.Listener
	parents []string
	order   []string
}

func safeFile(path string, dir bool) bool {
	st, e := os.Lstat(path)
	return e == nil && st.IsDir() == dir && (dir || st.Mode().IsRegular()) &&
		st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0
}

func dnsName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !mesh.ValidSlug(part) {
			return false
		}
	}
	return true
}

func guardRoots() ([]string, error) {
	if !safeFile(dnsGuard, false) || !safeFile(dnsRoot, true) {
		return nil, errDNS
	}
	raw, e := os.ReadFile(dnsGuard)
	if e != nil || len(raw) > 16384 {
		return nil, errDNS
	}
	var roots []string
	header, include := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "server:" && !header {
			header = true
			continue
		}
		if line == `include-toplevel: "/run/netbranch-dns/*.conf"` && header && !include {
			include = true
			continue
		}
		f := strings.Fields(line)
		if !header || include || len(f) != 3 || f[0] != "local-zone:" || f[2] != "static" {
			return nil, errDNS
		}
		root := strings.TrimSuffix(f[1], ".")
		if f[1] != root+"." || !dnsName(root) {
			return nil, errDNS
		}
		for _, r := range roots {
			if related(root, r) {
				return nil, errDNS
			}
		}
		roots = append(roots, root)
	}
	if !include || len(roots) == 0 {
		return nil, errDNS
	}
	return roots, nil
}

func related(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func localResolver() bool {
	data, e := os.ReadFile("/etc/resolv.conf")
	if e != nil || len(data) > 16384 {
		return false
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 || f[0] != "nameserver" || f[1] != "127.0.0.1" {
			return false
		}
		count++
	}
	return count == 1
}

func NewResolvedDNS(name string) (*ResolvedDNS, error) {
	if !mesh.ValidSlug(name) || len(name) > 15 || !localResolver() {
		return nil, errDNS
	}
	roots, e := guardRoots()
	if e != nil {
		return nil, e
	}
	lock, e := net.Listen("unix", "@netbranch-v5-unbound")
	if e != nil {
		return nil, errDNS
	}
	return &ResolvedDNS{lock: lock, parents: roots}, nil
}

func (d *ResolvedDNS) owns(s string) bool {
	for _, root := range d.parents {
		if strings.HasSuffix(s, "."+root) {
			return true
		}
	}
	return false
}

// Re-derive the restricted Unbound syntax, never insert wire text directly.
func (d *ResolvedDNS) render(m *rpc.DNSConfig) ([]byte, []string, error) {
	if m == nil || !m.ServiceEnable {
		return nil, nil, errDNS
	}
	var buf bytes.Buffer
	var order []string
	add := func(zone string) bool {
		if !dnsName(zone) || !d.owns(zone) {
			return false
		}
		for _, other := range order {
			if related(zone, other) {
				return false
			}
		}
		order = append(order, zone)
		return true
	}
	for _, g := range m.NameServerGroups {
		if g == nil || len(g.Domains) != 1 || len(g.NameServers) != 2 || !add(g.Domains[0]) {
			return nil, nil, errDNS
		}
		z := g.Domains[0]
		fmt.Fprintf(&buf, "server:\n  local-zone: %s. transparent\n  domain-insecure: %s.\nforward-zone:\n  name: %s.\n  forward-first: no\n  forward-no-cache: yes\n", z, z, z)
		for i, s := range g.NameServers {
			if s == nil || s.NSType != 1 || s.Port != 53 || (i > 0 && s.IP == g.NameServers[0].IP) {
				return nil, nil, errDNS
			}
			a, e := netip.ParseAddr(s.IP)
			if e != nil || !a.Is4() || mesh.ValidatePrefix(netip.PrefixFrom(a, 32)) != nil {
				return nil, nil, errDNS
			}
			fmt.Fprintf(&buf, "  forward-addr: %s\n", a)
		}
	}
	for _, n := range m.CustomZones {
		if n == nil || !n.SearchDomainDisabled || !add(n.Domain) {
			return nil, nil, errDNS
		}
		fmt.Fprintf(&buf, "server:\n  local-zone: %s. static\n", n.Domain)
	}
	if len(order) == 0 {
		return nil, nil, errDNS
	}
	return buf.Bytes(), order, nil
}

// Use the dedicated local Unbound socket. Keep unbound-checkconf before
// reload, and verify both live views. No input from the plan selects a
// command, a socket or a response limit.
func control(ctx context.Context, op string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", "/run/unbound.ctl")
	if err != nil {
		return "", errDNS
	}
	defer c.Close()
	return queryControl(ctx, c, op)
}

func queryControl(ctx context.Context, c net.Conn, op string) (string, error) {
	switch op {
	case "reload", "list_forwards", "list_local_zones", "list_local_data":
	default:
		return "", errDNS
	}
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || c.SetDeadline(deadline) != nil {
		return "", errDNS
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	// Unbound protocol 1 separates the version from the command
	// with a space, then adds a leading space for each argument.
	frame := "UBCT1  " + op + "\n"
	if n, e := io.WriteString(c, frame); e != nil || n != len(frame) {
		return "", errDNS
	}
	const limit = 1 << 20
	b, e := io.ReadAll(io.LimitReader(c, limit+1))
	if e != nil || ctx.Err() != nil || len(b) > limit || bytes.HasPrefix(b, []byte("error")) ||
		bytes.IndexByte(b, 0) >= 0 || len(b) > 0 && b[len(b)-1] != '\n' ||
		op == "reload" && string(b) != "ok\n" || op == "list_local_zones" && len(b) == 0 {
		return "", errDNS
	}
	return string(b), nil
}

func (d *ResolvedDNS) Apply(ctx context.Context, m *rpc.DNSConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lock == nil || ctx.Err() != nil {
		return errDNS
	}
	data, order, e := d.render(m)
	if e != nil {
		return e
	}
	roots, e := guardRoots()
	if e != nil || !slices.Equal(roots, d.parents) || !localResolver() {
		return errDNS
	}
	d.order = order
	if b, e := os.ReadFile(dnsRules); e == nil && safeFile(dnsRules, false) && bytes.Equal(data, b) {
		// A file left by a prior process is not evidence of a loaded policy.
		if _, e := d.observe(ctx); e == nil {
			return nil
		}
	}
	return d.replace(ctx, data)
}

func (d *ResolvedDNS) replace(ctx context.Context, data []byte) error {
	f, e := os.CreateTemp(dnsRoot, ".stage-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Chmod(0644)
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), dnsRules); e != nil {
		return e
	}
	if e = exec.CommandContext(ctx, "/usr/sbin/unbound-checkconf").Run(); e != nil {
		_ = os.Remove(dnsRules)
		return errDNS
	}
	_, e = control(ctx, "reload")
	return e
}

func (d *ResolvedDNS) Observe(ctx context.Context) (*rpc.DNSConfig, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.observe(ctx)
}

func (d *ResolvedDNS) observe(ctx context.Context) (*rpc.DNSConfig, error) {
	if d.lock == nil || len(d.order) == 0 || !localResolver() {
		return nil, errDNS
	}
	local, e := control(ctx, "list_local_zones")
	if e != nil {
		return nil, e
	}
	forwards, e := control(ctx, "list_forwards")
	if e != nil {
		return nil, e
	}
	return d.readback(local, forwards)
}

// Preserve the map's enumeration order only. Every effective zone action
// and address must come back from the running resolver.
func (d *ResolvedDNS) readback(local, forwards string) (*rpc.DNSConfig, error) {
	zones := map[string]string{}
	pairs := map[string][]string{}
	for _, line := range strings.Split(local, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		z := strings.TrimSuffix(f[0], ".")
		if !d.owns(z) && !slices.Contains(d.parents, z) {
			continue
		}
		if len(f) != 2 || zones[z] != "" {
			return nil, errDNS
		}
		zones[z] = f[1]
	}
	for _, p := range d.parents {
		if zones[p] != "static" {
			return nil, errDNS
		}
		delete(zones, p)
	}
	for _, line := range strings.Split(forwards, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		z := strings.TrimSuffix(f[0], ".")
		if slices.Contains(d.parents, z) {
			return nil, errDNS
		}
		if !d.owns(z) {
			continue
		}
		if len(f) != 6 || f[1] != "IN" || f[2] != "forward" || f[3] != "+i" || pairs[z] != nil {
			return nil, errDNS
		}
		pairs[z] = f[4:]
	}
	out := &rpc.DNSConfig{ServiceEnable: true}
	for _, z := range d.order {
		switch zones[z] {
		case "static":
			if pairs[z] != nil {
				return nil, errDNS
			}
			out.CustomZones = append(out.CustomZones, &rpc.CustomZone{Domain: z, SearchDomainDisabled: true})
		case "transparent":
			if len(pairs[z]) != 2 {
				return nil, errDNS
			}
			g := &rpc.NameServerGroup{Domains: []string{z}}
			for _, ip := range pairs[z] {
				g.NameServers = append(g.NameServers, &rpc.NameServer{IP: ip, NSType: 1, Port: 53})
			}
			out.NameServerGroups = append(out.NameServerGroups, g)
		default:
			return nil, errDNS
		}
		delete(pairs, z)
		delete(zones, z)
	}
	if len(zones) != 0 || len(pairs) != 0 {
		return nil, errDNS
	}
	return out, nil
}

func (d *ResolvedDNS) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lock == nil {
		return nil
	}
	defer func() { _ = d.lock.Close(); d.lock = nil }()
	if e := os.Remove(dnsRules); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, e := control(ctx, "reload")
	return e
}
