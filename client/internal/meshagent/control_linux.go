// control_linux.go|client/internal/meshagent/control_linux.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

type command struct {
	action   string
	expected string
	confirm  string
	pid      int32
	token    []byte
	reply    chan status
}
type status struct {
	GrantHash  string `json:"grant_sha256,omitempty"`
	Attended   bool   `json:"attended,omitempty"`
	Continuity string `json:"continuity,omitempty"`
	NextProbe  int64  `json:"next_probe_ms,omitempty"`
	OK         bool   `json:"ok"`
	Result     string `json:"result"`
	Role       string `json:"role"`
	Location   string `json:"location_label"`
	Network    string `json:"network_id"`
	Authority  string `json:"authority_id"`
	Site       string `json:"site_id"`
	PeerDigest string `json:"peer_sha256"`
	Origin     string `json:"origin,omitempty"`
	Changed    int64  `json:"transition_ms,omitempty"`
	State      string `json:"state"`
	Installed  bool   `json:"installed"`
	Generation uint64 `json:"generation"`
	Serial     uint64 `json:"serial"`
	Deadline   int64  `json:"deadline,omitempty"`
	GrantUntil int64  `json:"grant_until_ms,omitempty"`
	Pending    string `json:"pending_operation,omitempty"`
	Review     *pins  `json:"pins,omitempty"`
}

type pins struct {
	Cluster    string   `json:"cluster_id"`
	Login      string   `json:"login_origin,omitempty"`
	Entry      string   `json:"entry_origin,omitempty"`
	Origins    []string `json:"origins"`
	Management string   `json:"management_sha256"`
	CA         string   `json:"ca_sha256"`
	Confirm    string   `json:"confirm_sha256"`
}

func fingerprint(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

func (a *agent) pins() *pins {
	c := a.profile
	v := &pins{Cluster: c.Cluster, Login: c.LoginOrigin, Entry: c.EntryOrigin, Origins: c.Origins, CA: c.CADigest, Management: fingerprint(a.client.ManagementKey)}
	b, _ := json.Marshal([]any{mesh.Contract, c.Network, c.Site, c.Authority, c.Location, c.Interface, c.UID, a.device.public()["peer_sha256"], v})
	v.Confirm = fingerprint(b)
	return v
}

var errSelection = errors.New("commissioned selection differs from confirmation")

// GrantHash identifies an issued grant without publishing a bearer or a subject.
// The service loop compares it immediately before changing local state. A
// concurrent login with the same endpoint and expiry has a different value.
func (a *agent) grantHash() string {
	if a.role != mesh.Human || a.state.Grant.Generation == "" {
		return ""
	}
	return fingerprint([]byte(a.state.Grant.Generation))
}

func validPin(pin string) bool {
	b, err := hex.DecodeString(pin)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == pin
}

func guarded(action string) bool {
	return action == "renew" || action == "connect" || action == "logout"
}

func (a *agent) execute(ctx context.Context, cmd command) error {
	if cmd.expected != "" && (cmd.confirm == "" || !guarded(cmd.action) || cmd.expected != a.grantHash()) {
		return errSelection
	}
	if cmd.confirm != "" && (a.role != mesh.Human || cmd.confirm != a.pins().Confirm) {
		return errSelection
	}
	if a.role == mesh.Human && (cmd.action == "login" || cmd.action == "renew" || cmd.action == "connect") {
		if cmd.action != "login" && !a.attended {
			return errCommand
		}
		if e := a.checkSession(ctx, cmd.pid); e != nil {
			return e
		}
		ctx = a.watch.ctx
	}
	return a.command(ctx, cmd.action, cmd.token)
}

func (a *agent) status(err error) status {
	origin, changed := a.coordinator.Status()
	c := a.profile
	s := status{OK: err == nil, Result: reason(err), Role: c.Role, Location: c.Location, Network: c.Network, Authority: c.Authority, Site: c.Site,
		PeerDigest: a.device.public()["peer_sha256"], Origin: origin, State: a.reason, Generation: a.state.Generation, Serial: a.state.Serial,
		GrantHash: a.grantHash(), GrantUntil: a.state.Grant.Cutoff, Deadline: a.deadline, Pending: a.state.Pending}
	if !changed.IsZero() {
		s.Changed = changed.UnixMilli()
	}
	if s.Pending == "" {
		s.Pending = a.state.Recovery
	}
	s.Attended = a.role == mesh.Human && a.want && a.attended && a.watch != nil && a.watch.ctx.Err() == nil && s.GrantUntil > time.Now().UnixMilli()
	s.Installed = a.deadline != 0 && time.Now().Before(time.Unix(a.deadline, 0).Add(-250*time.Millisecond))
	if at := a.coordinator.NextProbe(); !at.IsZero() {
		s.NextProbe = at.UnixMilli()
		s.Continuity = "isolated"
		if s.Installed {
			s.Continuity = "existing_lease"
		} else if a.local {
			s.Continuity = "local_dns"
		}
	}
	return s
}

func (a *agent) command(ctx context.Context, action string, token []byte) error {
	switch action {
	case "status", "pins":
		return nil
	case "disconnect", "logout":
		if action == "logout" && a.role != mesh.Human {
			return errCommand
		}
		a.want = false
		a.reason = "disconnected"
		if a.withdraw() != nil {
			return errState
		}
		if action == "disconnect" {
			return nil
		}
		a.attended = false
		a.stopWatch()
		if e := a.clearExpired(); e != nil {
			return e
		}
		v := a.state
		if v.Grant.Generation == "" {
			return nil
		}
		if v.Grant.Cutoff > time.Now().UnixMilli() {
			origin, e := a.origin(ctx)
			if e != nil {
				return e
			}
			r, cancel := context.WithTimeout(ctx, a.profile.timeout())
			defer cancel()
			if e = a.client.Logout(r, origin); e != nil {
				a.reason = "logout_unconfirmed"
				_ = a.coordinator.Interrupted(origin, e, false)
				return e
			}
		}
		v.Grant = mesh.PeerGrant{}
		a.client.PeerID, a.client.GrantGeneration = "", ""
		a.reason = "signed_out"
		return a.commit(v)
	case "login", "renew":
		if a.role != mesh.Human || !validToken(token) {
			return errCommand
		}
		if err := a.clearExpired(); err != nil {
			return err
		}
		if action == "renew" && (!a.attended || a.state.Grant.Cutoff <= time.Now().UnixMilli()) {
			return errCommand
		}
		if action == "login" && a.state.Grant.Cutoff > time.Now().UnixMilli() {
			return errCommand
		}
		origin, e := a.origin(ctx)
		if e != nil {
			return e
		}
		if e = a.grant(ctx, origin, action, token); e != nil {
			if a.state.Pending != "" || errors.Is(e, mesh.ErrIdentity) || errors.Is(e, mesh.ErrDenied) {
				a.want, a.attended = false, false
				if e := a.withdraw(); e != nil {
					return errState
				}
				a.reason = reason(e)
			}
			return e
		}
		a.attended = true
	case "recover":
		// A response-lost first enrollment is never repeated. The only
		// admissible proof is a new connect against the registered device.
		v := a.state
		if a.role == mesh.Human || v.Kind != "machine_enroll" || v.Pending == "" || v.Enrolled != 0 || v.PendingUntil > time.Now().UnixMilli() {
			return errCommand
		}
		v.Recovery = v.Pending
		v.Pending, v.Kind, v.PendingUntil = "", "", 0
		if err := a.commit(v); err != nil {
			return err
		}
	case "connect":
		if a.role == mesh.Human && (!a.attended || a.state.Grant.Cutoff <= time.Now().UnixMilli()) {
			return errCommand
		}
	default:
		return errCommand
	}
	a.want = true
	if e := a.refresh(ctx); e != nil {
		if fatal := a.failure(e); fatal != nil {
			return fatal
		}
		return e
	}
	return nil
}

func validToken(b []byte) bool {
	if len(b) == 0 || len(b) > 7168 || bytes.Count(b, []byte(".")) != 2 {
		return false
	}
	for _, v := range b {
		if v >= 'A' && v <= 'Z' || v >= 'a' && v <= 'z' || v >= '0' && v <= '9' || v == '_' || v == '-' || v == '.' {
			continue
		}
		return false
	}
	return true
}
func peer(c *net.UnixConn) (*unix.Ucred, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return nil, errCommand
	}
	var cred *unix.Ucred
	var inner error
	e = raw.Control(func(fd uintptr) { cred, inner = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if e != nil || inner != nil || cred == nil {
		return nil, errCommand
	}
	return cred, nil
}
func listenCommands(ctx context.Context, path string, uid uint32) (<-chan command, func(), error) {
	if old, e := os.Lstat(path); e == nil {
		if old.Mode()&os.ModeSocket == 0 || os.Remove(path) != nil {
			return nil, nil, errState
		}
	} else if !os.IsNotExist(e) {
		return nil, nil, errState
	}
	listener, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if e != nil {
		return nil, nil, errState
	}
	if os.Chmod(path, 0600) != nil || uid != 0 && os.Chown(path, int(uid), -1) != nil {
		_ = listener.Close()
		return nil, nil, errState
	}
	commands := make(chan command)
	run, cancel := context.WithCancel(ctx)
	go func() {
		defer close(commands)
		for {
			c, e := listener.AcceptUnix()
			if e != nil {
				return
			}
			receive(run, c, uid, commands)
			_ = c.Close()
		}
	}()
	return commands, func() { cancel(); _ = listener.Close() }, nil
}

const controlPacket = 7168 + 1 + 16 + 2*(1+sha256.Size*2) + 1

func receive(ctx context.Context, c *net.UnixConn, uid uint32, commands chan<- command) {
	caller, e := peer(c)
	if e != nil || caller.Uid != uid && caller.Uid != 0 {
		return
	}
	if c.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	buf := make([]byte, controlPacket)
	n, e := c.Read(buf)
	if e != nil || n == 0 || n == len(buf) {
		clear(buf)
		return
	}
	op, token, ok := bytes.Cut(buf[:n], []byte{'\n'})
	if !ok || len(op) > 16+2*(1+sha256.Size*2) || len(token) > 7168 {
		clear(buf)
		return
	}
	name, confirmation, present := bytes.Cut(op, []byte{' '})
	confirmation, expected, guardedRequest := bytes.Cut(confirmation, []byte{' '})
	action := string(name)
	if guardedRequest && (!guarded(action) || !validPin(string(expected))) ||
		caller.Uid != uid && action != "status" && action != "pins" || (action == "login" || action == "renew") != (len(token) > 0) ||
		present && (!validPin(string(confirmation)) || !confirmable(action)) {
		clear(buf)
		return
	}
	cmd := command{action: action, expected: string(expected), confirm: string(confirmation), pid: caller.Pid, token: token, reply: make(chan status, 1)}
	select {
	case commands <- cmd:
	case <-ctx.Done():
		clear(buf)
		return
	}
	select {
	case s := <-cmd.reply:
		if c.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
			_ = json.NewEncoder(c).Encode(s)
		}
	case <-ctx.Done():
	}
}

// Local CLI exchanges exactly one packet in each direction. It does not
// need read access to the daemon profile, signing keys or credential files.
func (p paths) control(action, confirm, expected string, in io.Reader, out io.Writer) error {
	if !secureDir(p.runtime, 0755) {
		return errState
	}
	packet := make([]byte, 0, controlPacket)
	defer clear(packet[:cap(packet)])
	packet = append(packet, action...)
	if confirm != "" {
		packet = append(packet, ' ')
		packet = append(packet, confirm...)
	}
	if expected != "" {
		packet = append(packet, ' ')
		packet = append(packet, expected...)
	}
	packet = append(packet, '\n')
	if action == "login" || action == "renew" {
		raw, e := io.ReadAll(io.LimitReader(in, 7170))
		defer clear(raw)
		value := bytes.TrimSuffix(raw, []byte{'\n'})
		if e != nil || !validToken(value) {
			return errCommand
		}
		packet = append(packet, value...)
	}
	c, e := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: p.runtime + "/agent.sock", Net: "unixpacket"})
	if e != nil {
		return errCommand
	}
	defer c.Close()
	uid, e := peer(c)
	if e != nil || uid.Uid != 0 {
		return errCommand
	}
	if c.SetDeadline(time.Now().Add(40*time.Second)) != nil {
		return errCommand
	}
	if n, e := c.Write(packet); e != nil || n != len(packet) {
		return errCommand
	}
	clear(packet)
	buf := make([]byte, 8192)
	n, e := c.Read(buf)
	var response status
	if e != nil || n == len(buf) || json.Unmarshal(buf[:n], &response) != nil || response.Role != p.name {
		return errCommand
	}
	if e = json.NewEncoder(out).Encode(response); e != nil {
		return e
	}
	if !response.OK {
		return errCommand
	}
	return nil
}

func confirmable(action string) bool {
	return action == "login" || action == "renew" || action == "connect" || action == "logout"
}
func Execute(ctx context.Context, config, action, confirm, expected string, in io.Reader, out io.Writer) error {
	p, e := locations(config)
	if e != nil {
		return e
	}
	if confirm != "" && (!validPin(confirm) || p.role != mesh.Human || !confirmable(action)) ||
		expected != "" && (confirm == "" || !guarded(action) || !validPin(expected)) {
		return errSelection
	}
	switch action {
	case "run":
		return p.run(ctx)
	case "init", "public", "attest":
		if os.Geteuid() != 0 {
			return errCommand
		}
		if action == "init" {
			if err := p.initialize(); err != nil {
				return err
			}
		}
		d, e := p.device()
		if e != nil {
			return e
		}
		defer clear(d.attest)
		if action == "attest" {
			return p.attest(d, in, out)
		}
		return json.NewEncoder(out).Encode(d.public())
	case "login", "renew", "status", "pins", "disconnect", "logout", "connect", "recover":
		if action == "login" || action == "renew" {
			if p.role != mesh.Human {
				return errCommand
			}
			if f, ok := in.(*os.File); ok {
				if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
					return errCommand
				}
			}
		}
		return p.control(action, confirm, expected, in, out)
	default:
		return errCommand
	}
}
