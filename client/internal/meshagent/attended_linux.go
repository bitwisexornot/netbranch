// attended_linux.go|client/internal/meshagent/attended_linux.go|rev 6.0.2
//go:build linux && !android

package meshagent

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	// logind performs two independent D-Bus lookups. Under load either
	// may require more than a scheduler tick. Revocations are independent
	// of this deadline and interrupt outstanding reads.
	attendanceTimeout = 4 * time.Second
	loginService      = "org.freedesktop.login1"
	loginManager      = loginService + ".Manager"
	loginSession      = loginService + ".Session"
	loginPath         = dbus.ObjectPath("/org/freedesktop/login1")
	properties        = "org.freedesktop.DBus.Properties"
)

var errForeground = errors.New("an active unlocked local session is required")

// A request can attest only its own kernel-supplied PID. The session
// remains bound after the foreground command exits. Losing this monitor
// cancels any in-flight credential exchange and map installation.
type attendance struct {
	ctx       context.Context
	cancel    context.CancelFunc
	bus       *dbus.Conn
	uid       uint32
	path      dbus.ObjectPath
	inhibitor int
}

func (m *attendance) session(pid int32) (dbus.ObjectPath, error) {
	if pid <= 0 {
		return "", errForeground
	}
	fd, e := unix.PidfdOpen(int(pid), 0)
	if e != nil {
		return "", errForeground
	}
	defer unix.Close(fd)
	query, cancel := context.WithTimeout(m.ctx, time.Second)
	defer cancel()
	var path dbus.ObjectPath
	manager := m.bus.Object(loginService, loginPath)
	if manager.CallWithContext(query, loginManager+".GetSessionByPID", 0, uint32(pid)).Store(&path) != nil ||
		!path.IsValid() || path == "/" {
		return "", errForeground
	}
	if n, e := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0); e != nil || n != 0 {
		return "", errForeground
	}
	return path, nil
}
func activeUser(s map[string]dbus.Variant, uid uint32) bool {
	var user struct {
		ID     uint32
		Object dbus.ObjectPath
	}
	owner, ok := s["User"]
	if !ok || owner.Store(&user) != nil || user.ID != uid || !user.Object.IsValid() || user.Object == "/" {
		return false
	}
	if s["Class"].Value() != "user" || s["Active"].Value() != true || s["Remote"].Value() != false ||
		s["LockedHint"].Value() != false || s["State"].Value() != "active" {
		return false
	}
	switch s["Type"].Value() {
	case "tty":
		tty, ok := s["TTY"].Value().(string)
		return ok && tty != ""
	case "wayland", "x11":
		return true
	default:
		return false
	}
}
func (m *attendance) active() bool {
	ctx, cancel := context.WithTimeout(m.ctx, attendanceTimeout)
	defer cancel()
	return m.check(ctx) == nil
}

var (
	errLoginQuery    = errors.New("logind session check unavailable")
	errLoginBus      = errors.New("system bus closed")
	errLoginDeadline = errors.New("logind liveness check timed out")
	errLoginEvent    = errors.New("logind session ended, locked, switched or preparing for sleep")
)

func (m *attendance) check(ctx context.Context) error {
	var props map[string]dbus.Variant
	var sleep dbus.Variant
	if m.bus.Object(loginService, m.path).CallWithContext(ctx, properties+".GetAll", 0, loginSession).Store(&props) != nil {
		return errLoginQuery
	}
	if !activeUser(props, m.uid) {
		return errForeground
	}
	if m.bus.Object(loginService, loginPath).CallWithContext(ctx, properties+".Get", 0, loginManager, "PreparingForSleep").Store(&sleep) != nil {
		return errLoginQuery
	}
	if sleep.Value() != false {
		return errForeground
	}
	return nil
}

func (m *attendance) close() {
	m.cancel()
	if m.inhibitor >= 0 {
		_ = unix.Close(m.inhibitor)
	}
	_ = m.bus.Close()
}

func watchSession(parent context.Context, uid uint32, pid int32) (*attendance, error) {
	ctx, cancel := context.WithCancel(parent)
	bus, e := dbus.Connect("unix:path=/run/dbus/system_bus_socket", dbus.WithContext(ctx))
	if e != nil {
		cancel()
		return nil, errForeground
	}
	m := &attendance{ctx: ctx, cancel: cancel, bus: bus, uid: uid, inhibitor: -1}
	if m.path, e = m.session(pid); e != nil || !bus.SupportsUnixFDs() {
		m.close()
		return nil, errForeground
	}
	events := make(chan *dbus.Signal, 16)
	bus.Signal(events)
	query, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	for _, match := range [][]dbus.MatchOption{
		{dbus.WithMatchSender(loginService), dbus.WithMatchObjectPath(m.path), dbus.WithMatchInterface(loginSession), dbus.WithMatchMember("Lock")},
		{dbus.WithMatchSender(loginService), dbus.WithMatchObjectPath(m.path), dbus.WithMatchInterface(properties), dbus.WithMatchMember("PropertiesChanged")},
		{dbus.WithMatchSender(loginService), dbus.WithMatchObjectPath(loginPath), dbus.WithMatchInterface(loginManager), dbus.WithMatchMember("PrepareForSleep")},
		{dbus.WithMatchSender(loginService), dbus.WithMatchObjectPath(loginPath), dbus.WithMatchInterface(loginManager), dbus.WithMatchMember("SessionRemoved")},
		{dbus.WithMatchSender("org.freedesktop.DBus"), dbus.WithMatchInterface("org.freedesktop.DBus"), dbus.WithMatchMember("NameOwnerChanged"), dbus.WithMatchArg(0, loginService)},
	} {
		if bus.AddMatchSignalContext(query, match...) != nil {
			m.close()
			return nil, errForeground
		}
	}
	// Hold a delay inhibitor until the service loop has closed the gate.
	// No network acknowledgment is needed to release the sleep delay.
	var inhibitor dbus.UnixFD
	if bus.Object(loginService, loginPath).CallWithContext(query, loginManager+".Inhibit", 0,
		"sleep", "NetBranch", "Withdraw the attended tunnel", "delay").Store(&inhibitor) != nil || inhibitor < 0 {
		m.close()
		return nil, errForeground
	}
	m.inhibitor = int(inhibitor)
	unix.CloseOnExec(m.inhibitor)
	if !m.active() {
		m.close()
		return nil, errForeground
	}
	go m.monitor(events)
	return m, nil
}

func ended(s *dbus.Signal, session dbus.ObjectPath) bool {
	if s == nil {
		return true
	}
	switch s.Name {
	case loginSession + ".Lock", "org.freedesktop.DBus.NameOwnerChanged", loginManager + ".PrepareForSleep":
		return true
	case loginManager + ".SessionRemoved":
		return len(s.Body) != 2 || s.Body[1] == session
	case properties + ".PropertiesChanged":
		if len(s.Body) != 3 {
			return true
		}
		fields, ok := s.Body[1].(map[string]dbus.Variant)
		if !ok {
			return true
		}
		// Honor a short lock even if the subsequent property query races unlock.
		return fields["LockedHint"].Value() == true || fields["Active"].Value() == false || fields["State"].Value() == "closing"
	}
	return false
}
func (m *attendance) monitor(events <-chan *dbus.Signal) {
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	reason := watchForeground(m.ctx, m.path, m.bus.Context().Done(), poll.C, events, m.check)
	m.cancel()
	if reason != nil {
		// Use only local reason constants. Never log D-Bus replies or enrollment state.
		log.Printf("Withdrawing attended network: %v", reason)
	}
}

// Keep at most one bounded query in flight. Login activity from unrelated
// users must not queue extra queries. The event loop stays responsive to
// a lock or VT switch even if a previous liveness read is still pending.
func watchForeground(parent context.Context, path dbus.ObjectPath, disconnected <-chan struct{},
	ticks <-chan time.Time, events <-chan *dbus.Signal, check func(context.Context) error) (reason error) {
	var pending <-chan error
	var deadline <-chan struct{}
	var stop context.CancelFunc
	defer func() {
		if stop != nil {
			stop()
		}
		if parent.Err() != nil {
			reason = nil
		}
	}()
	for {
		select {
		case <-parent.Done():
			return nil
		case <-disconnected:
			return errLoginBus
		case sig := <-events:
			if ended(sig, path) {
				return errLoginEvent
			}
			if sig.Name != properties+".PropertiesChanged" {
				continue
			}
		case <-ticks:
		case <-deadline:
			return errLoginDeadline
		case err := <-pending:
			select {
			case <-deadline:
				return errLoginDeadline
			default:
			}
			stop()
			stop, pending, deadline = nil, nil, nil
			if err != nil {
				return err
			}
			continue
		}
		if pending != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(parent, attendanceTimeout)
		reply := make(chan error, 1)
		stop, pending, deadline = cancel, reply, ctx.Done()
		go func() { reply <- check(ctx) }()
	}
}

func (a *agent) stopWatch() {
	if a.watch != nil {
		a.watch.close()
		a.watch = nil
	}
}
func (a *agent) checkSession(ctx context.Context, pid int32) error {
	if a.watch == nil {
		var e error
		a.watch, e = watchSession(ctx, a.profile.UID, pid)
		return e
	}
	session, e := a.watch.session(pid)
	if e != nil || session != a.watch.path || !a.watch.active() {
		return errForeground
	}
	return nil
}
