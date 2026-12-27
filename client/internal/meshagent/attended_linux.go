// attended_linux.go|client/internal/meshagent/attended_linux.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"context"
	"errors"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	loginService = "org.freedesktop.login1"
	loginManager = loginService + ".Manager"
	loginSession = loginService + ".Session"
	loginPath    = dbus.ObjectPath("/org/freedesktop/login1")
	properties   = "org.freedesktop.DBus.Properties"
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
	query, cancel := context.WithTimeout(m.ctx, 750*time.Millisecond)
	defer cancel()
	var props map[string]dbus.Variant
	var sleep dbus.Variant
	return m.bus.Object(loginService, m.path).CallWithContext(query, properties+".GetAll", 0, loginSession).Store(&props) == nil &&
		activeUser(props, m.uid) && m.bus.Object(loginService, loginPath).CallWithContext(query, properties+".Get", 0, loginManager, "PreparingForSleep").Store(&sleep) == nil && sleep.Value() == false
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
	defer m.cancel()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.bus.Context().Done():
			return
		case sig := <-events:
			if ended(sig, m.path) {
				return
			}
		case <-poll.C:
		}
		if !m.active() {
			return
		}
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
