// session_linux.go|client/internal/meshagent/session_linux.go|rev 6.0.1
//go:build linux && !android

package meshagent

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// LocalSession shares the existing logind guard with the v6 socket owner.
// The UID and PID must be obtained from SO_PEERCRED on the accepted socket.
type LocalSession struct {
	watch     *attendance
	login     string
	graphical bool
}

func WatchLocalSession(ctx context.Context, uid uint32, pid int32) (*LocalSession, error) {
	if uid == 0 {
		return nil, errForeground
	}
	w, err := watchSession(ctx, uid, pid)
	if err != nil {
		return nil, err
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	var props map[string]dbus.Variant
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if e != nil || len(boot) < 36 || w.bus.Object(loginService, w.path).CallWithContext(bounded, properties+".GetAll", 0, loginSession).Store(&props) != nil || !activeUser(props, uid) {
		w.close()
		return nil, errForeground
	}
	kind, _ := props["Type"].Value().(string)
	// Numeric UIDs and logind object paths may be reused on a later boot.
	login := strings.TrimSpace(string(boot)) + ":" + strconv.FormatUint(uint64(uid), 10) + ":" + string(w.path)
	return &LocalSession{watch: w, login: login, graphical: kind == "wayland" || kind == "x11"}, nil
}

func (s *LocalSession) Context() context.Context { return s.watch.ctx }
func (s *LocalSession) ID() string               { return s.login }
func (s *LocalSession) Graphical() bool          { return s.graphical }
func (s *LocalSession) Close()                   { s.watch.close() }
func (s *LocalSession) Owns(uid uint32, pid int32) bool {
	if s.watch.uid != uid || s.watch.ctx.Err() != nil {
		return false
	}
	path, e := s.watch.session(pid)
	return e == nil && path == s.watch.path && s.watch.active()
}
