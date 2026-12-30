// attended_linux.go|client/internal/meshagent/v6/attended_linux.go|rev 6.0.2
//go:build linux && !android

package v6

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/meshagent"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type foreground struct {
	c      config
	watch  *meshagent.LocalSession
	cancel context.CancelFunc
	done   chan struct{}
	err    error // published by closing done
}

func (f *foreground) finished() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}
func (f *foreground) stop() {
	f.cancel()
	<-f.done
}

type attendant struct {
	c       config
	ctx     context.Context
	log     io.Writer
	mu      sync.Mutex
	current *foreground
}

func userConfig(c config, uid uint32, login string) (config, error) {
	if uid == 0 || login == "" || c.Role != "human" {
		return config{}, errSession
	}
	c.Directory = filepath.Join(c.Directory, "user-"+strconv.FormatUint(uint64(uid), 10))
	c.uid, c.owner, c.ready = uid, login, new(atomic.Bool)
	if err := os.Mkdir(c.Directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return config{}, errConfig
	}
	info, err := os.Lstat(c.Directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return config{}, errConfig
	}
	return c, nil
}

// Keep the Management pin but never let a later logind login inherit the
// previous user's grant or permanent WireGuard key. Record intent before
// the network call so an interrupted retirement can be retried safely.
func (c config) retire(ctx context.Context, s *state) error {
	s.Reauthorize = true
	if c.save(s) != nil {
		return errConfig
	}
	if s.Join != "" {
		if err := c.run(ctx, s, "logout-v6", io.Discard); err != nil {
			return err
		}
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return errConfig
	}
	op, err := network.NewID()
	if err != nil {
		return errConfig
	}
	id, err := network.NewID()
	if err != nil {
		return errConfig
	}
	*s = state{Origin: c.Origin, Installation: c.Installation, Role: c.Role, Label: c.Label, Endpoint: c.Endpoint, Owner: c.owner,
		Management: s.Management, Network: s.Network, Enrollment: id, Operation: op, Secret: key}
	return c.save(s)
}

func (f *foreground) run(ctx context.Context, out io.Writer) {
	defer close(f.done)
	defer f.watch.Close()
	defer f.cancel()
	s, err := f.c.load(true)
	if err == nil && (s.Reauthorize || s.Owner != f.c.owner) {
		err = f.c.retire(ctx, s)
	}
	if err == nil && ctx.Err() == nil {
		err = f.c.run(ctx, s, "run-v6", out)
		if errors.Is(err, errAuthority) {
			s.Reauthorize = true
			if f.c.save(s) != nil {
				err = errConfig
			}
		}
	}
	f.err = err
	if err != nil {
		fmt.Fprintln(out, "Attended session ended:", err)
	}
}

func failure(err error) localStatus { return localStatus{State: "failed", Message: err.Error()} }

func (a *attendant) status(f *foreground) localStatus {
	if f == nil {
		return localStatus{State: "down", Coordinator: a.c.Origin, Role: "human"}
	}
	if f.finished() {
		if f.err != nil {
			return failure(f.err)
		}
		return localStatus{State: "down", Coordinator: a.c.Origin, Role: "human"}
	}
	r := localStatus{Coordinator: f.c.Origin, Role: "human", UID: f.c.uid, State: "starting", Routes: []string{}}
	s, err := f.c.load(false)
	if err != nil || s.Owner != f.c.owner || s.Reauthorize || f.watch.Context().Err() != nil {
		return r
	}
	if s.ReviewURL != "" {
		r.State, r.Review, r.Code, r.Label, r.Desktop = "pending", s.ReviewURL, s.DisplayCode, s.Label, f.watch.Graphical()
	} else if link, e := f.c.link(); e == nil && link != nil && f.c.ready.Load() && s.Expires.After(time.Now()) {
		r.State, r.Address, r.Generation, r.Serial, r.Expires = "active", s.Address, s.Generation, s.Serial, s.Expires.UTC().Format(time.RFC3339)
		if s.Routes != nil {
			r.Routes = s.Routes
		}
	}
	return r
}

// handleForeground runs under a.mu after checking the caller's ownership.
// A disconnect ends at local withdrawal. Logout must also retire any pending
// or approved enrollment, even when the caller has already disconnected.
func (a *attendant) handleForeground(command string) (localStatus, bool) {
	switch command {
	case "status":
		return a.status(a.current), true
	case "down", "logout":
		if a.current != nil {
			a.current.stop()
			a.current = nil
		}
		if command == "down" {
			return localStatus{State: "down"}, true
		}
	default:
		if a.current != nil {
			return a.status(a.current), true
		}
	}
	return localStatus{}, false
}

func (a *attendant) execute(caller *unix.Ucred, command string) localStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return failure(errControl)
	}
	f := a.current
	if command == "status" && caller.Uid == 0 {
		return a.status(f)
	}
	if caller.Uid == 0 {
		return failure(errSession)
	}
	switch command {
	case "up", "status", "doctor", "down", "logout":
	default:
		return failure(errControl)
	}
	if f != nil && f.watch.Context().Err() != nil {
		f.stop()
	}
	if f != nil && f.finished() {
		if command == "status" && f.c.uid == caller.Uid {
			return a.status(f)
		}
		a.current, f = nil, nil
	}
	if f != nil && !f.watch.Owns(caller.Uid, caller.Pid) {
		return failure(errSession)
	}
	if result, handled := a.handleForeground(command); handled {
		return result
	}
	watch, e := meshagent.WatchLocalSession(a.ctx, caller.Uid, caller.Pid)
	if e != nil {
		return failure(errSession)
	}
	if command == "doctor" {
		defer watch.Close()
		if !a.c.localEndpoint() {
			return failure(errConfig)
		}
		link, err := a.c.link()
		if err != nil {
			return failure(err)
		}
		if _, err := a.c.checkRoutes(link); err != nil {
			return failure(err)
		}
		return localStatus{State: "ready"}
	}
	c, e := userConfig(a.c, caller.Uid, watch.ID())
	if e != nil {
		watch.Close()
		return failure(e)
	}
	if command == "logout" {
		defer watch.Close()
		s, e := c.load(false)
		if e != nil || s.Owner != watch.ID() {
			return failure(errSession)
		}
		if e = c.retire(watch.Context(), s); e != nil {
			return failure(e)
		}
		return localStatus{State: "retired"}
	}
	// Recheck ownership and clear stale state before switching accounts.
	if err := c.withdraw(); err != nil {
		watch.Close()
		return failure(err)
	}
	ctx, cancel := context.WithCancel(watch.Context())
	f = &foreground{c: c, watch: watch, done: make(chan struct{}), cancel: cancel}
	a.current = f
	go f.run(ctx, a.log)
	return a.status(f)
}

func (a *attendant) serve(peer *net.UnixConn) {
	defer peer.Close()
	cred, err := credentialsOf(peer)
	if err != nil || peer.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(peer, 16))
	if err != nil || len(data) >= 16 {
		return
	}
	result := a.execute(cred, string(data))
	if peer.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
		_ = json.NewEncoder(peer).Encode(result)
	}
}

func listenAttended() (*net.UnixListener, error) {
	if err := os.Mkdir(controlDir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errControl
	}
	info, err := os.Lstat(controlDir)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return nil, errControl
	}
	if os.Chmod(controlDir, 0755) != nil {
		return nil, errControl
	}
	// Only the singleton service that holds the runtime lock owns this path.
	if info, e := os.Lstat(controlSocket); e == nil {
		if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return nil, errControl
		}
		if existing, e := net.DialTimeout("unix", controlSocket, time.Second); e == nil {
			existing.Close()
			return nil, errControl
		} else if !errors.Is(e, unix.ECONNREFUSED) {
			return nil, errControl
		}
		if os.Remove(controlSocket) != nil {
			return nil, errControl
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, errControl
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: controlSocket, Net: "unix"})
	if e != nil {
		return nil, errControl
	}
	if os.Chmod(controlSocket, 0666) != nil {
		l.Close()
		return nil, errControl
	}
	return l, nil
}

func serveAttended(ctx context.Context, c config, out io.Writer) error {
	if _, err := os.Lstat(filepath.Join(c.Directory, "device.json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("stop the agent and retire the previous unscoped human enrollment with logout-v6 before switching to local sessions")
	}
	l, e := listenAttended()
	if e != nil {
		return e
	}
	child, cancel := context.WithCancel(ctx)
	a := &attendant{c: c, ctx: child, log: out}
	stop := context.AfterFunc(child, func() { _ = l.Close() })
	defer stop()
	limit := make(chan struct{}, 8)
	var group sync.WaitGroup
	defer func() {
		cancel()
		_ = l.Close()
		group.Wait()
		if a.current != nil {
			a.current.stop()
		}
	}()
	for {
		peer, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errControl
		}
		select {
		case limit <- struct{}{}:
			group.Go(func() { defer func() { <-limit }(); a.serve(peer) })
		default:
			peer.Close()
		}
	}
}
