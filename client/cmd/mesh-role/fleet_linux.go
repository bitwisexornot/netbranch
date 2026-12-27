// fleet_linux.go|client/cmd/mesh-role/fleet_linux.go|rev 5.0.1
//go:build linux && !android

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	m "github.com/bitwisexornot/netbranch/shared/mesh/maintenance"
)

const authoritySocket = "/run/netbranch-fleet-authority.sock"

func digest(s string) bool {
	v, e := hex.DecodeString(s)
	return e == nil && len(v) == 32 && strings.ToLower(s) == s && s != strings.Repeat("0", 64)
}

// Only a provisioner may populate the content-addressed, read-only spool.
// The worker verifies the independent release signature and every file hash.
func object(name string) (*os.File, error) {
	f, e := os.OpenFile("/etc/netbranch/roles/releases/"+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, errDenied
	}
	return f, nil
}

func source(ctx context.Context, hash string, offset int64) (io.ReadCloser, error) {
	if ctx.Err() != nil || !digest(hash) || offset < 0 {
		return nil, errDenied
	}
	f, e := object(hash)
	if e != nil {
		return nil, e
	}
	if _, e = f.Seek(offset, io.SeekStart); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func (s *service) fleet(ctx context.Context, c command) (response, error) {
	l := *c.Lease
	if l.NetworkID != s.p.Scope.Network || l.Target.SiteID != s.p.Scope.Site || l.Target.Arm != s.p.Arm ||
		!mesh.ValidID(l.JobID) || !digest(l.Release) || l.OperationID != c.Operation || l.Sequence == 0 || l.Fence == 0 ||
		l.Until.IsZero() || c.Action != "result" && (!time.Now().Before(l.Until) || l.Until.After(time.Unix(c.Expires, 0))) {
		return response{}, errDenied
	}
	out := response{OK: true, Operation: c.Operation, Release: l.Release}
	var receipt m.Receipt
	var err error
	switch c.Action {
	case "stage":
		f, e := object(l.Release + ".json")
		if e != nil {
			return response{}, e
		}
		defer f.Close()
		raw, e := io.ReadAll(io.LimitReader(f, m.MaxManifest+1))
		if e != nil {
			return response{}, e
		}
		// Match operation and release before admitting a single artifact byte.
		policy := m.Policy{NetworkID: s.p.Scope.Network, Role: m.Coordinator, ContractSHA256: s.p.ContractDigest, SchemaSHA256: s.p.SchemaDigest, Key: s.p.ReleaseKey}
		release, e := policy.Verify(raw, 0, time.Now())
		if e != nil || release.Digest() != l.Release || release.Sequence() != l.Sequence {
			return response{}, errDenied
		}
		if _, e = s.worker.Stage(ctx, raw, source); e != nil {
			return response{}, e
		}
		return out, nil
	case "activate":
		receipt, err = s.worker.Activate(ctx, l, &bridge{scope: s.p.Scope, lease: l})
	case "result":
		receipt, err = s.worker.Result(l)
	default:
		return response{}, errDenied
	}
	if err != nil {
		return response{}, err
	}
	out.Receipt = &receipt
	return out, nil
}

// Each step requires a new root-authenticated connection and nonce. The
// adapter owns live writer authorization, drain checks and fixed-unit
// restart. No request contains a service name, executable path or command.
type bridge struct {
	scope scope
	lease m.Lease
}
type probe struct {
	Scope                scope
	Lease                m.Lease
	Step, Release, Nonce string
}
type confirmation struct {
	Probe    probe
	Accepted bool
	Health   m.Health
}

func (h *bridge) ask(ctx context.Context, step, release string) (m.Health, error) {
	var empty m.Health
	if ctx.Err() != nil {
		return empty, errDenied
	}
	nonce, e := mesh.NewID()
	if e != nil {
		return empty, e
	}
	req := probe{Scope: h.scope, Lease: h.lease, Step: step, Release: release, Nonce: nonce}
	payload, e := json.Marshal(req)
	if e != nil {
		return empty, e
	}
	d := net.Dialer{Timeout: time.Second}
	c, e := d.DialContext(ctx, "unixpacket", authoritySocket)
	if e != nil {
		return empty, e
	}
	defer c.Close()
	if !rootPeer(c.(*net.UnixConn)) || c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return empty, errDenied
	}
	if _, e = c.Write(payload); e != nil {
		return empty, e
	}
	buf := make([]byte, maxPacket+1)
	n, e := c.Read(buf)
	var ack confirmation
	if e != nil || n > maxPacket || mesh.DecodePeer(buf[:n], &ack) != nil || !ack.Accepted || ack.Probe != req || ctx.Err() != nil {
		return empty, errDenied
	}
	return ack.Health, nil
}
func (h *bridge) Authorize(ctx context.Context, l m.Lease) error {
	if l != h.lease || !time.Now().Before(l.Until) {
		return errDenied
	}
	_, e := h.ask(ctx, "authorize", l.Release)
	return e
}
func (h *bridge) Preflight(ctx context.Context, t m.Target) (m.Health, error) {
	if t != h.lease.Target {
		return m.Health{}, errDenied
	}
	return h.ask(ctx, "preflight", h.lease.Release)
}
func (h *bridge) Restart(ctx context.Context, r m.Role) error {
	if r != m.Coordinator {
		return errDenied
	}
	_, e := h.ask(ctx, "restart", "")
	return e
}
func (h *bridge) Observe(ctx context.Context, t m.Target, release string) (m.Health, error) {
	if t != h.lease.Target || !digest(release) {
		return m.Health{}, errDenied
	}
	return h.ask(ctx, "observe", release)
}
func (h *bridge) Isolate(ctx context.Context, t m.Target) error {
	if t != h.lease.Target {
		return errDenied
	}
	_, e := h.ask(ctx, "isolate", "")
	return e
}
