// maintain.go|client/internal/portal/maintain.go|rev 4.3.0
package portal

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/shared/leasewindow"
)

// Extension names a fresh, one-use operation on the same authenticated local
// transport. Submit returns the deadline committed by Management.
type Extension struct {
	Management, Handle string
	Submit             func(context.Context, string) (time.Time, error)
}

func (x Extension) check(now time.Time, site *Site, peer string) (time.Time, error) {
	expires, err := handoffDeadline(x.Handle, true, now)
	if err != nil || x.Submit == nil || !matchesOrigin(site.config.ManagementOrigin, x.Management) ||
		strings.Split(x.Handle, ".")[4] != peer {
		return time.Time{}, ErrStale
	}
	return expires, nil
}

// Maintain performs a single foreground TOTP sign-in and keeps only its
// current short bearer in memory. No failed or uncertain write is replayed.
func Maintain(ctx context.Context, next func(context.Context) (Extension, error), prompt Prompt) error {
	if !active.CompareAndSwap(false, true) {
		return ErrBusy
	}
	defer active.Store(false)
	ctx, cancel := context.WithTimeout(ctx, leasewindow.Maximum)
	defer cancel()
	probe, stop, err := foregroundProbe(ctx)
	if err != nil {
		return err
	}
	defer stop()
	if !probe() {
		return ErrStale
	}
	go watchForeground(ctx, cancel, probe)
	first, finish := context.WithTimeout(ctx, 110*time.Second)
	defer finish()
	x, err := next(first)
	if err != nil {
		return err
	}
	if _, err = handoffDeadline(x.Handle, true, time.Now()); err != nil {
		return err
	}
	peer := strings.Split(x.Handle, ".")[4]
	site, err := Load(first, x.Management)
	if err != nil {
		return err
	}
	s, err := site.NewSession(peer)
	if err != nil {
		return err
	}
	defer s.Close()
	if err = s.approve(first, probe, prompt); err != nil {
		return err
	}
	installed, err := s.submit(first, x, probe)
	finish()
	if err != nil {
		return err
	}
	absolute := s.current.anchor.Add(time.Duration(site.config.Identity.PeerLeaseSeconds) * time.Second)
	for {
		// A shorter Management limit wins.
		if installed.Before(s.current.signed) {
			return nil
		}
		due, ok := leasewindow.Due(time.Now(), minTime(installed, s.current.deadline), absolute)
		if !ok || absolute.Sub(installed) < time.Second {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(due)):
		}
		installed, err = s.rotate(ctx, next, probe, installed)
		if err != nil {
			return err
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *Session) approve(ctx context.Context, probe func() bool, prompt Prompt) error {
	credentials, err := prompt(ctx, s.site.Origin(), s.site.Subject())
	if err != nil {
		return err
	}
	if ctx.Err() != nil || !s.site.current(ctx) || !probe() {
		return ErrStale
	}
	return s.Login(ctx, credentials)
}

func (s *Session) rotate(ctx context.Context, next func(context.Context) (Extension, error), probe func() bool, installed time.Time) (time.Time, error) {
	ctx, cancel := context.WithDeadline(ctx, minTime(installed, s.current.deadline))
	defer cancel()
	if !s.site.current(ctx) || !probe() {
		return time.Time{}, ErrStale
	}
	// Refresh explicitly so an unavailable publication cannot extend this
	// lease using only a previously cached key. Verify checks the epoch again.
	if err := s.site.verifier.Refresh(ctx); err != nil {
		return time.Time{}, err
	}
	x, err := next(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if _, err = x.check(time.Now(), s.site, s.peer); err != nil {
		return time.Time{}, err
	}
	if !s.site.current(ctx) || !probe() || ctx.Err() != nil {
		return time.Time{}, ErrStale
	}
	if err = s.write(ctx, "/session/token", nil); err != nil {
		return time.Time{}, err
	}
	return s.submit(ctx, x, probe)
}

func (s *Session) submit(ctx context.Context, x Extension, probe func() bool) (time.Time, error) {
	deadline, err := x.check(time.Now(), s.site, s.peer)
	var installed time.Time
	if err == nil {
		raw, e := s.Capability()
		if e != nil || !s.site.current(ctx) || !probe() || ctx.Err() != nil {
			err = ErrStale
		} else {
			bounded, cancel := context.WithDeadline(ctx, minTime(deadline, s.current.deadline))
			installed, err = x.Submit(bounded, raw)
			cancel()
			if err == nil && (!installed.After(time.Now()) || installed.After(s.current.signed)) {
				err = ErrUnknown
			}
		}
	}
	if err != nil {
		// Never send the new bearer to replaced trust material.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if !s.site.current(cleanup) || s.Logout(cleanup) != nil {
			err = errors.Join(err, errors.New("unconfirmed retirement, reconcile the portal and Management receipt"))
		}
		return time.Time{}, err
	}
	return installed, nil
}
