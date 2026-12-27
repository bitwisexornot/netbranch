// installer.go|client/internal/routemanager/routed/installer.go|rev 5.0.0

// Package routed installs authenticated v5 maps on a dedicated managed link.
// It has no import path through the discretionary route-selection UI.
package routed

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	pb "google.golang.org/protobuf/proto"
)

var ErrUnsupported = errors.New("routed policy requires Linux kernel WireGuard and nftables")

// DNS installs only the supplied suffix delegations and negative zones.
// Observe must read applied state from the resolver; a successful write or
// a cached copy of the desired config is not evidence of installation.
type DNS interface {
	Apply(context.Context, *rpc.DNSConfig) error
	Observe(context.Context) (*rpc.DNSConfig, error)
}

type platform interface {
	stage(mesh.Plan) error
	apply(mesh.Plan) error
	publish(mesh.Plan, time.Duration) error
	suspend() error
	close() error
}

type Installer struct {
	mu       sync.Mutex
	binding  endpoint.Binding
	hello    *rpc.EndpointHello
	prior    *rpc.EndpointFrame
	dns      DNS
	link     platform
	lastWall time.Time
	lastBoot time.Duration
	closed   bool
}

// New takes exclusive control of this NetBranch interface and closes it
// before the first map. The link's identity must already be commissioned.
func New(name string, b endpoint.Binding, h *rpc.EndpointHello, dns DNS) (*Installer, error) {
	if !endpoint.RoutedHello(h) || dns == nil || !mesh.ValidID(b.NetworkID) || !mesh.ValidID(b.SiteID) ||
		!mesh.ValidID(b.SubjectID) || !b.GrantUntil.After(time.Now()) {
		return nil, fmt.Errorf("binding: %w", endpoint.ErrPolicy)
	}
	link, err := open(name, b.Key)
	if err != nil {
		return nil, err
	}
	return &Installer{binding: b, hello: pb.Clone(h).(*rpc.EndpointHello), dns: dns, link: link}, nil
}

func (i *Installer) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil
	}
	i.closed = true
	return i.link.close()
}

// Apply returns a positive receipt only after the full map, key, routing,
// resolver and enforcement checks. The caller sends it over the authenticated
// peer channel and suspends the gate if the writer cannot confirm receipt.
func (i *Installer) Apply(ctx context.Context, m *rpc.NetworkMap, f *rpc.EndpointFrame) (receipt *rpc.EndpointReceipt, err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil, fmt.Errorf("closed: %w", endpoint.ErrPolicy)
	}
	defer func() {
		if err != nil {
			if e := i.link.suspend(); e != nil {
				err = errors.Join(err, e)
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start, e := leaseguard.Clock()
	now := time.Now().Round(0)
	if e != nil || !i.lastWall.IsZero() && !continuous(i.lastWall, now, i.lastBoot, start) {
		return nil, fmt.Errorf("clock: %w", endpoint.ErrPolicy)
	}
	plan, e := i.binding.CheckRouted(i.hello, i.prior, f, m, now)
	if e != nil {
		return nil, e
	}
	deadline := time.Unix(plan.Deadline, 0)
	apply, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := i.link.stage(plan); err != nil {
		return nil, err
	}
	if err := i.link.apply(plan); err != nil {
		return nil, err
	}
	if err := i.dns.Apply(apply, pb.Clone(m.DNSConfig).(*rpc.DNSConfig)); err != nil {
		return nil, err
	}
	observed, e := i.dns.Observe(apply)
	if e != nil {
		return nil, fmt.Errorf("resolver readback: %w", e)
	}
	if !pb.Equal(observed, m.DNSConfig) {
		return nil, fmt.Errorf("resolver readback: %w", endpoint.ErrPolicy)
	}
	boot, e := leaseguard.Clock()
	wall := time.Now().Round(0)
	left := min(deadline.Sub(wall), deadline.Sub(now)-(boot-start))
	if e != nil || apply.Err() != nil || left <= 0 || !continuous(now, wall, start, boot) {
		return nil, fmt.Errorf("clock discontinuity: %w", endpoint.ErrPolicy)
	}
	if err := i.link.publish(plan, left); err != nil {
		return nil, err
	}
	if apply.Err() != nil || !time.Now().Before(deadline) {
		return nil, fmt.Errorf("lease expired: %w", endpoint.ErrPolicy)
	}
	i.prior = pb.Clone(f).(*rpc.EndpointFrame)
	i.binding.Generation, i.binding.Serial, i.binding.Epoch, i.binding.Cursor = plan.Generation, plan.Serial, f.Epoch, f.Cursor
	i.lastWall, i.lastBoot = wall, boot
	return &rpc.EndpointReceipt{Challenge: append([]byte(nil), f.Challenge...), FrameDigest: endpoint.Digest(f), InstalledMap: endpoint.Digest(m)}, nil
}

func continuous(before, now time.Time, previous, current time.Duration) bool {
	skew := now.Sub(before) - (current - previous)
	return current >= previous && !now.Before(before) && skew >= -time.Second && skew <= 5*time.Second
}
