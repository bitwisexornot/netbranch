// continuity_linux.go|client/internal/meshagent/continuity_linux.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"context"
	"errors"
	"time"

	"github.com/bitwisexornot/netbranch/client/internal/routemanager/routed"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

// Only loss of all commissioned transports enables station continuity.
// Membership errors, denials, user disconnects and operator quarantine do
// not turn a network error into permission to use another authority.
func (a *agent) isolatedDNS() error {
	z := a.profile.Local
	if !a.want || a.role != mesh.Station || a.deadline != 0 || z == nil || a.coordinator.NextProbe().IsZero() {
		return nil
	}
	if a.local && z.OnLAN() {
		return nil
	}
	if a.dns != nil {
		if err := a.dns.Close(); err != nil {
			return errState
		}
		a.dns = nil
		a.local = false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d, e := routed.NewResolvedDNS(a.profile.Interface)
	if e == nil {
		e = d.LocalOnly(ctx, *z)
	}
	if e != nil {
		if d != nil && d.Close() != nil {
			return errState
		}
		// The negative parent stays in force. A LAN fault should never
		// kill the reconnect loop or delay probing for another outage cycle.
		a.reason = "local_dns_unavailable"
		return nil
	}
	a.local, a.dns, a.reason = true, d, "local_services_only"
	return nil
}

// Only restart control selection for a transport failure. The next
// refresh has a new TLS channel, nonce, and (for machines) a new proof.
// An uncertain write remains fenced in its durable operation record.
func (a *agent) scheduleOutage(e error) (bool, error) {
	if !errors.Is(e, mesh.ErrUnavailable) || !a.want {
		return false, nil
	}
	if at := a.coordinator.NextProbe(); !at.IsZero() {
		a.next = at
		return true, a.isolatedDNS()
	}
	if origin, _ := a.coordinator.Status(); origin == "" {
		a.next = time.Now()
		return true, nil
	}
	return false, nil
}
