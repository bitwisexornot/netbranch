// agent_linux.go|client/internal/meshagent/agent_linux.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bitwisexornot/netbranch/client/internal/leaseguard"
	"github.com/bitwisexornot/netbranch/client/internal/routemanager/routed"
	"github.com/bitwisexornot/netbranch/shared/management/endpoint"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

// All mutations run on the service loop. The socket reader cannot perform
// a grant transition independently of an installation or a withdrawal.
type agent struct {
	paths
	profile        profile
	device         device
	state          checkpoint
	client         mesh.TopologyClient
	coordinator    *mesh.Coordinator
	hello          *rpc.EndpointHello
	link           *routed.Managed
	dns            *routed.ResolvedDNS
	watch          *attendance
	want, attended bool
	local          bool
	deadline       int64
	current        mesh.SignedTopology
	next           time.Time
	reason         string
}

func bootID(installation string) (string, error) {
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || !mesh.ValidID(strings.TrimSpace(string(raw))) {
		return "", errState
	}
	b := sha256.Sum256([]byte(mesh.Contract + "/boot/" + installation + "/" + strings.TrimSpace(string(raw))))
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func (p paths) run(ctx context.Context) (result error) {
	if os.Geteuid() != 0 || !secureDir(p.runtime, 0755) || !secureDir(p.state, 0700) {
		return errState
	}
	dir, e := os.Open(p.state)
	if e != nil {
		return errState
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errState
	}
	c, roots, e := p.load()
	if e != nil {
		return e
	}
	d, e := p.device()
	if e != nil {
		return e
	}
	defer clear(d.attest)
	v, e := p.checkpoint(c, d)
	if e != nil {
		return e
	}
	boot, e := bootID(d.id.Installation)
	if e != nil {
		return e
	}
	session, e := mesh.NewID()
	if e != nil {
		return e
	}
	mgmt, _ := base64.StdEncoding.Strict().DecodeString(c.Management)
	cli := mesh.TopologyClient{NetworkID: c.Network, ClusterID: c.Cluster, AuthorityID: c.Authority, PeerID: d.id.Peer,
		BootID: boot, SessionID: session, WireGuardPrivate: d.wg, ManagementKey: mgmt, Roots: roots, MTU: c.MTU}
	if p.role == mesh.Human && v.Grant.PeerID != "" {
		cli.PeerID, cli.GrantGeneration = v.Grant.PeerID, v.Grant.Generation
	}
	coordinator, e := mesh.NewCoordinator(c.cluster(), roots, cli.Identity)
	if e != nil {
		return errConfig
	}
	bootHash := sha256.Sum256([]byte(boot))
	connection := sha256.Sum256([]byte(session))
	a := agent{paths: p, profile: c, device: d, state: v, client: cli, coordinator: coordinator, reason: "disconnected",
		hello: &rpc.EndpointHello{Version: endpoint.RoutedVersion, Boot: bootHash[:], Connection: connection[:]}, want: p.role != mesh.Human}
	listen := 0
	if p.role == mesh.Station {
		listen = int(c.Port)
	}
	if p.unpublish() != nil {
		return errState
	}
	a.link, e = routed.NewManaged(c.Interface, d.id.Installation, d.wg, listen, v.Protected)
	if e != nil {
		return e
	}
	defer func() { result = errors.Join(result, a.withdraw(), a.link.Close()); a.stopWatch() }()
	// Recover the persistent negative DNS authority before waiting for login.
	dns, e := routed.NewResolvedDNS(c.Interface)
	if e != nil {
		return e
	}
	if e = dns.Close(); e != nil {
		return e
	}
	commands, stop, e := listenCommands(ctx, p.runtime+"/agent.sock", c.UID)
	if e != nil {
		return e
	}
	defer stop()
	a.next = time.Now()
	for {
		now := time.Now()
		if ctx.Err() != nil {
			return nil
		}
		if a.watch != nil {
			if a.watch.ctx.Err() != nil || a.attended && a.state.Grant.Cutoff <= now.UnixMilli() {
				// Stop local traffic and release the inhibitor before making
				// any best-effort attempt to withdraw the network grant.
				logout, cancel := context.WithTimeout(ctx, 2*time.Second)
				e := a.command(logout, "logout", nil)
				cancel()
				if errors.Is(e, errState) {
					return e
				}
				a.reason = "local_session_ended"
				if e != nil {
					a.reason = "local_session_ended_logout_unconfirmed"
				}
			} else if !a.attended {
				a.stopWatch()
			}
		}
		if a.deadline > 0 && !now.Before(time.Unix(a.deadline, 0).Add(-250*time.Millisecond)) {
			if a.withdraw() != nil {
				return errState
			}
			a.reason = "policy_expired"
			if e := a.isolatedDNS(); e != nil {
				return e
			}
		}
		if a.want && !a.next.After(now) && ctx.Err() == nil {
			if err := a.refresh(ctx); err != nil {
				if fatal := a.failure(err); fatal != nil {
					return fatal
				}
			}
		}
		wait := time.Hour
		var lost <-chan struct{}
		if a.watch != nil {
			lost = a.watch.ctx.Done()
			if a.attended {
				wait = min(wait, time.Until(time.UnixMilli(a.state.Grant.Cutoff)))
			}
		}
		if a.want {
			wait = min(wait, time.Until(a.next))
		}
		if a.deadline > 0 {
			wait = min(wait, time.Until(time.Unix(a.deadline, 0).Add(-250*time.Millisecond)))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-lost:
			continue
		case cmd, ok := <-commands:
			if !ok {
				return errState
			}
			err := a.execute(ctx, cmd)
			clear(cmd.token)
			reply := a.status(err)
			if cmd.action == "pins" {
				reply.Review = a.pins()
			}
			cmd.reply <- reply
			if errors.Is(err, errState) {
				return err
			}
		case <-time.After(wait):
		}
	}
}

func (a *agent) withdraw() error {
	a.deadline = 0
	a.local = false
	a.current = mesh.SignedTopology{}
	err := errors.Join(a.link.Withdraw(), a.unpublish())
	if a.dns != nil {
		err = errors.Join(err, a.dns.Close())
		a.dns = nil
	}
	return err
}
func (a *agent) origin(ctx context.Context) (string, error) {
	if origin, _ := a.coordinator.Status(); origin != "" {
		return origin, nil
	}
	return a.coordinator.Select(ctx)
}

func (a *agent) commit(v checkpoint) error {
	if a.save(v) != nil {
		return errState
	}
	a.state = v
	return nil
}

// The operation record is durable before a single-use proof can be sent.
// Neither retries nor restart replay a JWT, signature, or enrollment.
func (a *agent) grant(ctx context.Context, origin, action string, token []byte) error {
	state := a.state
	if state.Pending != "" {
		return mesh.ErrReconcile
	}
	op, e := mesh.NewID()
	if e != nil {
		return errState
	}
	state.Pending, state.Kind = op, action
	// Machine proofs expire in 30 seconds. A human login cannot outlive
	// its one-hour JWT. No uncertain operation can create a local grant.
	state.PendingUntil = time.Now().Add(time.Hour + time.Minute).UnixMilli()
	if a.role != mesh.Human {
		state.PendingUntil = time.Now().Add(35 * time.Second).UnixMilli()
		state.CredentialBinding = a.profile.credentialBinding()
		state.CredentialRevision = a.profile.Revision
	}
	if e = a.commit(state); e != nil {
		return e
	}
	request, cancel := context.WithTimeout(ctx, a.profile.timeout())
	defer cancel()
	var g mesh.PeerGrant
	switch action {
	case "login", "renew":
		g, e = a.client.Login(request, origin, mesh.PeerLogin{SiteID: a.profile.Site, InstallationID: a.device.id.Installation,
			OperationID: op, JWT: string(token), SignalPublic: a.device.signal})
	case "machine_connect", "machine_enroll":
		c := a.profile
		g, e = a.client.Credential(request, origin, mesh.MachineLogin{Action: action, CredentialID: c.Credential, MachineID: a.device.id.Machine,
			SiteID: c.Site, OperationID: op, Subject: c.Subject, Revision: c.Revision}, a.device.attest)
	default:
		return errCommand
	}
	if e != nil {
		if errors.Is(e, mesh.ErrUnavailable) || errors.Is(e, mesh.ErrDenied) {
			state.Pending, state.Kind, state.PendingUntil = "", "", 0
			if err := a.commit(state); err != nil {
				return err
			}
		}
		if errors.Is(e, mesh.ErrUnavailable) || errors.Is(e, mesh.ErrIdentity) {
			_ = a.coordinator.Interrupted(origin, e, true)
		}
		return e
	}
	if !validGrant(g) || g.Cutoff <= time.Now().UnixMilli() ||
		a.role != mesh.Human && g.PeerID != a.device.id.Peer ||
		(action == "renew" || action == "machine_connect" && state.Enrolled != 0) && !successor(state.Grant, g) {
		return mesh.ErrIdentity
	}
	state.Pending, state.Kind, state.PendingUntil = "", "", 0
	state.Grant = g
	if a.role != mesh.Human {
		state.Enrolled = a.profile.Revision
		state.Recovery = ""
	}
	if e = a.commit(state); e != nil {
		return e
	}
	a.client.PeerID, a.client.GrantGeneration = g.PeerID, g.Generation
	return nil
}

// Both human renewals and unattended reconnects replace one decision on
// the same attachment. Neither a reused decision nor a reassignment can
// masquerade as a renewal.
func successor(old, next mesh.PeerGrant) bool {
	return old.PeerID == next.PeerID && old.Address == next.Address && old.Generation != next.Generation
}

func (a *agent) clearExpired() error {
	if a.state.Pending != "" {
		if a.state.PendingUntil > time.Now().UnixMilli() {
			return mesh.ErrReconcile
		}
		v := a.state
		if v.Kind == "machine_enroll" {
			return mesh.ErrReconcile
		}
		v.Pending, v.Kind, v.PendingUntil = "", "", 0
		if e := a.commit(v); e != nil {
			return e
		}
	}
	return nil
}
func (a *agent) refresh(ctx context.Context) error {
	c := a.profile
	if a.role == mesh.Human {
		if a.watch == nil || a.watch.ctx.Err() != nil {
			return errForeground
		}
		ctx = a.watch.ctx
	}
	if e := a.clearExpired(); e != nil {
		return e
	}
	if a.role == mesh.Human && (!a.attended || a.state.Grant.Cutoff <= time.Now().UnixMilli()) {
		return mesh.ErrDenied
	}
	origin, e := a.origin(ctx)
	if e != nil {
		return e
	}
	if a.role != mesh.Human {
		action := "machine_connect"
		if a.state.Enrolled == 0 && a.state.Recovery == "" {
			action = "machine_enroll"
		}
		if e = a.grant(ctx, origin, action, nil); e != nil {
			return e
		}
	}
	end := time.UnixMilli(a.state.Grant.Cutoff)
	request, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(c.timeout()), end))
	snapshot, e := a.client.Fetch(request, origin)
	cancel()
	if e != nil {
		return a.coordinator.Interrupted(origin, e, true)
	}
	if e = a.install(ctx, origin, snapshot, end); e != nil {
		return e
	}
	a.reason = "installed"
	life := time.Until(time.Unix(refreshCutoff(snapshot.Plan), 0).Add(-250 * time.Millisecond))
	duration := min(time.Duration(c.Refresh)*time.Millisecond, life/2)
	if duration <= 0 {
		return mesh.ErrUnavailable
	}
	a.next = time.Now().Add(max(50*time.Millisecond, duration-rand.N(duration/10+1)))
	return nil
}

// A human's grant may outlive its entry gateway's machine decision. The
// effective window for that client ends with the selected gateway. A
// remote site's shorter decision instead advances the next refresh.
func entryCutoff(p mesh.Plan) int64 {
	if p.Role == mesh.Station {
		return p.Deadline
	}
	return min(p.Deadline, p.Entry().Until)
}

func refreshCutoff(p mesh.Plan) int64 {
	until := entryCutoff(p)
	for _, site := range p.Destinations {
		if site.Until > 0 {
			until = min(until, site.Until)
		}
	}
	for _, client := range p.Clients {
		until = min(until, client.Until)
	}
	return until
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// The launcher can continue using its previous snapshot while identical
// leases are revalidated. Never extend its deadline or hide a changed
// route, address, gateway, service, DNS delegation or authorization binding.
func continuousMap(old, next mesh.SignedTopology, now time.Time) bool {
	a, b := old.Plan, next.Plan
	if old.GrantGeneration == "" || old.GrantGeneration != next.GrantGeneration || old.AuthorityID != next.AuthorityID ||
		old.PeerID != next.PeerID || old.ClusterID != next.ClusterID || old.Session != next.Session ||
		!slices.Equal(old.Gateways, next.Gateways) || !now.Before(time.Unix(entryCutoff(a), 0).Add(-250*time.Millisecond)) {
		return false
	}
	return a.SameRoutes(b, now)
}

func (a *agent) install(ctx context.Context, origin string, s mesh.SignedTopology, end time.Time) (err error) {
	p := s.Plan
	c := a.profile
	v := a.state
	member := a.client.PeerID
	if a.role == mesh.Station {
		member = a.device.id.Gateway
	}
	b := endpoint.Binding{NetworkID: c.Network, SiteID: c.Site, SubjectID: member, Key: a.device.wg.PublicKey().String(), Role: a.role,
		Generation: v.Generation, Serial: v.Serial, Epoch: v.Epoch, Cursor: v.Cursor, GrantUntil: end}
	if p.NetworkID != b.NetworkID || p.Role != b.Role || p.Subject.SiteID != b.SiteID || p.Subject.ID != member || p.Subject.Key != b.Key ||
		p.Subject.Address.String() != v.Grant.Address || p.Serial <= v.Serial || p.Generation < v.Generation || s.Epoch < v.Epoch || s.Cursor < v.Cursor ||
		p.Deadline > end.Unix() || s.CheckEndpoints(time.Now()) != nil {
		return mesh.ErrIdentity
	}
	if c.Local != nil && !c.Local.Matches(p) {
		return mesh.ErrIdentity
	}
	deadline := time.Unix(entryCutoff(p), 0).Add(-250 * time.Millisecond)
	if !deadline.After(time.Now()) {
		return mesh.ErrUnavailable
	}
	apply, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	targets := map[string]netip.AddrPort{}
	endpoints := map[string]netip.AddrPort{}
	for _, g := range s.Gateways {
		ip, e := netip.ParseAddr(g.Address)
		if e != nil {
			return mesh.ErrIdentity
		}
		endpoints[g.ID] = netip.AddrPortFrom(ip, c.Port)
	}
	for _, d := range p.Destinations {
		for _, m := range d.Candidates {
			if ep, ok := endpoints[m.ID]; ok {
				targets[m.Key] = ep
			}
		}
	}
	denied, e := leaseguard.RoutedPrefixes(p)
	if e != nil {
		return e
	}
	// Commit replay floors, never positive authorization, before changing
	// kernel state. A power failure can lose a serial but cannot reopen it.
	v.Generation, v.Serial, v.Epoch, v.Cursor, v.Protected = p.Generation, p.Serial, s.Epoch, s.Cursor, denied
	if e = a.commit(v); e != nil {
		return e
	}
	defer func() {
		if err != nil && a.withdraw() != nil {
			err = errState
		}
	}()
	if !continuousMap(a.current, s, time.Now()) && a.unpublish() != nil {
		return errState
	}
	if a.dns == nil {
		a.dns, e = routed.NewResolvedDNS(c.Interface)
		if e != nil {
			return e
		}
	}
	if e = a.link.Install(apply, b, a.hello, p, s.Epoch, s.Cursor, targets, a.dns); e != nil {
		return e
	}
	if e = a.client.Acknowledge(apply, origin, s, a.client.BootID, a.client.SessionID); e != nil {
		_ = a.coordinator.Interrupted(origin, e, false)
		return e
	}
	if apply.Err() != nil || time.Now().After(deadline) {
		return mesh.ErrUnavailable
	}
	if e = a.publish(c.Interface, p, c.UID); e != nil {
		if errors.Is(e, mesh.ErrUnavailable) {
			return e
		}
		return errState
	}
	a.local = false
	a.deadline = entryCutoff(p)
	a.current = s
	return nil
}

func (a *agent) failure(e error) error {
	if errors.Is(e, errState) {
		return e
	}
	a.reason = reason(e)
	until := time.Unix(a.deadline, 0).Add(-250 * time.Millisecond)
	// Once a new grant has been issued, the predecessor is terminal even
	// if the subsequent map fetch failed. Only an unchanged grant can
	// continue through transport loss.
	superseded := a.current.GrantGeneration != "" && a.current.GrantGeneration != a.state.Grant.Generation
	if superseded || !errors.Is(e, mesh.ErrUnavailable) || !time.Now().Before(until) {
		if a.deadline > 0 || a.dns != nil && !(a.local && errors.Is(e, mesh.ErrUnavailable)) {
			if a.withdraw() != nil {
				return errState
			}
		}
	}
	if errors.Is(e, mesh.ErrDenied) || errors.Is(e, mesh.ErrIdentity) || errors.Is(e, mesh.ErrReconcile) && a.state.Kind == "machine_enroll" {
		a.want = false
		if a.role == mesh.Human {
			a.attended = false
		}
	}
	if scheduled, err := a.scheduleOutage(e); scheduled {
		return err
	}
	delay := 500*time.Millisecond + rand.N(250*time.Millisecond)
	if a.deadline > 0 {
		delay = min(delay, max(50*time.Millisecond, time.Until(until)/3))
	}
	a.next = time.Now().Add(delay)
	return nil
}
func reason(e error) string {
	switch {
	case e == nil:
		return "ok"
	case errors.Is(e, mesh.ErrDenied):
		return "authorization_denied"
	case errors.Is(e, mesh.ErrReconcile):
		return "outcome_unknown"
	case errors.Is(e, mesh.ErrIdentity):
		return "identity_mismatch"
	case errors.Is(e, mesh.ErrUnavailable), errors.Is(e, context.DeadlineExceeded):
		return "coordinator_or_policy_unavailable"
	case errors.Is(e, errCommand):
		return "invalid_operation"
	case errors.Is(e, errForeground):
		return "active_local_session_required"
	case errors.Is(e, errSelection):
		return "commissioned_pins_changed"
	case errors.Is(e, errState):
		return "state_unavailable"
	case errors.Is(e, mesh.ErrOverlap):
		return "route_conflict"
	default:
		return "policy_install_failed"
	}
}
