// client_linux.go|client/internal/meshagent/v6/client_linux.go|rev 6.0.2
//go:build linux && !android

package v6

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	envelope "github.com/bitwisexornot/netbranch/shared/management/proto"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type device struct {
	config
	state *state
	api   rpc.ManagementClient
	log   io.Writer
}

func (d *device) prepare(ctx context.Context, r *wire.Request) (*envelope.EncryptedMessage, error) {
	child, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	info, err := d.api.GetServerKey(child, &envelope.Empty{})
	if err != nil {
		return nil, errTransport
	}
	key, err := wgtypes.ParseKey(info.WgPubKey)
	if err != nil || key == (wgtypes.Key{}) || key.String() != info.WgPubKey || info.Version != 6 || info.Origin != d.Origin ||
		!network.ValidID(info.NetworkId) || len(info.Challenge) != 43 || info.ExpiresAt.CheckValid() != nil ||
		!time.Now().Before(info.ExpiresAt.AsTime()) || time.Until(info.ExpiresAt.AsTime()) > 35*time.Second {
		return nil, errAuthority
	}
	s := d.state
	if s.Network == "" {
		s.Management, s.Network = key, info.NetworkId
		if d.save(s) != nil {
			return nil, errConfig
		}
	}
	if key != s.Management || s.Network != info.NetworkId {
		return nil, errAuthority
	}
	r.Installation, r.Challenge, r.Network = s.Installation, info.Challenge, s.Network
	if s.Enrollment != "" {
		r.Installation = s.Enrollment
	}
	if r.Operation == "" {
		r.Operation, err = network.NewID()
		if err != nil {
			return nil, errConfig
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, errConfig
	}
	raw, err := encryption.Encrypt(data, key, s.Secret)
	if err != nil || len(raw) > 4096 {
		return nil, errAuthority
	}
	return &envelope.EncryptedMessage{Version: 6, WgPubKey: s.Secret.PublicKey().String(), Body: raw}, nil
}

func (d *device) decode(req wire.Request, packet *envelope.EncryptedMessage) (wire.Reply, error) {
	var out wire.Reply
	if packet.GetVersion() != 6 || packet.GetWgPubKey() != d.state.Management.String() {
		return out, errAuthority
	}
	raw, err := encryption.Decrypt(packet.Body, d.state.Management, d.state.Secret)
	if err != nil || json.Unmarshal(raw, &out) != nil || out.Operation != req.Operation || out.Challenge != req.Challenge ||
		!network.ValidID(out.Join) || req.Join != "" && out.Join != req.Join {
		return wire.Reply{}, errAuthority
	}
	return out, nil
}

var errPending = errors.New("approval pending")
var errMapExpired = errors.New("map expired during coordinator interruption")

func remoteError(err error) error {
	switch status.Code(err) {
	case codes.PermissionDenied, codes.Unauthenticated, codes.InvalidArgument, codes.Aborted:
		return errAuthority
	case codes.FailedPrecondition:
		return errPending
	default:
		return errTransport
	}
}

func (d *device) call(ctx context.Context, req wire.Request) (wire.Reply, error) {
	child, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var out wire.Reply
	packet, err := d.prepare(child, &req)
	if err != nil {
		return out, err
	}
	var result *envelope.EncryptedMessage
	switch req.Method {
	case "BeginJoin":
		result, err = d.api.BeginJoin(child, packet)
	case "FinishJoin":
		result, err = d.api.FinishJoin(child, packet)
	case "ReceiptStatus":
		result, err = d.api.ReceiptStatus(child, packet)
	case "Login":
		result, err = d.api.Login(child, packet)
	case "Acknowledge":
		result, err = d.api.Acknowledge(child, packet)
	case "Logout":
		result, err = d.api.Logout(child, packet)
	default:
		return out, errConfig
	}
	if err != nil {
		return out, remoteError(err)
	}
	return d.decode(req, result)
}

func (d *device) enroll(ctx context.Context) error {
	s := d.state
	if s.Join == "" {
		req := wire.Request{Method: "BeginJoin", Operation: s.Operation, Label: d.Label, Endpoint: d.Endpoint, GatewaySite: d.GatewaySite}
		if d.Role == "machine" {
			// A lost successful response is recovered with the original key,
			// installation and operation. Never redeem an invitation twice.
			receipt, err := d.call(ctx, wire.Request{Method: "ReceiptStatus", Operation: s.Operation})
			if err == nil {
				s.Join = receipt.Join
				return d.save(s)
			}
			if !errors.Is(err, errAuthority) {
				return err
			}
			req.Invitation, err = d.invite()
			if err != nil {
				return err
			}
		}
		joined, err := d.call(ctx, req)
		if err != nil {
			return err
		}
		if d.Role == "human" {
			if joined.ReviewURL != d.Origin+"/join/"+joined.Join || len(joined.DisplayCode) != 9 {
				return errAuthority
			}
			s.ReviewURL, s.DisplayCode = joined.ReviewURL, joined.DisplayCode
		}
		s.Join = joined.Join
		if d.save(s) != nil {
			return errConfig
		}
	}
	if s.ReviewURL != "" {
		fmt.Fprintln(d.log, "Waiting for confirmation in the enrolled user session.")
		for {
			_, err := d.call(ctx, wire.Request{Method: "FinishJoin", Join: s.Join})
			if err == nil {
				break
			}
			if !errors.Is(err, errPending) {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
			}
		}
		s.ReviewURL, s.DisplayCode = "", ""
		return d.save(s)
	}
	_, err := d.call(ctx, wire.Request{Method: "Login", Join: s.Join})
	return err
}

func (d *device) follow(ctx context.Context) error {
	if !d.paths.active() {
		if err := d.enroll(ctx); err != nil {
			return err
		}
	}
	req := wire.Request{Method: "Sync", Join: d.state.Join, TransportKey: d.paths.proof.Public().(ed25519.PublicKey)}
	item, err := d.prepare(ctx, &req)
	if err != nil {
		return err
	}
	streamCtx, stop := context.WithCancel(ctx)
	defer stop()
	stream, err := d.api.Sync(streamCtx, item)
	if err != nil {
		return remoteError(err)
	}
	type frame struct {
		packet *envelope.EncryptedMessage
		err    error
	}
	incoming := make(chan frame)
	go func() {
		for {
			p, e := stream.Recv()
			select {
			case <-streamCtx.Done():
				return
			case incoming <- frame{p, e}:
			}
			if e != nil {
				return
			}
		}
	}()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	check := time.NewTicker(time.Second)
	defer check.Stop()
	var expiry time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errTransport
		case <-check.C:
			if !expiry.IsZero() && !time.Now().Before(expiry) {
				return errAuthority
			}
		case frame := <-incoming:
			if frame.err != nil {
				return remoteError(frame.err)
			}
			reply, err := d.decode(req, frame.packet)
			if err != nil || d.paths.verify(reply.Lease, req.Operation) != nil {
				return errAuthority
			}
			lease := reply.Lease
			applyErr := d.apply(d.state, lease)
			if applyErr != nil {
				_ = d.withdraw()
			}
			_, ackErr := d.call(ctx, wire.Request{Method: "Acknowledge", Join: req.Join, Receipt: &wire.Receipt{
				Generation: lease.Generation, Serial: lease.Serial, Applied: applyErr == nil}})
			if applyErr != nil {
				return applyErr
			}
			if ackErr != nil {
				return ackErr
			}
			expiry = lease.Expires
			timer.Reset(min(time.Until(expiry), time.Duration(lease.RefreshSeconds+30)*time.Second))
			fmt.Fprintf(d.log, "Active %s generation=%d serial=%d peers=%d\n", lease.Self.Address, lease.Generation, lease.Serial, len(lease.Peers))
		}
	}
}

// Execute keeps v6 opt-in. It never converts an earlier device profile.
func Execute(ctx context.Context, path, action string, out io.Writer) error {
	c, err := readConfig(path)
	if err != nil {
		return err
	}
	if c.GatewaySite != nil && (action == "check-v6" || action == "run-v6") {
		if _, err := c.localSite(); err != nil {
			return err
		}
	}
	if action == "check-v6" {
		if c.Role == "machine" {
			if existing, e := c.load(false); e == nil && existing.Join != "" {
				return nil
			}
			_, err = c.invite()
		}
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("v6 networking requires root")
	}
	if action == "status-v6" {
		if c.Role == "human" {
			return activeStatus(c, out)
		}
		s, err := c.load(false)
		if err != nil {
			return err
		}
		if s.ReviewURL != "" {
			fmt.Fprintln(out, s.ReviewURL, s.DisplayCode)
			return errPending
		}
		link, err := c.link()
		if err != nil || link == nil || !s.Expires.After(time.Now()) {
			return errDevice
		}
		fmt.Fprintf(out, "Active %s generation=%d serial=%d expires=%s\n", s.Address, s.Generation, s.Serial, s.Expires.UTC().Format(time.RFC3339))
		return nil
	}
	if action != "run-v6" && action != "logout-v6" && action != "withdraw-v6" {
		return errConfig
	}
	lock, err := c.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := c.withdraw(); err != nil {
		return err
	}
	if err := c.removeDNS(); err != nil {
		return err
	}
	if action == "withdraw-v6" {
		return nil
	}
	if action == "run-v6" && !c.localEndpoint() {
		return errors.New("assign the configured endpoint IPv4 address before starting v6")
	}
	if action == "run-v6" {
		if _, err := c.checkRoutes(nil); err != nil {
			return err
		}
		running, stop := context.WithCancel(ctx)
		defer stop()
		c.dns, err = c.startDNS(running, stop)
		if err != nil {
			return err
		}
		defer c.dns.close()
		if c.Role == "human" {
			err = serveAttended(running, c, out)
		} else {
			var s *state
			if s, err = c.load(true); err == nil {
				for {
					err = c.run(running, s, action, out)
					if !errors.Is(err, errMapExpired) {
						break
					}
					// Preserve the negative private DNS route while disconnected.
					// The expired interface is already gone. A fresh Login and
					// Sync are both necessary to restore any machine traffic.
					fmt.Fprintln(out, err)
					if !wait(running, time.Duration(5+rand.IntN(6))*time.Second) {
						err = nil
						break
					}
				}
			}
		}
		if err == nil && ctx.Err() == nil && running.Err() != nil {
			return errDNS
		}
		return err
	}
	s, err := c.load(action == "run-v6")
	if err != nil {
		return err
	}
	if c.Role == "human" && action == "logout-v6" {
		// A pre-session enrollment has no provable local owner. Only the
		// administrator can explicitly retire it while the service is down.
		if s.Join != "" {
			if err := c.run(ctx, s, action, out); err != nil {
				return err
			}
		}
		return os.Rename(filepath.Join(c.Directory, "device.json"), filepath.Join(c.Directory, "retired-"+s.Operation+".json"))
	}
	return c.run(ctx, s, action, out)
}

func (c config) run(parent context.Context, s *state, action string, out io.Writer) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	host := strings.TrimPrefix(c.Origin, "https://")
	dial := func(child context.Context, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(child, "tcp4", address)
	}
	conn, err := grpc.NewClient("passthrough:///"+net.JoinHostPort(host, "443"), grpc.WithContextDialer(dial), grpc.WithNoProxy(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots, ServerName: host})))
	if err != nil {
		return errTransport
	}
	defer conn.Close()
	d := device{c, s, rpc.NewManagementClient(conn), out}
	if action == "logout-v6" {
		if s.Join == "" {
			return errConfig
		}
		_, err = d.call(ctx, wire.Request{Join: s.Join, Method: "Logout"})
		return err
	}
	d.paths, err = newPaths(ctx, c, s, conn)
	if err != nil {
		return err
	}
	// Loss of a control channel alone cannot extend or erase a still-valid
	// map. Enforce both elapsed and UTC cutoffs, including while blocked in
	// a retry, gRPC handshake, or after a wall clock change.
	d.paths.jobs.Go(func() {
		for wait(ctx, 500*time.Millisecond) {
			if d.paths.expired() {
				cancel()
				return
			}
		}
	})
	defer d.paths.close()
	defer cancel()
	delay := 5
	for {
		before := s.Serial
		err = d.follow(ctx)
		if ctx.Err() != nil || !errors.Is(err, errTransport) {
			break
		}
		if !d.paths.active() && !s.Expires.IsZero() {
			if e := c.withdraw(); e != nil {
				return e
			}
		}
		if before != s.Serial {
			delay = 5
		}
		if d.paths.active() {
			fmt.Fprintln(out, "Coordinator unavailable. Current map remains valid only until its original cutoff.")
		} else {
			fmt.Fprintln(out, "Coordinator unavailable. No active map.")
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(time.Duration(min(60, delay+rand.IntN(6))) * time.Second):
		}
		if ctx.Err() != nil {
			break
		}
		delay = min(60, delay*2)
	}
	cancel()
	if cleanup := c.withdraw(); cleanup != nil {
		return cleanup
	}
	if parent.Err() != nil {
		return nil
	}
	if d.paths.expired() {
		return errMapExpired
	}
	return err
}
