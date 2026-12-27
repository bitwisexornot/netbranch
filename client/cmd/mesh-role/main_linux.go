// main_linux.go|client/cmd/mesh-role/main_linux.go|rev 5.0.1
//go:build linux && !android

// Each packaged role has a fixed identity, separate account, signed control
// scope and private persistent state. No network transport or sensor adapter
// is granted to this process.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	m "github.com/bitwisexornot/netbranch/shared/mesh/maintenance"
	"github.com/bitwisexornot/netbranch/shared/mesh/mobile"
	"golang.org/x/sys/unix"
)

var kind string // pinned by the package builder
const (
	mobileClient = "mobile-client"
	manager      = "device-manager"
	updater      = "fleet-updater"
	maxPacket    = 32768
)

var errDenied = errors.New("role operation denied")

// Profiles contain verification material only. Management and release keys
// must be independently provisioned. The credential is selected by systemd.
type scope struct {
	Contract                          string
	Version                           int
	Role, Network, Site, Installation string
}
type profile struct {
	Scope                        scope
	Signer                       ed25519.PublicKey
	Device                       string
	Arm                          string
	ReleaseKey                   ed25519.PublicKey
	ContractDigest, SchemaDigest string
}
type assignment struct {
	Attachment mobile.Attachment
	Revision   uint64
	Deadline   time.Time
	Receipt    *mobile.Receipt
	Path       *mobile.PathProof
}
type command struct {
	Scope             scope
	Operation, Action string
	Issued, Expires   int64
	Device            *assignment
	Lease             *m.Lease
}
type request struct {
	Command   command
	Signature []byte
}
type response struct {
	OK         bool
	Operation  string
	Assignment *mobile.State `json:",omitempty"`
	Release    string        `json:",omitempty"`
	Receipt    *m.Receipt    `json:",omitempty"`
}

func signing(c command) ([]byte, error) {
	b, e := json.Marshal(c)
	return append([]byte(mesh.Contract+"/service-role\x00"), b...), e
}
func validKey(k []byte) bool {
	return len(k) == ed25519.PublicKeySize && !bytes.Equal(k, make([]byte, ed25519.PublicKeySize))
}
func (p profile) valid() bool {
	s := p.Scope
	if s.Role != kind || s.Contract != mesh.Contract || s.Version != mesh.SchemaVersion || !mesh.ValidID(s.Network) || !mesh.ValidID(s.Site) || !mesh.ValidID(s.Installation) || s.Network == s.Site || s.Installation == s.Network || s.Installation == s.Site || !validKey(p.Signer) {
		return false
	}
	switch kind {
	case mobileClient, manager:
		return (kind == mobileClient && mesh.ValidID(p.Device) || kind == manager && p.Device == "") && p.Arm == "" && p.ReleaseKey == nil && p.ContractDigest == "" && p.SchemaDigest == ""
	case updater:
		return p.Device == "" && validKey(p.ReleaseKey) && digest(p.ContractDigest) && digest(p.SchemaDigest) && !p.Signer.Equal(p.ReleaseKey) && (p.Arm == "A" || p.Arm == "B")
	}
	return false
}
func (p profile) verified(r request, now time.Time) bool {
	c := r.Command
	raw, e := signing(c)
	return e == nil && c.Scope == p.Scope && mesh.ValidID(c.Operation) && c.Issued > 0 && c.Issued <= now.Unix() && c.Expires > now.Unix() && c.Expires-c.Issued <= 60 && ed25519.Verify(p.Signer, raw, r.Signature)
}

type service struct {
	p      profile
	home   *mobile.Manager
	worker *m.Worker
}

func (s *service) apply(ctx context.Context, r request) (response, error) {
	c, now := r.Command, time.Now()
	if !s.p.verified(r, now) {
		return response{}, errDenied
	}
	out := response{Operation: c.Operation}
	if s.worker != nil {
		if c.Device != nil || c.Lease == nil {
			return response{}, errDenied
		}
		return s.fleet(ctx, c)
	}
	if c.Device == nil || c.Lease != nil {
		return response{}, errDenied
	}
	d := c.Device
	a := d.Attachment
	if a.NetworkID != s.p.Scope.Network || a.HomeID != s.p.Scope.Site || !mesh.ValidID(a.DeviceID) || kind == mobileClient && a.DeviceID != s.p.Device {
		return response{}, errDenied
	}
	state, _, _, found := s.home.Lookup(a.DeviceID)
	var err error
	switch c.Action {
	case "enroll":
		if d.Revision != 0 || d.Path != nil || d.Receipt != nil || !d.Deadline.IsZero() || a.Cutoff.After(time.Unix(c.Expires, 0)) {
			return response{}, errDenied
		}
		err = s.home.Enroll(a, now)
	case "lookup":
		if found != nil {
			return response{}, errDenied
		}
	case "prepare":
		if d.Receipt != nil || d.Path != nil || d.Deadline.After(time.Unix(c.Expires, 0)) || a.Cutoff.After(time.Unix(c.Expires, 0)) {
			return response{}, errDenied
		}
		_, err = s.home.Prepare(d.Revision, c.Operation, a, now, d.Deadline)
	case "advance":
		if d.Receipt == nil || d.Path == nil || d.Receipt.Operation != c.Operation || d.Receipt.Revision != d.Revision || d.Receipt.Attachment != a {
			return response{}, errDenied
		}
		_, err = s.home.Advance(*d.Receipt, *d.Path, now)
	case "abort":
		_, err = s.home.Abort(a.DeviceID, c.Operation, d.Revision, now)
	case "revoke":
		if found != nil || state.Current != a {
			return response{}, errDenied
		}
		_, err = s.home.Revoke(a.DeviceID, d.Revision)
	default:
		return response{}, errDenied
	}
	if err != nil {
		return response{}, err
	}
	state, _, _, err = s.home.Lookup(a.DeviceID)
	if err != nil {
		return response{}, err
	}
	out.OK = true
	out.Assignment = &state
	return out, nil
}

// Recovery never reinitializes an existing ledger whose journal is lost.
func openService() (*service, error) {
	role := "netbranch-" + kind
	path := "/run/credentials/" + role + ".service/profile"
	raw, e := os.ReadFile(path)
	p, canonical, parseErr := parse(raw)
	if e != nil || parseErr != nil || os.Geteuid() == 0 {
		return nil, errDenied
	}
	root := "/var/lib/" + role
	ledger := root + "/ledger"
	create := false
	if e = os.Mkdir(ledger, 0700); e == nil {
		create = true
	} else if !os.IsExist(e) {
		return nil, e
	}
	pin := sha256.Sum256(canonical)
	seal := root + "/identity.sha256"
	if create {
		f, e := os.OpenFile(seal, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return nil, e
		}
		_, e = f.WriteString(hex.EncodeToString(pin[:]))
		if errors.Join(e, f.Sync(), f.Close()) != nil {
			return nil, errDenied
		}
	}
	saved, e := os.ReadFile(seal)
	if e != nil || string(saved) != hex.EncodeToString(pin[:]) {
		return nil, errDenied
	}
	s := &service{p: p}
	if kind == updater {
		if !create {
			if _, e = os.Lstat(ledger + "/worker.json"); e != nil {
				return nil, errDenied
			}
		}
		policy := m.Policy{NetworkID: p.Scope.Network, Role: m.Coordinator, ContractSHA256: p.ContractDigest, SchemaSHA256: p.SchemaDigest, Key: p.ReleaseKey}
		s.worker, e = m.Open(ledger, policy, m.Target{SiteID: p.Scope.Site, Arm: p.Arm})
	} else {
		open := mobile.OpenHome
		if create {
			open = mobile.CreateHome
		}
		s.home, e = open(ledger, p.Scope.Network, p.Scope.Site, time.Second)
	}
	return s, e
}
func rootPeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	var inner error
	err = raw.Control(func(fd uintptr) { peer, inner = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	return err == nil && inner == nil && peer != nil && peer.Uid == 0
}
func socket() *net.UnixAddr {
	return &net.UnixAddr{Name: "/run/netbranch-" + kind + "/command.sock", Net: "unixpacket"}
}
func (s *service) handle(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	if !rootPeer(c) || c.SetDeadline(time.Now().Add(30*time.Second)) != nil {
		return
	}
	buf := make([]byte, maxPacket+1)
	n, e := c.Read(buf)
	var r request
	var out response
	if e == nil && n <= maxPacket && mesh.DecodePeer(buf[:n], &r) == nil {
		op, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		if result, err := s.apply(op, r); err == nil {
			out = result
		}
	}
	b, e := json.Marshal(out)
	if e == nil {
		_, _ = c.Write(b)
	}
	if out.OK {
		fmt.Fprintf(os.Stdout, "role=%s action=%s operation=%s applied\n", kind, r.Command.Action, out.Operation)
	} else {
		fmt.Fprintf(os.Stdout, "role=%s command denied\n", kind)
	}
}
func run() error {
	s, e := openService()
	if e != nil {
		return e
	}
	if s.worker != nil {
		defer s.worker.Close()
	} else {
		defer s.home.Close()
	}
	l, e := net.ListenUnix("unixpacket", socket())
	if e != nil {
		return e
	}
	defer l.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	context.AfterFunc(ctx, func() { _ = l.Close() })
	fmt.Fprintf(os.Stdout, "role=%s version=5.0.0 ready\n", kind)
	for {
		c, e := l.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		s.handle(ctx, c)
	}
}
func submit() error {
	if os.Geteuid() != 0 {
		return errDenied
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, maxPacket+1))
	if e != nil || len(b) > maxPacket {
		return errDenied
	}
	c, e := net.DialUnix("unixpacket", nil, socket())
	if e != nil {
		return e
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(32*time.Second)) != nil {
		return errDenied
	}
	if _, e = c.Write(b); e != nil {
		return e
	}
	buf := make([]byte, maxPacket+1)
	n, e := c.Read(buf)
	var out response
	if e != nil || n > maxPacket || mesh.DecodePeer(buf[:n], &out) != nil || !out.OK {
		return errDenied
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
func main() {
	if len(os.Args) == 2 && (kind == mobileClient || kind == manager || kind == updater) {
		switch os.Args[1] {
		case "version":
			fmt.Fprintln(os.Stdout, "netbranch-"+kind+" 5.0.0")
			return
		case "serve":
			if run() == nil {
				return
			}
		case "submit":
			if submit() == nil {
				return
			}
		}
	}
	fmt.Fprintln(os.Stderr, "role unavailable or operation refused")
	os.Exit(1)
}
