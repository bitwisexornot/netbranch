// installed_linux_test.go|client/cmd/mesh-role/installed_linux_test.go|rev 5.0.0
//go:build linux && !android && integration

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
	m "github.com/bitwisexornot/netbranch/shared/mesh/maintenance"
	"github.com/bitwisexornot/netbranch/shared/mesh/mobile"
	"github.com/pelletier/go-toml/v2"
)

var guest = flag.Bool("installed-roles", false, "exercise freshly installed units in disposable QEMU")

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func id(t *testing.T) string             { t.Helper(); v, e := mesh.NewID(); check(t, e); return v }
func marshal(t *testing.T, v any) []byte { t.Helper(); b, e := json.Marshal(v); check(t, e); return b }
func hash(raw []byte) string             { v := sha256.Sum256(raw); return hex.EncodeToString(v[:]) }
func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	p, k, e := ed25519.GenerateKey(rand.Reader)
	check(t, e)
	return p, k
}
func system(t *testing.T, args ...string) string {
	t.Helper()
	b, e := exec.Command("systemctl", args...).CombinedOutput()
	if e != nil {
		t.Fatalf("systemctl %s %v %s", args, e, b)
	}
	return strings.TrimSpace(string(b))
}

type deployed struct {
	profile
	private ed25519.PrivateKey
}

func (s deployed) name() string { return "netbranch-" + s.Scope.Role }
func (s deployed) unit() string { return s.name() + ".service" }
func (s deployed) start(t *testing.T, action string) {
	t.Helper()
	system(t, action, s.unit())
	end := time.Now().Add(12 * time.Second)
	for {
		st, e := os.Lstat("/run/" + s.name() + "/command.sock")
		if e == nil && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm()&0077 == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no local control", s.name())
		}
		time.Sleep(100 * time.Millisecond)
	}
	system(t, "is-active", s.unit())
}
func (s deployed) send(t *testing.T, c command, accept bool) response {
	t.Helper()
	if c.Operation == "" {
		c.Operation = id(t)
	}
	if c.Scope == (scope{}) {
		c.Scope = s.Scope
	}
	if c.Issued == 0 {
		c.Issued = time.Now().Unix()
		c.Expires = c.Issued + 60
	}
	raw, e := signing(c)
	check(t, e)
	req := request{c, ed25519.Sign(s.private, raw)}
	cmd := exec.Command("/usr/bin/"+s.name(), "submit")
	cmd.Stdin = bytes.NewReader(marshal(t, req))
	output, e := cmd.Output()
	if !accept {
		if e == nil {
			t.Fatalf("accepted forbidden %s %s", s.name(), c.Action)
		}
		return response{}
	}
	if e != nil {
		t.Fatalf("rejected expected %s %s: %v", s.name(), c.Action, e)
	}
	var out response
	check(t, json.Unmarshal(output, &out))
	if !out.OK || out.Operation != c.Operation {
		t.Fatal("response mismatch")
	}
	return out
}
func TestInstalledRoles(t *testing.T) {
	if !*guest {
		t.Skip("requires -installed-roles")
	}
	st, e := os.Lstat("/run/netbranch-roles.disposable")
	vm, err := exec.Command("systemd-detect-virt", "--vm").Output()
	if os.Geteuid() != 0 || err != nil || strings.TrimSpace(string(vm)) != "qemu" || e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("requires marked QEMU guest")
	}
	netID, siteID, device := id(t), id(t), id(t)
	releaseKey, publisher := key(t)
	roles := map[string]deployed{}
	for _, role := range []string{mobileClient, manager, updater} {
		pub, k := key(t)
		p := profile{Scope: scope{mesh.Contract, mesh.SchemaVersion, role, netID, siteID, id(t)}, Signer: pub}
		if role == mobileClient {
			p.Device = device
		}
		if role == updater {
			p.Arm = "A"
			p.ReleaseKey = releaseKey
			p.ContractDigest = hash([]byte("fixture contract"))
			p.SchemaDigest = hash([]byte("fixture schema"))
		}
		s := deployed{p, k}
		profileBytes, e := toml.Marshal(config{Contract: p.Scope.Contract, Version: p.Scope.Version, Role: role, Network: netID, Site: siteID, Installation: p.Scope.Installation, Signer: base64.StdEncoding.EncodeToString(pub), Device: p.Device, Arm: p.Arm, ReleaseKey: base64.StdEncoding.EncodeToString(p.ReleaseKey), ContractDigest: p.ContractDigest, SchemaDigest: p.SchemaDigest})
		check(t, e)
		path := "/etc/netbranch/roles/" + role + ".toml"
		for _, f := range []string{path, "/var/lib/" + s.name(), "/run/" + s.name()} {
			if _, e := os.Lstat(f); !os.IsNotExist(e) {
				t.Fatalf("refusing non-fresh %s", f)
			}
		}
		if role == manager {
			// An unknown field must not initialize state.
			malformed := append(bytes.Clone(profileBytes), []byte("\nretired=true\n")...)
			check(t, os.WriteFile(path, malformed, 0400))
			system(t, "start", s.unit())
			until := time.Now().Add(8 * time.Second)
			for exec.Command("systemctl", "is-failed", "--quiet", s.unit()).Run() != nil {
				if time.Now().After(until) {
					t.Fatal("legacy profile accepted")
				}
				time.Sleep(100 * time.Millisecond)
			}
			if _, e := os.Lstat("/var/lib/" + s.name() + "/ledger"); !os.IsNotExist(e) {
				t.Fatal("invalid profile created state")
			}
			system(t, "reset-failed", s.unit())
		}
		check(t, os.WriteFile(path, profileBytes, 0400))
		system(t, "enable", s.unit())
		s.start(t, "start")
		roles[role] = s
	}
	t.Log("ROLES_START_PASS three installed units, unknown field refused")
	for _, role := range []string{manager, mobileClient} {
		s := roles[role]
		a := mobile.Attachment{NetworkID: netID, HomeID: siteID, ServingID: siteID, DeviceID: device, PeerID: id(t), SessionID: id(t), Generation: 1, Cutoff: time.Now().UTC().Add(50 * time.Second)}
		c := command{Device: &assignment{Attachment: a}, Action: "enroll"}
		bad := c
		bad.Scope = roles[updater].Scope
		s.send(t, bad, false)
		wrong := s
		wrong.private = publisher
		wrong.send(t, c, false)
		if role == mobileClient {
			other := a
			other.DeviceID = id(t)
			s.send(t, command{Device: &assignment{Attachment: other}, Action: "enroll"}, false)
		}
		out := s.send(t, c, true)
		if out.Assignment == nil || !out.Assignment.Admits(a, time.Now()) {
			t.Fatal("admission missing")
		}
		s.send(t, c, false)
		s.start(t, "restart")
		c.Action = "lookup"
		if got := s.send(t, c, true); got.Assignment == nil || *got.Assignment != *out.Assignment {
			t.Fatal("lost assignment")
		}
		c.Action = "revoke"
		c.Device.Revision = 1
		if s.send(t, c, true).Assignment.Phase != mobile.Stopped {
			t.Fatal("missing withdrawal")
		}
		s.start(t, "restart")
		c.Action = "lookup"
		state := s.send(t, c, true).Assignment
		if state.Phase != mobile.Stopped || state.RevokeFloor != 1 {
			t.Fatal("lost tombstone")
		}
		s.send(t, command{Device: &assignment{Attachment: a}, Action: "enroll"}, false)
		t.Log("ROLES_STATE_PASS", role, "scoped enrollment, restart, withdrawal, restart, tombstone")
	}
	checkFleet(t, roles[updater], publisher)
}
func checkFleet(t *testing.T, s deployed, publisher ed25519.PrivateKey) {
	const dir = "/etc/netbranch/roles/releases/"
	check(t, os.Mkdir(dir, 0755))
	data := []byte("inert release data; never executed")
	now := time.Now().UTC()
	manifest := m.Manifest{Contract: mesh.Contract, SchemaVersion: mesh.SchemaVersion, ContractSHA256: s.ContractDigest, SchemaSHA256: s.SchemaDigest, NetworkID: s.Scope.Network, Product: "netbranch", Role: m.Coordinator, Version: "5.0.1", OS: "linux", Arch: "amd64", Sequence: 1, Issued: now.Unix() - 1, Expires: now.Unix() + 120, Files: []m.File{{Name: "netbranch-mesh", Size: int64(len(data)), SHA256: hash(data)}}}
	signed, e := manifest.SigningBytes()
	check(t, e)
	raw := marshal(t, m.Envelope{Manifest: manifest, Signature: ed25519.Sign(publisher, signed)})
	release := hash(raw)
	check(t, os.WriteFile(dir+release+".json", raw, 0644))
	check(t, os.WriteFile(dir+hash(data), data, 0644))
	lease := m.Lease{JobID: id(t), OperationID: id(t), NetworkID: s.Scope.Network, Release: release, Target: m.Target{SiteID: s.Scope.Site, Arm: s.Arm}, Sequence: 1, Fence: 2, Until: now.Add(55 * time.Second)}
	c := command{Action: "stage", Operation: lease.OperationID, Lease: &lease}
	s.send(t, c, true)
	c.Action = "activate"
	s.send(t, c, false) // no live maintenance authority
	for _, fault := range []string{"operation", "site", "release", "arm", "expired"} {
		bad := c
		copy := lease
		bad.Lease = &copy
		switch fault {
		case "operation":
			bad.Operation = id(t)
		case "site":
			copy.Target.SiteID = id(t)
		case "release":
			copy.Release = hash([]byte("absent"))
		case "arm":
			copy.Target.Arm = "B"
		case "expired":
			bad.Issued = now.Unix() - 60
			bad.Expires = now.Unix() - 1
		}
		s.send(t, bad, false)
	}
	ledger := "/var/lib/" + s.name() + "/ledger/"
	if _, e := os.Lstat(ledger + "current"); !os.IsNotExist(e) {
		t.Fatal("unapproved pointer")
	}
	uid, e := exec.Command("id", "-u", "nb-"+updater).Output()
	check(t, e)
	want, e := strconv.Atoi(strings.TrimSpace(string(uid)))
	check(t, e)
	listener, e := net.ListenUnix("unixpacket", &net.UnixAddr{Name: authoritySocket, Net: "unixpacket"})
	check(t, e)
	defer listener.Close()
	check(t, os.Chown(authoritySocket, 0, want))
	check(t, os.Chmod(authoritySocket, 0660))
	var approvals, restarts atomic.Int32
	var admitted atomic.Bool
	go func() {
		for {
			conn, e := listener.AcceptUnix()
			if e != nil {
				return
			}
			func() {
				defer conn.Close()
				peer, e := conn.SyscallConn()
				if e != nil {
					return
				}
				var allowed bool
				if peer.Control(func(fd uintptr) {
					u, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
					allowed = e == nil && int(u.Uid) == want
				}) != nil || !allowed {
					return
				}
				buf := make([]byte, maxPacket)
				n, e := conn.Read(buf)
				var req probe
				if e != nil || mesh.DecodePeer(buf[:n], &req) != nil || req.Scope != s.Scope || req.Lease != lease || !mesh.ValidID(req.Nonce) {
					return
				}
				ack := confirmation{Probe: req, Accepted: true}
				switch req.Step {
				case "authorize":
					ack.Accepted = admitted.Load()
					if ack.Accepted {
						approvals.Add(1)
					}
				case "preflight":
					ack.Health.AlternateReady = true
					ack.Health.WorkloadsQuiesced = true
				case "restart", "observe":
					target, e := os.Readlink(ledger + "current")
					installed, read := os.ReadFile(ledger + "current/netbranch-mesh")
					if e != nil || target != release || read != nil || !bytes.Equal(installed, data) {
						return
					}
					if req.Step == "restart" {
						restarts.Add(1)
					} else {
						if req.Release != release {
							return
						}
						ack.Health = m.Health{Management: true, PrivateDNS: true, Routes: true, WAVEIdentity: true, AudioCapacity: true}
					}
				default:
					return
				}
				b, _ := json.Marshal(ack)
				_, _ = conn.Write(b)
			}()
		}
	}()
	s.send(t, c, false)
	admitted.Store(true)
	receipt := s.send(t, c, true).Receipt
	if receipt == nil || receipt.Outcome != m.Installed || receipt.Lease != lease || receipt.InstalledDigest != release || approvals.Load() != 3 || restarts.Load() != 1 {
		t.Fatal("activation result mismatch")
	}
	s.start(t, "restart")
	c.Action = "result"
	if got := s.send(t, c, true).Receipt; got == nil || *got != *receipt {
		t.Fatal("lost durable receipt")
	}
	lease.Fence++
	s.send(t, c, false)
	t.Log(fmt.Sprintf("ROLES_FLEET_PASS signed artifact, scoped lease, %d approvals, %d simulated restart, durable receipt", approvals.Load(), restarts.Load()))
}
