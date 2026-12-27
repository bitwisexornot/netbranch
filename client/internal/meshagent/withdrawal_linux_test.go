// withdrawal_linux_test.go|client/internal/meshagent/withdrawal_linux_test.go|rev 5.0.0
//go:build linux && !android && integration

package meshagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/feed"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var withdrawalGuest = flag.Bool("mesh-station-withdrawal", false, "exercise paged feed and certificate cutoff in an empty marked station guest")

// This guest has a real installed station, a WireGuard neighbor and a LAN
// behind each. The simulated decision store maps a blocked stream or a
// matching peer withdrawal to denial. No database or issuer is contacted.
func TestStationWithdrawal(t *testing.T) {
	if !*withdrawalGuest {
		t.Skip("requires -mesh-station-withdrawal")
	}
	marker, e := os.Lstat("/run/netbranch-qemu-stage01")
	if os.Geteuid() != 0 || e != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 || marker.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("requires marked disposable root guest")
	}
	vm, e := exec.Command("systemd-detect-virt", "--vm").Output()
	stationMust(t, e)
	if strings.TrimSpace(string(vm)) != "qemu" && strings.TrimSpace(string(vm)) != "kvm" {
		t.Fatal("requires QEMU")
	}
	route, e := exec.Command("ip", "route", "show", "default").Output()
	stationMust(t, e)
	if len(route) != 0 {
		t.Fatal("requires isolated routing")
	}
	const host = "arm-a.mesh.test"
	ips, e := net.LookupHost(host)
	if e != nil || len(ips) != 1 || ips[0] != "127.0.0.1" {
		t.Fatal("requires guest loopback")
	}
	for _, phase := range []string{"snapshot", "certificate"} {
		if !t.Run(phase, func(t *testing.T) { stationWithdrawal(t, phase, host) }) {
			return
		}
	}
	t.Log("STATION_WITHDRAWAL_PASS paged reader, peer withdrawal and expired replacement leaf")
}

func stationWithdrawal(t *testing.T, phase, host string) {
	p, e := locations(stationConfig)
	stationMust(t, e)
	public, signer, e := ed25519.GenerateKey(rand.Reader)
	stationMust(t, e)
	c := profile{Contract: mesh.Contract, Version: mesh.SchemaVersion, Role: p.name, Location: "withdrawal test", Network: stationID(t), Cluster: stationID(t), Authority: stationID(t), Site: stationID(t),
		Origins: []string{"https://" + host + ":54001"}, CA: "/etc/netbranch/withdrawal-test.pem", Management: base64.StdEncoding.EncodeToString(public), Interface: "nb4station", MTU: 1380, Port: stationPort, Attempt: 5000, Refresh: 8000, Credential: stationID(t), Subject: stationID(t), Revision: 1}
	for _, path := range []string{stationConfig, p.state, p.runtime, c.CA} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatal("refusing occupied station", path)
		}
	}
	s := &stationDecisions{c: c, leaves: map[int]stationLeaf{}, lan: newStationLAN(t)}
	s.setup(t)
	t.Cleanup(func() {
		// Only our fresh guest identity and checkpoint are removed. Leave
		// all other files alone, including the closed per-interface gate.
		for _, path := range []string{p.state + "/identity.toml", p.state + "/checkpoint.toml", p.state} {
			stationMust(t, os.Remove(path))
		}
	})
	ca, start := stationMember(t, host, 54001, c, signer, s)
	var replace func() func()
	if phase == "certificate" {
		// Both leaves are in the local trust bundle, each with the right
		// name and signing key. Only the second is out of validity.
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		stationMust(t, e)
		expired := &x509.Certificate{SerialNumber: big.NewInt(54003), DNSNames: []string{host}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, expired, expired, pub, key)
		stationMust(t, e)
		s.leaves[54001] = stationLeaf{Key: key, DER: der}
		bad, launch := stationMember(t, host, 54001, c, signer, s)
		ca = append(ca, bad...)
		replace = launch
	}
	stationMust(t, write(c.CA, ca, 0644, true, 0))
	t.Cleanup(func() { stationMust(t, os.Remove(c.CA)) })
	stationMust(t, save(stationConfig, c, true))
	t.Cleanup(func() { stationMust(t, os.Remove(stationConfig)) })
	stop := start()

	// The synthetic stream retains the same verified prefix throughout.
	stream := feed.FixtureSnapshot{Scope: feed.Scope{Contract: mesh.Contract, Protocol: 5, StreamID: stationID(t), DeploymentID: stationID(t), OrgID: stationID(t), Issuer: "https://issuer.mesh.test", Audience: "netbranch-cli", Epoch: 1}}
	committed := feed.Checkpoint{Digest: feed.Zero}
	appendEvent := func(target string) {
		row := feed.Event{ID: stationID(t), OperationID: stationID(t), Reason: "peer_withdrawn", Scope: "peer", Target: target, Revision: 1, Effective: time.Now().UnixMilli(), Complete: true}
		if len(stream.Rows) == 0 {
			row.Scope, row.Reason, row.Target = "application", "commissioned", stream.Scope.StreamID
		}
		stream.Append(row)
	}
	restore := func(fault string) {
		t.Helper()
		stream.Fault = fault
		rows, next, err := stream.Restore(t.Context(), committed)
		if stream.Requests != 2 {
			t.Fatalf("snapshot requests=%d err=%v", stream.Requests, err)
		}
		if fault != "" {
			if err == nil || rows != nil || next != (feed.Checkpoint{}) {
				t.Fatal("partial page disclosure")
			}
		} else {
			stationMust(t, err)
			if next.Cursor != int64(len(stream.Rows)) || next.Cursor-committed.Cursor != int64(len(rows)) || next.Digest != stream.Rows[len(stream.Rows)-1].Digest {
				t.Fatal("wrong snapshot suffix")
			}
			committed = next
		}
		blocked := err != nil
		for _, row := range rows {
			if row.Scope == "peer" && row.Reason == "peer_withdrawn" && row.Target == s.registration["peer_sha256"] {
				blocked = true
			}
		}
		s.mu.Lock()
		s.denied = blocked
		s.mu.Unlock()
		t.Logf("STATION_SNAPSHOT pages=2 fault=%q prefix=%d exposed=%d blocked=%t", fault, committed.Cursor, len(rows), blocked)
	}
	for i := 0; i < 33; i++ {
		appendEvent(fingerprint([]byte(stationID(t))))
	}
	restore("")
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := exec.Command("journalctl", "-u", stationUnit, "-n", "12", "--no-pager").Output()
			t.Log(string(log))
		}
		stationMust(t, exec.Command("systemctl", "stop", stationUnit).Run())
	})
	stationMust(t, exec.Command("systemctl", "start", stationUnit).Run())
	var current status
	admitted := func() {
		t.Helper()
		until := time.Now().Add(25 * time.Second)
		var v status
		for {
			var out bytes.Buffer
			if p.control("status", "", "", nil, &out) == nil {
				stationMust(t, json.Unmarshal(out.Bytes(), &v))
				if v.Installed && v.State == "installed" && v.Serial > current.Serial && v.Pending == "" {
					break
				}
			}
			if time.Now().After(until) {
				t.Fatal("admission stalled", v.State)
			}
			time.Sleep(100 * time.Millisecond)
		}
		s.mu.Lock()
		applied := s.applied[v.Serial]
		s.mu.Unlock()
		if applied.Plan.Serial != v.Serial || applied.Plan.Deadline != v.Deadline || applied.Origin != c.Origins[0] {
			t.Fatal("missing station receipt")
		}
		current = v
		stationDatagram(t, s.lan.local, s.lan.peer, 64, true)
		stationDatagram(t, s.lan.peer, s.lan.local, 64, true)
		s.lan.resolve(t, true)
	}
	cut := func(label, reason string) {
		t.Helper()
		var out bytes.Buffer
		started := time.Now()
		if p.control("connect", "", "", nil, &out) == nil {
			t.Fatal("renewal succeeded", label)
		}
		var v status
		stationMust(t, json.Unmarshal(out.Bytes(), &v))
		if v.OK || v.State != reason || v.Result != reason || v.Installed || v.Deadline != 0 || v.Serial != current.Serial ||
			(v.Pending != "") != (reason == "identity_mismatch") {
			t.Fatal("unexpected denial", label, v.State, v.Result, v.Serial)
		}
		if _, err := net.InterfaceByName(c.Interface); err == nil {
			t.Fatal("station link retained")
		}
		for _, path := range []string{p.runtime + "/network.json", "/run/netbranch-dns/active.conf"} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatal("retained publication", path)
			}
		}
		s.lan.denied(t, label)
		left := time.Until(time.Unix(current.Deadline, 0))
		if left <= 0 {
			t.Fatal("cannot distinguish denial from natural expiry")
		}
		t.Logf("STATION_CUTOFF cause=%s receipt=%d elapsed=%v remaining=%v", label, current.Serial, time.Since(started), left)
	}
	admitted()
	if phase == "certificate" {
		stop()
		replace()
		cut("expired-replacement", "identity_mismatch")
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.attempts) != len(s.applied) {
			t.Fatal("credential sent to expired member")
		}
		return
	}
	for _, fault := range []string{"lost", "digest", "missing-checkpoint"} {
		appendEvent(fingerprint([]byte(stationID(t))))
		restore(fault)
		cut(fault, "authorization_denied")
		restore("")
		var out bytes.Buffer
		stationMust(t, p.control("connect", "", "", nil, &out))
		admitted()
	}
	appendEvent(s.registration["peer_sha256"])
	restore("")
	cut("peer-withdrawn", "authorization_denied")
}
