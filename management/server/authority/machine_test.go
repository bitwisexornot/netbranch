// machine_test.go|management/server/authority/machine_test.go|rev 4.3.0
package authority

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/machine"
)

//go:embed machine.sql
var machineDDL string

// Reuse the real issuer, browser and authority schema in an isolated test
// namespace. Never install or replace objects in the database's public schema.
func TestMachineRoutingPeer(t *testing.T) {
	const binary = "/opt/nb-cert/build/nb-cert"
	if _, e := os.Stat(binary); os.IsNotExist(e) {
		t.Skip("stage nb-cert in the disposable integration guest")
	}
	s, db, sql := upgradedSite(t)
	ctx := t.Context()
	var ns string
	if e := db.Statement.ConnPool.QueryRowContext(ctx, "SELECT current_schema()").Scan(&ns); e != nil || !strings.HasPrefix(ns, "authority_test_") {
		t.Fatal("isolated schema required")
	}
	sql(`ALTER TABLE accounts ADD network_net text DEFAULT '{"IP":"100.111.0.0","Mask":"//8AAA=="}';
 ALTER TABLE peers ADD auth_pub_key text,ADD ssh_key text,ADD name text,ADD dns_label text,ADD ip text,ADD ipv6 text,
 ADD inactivity_expiration_enabled boolean,ADD proxy_meta_embedded boolean,ADD proxy_meta_cluster text,
 ADD meta_wt_version text,ADD meta_os_version text,ADD meta_kernel_version text,ADD meta_sync_message_version integer,
 ADD allow_extra_dns_labels boolean,ADD extra_dns_labels text,ADD created_at timestamptz`)
	ddl := strings.ReplaceAll(machineDDL, "public.", ns+".")
	ddl = strings.ReplaceAll(ddl, "pg_catalog, public;", "pg_catalog, "+ns+";")
	if _, e := db.Statement.ConnPool.ExecContext(ctx, ddl); e != nil {
		t.Fatal(e)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
	auth := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	ssh := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("Q", 43)
	credDir := filepath.Join("/etc/netbranch/machines", fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Repeat("p", 32)))))
	if _, err := os.Lstat(credDir); !os.IsNotExist(err) {
		t.Fatal("machine profile already exists")
	}
	if e := os.MkdirAll(filepath.Dir(credDir), 0700); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(credDir) })
	run := func(args ...string) string {
		t.Helper()
		b, e := exec.Command(binary, args...).Output()
		if e != nil {
			t.Fatal(args[0], e)
		}
		return strings.TrimSpace(string(b))
	}
	vault := filepath.Join(t.TempDir(), "issuer")
	caPin := run("init", vault, "rack")
	csr := run("request", credDir, "peer")
	if run("sign", vault, "peer", filepath.Join(credDir, "request.pem")) != csr {
		t.Fatal("CSR mismatch")
	}
	caFile := filepath.Join(vault, "ca.pem")
	fp := run("install", credDir, caFile, caPin, filepath.Join(vault, csr+".pem"))
	ca, e := os.ReadFile(caFile)
	if e != nil {
		t.Fatal(e)
	}
	c, e := machine.Load([]byte(strings.Repeat("p", 32)))
	if e != nil || c == nil {
		t.Fatal("machine profile refused")
	}
	sql("SELECT authority_register_machine('edge','account',?,?,?,'rack','peer',?,?,'100.111.0.42'::inet)", key, auth, ssh, string(ca), fp)
	body := []byte("wireguard encrypted request")
	prove := func(method, proof string, allow bool) *MachineSession {
		t.Helper()
		a, e := s.ProveMachine(ctx, method, key, "server", body, proof, auth, ssh)
		if (e == nil) != allow {
			t.Fatal(method, allow, e)
		}
		return a
	}
	now := time.Now()
	prove(machine.Login, c.Sign(machine.Login, key, "server", body, 0, now), false)
	sql("UPDATE authority_machines SET enabled=true,generation=generation+1 WHERE peer_id='edge'")
	// The writer clock can be slightly ahead of the guest clock. A
	// proof at the grant boundary must fail. Wait for a real fresh stamp.
	var floor int64
	if e := db.Statement.ConnPool.QueryRowContext(ctx, "SELECT proof_floor FROM authority_machines WHERE peer_id='edge'").Scan(&floor); e != nil || floor <= 0 {
		t.Fatal("missing grant boundary", e)
	}
	boundary := time.Unix(0, floor)
	prove(machine.Login, c.Sign(machine.Login, key, "server", body, 0, boundary), false)
	if wait := time.Until(boundary); wait > 5*time.Second {
		t.Fatal("synchronize the disposable guest and database clocks")
	} else if wait >= 0 {
		time.Sleep(wait + time.Millisecond)
	}
	now = time.Now()
	first := c.Sign(machine.Login, key, "server", body, 0, now)
	login := prove(machine.Login, first, true)
	prove(machine.Login, first, false)
	proof := c.Sign(machine.Sync, key, "server", body, now.UnixNano(), now.Add(time.Millisecond))
	meta := c.Sign(machine.SyncMeta, key, "server", body, now.UnixNano(), now.Add(2*time.Millisecond))
	prove(machine.SyncMeta, meta, false)
	sync := prove(machine.Sync, proof, true)
	prove(machine.SyncMeta, meta, true)
	prove(machine.SyncMeta, meta, false)
	prove(machine.Sync, proof, false)
	if e = sync.Check(ctx, key); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Lease(ctx, key); e == nil {
		t.Fatal("machine acquired a human lease")
	}
	var visible bool
	check := func(want bool) {
		t.Helper()
		e := db.Statement.ConnPool.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM authority_live_peers WHERE peer_key=$1)", key).Scan(&visible)
		if e != nil || visible != want {
			t.Fatal("visibility", visible, e)
		}
	}
	check(true)
	// A human with a renewed lease sees the enrolled machine only while
	// its grant is live. Withdrawal must advance the map serial by itself.
	sql(`UPDATE issuer_scope SET
 issued_ms=extract(epoch FROM clock_timestamp())*1000-100,
 expires_ms=extract(epoch FROM clock_timestamp())*1000+14500,
 deadline=clock_timestamp()+interval '13 seconds' WHERE audience='netbranch-cli'`)
	observer := exerciseRenewal(t, s, db, sql)
	sql("UPDATE accounts SET network_serial=77 WHERE id='account'")
	afterWithdrawal := exerciseEndpoint(t, s, db, []string{key, observer}, 0)
	sql("UPDATE authority_machines SET enabled=false,generation=generation+1 WHERE peer_id='edge'")
	prove(machine.SyncMeta, c.Sign(machine.SyncMeta, key, "server", body, now.UnixNano(), now.Add(3*time.Millisecond)), false)
	if sync.Check(ctx, key) == nil || login.Check(ctx, key) == nil {
		t.Fatal("stream stayed active after withdrawal")
	}
	check(false)
	afterWithdrawal()
	sql("UPDATE authority_machines SET enabled=true,generation=generation+1 WHERE peer_id='edge'")
	prove(machine.Login, first, false)
	if sync.Check(ctx, key) == nil {
		t.Fatal("old stream resumed")
	}
	check(false)
}
