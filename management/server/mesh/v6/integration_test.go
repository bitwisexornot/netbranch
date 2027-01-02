// integration_test.go|management/server/mesh/v6/integration_test.go|rev 4.0.2
package v6

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"flag"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var dsnPath = flag.String("browser-test-dsn", "", "private DSN for disposable PostgreSQL fixture")

type testIssuer struct {
	connection                    browser.Connection
	cred                          browser.Credentials
	registered, unavailable, deny bool
	calls                         int
	grant                         browser.Grant
}

func (f *testIssuer) client(cred browser.Credentials) (authority, error) {
	if f.registered && cred != f.cred {
		return nil, ErrConflict
	}
	f.cred = cred
	f.connection.ClientID = cred.ClientID
	return f, nil
}
func (f *testIssuer) Register(context.Context, string) (browser.Connection, error) {
	f.calls++
	f.registered = true
	return browser.Connection{}, browser.ErrRemote // simulate lost reply after commit
}
func (f *testIssuer) Connection(context.Context) (browser.Connection, error) {
	if !f.registered || f.unavailable {
		return browser.Connection{}, browser.ErrRemote
	}
	return f.connection, nil
}
func (f *testIssuer) StartLogin(context.Context, browser.PendingStore, browser.Connection, string, browser.Login) (string, error) {
	return "", ErrDenied
}
func (f *testIssuer) CompleteLogin(context.Context, browser.PendingStore, *http.Request) (browser.Grant, error) {
	return f.grant, nil
}
func (f *testIssuer) Revoke(context.Context, string) error { return nil }
func (f *testIssuer) Introspect(_ context.Context, token, org, subject, scope string) (browser.Claims, error) {
	if f.deny || token != "test-grant" || subject != "alice" || scope != browser.Join || org != f.connection.OrganizationID {
		return browser.Claims{}, browser.ErrInactive
	}
	return f.grant.Claims, nil
}
func id(t *testing.T) string {
	t.Helper()
	v, err := network.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Cross the authorization cutoff after the optimistic check, before issuance.
// The test changes the fixture timestamp only while the real issuer transaction
// is waiting for the network row. No sleep determines the outcome.
func exerciseRefreshBoundary(t *testing.T, db *sql.DB, c *Coordinator, req Request, key wgtypes.Key, original Peer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, "UPDATE netbranch_v6.admission SET checked_at=clock_timestamp() WHERE id=$1", req.Join); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			t.Error("refresh boundary rollback failed", err)
		}
	}()
	var pid int
	var serial int64
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid(),p.serial FROM netbranch_v6.network n
 JOIN netbranch_v6.peer p ON p.admission=$2 WHERE n.id=$1 FOR UPDATE OF n`, c.networkID, req.Join).Scan(&pid, &serial); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		l   *Lease
		err error
	}
	result := make(chan outcome, 1)
	go func() {
		l, err := c.lease(ctx, key, req)
		result <- outcome{l, err}
	}()
	for {
		var waiting bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
   WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-result:
			t.Fatal("renewal did not reach network lock", r.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE netbranch_v6.admission SET checked_at=clock_timestamp()-interval '61 seconds' WHERE id=$1`, req.Join); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	r := <-result
	if r.err != nil || r.l == nil || r.l.Self != original || r.l.Serial != serial+1 {
		t.Fatal("lost enrollment crossing authorization cutoff", r.err)
	}
	var fresh bool
	if err := db.QueryRowContext(ctx, `SELECT checked_at>clock_timestamp()-interval '60 seconds' FROM netbranch_v6.admission WHERE id=$1`, req.Join).Scan(&fresh); err != nil || !fresh {
		t.Fatal("renewal did not revalidate", err)
	}
	t.Log("PASS renewal crossed the freshness cutoff, revalidated and allocated one serial on the same peer")
}

func TestCoordinator(t *testing.T) {
	if *dsnPath == "" {
		t.Skip("requires isolated PostgreSQL 17 lab")
	}
	ctx := t.Context()
	info, err := os.Lstat(*dsnPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("private fixture required")
	}
	text, err := os.ReadFile(*dsnPath)
	if err != nil || !strings.HasPrefix(string(text), "host=127.0.0.1 dbname=postgres user=nbqa ") {
		t.Fatal("local fixture required")
	}
	db, err := sql.Open("pgx", string(text))
	if err != nil {
		t.Fatal("opening fixture")
	}
	defer db.Close()
	var tls bool
	if db.QueryRowContext(ctx, `SELECT ssl AND inet_client_addr()='127.0.0.1'::inet FROM pg_stat_ssl WHERE pid=pg_backend_pid()`).Scan(&tls) != nil || !tls {
		t.Fatal("TLS fixture required")
	}
	for _, ddl := range []string{browser.PendingSchema(), migration, "CREATE ROLE mesh_v6_runtime NOLOGIN", runtimePrivileges, devices, webSchema, siteSchema, operationsSchema, deliverySchema, resumeSchema} {
		if _, err = db.ExecContext(ctx, ddl); err != nil {
			t.Fatal(err)
		}
	}
	config, err := pgx.ParseConfig(string(text))
	if err != nil {
		t.Fatal("fixture configuration")
	}
	service := stdlib.OpenDB(*config, stdlib.OptionAfterConnect(func(ctx context.Context, db *pgx.Conn) error {
		_, e := db.Exec(ctx, "SET ROLE mesh_v6_runtime")
		return e
	}))
	defer service.Close()
	if _, err = service.ExecContext(ctx, "DELETE FROM netbranch_v6.link"); err == nil {
		t.Fatal("runtime may delete registration")
	}
	if _, err = (browser.PostgresPending{DB: service}).Sweep(ctx); err != nil {
		t.Fatal("restricted pending cleanup", err)
	}
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b := Bootstrap{DB: service, Issuer: "https://login.example.org", Origin: "https://connect.example.org", AllToAll: true, ManagementKey: priv}
	rand.Read(b.WrappingKey[:])
	f := &testIssuer{connection: browser.Connection{Issuer: b.Issuer, Origin: b.Origin, OrganizationID: id(t), Enabled: true, AllowMachines: true, Revision: 1}}
	pair := "WAV1." + base64.RawURLEncoding.EncodeToString([]byte(b.Issuer)) + "." + strings.Repeat("A", 43)
	c, err := b.connect(ctx, pair, f.client)
	if err != nil {
		t.Fatal(err)
	}
	b.AllToAll = false
	second, err := b.connect(ctx, "", f.client)
	if err != nil || second.networkID != c.networkID || f.calls != 1 {
		t.Fatal("registration recovery", err)
	}
	mismatch := b
	mismatch.WrappingKey[1] ^= 1
	if _, err = mismatch.connect(ctx, "", f.client); err != ErrDenied {
		t.Fatal("accepted wrong storage key")
	}
	t.Log("PASS durable credentials, lost registration reply, one network, no policy reset")
	device := loopbackRPC(t, c)
	device.rejectMismatches(t)
	call := device.call
	newDevice := func() (Request, wgtypes.Key) {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		req := Request{Method: "BeginJoin", Installation: id(t), Operation: id(t), Label: "lab", Endpoint: "10.77.0.12:51820"}
		joined, err := call(req, key)
		if err != nil {
			t.Fatal("begin", err)
		}
		repeat, err := call(req, key)
		if err != nil || repeat.Join != joined.Join {
			t.Fatal("operation replay", err)
		}
		req.Method = "FinishJoin"
		req.Join = joined.Join
		req.Label = ""
		req.Endpoint = ""
		if _, err = call(req, key); err != ErrPending {
			t.Fatal("premature lease", err)
		}
		expires := time.Now().Add(20 * time.Minute)
		f.grant = browser.Grant{Claims: browser.Claims{Issuer: b.Issuer, OrganizationID: f.connection.OrganizationID, ClientID: f.cred.ClientID,
			Active: true, Subject: "alice", Scope: browser.Join, Expires: expires.Unix()}, AccessToken: "test-grant", Expires: expires, ContinuationID: req.Join}
		if err := c.CompleteLogin(ctx, nil); err != nil {
			t.Fatal("approve", err)
		}
		return req, key
	}
	req, key := newDevice()
	wrong, _ := wgtypes.GeneratePrivateKey()
	if _, err = call(req, wrong); err != ErrDenied {
		t.Fatal("wrong device")
	}
	var wg sync.WaitGroup
	results := make(chan Reply, 2)
	for range 2 {
		wg.Go(func() {
			r, e := call(req, key)
			if e != nil {
				t.Error("concurrent claim", e)
				return
			}
			results <- r
		})
	}
	wg.Wait()
	close(results)
	if len(results) != 2 {
		t.Fatal("missing replies")
	}
	a, d := (<-results).Lease, (<-results).Lease
	if a.Self != d.Self || a.Serial == d.Serial || a.Self.Address != "100.64.0.1" || a.Generation != 2 || len(a.Peers) != 0 ||
		a.Expires.Sub(a.Issued) > 600*time.Second || a.RefreshSeconds != 120 {
		t.Fatal("unstable allocation")
	}
	next, k := newDevice()
	remote, err := call(next, k)
	if err != nil || remote.Lease.Self.Address != "100.64.0.2" || remote.Lease.Self.Name == a.Self.Name ||
		len(remote.Lease.Peers) != 1 || remote.Lease.Peers[0] != a.Self {
		t.Fatal("private peer map", err)
	}
	t.Log("PASS authenticated key, challenge consumption, two concurrent claims, stable labels and all-to-all map")
	exec := func(q string, args ...any) {
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	req.Method = "Sync"
	exerciseRefreshBoundary(t, db, c, req, key.PublicKey(), a.Self)
	exec("UPDATE netbranch_v6.policy SET bidirectional_allow_all=false")
	exec("UPDATE netbranch_v6.admission SET grant_expires=clock_timestamp()+interval '45 seconds' WHERE id=$1", req.Join)
	limited, err := call(req, key)
	if err != nil || len(limited.Lease.Peers) != 0 || limited.Lease.Expires.Sub(limited.Lease.Issued) > 45*time.Second || limited.Lease.RefreshSeconds > 15 {
		t.Fatal("policy or expiry", err)
	}
	exec("UPDATE netbranch_v6.admission SET checked_at=clock_timestamp()-interval '61 seconds' WHERE id=$1", req.Join)
	f.unavailable = true
	if _, err = call(req, key); err != ErrUnavailable {
		t.Fatal("outage renewed lease", err)
	}
	f.unavailable = false
	f.deny = true
	if _, err = call(req, key); err != ErrDenied {
		t.Fatal("denial ignored", err)
	}
	f.deny = false
	if _, err = call(req, key); err != ErrDenied {
		t.Fatal("revoked session restored")
	}
	exec("UPDATE netbranch_v6.policy SET bidirectional_allow_all=true")
	remaining, err := call(next, k)
	if err != nil || len(remaining.Lease.Peers) != 0 || remaining.Lease.Generation != 4 {
		t.Fatal("withdrawal", err)
	}
	t.Log("PASS opt-out, shorter grant deadline, outage, denial and durable withdrawal")
	exerciseMachines(t, c, device, db)
	exerciseSites(t, c, device, db)
	exerciseParallelAdmissions(t, c, device)
	exerciseSharedInvitation(t, c, device, db)
	exerciseOperations(t, c, second, db)
	exec("UPDATE netbranch_v6.network SET next_address=4194301")
	last, finalKey := newDevice()
	final, err := call(last, finalKey)
	if err != nil || final.Lease.Self.Address != "100.127.255.253" {
		t.Fatal("upper allocation limit", err)
	}
	extra, extraKey := newDevice()
	if _, err := call(extra, extraKey); err != ErrConflict {
		t.Fatal("allocated reserved address", err)
	}
	f.connection.Enabled = false
	if _, err = c.begin(ctx, k.PublicKey(), Request{Label: "denied"}); err != ErrDenied {
		t.Fatal("disabled connection")
	}
	if _, err = call(last, finalKey); err != ErrDenied {
		t.Fatal("site disable did not persist")
	}
	t.Log("PASS non-owner grants, last usable address, pool exhaustion and site withdrawal")
}

func exerciseMachines(t *testing.T, c *Coordinator, d deviceFixture, db *sql.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	token, err := c.Invite(ctx)
	if err != nil {
		t.Fatal("invitation", err)
	}
	key, _ := wgtypes.GeneratePrivateKey()
	req := Request{Method: "BeginJoin", Operation: id(t), Installation: id(t), Invitation: token, Endpoint: "10.77.0.13:51820", Label: "server"}
	result, err := d.call(req, key)
	if err != nil || result.Lease == nil || result.Join == "" {
		t.Fatal("machine enrollment", err)
	}
	wrong, _ := wgtypes.GeneratePrivateKey()
	if _, err := d.call(req, wrong); err != ErrDenied {
		t.Fatal("invitation reused")
	}
	req = Request{Method: "ReceiptStatus", Operation: req.Operation, Installation: req.Installation}
	receipt, err := d.call(req, key)
	if err != nil || receipt.Join != result.Join {
		t.Fatal("receipt recovery", err)
	}
	if _, err := d.call(req, wrong); err != ErrDenied {
		t.Fatal("wrong receipt key")
	}
	req.Join = result.Join
	req.Operation = id(t)
	req.Method = "Login"
	if _, err = d.call(req, key); err != nil {
		t.Fatal("reconnect", err)
	}
	req.Method = "Sync"
	verifyTransport := bindTestTransport(t, c, &req)
	in, err := d.prepare(ctx, &req, key)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := d.client.Sync(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	receive := func() *Lease {
		t.Helper()
		msg, err := stream.Recv()
		if err != nil {
			t.Fatal("recv", err)
		}
		out, err := d.decode(req, key, msg)
		if err != nil || out.Lease == nil {
			t.Fatal("lease", err)
		}
		verifyTransport(out.Lease)
		return out.Lease
	}
	acknowledge := func(lease *Lease) {
		ack := Request{Method: "Acknowledge", Operation: id(t), Join: req.Join, Installation: req.Installation, Receipt: &Receipt{Generation: lease.Generation, Serial: lease.Serial, Applied: true}}
		for range 2 {
			if _, err := d.call(ack, key); err != nil {
				t.Fatal("ack", err)
			}
		}
		ack.Receipt.Applied = false
		if _, err := d.call(ack, key); err != ErrDenied {
			t.Fatal("ack mutation")
		}
	}
	first := receive()
	acknowledge(first)
	if _, err := db.ExecContext(ctx, "UPDATE netbranch_v6.network SET generation=generation+1"); err != nil {
		t.Fatal(err)
	}
	second := receive()
	if second.Serial <= first.Serial || second.Generation <= first.Generation {
		t.Fatal("stale stream frame")
	}
	acknowledge(second)
	req.TransportKey = nil
	req.Method = "Logout"
	if _, err := d.call(req, key); err != nil {
		t.Fatal("withdraw", err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatal("stream did not terminate", err)
	}
	req.Method = "Login"
	if _, err := d.call(req, key); err != ErrDenied {
		t.Fatal("retired machine reconnected")
	}
	t.Log("PASS single-use machine enrollment, receipt recovery, continuous maps, duplicate ACK, withdrawal")
}

func exerciseSites(t *testing.T, c *Coordinator, d deviceFixture, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	site, other, bad := 42, 43, 255
	if _, err := c.invite(ctx, &bad); err != ErrDenied {
		t.Fatal("reserved site")
	}
	token, err := c.invite(ctx, &site)
	if err != nil {
		t.Fatal("gateway invite", err)
	}
	duplicate, err := c.invite(ctx, &site)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := c.Invite(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := wgtypes.GeneratePrivateKey()
	req := Request{Method: "BeginJoin", Installation: id(t), Operation: id(t), Label: "site", Endpoint: "10.77.0.12:51820", GatewaySite: &site}
	for _, change := range []func(*Request){
		func(r *Request) {}, // unapproved human-device request
		func(r *Request) { r.Invitation = ordinary },
		func(r *Request) { r.Invitation = token; r.GatewaySite = &other },
		func(r *Request) { r.Invitation = token; r.GatewaySite = nil },
	} {
		wrong := req
		change(&wrong)
		if _, e := d.call(wrong, key); e != ErrDenied {
			t.Fatal("mismatch accepted", e)
		}
	}
	req.Invitation = token
	gatewayID := req.Installation
	joined, err := d.call(req, key)
	if err != nil || joined.Lease == nil || joined.Lease.Self.GatewaySite == nil || *joined.Lease.Self.GatewaySite != site {
		t.Fatal("gateway enrolment", err)
	}
	second, _ := wgtypes.GeneratePrivateKey()
	req.Installation, req.Operation, req.Invitation = id(t), id(t), duplicate
	if _, e := d.call(req, second); e != ErrConflict {
		t.Fatal("published twice", e)
	}
	req.GatewaySite, req.Invitation, req.Label, req.Endpoint = nil, ordinary, "client", "10.77.0.13:51820"
	follower, err := d.call(req, second)
	if err != nil {
		t.Fatal(err)
	}
	has := func(l *Lease) bool {
		for _, p := range l.Peers {
			if p.GatewaySite != nil && *p.GatewaySite == site {
				return true
			}
		}
		return false
	}
	if !has(follower.Lease) {
		t.Fatal("missing site")
	}
	view := Request{Method: "Login", Join: follower.Join, Installation: req.Installation, Operation: id(t)}
	for _, enabled := range []bool{false, true} {
		if _, e := db.ExecContext(ctx, "UPDATE netbranch_v6.policy SET bidirectional_allow_all=$1", enabled); e != nil {
			t.Fatal(e)
		}
		result, e := d.call(view, second)
		if e != nil || has(result.Lease) != enabled {
			t.Fatal("site visibility", e)
		}
	}
	if _, e := d.call(Request{Method: "Logout", Join: joined.Join, Operation: id(t), Installation: gatewayID}, key); e != nil {
		t.Fatal(e)
	}
	result, e := d.call(view, second)
	if e != nil || has(result.Lease) {
		t.Fatal("gateway withdrawal", e)
	}
	if _, e = c.invite(ctx, &site); e != nil {
		t.Fatal("site remained allocated", e)
	}
	t.Log("PASS gateway invitations, exclusive site ownership, authorized delivery and logout withdrawal")
}

// Exercise two independent invitations, in addition to same-receipt races.
func exerciseParallelAdmissions(t *testing.T, c *Coordinator, d deviceFixture) {
	t.Helper()
	ctx := t.Context()
	const total = 4
	start := make(chan struct{})
	results := make(chan error, total)
	for i := range total {
		token, e := c.Invite(ctx)
		if e != nil {
			t.Fatal(e)
		}
		key, e := wgtypes.GeneratePrivateKey()
		if e != nil {
			t.Fatal(e)
		}
		req := Request{Method: "BeginJoin", Installation: id(t), Operation: id(t), Label: []string{"first", "second", "third", "fourth"}[i], Invitation: token, Endpoint: "10.77.0.12:51820"}
		go func() {
			<-start
			_, e := d.call(req, key)
			results <- e
		}()
	}
	close(start)
	for range total {
		if e := <-results; e != nil {
			t.Fatal("concurrent registrations failed", e)
		}
	}
	t.Log("PASS four simultaneous machine invitations")
}
