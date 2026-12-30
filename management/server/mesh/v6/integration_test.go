// integration_test.go|management/server/mesh/v6/integration_test.go|rev 4.0.0
package v6

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

//go:embed 001_private.sql
var migration string

//go:embed 002_runtime.sql
var runtimePrivileges string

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
	for _, ddl := range []string{browser.PendingSchema(), migration, "CREATE ROLE mesh_v6_runtime NOLOGIN", runtimePrivileges} {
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
	f := &testIssuer{connection: browser.Connection{Issuer: b.Issuer, Origin: b.Origin, OrganizationID: id(t), Enabled: true, Revision: 1}}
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
	// Observe both admission and delivery through the existing authenticated
	// encryption envelope. The test-only issuer replaces remote WAVE HTTP.
	call := func(req Request, client wgtypes.Key) (Reply, error) {
		var out Reply
		hello, err := c.Discover(ctx)
		if err != nil {
			return out, err
		}
		req.Challenge = hello.Challenge
		req.Network = hello.Network
		raw, _ := json.Marshal(req)
		sealed, err := encryption.Encrypt(raw, hello.PublicKey, client)
		if err != nil {
			return out, err
		}
		result, err := c.Exchange(ctx, req.Method, client.PublicKey(), sealed)
		if err != nil {
			return out, err
		}
		if _, err = c.Exchange(ctx, req.Method, client.PublicKey(), sealed); err != ErrDenied {
			return out, errors.New("challenge replay")
		}
		data, err := encryption.Decrypt(result, hello.PublicKey, client)
		if err != nil || json.Unmarshal(data, &out) != nil || out.Challenge != req.Challenge || out.Operation != req.Operation {
			return out, ErrDenied
		}
		return out, nil
	}
	newDevice := func() (Request, wgtypes.Key) {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		req := Request{Method: "BeginJoin", Installation: id(t), Operation: id(t), Label: "lab"}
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
