//go:build postgres

// store_postgres_test.go|management/server/mesh/browser/store_postgres_test.go|rev 4.0.0

package browser

import (
	"database/sql"
	_ "embed"
	"errors"
	"flag"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed 001_pending.sql
var migration string
var dsnPath = flag.String("browser-test-dsn", "", "private DSN file for a new disposable PostgreSQL 17 cluster")

func TestPostgresPending(t *testing.T) {
	ctx := t.Context()
	info, err := os.Lstat(*dsnPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("provide private fixture DSN")
	}
	text, err := os.ReadFile(*dsnPath)
	if err != nil || !strings.HasPrefix(string(text), "host=127.0.0.1 dbname=postgres user=nbqa ") {
		t.Fatal("require local fixture")
	}
	db, err := sql.Open("pgx", string(text))
	if err != nil {
		t.Fatal("failed opening fixture")
	}
	defer db.Close()
	db.SetMaxOpenConns(3)
	var localTLS bool
	if err = db.QueryRowContext(ctx, `SELECT inet_client_addr()='127.0.0.1'::inet AND ssl AND
 current_setting('server_version_num')::int/10000=17 FROM pg_stat_ssl WHERE pid=pg_backend_pid()`).Scan(&localTLS); err != nil || !localTLS {
		t.Fatal("requires TLS/IPv4 PostgreSQL 17")
	}
	if _, err = db.ExecContext(ctx, migration); err != nil {
		t.Fatal(err)
	}
	store := PostgresPending{DB: db}
	now := time.Now()
	p := Pending{Login: Login{Scope: Join, ContinuationID: uuid()}, StateDigest: digest(random()), BindingDigest: digest(random()),
		Issuer: issuer, RedirectURI: origin + CallbackPath, ClientID: uuid(), OrganizationID: uuid(), Verifier: random(), Expires: now.Add(LoginLifetime)}
	if err := store.Save(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, p); err == nil {
		t.Fatal("duplicate saved")
	}
	if _, err := store.Take(ctx, p.StateDigest, digest(random()), now); !errors.Is(err, ErrCallback) {
		t.Fatal("wrong browser consumed pending authorization")
	}
	replies := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			row, err := store.Take(ctx, p.StateDigest, p.BindingDigest, now)
			if err == nil && (row.Verifier != p.Verifier || row.ClientID != p.ClientID || row.Login != p.Login ||
				row.Issuer != p.Issuer || row.OrganizationID != p.OrganizationID || row.RedirectURI != p.RedirectURI) {
				t.Error("saved authorization changed")
			}
			replies <- err
		})
	}
	wg.Wait()
	a, b := <-replies, <-replies
	if !(a == nil && b == ErrCallback || b == nil && a == ErrCallback) {
		t.Fatalf("unexpected concurrent results %v %v", a, b)
	}
	if err := store.Save(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := store.Cancel(ctx, p.BindingDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, p.StateDigest, p.BindingDigest, now); err != ErrCallback {
		t.Fatal("cancelled row still active")
	}
	p.Expires = now.Add(-time.Minute)
	if err := store.Save(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, p.StateDigest, p.BindingDigest, now.Add(-time.Hour)); err != ErrCallback {
		t.Fatal("database clock ignored")
	}
	if count, err := store.Sweep(ctx); err != nil || count != 1 {
		t.Fatalf("expired row cleanup %d %v", count, err)
	}
}
