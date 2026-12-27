// issuance_linux_test.go|management/server/mesh/issuance_linux_test.go|rev 5.0.0
//go:build integration && linux && !android

package mesh

import (
	"context"
	"crypto/tls"
	"flag"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var receiptGuest = flag.Bool("mesh-receipt-guest", false, "exercise issuance in a disposable mesh_jobs database")

// The fixture has a fresh database and only the two relations used by the
// read barrier. No authority is created and no production grant is written.
func TestAcknowledgedIssuance(t *testing.T) {
	if !*receiptGuest {
		t.Skip("requires an isolated database")
	}
	c, e := pgxpool.ParseConfig("postgresql://mesh_jobs@db.local:5432/mesh_jobs?sslmode=verify-full&sslrootcert=/opt/maintenance-pg/ca.crt&sslcert=/opt/maintenance-pg/client.crt&sslkey=/opt/maintenance-pg/client.key")
	if e != nil {
		t.Fatal(e)
	}
	if c.ConnConfig.TLSConfig == nil || c.ConnConfig.TLSConfig.InsecureSkipVerify || c.ConnConfig.TLSConfig.RootCAs == nil || len(c.ConnConfig.Fallbacks) > 0 {
		t.Fatal("verified TLS required")
	}
	c.MaxConns = 2
	c.ConnConfig.TLSConfig.MinVersion = tls.VersionTLS13
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	db, e := pgxpool.NewWithConfig(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	exec := func(sql string) {
		t.Helper()
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE SCHEMA mesh;
 CREATE TABLE mesh.stream(authority_id uuid,audience text,cursor bigint,acknowledged bigint,blocked boolean,terminal boolean);
 CREATE TABLE mesh.grant_event(authority_id uuid,audience text,scope text,reason text,target text,cursor bigint);
 INSERT INTO mesh.stream VALUES ('` + testID + `','netbranch-cli',2,1,false,false);
 INSERT INTO mesh.grant_event VALUES ('` + testID + `','netbranch-cli','generation','issued','` + testID + `',2)`)
	s := Store{db: db}
	until := time.Now().Add(time.Minute)
	p := CLIClaims{Generation: testID, Expires: until.Unix()}
	writer, e := db.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer writer.Release()
	if err := db.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- s.awaitIssuance(ctx, testID, p, until) }()
	select {
	case err := <-done:
		t.Fatalf("ended before acknowledgment: %v", err)
	case <-time.After(2100 * time.Millisecond):
	}
	if _, err := writer.Exec(ctx, "UPDATE mesh.stream SET acknowledged=cursor"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("acknowledged after %v with a 2100 ms reader delay", time.Since(start))
	if err := s.awaitIssuance(ctx, testID, p, time.Now()); err != ErrDenied {
		t.Fatal("expired transport")
	}
	short, stop := context.WithCancel(ctx)
	stop()
	if err := s.awaitIssuance(short, testID, p, until); err == nil {
		t.Fatal("cancelled request")
	}
	exec("UPDATE mesh.stream SET blocked=true")
	if err := s.awaitIssuance(ctx, testID, p, until); err != ErrDenied {
		t.Fatal("blocked stream")
	}
	exec("UPDATE mesh.stream SET blocked=false; UPDATE mesh.grant_event SET target='different'")
	if err := s.awaitIssuance(ctx, testID, p, time.Now().Add(300*time.Millisecond)); err == nil {
		t.Fatal("unrelated issuance")
	}
}
