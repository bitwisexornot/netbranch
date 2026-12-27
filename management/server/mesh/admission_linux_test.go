// admission_linux_test.go|management/server/mesh/admission_linux_test.go|rev 5.0.1
//go:build integration && linux && !android

package mesh

import (
	"context"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/google/uuid"
)

var admissionGuest = flag.Bool("mesh-admission-guest", false, "use the new disposable coordinator and event databases")

const labDir = "/etc/coordlab/"

func labOpen(t *testing.T) (*Store, context.Context) {
	t.Helper()
	if !*admissionGuest {
		t.Skip("requires isolated guest and fresh stores")
	}
	if _, e := os.Stat("/run/mesh-admission-guest"); e != nil {
		t.Fatal(e)
	}
	c, e := LoadConfig(labDir + "install.toml")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	t.Cleanup(cancel)
	s, e := Open(ctx, c, true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s, ctx
}

// End the first process at the durable boundary between the two stores.
// A separate installed process will resume the exact bootstrap request.
func TestBootstrapBoundary(t *testing.T) {
	s, ctx := labOpen(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	empty := func(db queryer) {
		t.Helper()
		var ok bool
		must(db.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND left(nspname,3)<>'pg_')").Scan(&ok))
		if !ok {
			t.Fatal("expected a new empty store")
		}
	}
	empty(s.db)
	empty(s.events)
	req, e := ReadIntent(s.c.BootstrapIntent)
	must(e)
	hash, e := req.Digest()
	must(e)
	// A plan may stage every table but must leave both stores untouched.
	must(s.Install(ctx, false))
	empty(s.db)
	empty(s.events)
	_, e = s.db.Exec(ctx, "CREATE SCHEMA unrelated")
	must(e)
	if !errors.Is(s.Install(ctx, true), ErrForeign) {
		t.Fatal("foreign namespace accepted")
	}
	empty(s.events)
	_, e = s.db.Exec(ctx, "DROP SCHEMA unrelated")
	must(e)
	ev, e := s.events.Begin(ctx)
	must(e)
	defer ev.Rollback(ctx)
	ready, e := s.inspect(ctx, ev, true, hash)
	must(e)
	if ready {
		t.Fatal("unexpected installation")
	}
	must(s.prepareEvents(ctx, ev, hash))
	must(ev.Commit(ctx))
	var before string
	evidence := func() string {
		t.Helper()
		var text string
		must(s.events.QueryRow(ctx, "SELECT xmin::text||to_jsonb(i)::text FROM mesh_events.installation i WHERE singleton AND NOT EXISTS(SELECT FROM mesh_events.audit)").Scan(&text))
		empty(s.db)
		return text
	}
	before = evidence()
	_, e = s.events.Exec(ctx, "CREATE SCHEMA unrelated")
	must(e)
	if !errors.Is(s.Install(ctx, true), ErrForeign) {
		t.Fatal("mixed namespace accepted after event commit")
	}
	_, e = s.events.Exec(ctx, "DROP SCHEMA unrelated")
	must(e)
	if evidence() != before {
		t.Fatal("interrupted event marker changed")
	}
	// A different but structurally valid bootstrap must not adopt the first one.
	orig := s.c.BootstrapIntent
	s.c.BootstrapIntent = labDir + "rejected.json"
	defer os.Remove(s.c.BootstrapIntent)
	for name, change := range map[string]func(*Intent){
		"contract":   func(i *Intent) { i.Contract = "foreign" },
		"schema":     func(i *Intent) { i.SchemaVersion = 4 },
		"type":       func(i *Intent) { i.Action = "retired.bootstrap" },
		"identifier": func(i *Intent) { i.OperationID = "obsolete" },
		"changed":    func(i *Intent) { i.Payload = []byte(strings.Replace(string(i.Payload), "Central", "Other", 1)) },
	} {
		i := req
		change(&i)
		b, e := Canonical(i)
		must(e)
		must(os.WriteFile(s.c.BootstrapIntent, b, 0600))
		want := ErrInvalid
		if name == "changed" {
			want = ErrForeign
		}
		if e = s.Install(ctx, true); !errors.Is(e, want) {
			t.Fatalf("%s: want %v, got %v", name, want, e)
		}
		if evidence() != before {
			t.Fatal("rejected input modified the event marker")
		}
	}
	s.c.BootstrapIntent = orig
	t.Log("BOOTSTRAP_BOUNDARY empty=2 rollback=2 foreign=2 rejected=5 events=1 audit=0 management=0")
}

type machineLab struct {
	Channel    exchange.Config `toml:"channel"`
	Stream     string          `toml:"stream"`
	Deployment string          `toml:"deployment"`
	Org        string          `toml:"org"`
	Issuer     string          `toml:"issuer"`
	Pin        string          `toml:"pin"`
	Credential string          `toml:"credential"`
	Subject    string          `toml:"subject"`
}

// Lose precisely the enrollment reply after a successful native write.
// All subsequent reads still go through the authenticated channel.
type lostCredentialReply struct {
	*exchange.Client
	submits int
	reads   int
	fault   error
}

func (c *lostCredentialReply) Post(ctx context.Context, path string, request []byte) ([]byte, error) {
	if path == "/private/credential" {
		c.submits++
		if c.fault != nil {
			return nil, c.fault
		}
		if _, err := c.Client.Post(ctx, path, request); err != nil {
			return nil, err
		}
		return nil, exchange.ErrUnavailable
	}
	c.reads++
	if c.Client == nil {
		return nil, exchange.ErrUnavailable
	}
	return c.Client.Post(ctx, path, request)
}

func TestMachineListener(t *testing.T) {
	s, ctx := labOpen(t)
	var cfg machineLab
	if err := parse(labDir+"machine.toml", &cfg); err != nil {
		t.Fatal(err)
	}
	a := Authority{Machine: &cfg.Channel, ManagementKeyFile: labDir + "management.seed", ManagementSHA256: cfg.Pin}
	client, err := exchange.New(*a.Machine)
	if err != nil {
		t.Fatal(err)
	}
	r := machineRequest{binding: binding{"netbranch-cli", "netbranch-5.0", cfg.Deployment, 1, cfg.Issuer, cfg.Org, 5, cfg.Stream},
		Action: "machine_enroll", Type: "machine", CredentialID: cfg.Credential, Subject: cfg.Subject, Revision: 1,
		Proof: strings.Repeat("c", 64), Scope: strings.Repeat("d", 64), Intent: strings.Repeat("f", 64),
		Pin: cfg.Pin, Cursor: 10, Digest: strings.Repeat("2", 64)}
	sign := func(cursor int64, offset int64) ([]byte, string) {
		t.Helper()
		r.Cursor = cursor
		r.Issued = time.Now().UnixMilli() + offset
		r.Expires = r.Issued + 4900
		r.OperationID = uuid.NewString()
		n, e := nonce()
		if e != nil {
			t.Fatal(e)
		}
		r.Nonce = n
		reduced, wire, e := machineEnvelope(a, r)
		if e != nil {
			t.Fatal(e)
		}
		var hash string
		if e = s.db.QueryRow(ctx, "SELECT encode(sha256(convert_to(jsonb_build_array('credential/netbranch-5.0',$1::text,$2::text::jsonb)::text,'UTF8')),'hex')", a.Machine.ClientSHA256, string(reduced)).Scan(&hash); e != nil {
			t.Fatal(e)
		}
		return wire, hash
	}
	wire, hash := sign(10, -100)
	for _, failure := range []error{exchange.ErrInvalid, exchange.ErrRefused, exchange.ErrConflict} {
		failed := &lostCredentialReply{fault: failure}
		if _, _, e := machineCheck(ctx, failed, r, hash, wire, true); !errors.Is(e, ErrUnknown) || failed.submits != 1 || failed.reads != 0 {
			t.Fatal("invalid response triggered recovery")
		}
	}
	expired := r
	expired.Expires = expired.Issued
	dead := &lostCredentialReply{fault: exchange.ErrUnavailable}
	if _, _, e := machineCheck(ctx, dead, expired, hash, wire, true); !errors.Is(e, ErrUnknown) || dead.reads != 0 {
		t.Fatal("expired decision triggered recovery")
	}
	loss := &lostCredentialReply{Client: client}
	state, proof, err := machineCheck(ctx, loss, r, hash, wire, true)
	if err != nil || !state.Active || !digest(proof) || loss.submits != 1 || loss.reads != 1 {
		t.Fatal("status reconciliation", err)
	}
	// Read the original disposition again. A status is never a new admission.
	again, _, err := machineCheck(ctx, client, r, hash, nil, false)
	if err != nil || again.Decision != state.Decision {
		t.Fatal("repeat lookup", err)
	}
	r.Action = "machine_connect"
	for _, test := range []struct {
		cursor, offset int64
		want           error
	}{
		{9, -100, exchange.ErrConflict}, {11, -10000, exchange.ErrInvalid}, {11, 30000, exchange.ErrInvalid},
	} {
		b, _ := sign(test.cursor, test.offset)
		if _, e := client.Post(ctx, "/private/credential", b); !errors.Is(e, test.want) {
			t.Fatalf("floor/time %d/%d: %v", test.cursor, test.offset, e)
		}
	}
	wire, hash = sign(11, -100)
	active, _, err := machineCheck(ctx, client, r, hash, wire, true)
	if err != nil || !active.Active || active.Decision == state.Decision {
		t.Fatal("connect", err)
	}
	t.Log("REPLY_RECOVERY writes=1 status=1 protected_refusals=4")
	t.Log("MACHINE_VERIFIED enroll=1 status=2 check=3 connect=1 stale=1 clock=2")
}
