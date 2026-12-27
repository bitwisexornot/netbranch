// site_linux_test.go|client/internal/meshagent/site_linux_test.go|rev 5.0.1
//go:build linux && !android && integration

package meshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	control "github.com/bitwisexornot/netbranch/management/server/mesh"
	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var siteGuest = flag.Bool("mesh-site-guest", false, "drive the installed gateway and WebKit in a marked disposable QEMU guest")

type siteApproval struct {
	Proof control.Proof `json:"proof"`
	Token string        `json:"token"`
}
type sitePreview struct {
	Hash   string         `json:"request_sha256"`
	Nonce  string         `json:"nonce"`
	Join   string         `json:"join_nonce"`
	Intent control.Intent `json:"intent"`
}
type siteBrowser struct {
	mu                              sync.Mutex
	db, feeds                       *pgxpool.Pool
	network, issuer, actor, session string
	joining                         control.Authority
	origin, action                  string
	auth, join                      siteApproval
	preview                         sitePreview
	in                              *json.Encoder
	out                             *json.Decoder
}
type siteResult struct {
	Error, Site, Operation, Recovered, State, Hash, PriorHash string
	Revision                                                  int64
}
type siteFields map[string]any

// Synthetic administrators authorize only the pending browser step. Each
// file has its own preview nonce. Use the production UI and preview.
func (b *siteBrowser) handler(origin string, peers http.Handler) http.Handler {
	ui := control.FixtureSiteManager(origin, b.network)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v5/sites", "/v5/sites/manager.js", "/v5/sites/manager.css":
			ui.ServeHTTP(w, r)
		case "/v5/admin/preview":
			rw := httptest.NewRecorder()
			ui.ServeHTTP(rw, r)
			b.mu.Lock()
			defer b.mu.Unlock()
			if rw.Code != 200 || b.action == "" || b.origin != origin || b.preview.Hash != "" || json.Unmarshal(rw.Body.Bytes(), &b.preview) != nil || b.preview.Intent.Action != b.action || b.preview.Intent.AuthorityID != b.issuer {
				w.WriteHeader(403)
				return
			}
			for k, v := range rw.Header() {
				w.Header()[k] = v
			}
			w.Write(rw.Body.Bytes())
		case "/v5/admin/operations":
			b.mu.Lock()
			defer b.mu.Unlock()
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
			var req control.Request
			if err != nil || exchange.Decode(raw, &req) != nil {
				w.WriteHeader(400)
				return
			}
			hash, err := req.Intent.Digest()
			b.auth.Proof.Nonce = b.preview.Nonce
			b.join.Proof.Nonce = b.preview.Join
			if err != nil || b.origin != origin || r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("Authorization") != "Bearer "+b.auth.Token ||
				hash != b.preview.Hash || req.Proof != b.auth.Proof || (req.JoinProof != nil) != (b.preview.Join != "") ||
				req.JoinProof != nil && (*req.JoinProof != b.join.Proof || r.Header.Get("X-WAVE-Join-Proof") != b.join.Token) {
				w.WriteHeader(403)
				return
			}
			b.preview = sitePreview{}
			b.action = ""
			result, err := b.apply(r.Context(), req)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			switch {
			case errors.Is(err, control.ErrConflict):
				w.WriteHeader(409)
			case err != nil:
				fmt.Printf("SITE_DATABASE action=%s err=%v\n", req.Intent.Action, err)
				w.WriteHeader(403)
			case req.Intent.Action == "site.reserve":
				w.WriteHeader(503) // committed, reply lost
			default:
				w.Write(result)
			}
		default:
			peers.ServeHTTP(w, r)
		}
	})
}

func (b *siteBrowser) apply(ctx context.Context, r control.Request) (json.RawMessage, error) {
	// Refresh the recovery issuer at the point of authorization, not
	// before a potentially slow operator or browser interaction.
	if _, err := b.feeds.Exec(ctx, `UPDATE mesh.stream SET cursor=cursor+1,acknowledged=cursor+1,blocked=false,
 issued_ms=floor(extract(epoch FROM now())*1000),expires_ms=floor(extract(epoch FROM now())*1000)+15000
 WHERE authority_id=$1::text::uuid AND audience='netbranch-admin' AND NOT terminal`, b.issuer); err != nil {
		return nil, err
	}
	tx, e := b.db.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	var serial, issued int64
	q := `UPDATE mesh.network SET generation=generation+1 WHERE singleton RETURNING generation, floor(extract(epoch FROM clock_timestamp())*1000)::bigint`
	if r.Intent.Action == "site.list" || r.Intent.Action == "operation.status" {
		q = `SELECT generation, floor(extract(epoch FROM clock_timestamp())*1000)::bigint FROM mesh.network WHERE singleton`
	}
	if e = tx.QueryRow(ctx, q).Scan(&serial, &issued); e != nil {
		return nil, e
	}
	return control.FixtureSiteOperation(ctx, tx, r, serial, issued, b.joining)
}

func (b *siteBrowser) policy(plan *mesh.Plan) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, e := b.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	e = tx.QueryRow(ctx, `SELECT n.generation FROM mesh.network n JOIN mesh.site s USING(network_id)
 JOIN mesh.gateway_member g USING(site_id) JOIN mesh.machine m USING(site_id,peer_id)
 WHERE s.site_id=$1::text::uuid AND s.status='active' AND g.enabled AND g.health_until>now()
 AND m.enabled AND m.cutoff>now() AND m.generation=g.verified_machine_generation`, plan.Subject.SiteID).Scan(&plan.Generation)
	if e != nil {
		return control.ErrDenied
	}
	return control.FixtureSitePolicy(ctx, tx, plan)
}

func (b *siteBrowser) run(t *testing.T, origin, action string, args siteFields) siteResult {
	t.Helper()
	if args == nil {
		args = siteFields{}
	}
	issue := func(who, session string) siteApproval {
		return siteApproval{Proof: control.Proof{Subject: who, Session: session, Generation: stationID(t)}, Token: exchange.Hash(stationID(t))}
	}
	b.mu.Lock()
	b.origin, b.action = origin, action
	b.auth = issue(b.actor, b.session)
	args["auth"] = b.auth
	if action == "site.enroll" {
		b.join = issue(stationID(t), stationID(t))
		args["join"] = b.join
	}
	b.mu.Unlock()
	args["origin"], args["issuer"], args["action"] = origin, b.issuer, action
	if _, set := args["expect"]; !set {
		args["expect"] = "Operation receipt"
	}
	t.Logf("SITE_STEP origin=%s action=%s", origin, action)
	stationMust(t, b.in.Encode(args))
	var v siteResult
	stationMust(t, b.out.Decode(&v))
	if v.Error != "" {
		t.Fatal(action, v.Error)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.action != "" || b.preview.Hash != "" || !mesh.ValidID(v.Operation) {
		t.Fatal("missing one-use receipt")
	}
	return v
}

func siteDatabase(t *testing.T, role string) *pgxpool.Pool {
	t.Helper()
	raw, e := os.ReadFile("/etc/coordlab/" + role + ".uri")
	stationMust(t, e)
	expected := "postgresql://" + role + "@db.local:5432/coord?sslmode=verify-full&sslrootcert=/etc/coordlab/db-ca.pem&sslcert=/etc/coordlab/" + role + ".crt&sslkey=/etc/coordlab/" + role + ".key"
	if strings.TrimSpace(string(raw)) != expected {
		t.Fatal("unexpected fixture database")
	}
	ips, e := net.LookupHost("db.local")
	if e != nil || len(ips) != 1 || ips[0] != "10.0.2.20" {
		t.Fatal("expected isolated relay")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	db, e := pgxpool.New(ctx, expected)
	stationMust(t, e)
	t.Cleanup(db.Close)
	var ok bool
	stationMust(t, db.QueryRow(ctx, `SELECT current_user::text=$1 AND ssl AND version='TLSv1.3' FROM pg_stat_ssl WHERE pid=pg_backend_pid()`, role).Scan(&ok))
	if !ok {
		t.Fatal("unexpected database channel")
	}
	return db
}

func siteAttest(t *testing.T, action string, revision int64) json.RawMessage {
	t.Helper()
	c := exec.Command("/usr/bin/netbranch-mesh-agent", "-config", stationConfig, "-action", "attest")
	c.Stdin = strings.NewReader(fmt.Sprintf("action=%q\nrevision=%d\noverlay_address=%q\npublic_address=%q\narm=%q\nfault_domain=%q\nevidence_sha256=%q\n", action, revision, overlayLocal, "192.0.2.65", "A", "main", exchange.Hash(action, stationID(t))))
	raw, e := c.Output()
	stationMust(t, e)
	return raw
}

func TestInstalledSiteManager(t *testing.T) {
	if !*siteGuest {
		t.Skip("requires -mesh-site-guest")
	}
	marker, e := os.Lstat("/run/netbranch-qemu-stage01")
	if os.Geteuid() != 0 || e != nil || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 || marker.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Fatal("disposable root guest required")
	}
	vm, e := exec.Command("systemd-detect-virt", "--vm").Output()
	stationMust(t, e)
	if strings.TrimSpace(string(vm)) != "qemu" {
		t.Fatal("QEMU required")
	}
	ctx := t.Context()
	b := &siteBrowser{db: siteDatabase(t, "mesh_runtime"), actor: stationID(t), session: stationID(t)}
	b.feeds = siteDatabase(t, "mesh_feed")
	var cluster string
	stationMust(t, b.db.QueryRow(ctx, `SELECT network_id::text,cluster_id::text,authority_id::text FROM mesh.network CROSS JOIN mesh.authority`).Scan(&b.network, &cluster, &b.issuer))
	p, e := locations(stationConfig)
	stationMust(t, e)
	public, signer, e := ed25519.GenerateKey(rand.Reader)
	stationMust(t, e)
	a, z := "https://arm-a.mesh.test:54001", "https://arm-b.mesh.test:54002"
	c := profile{Contract: mesh.Contract, Version: mesh.SchemaVersion, Role: p.name, Location: "station test", Network: b.network, Cluster: cluster, Authority: stationID(t), HA: true, Origins: []string{a, z}, CA: "/etc/netbranch/station-test.pem", Management: base64.StdEncoding.EncodeToString(public), Interface: "nb4station", MTU: 1380, Port: stationPort, Attempt: 5000, Refresh: 8000, Credential: stationID(t), Subject: stationID(t), Revision: 1}
	for _, path := range []string{stationConfig, p.state, p.runtime, c.CA} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatal("occupied fixture")
		}
	}
	s := &stationDecisions{c: c, manager: b.handler, policy: b.policy, deliver: b.deliver, acknowledge: b.acknowledge}
	caA, startA := stationMember(t, "arm-a.mesh.test", 54001, c, signer, s)
	caB, startB := stationMember(t, "arm-b.mesh.test", 54002, c, signer, s)
	stationMust(t, write(c.CA, append(caA, caB...), 0644, true, 0))
	stationMust(t, write("/run/site-pins/arm-a.mesh.test.pem", caA, 0644, true, 0))
	stationMust(t, write("/run/site-pins/arm-b.mesh.test.pem", caB, 0644, true, 0))
	startA()
	startB()
	browser := exec.CommandContext(ctx, "runuser", "-u", "site-browser", "--", "env", "-i", "PATH=/usr/bin:/bin", "HOME=/run/site-browser", "XDG_RUNTIME_DIR=/run/site-browser", "DISPLAY=:71", "dbus-run-session", "--", "python3", "-IB", "browser.py")
	browser.Stderr = os.Stderr
	in, e := browser.StdinPipe()
	stationMust(t, e)
	out, e := browser.StdoutPipe()
	stationMust(t, e)
	stationMust(t, browser.Start())
	t.Cleanup(func() { _ = in.Close(); _ = browser.Wait() })
	b.in = json.NewEncoder(in)
	b.out = json.NewDecoder(out)
	plan := b.run(t, a, "site.plan", siteFields{"mismatch": true, "fields": siteFields{"slug": "station1", "label": "Q16", "location_label": "Station", "entry_origin": "https://station1.example.org", "private_zone": "station1.wavenet.lan", "resolver_a": "172.29.1.2", "resolver_b": "172.29.1.3"}})
	c.Site = plan.Site
	if plan.Revision != 1 || !mesh.ValidID(c.Site) {
		t.Fatal("site plan")
	}
	reserve := b.run(t, z, "site.reserve", siteFields{"site": c.Site, "revision": 1, "fields": siteFields{"service": "172.29.1.0/24", "return": "10.123.1.0/24"}, "expect": "Outcome unknown"})
	recovered := b.run(t, z, "operation.status", nil)
	if recovered.Recovered != reserve.Operation || recovered.Site != reserve.Operation || recovered.PriorHash != reserve.Hash || len(reserve.Hash) != 64 {
		t.Fatal("interrupted operation unresolved")
	}
	t.Log("SITE_RECOVERY reservation committed once and recovered at B")
	b.joining = control.Authority{Contract: mesh.Contract, Version: mesh.SchemaVersion, ID: c.Authority, SiteID: c.Site, DeploymentID: stationID(t), OrgID: stationID(t), Issuer: "https://station1.example.org", LoginOrigin: "https://login.station1.example.org", AdminOrigin: "https://admin.station1.example.org", JWKSURL: "https://keys.station1.example.org/.well-known/jwks.json", JWKSEpoch: 1, JWKSDigest: exchange.Hash(stationID(t)), AdminStream: stationID(t), AdminEpoch: 1, CLIStream: stationID(t), CLIEpoch: 1, ValidUntil: time.Now().Add(time.Hour).UnixMilli()}
	b.joining.Decision.SigningSHA256 = exchange.Hash(stationID(t))
	revision := b.run(t, a, "site.enroll", siteFields{"site": c.Site, "revision": 2, "fields": siteFields{"authority_id": c.Authority, "trust_sha256": b.joining.Digest()}}).Revision
	s.c = c
	s.lan = newStationLAN(t)
	s.setup(t)
	stationMust(t, save(stationConfig, c, true))
	run := func(origin, action string, fields siteFields) {
		t.Helper()
		args := siteFields{"site": c.Site, "revision": revision, "fields": fields}
		if strings.HasPrefix(action, "gateway.") {
			args["signed"] = siteAttest(t, action, revision)
		}
		if action == "service.publish" {
			args["button"] = "Prepare OpenSSH ingress"
		}
		if action == "service.withdraw" {
			args["button"] = "Prepare withdrawal"
		}
		v := b.run(t, origin, action, args)
		if v.Revision != revision+1 || v.Site != c.Site {
			t.Fatal("wrong site revision", action, v.Revision)
		}
		revision = v.Revision
	}
	transition := func(origin, status string) { t.Helper(); run(origin, "site.transition", siteFields{"status": status}) }
	list := func(origin, visible string) {
		t.Helper()
		b.run(t, origin, "site.list", siteFields{"visible": visible, "expect": "Listed"})
	}
	run(z, "gateway.register", nil)
	transition(a, "installed")
	// The fixture seeds the machine decision. The installed agent must
	// authenticate each revision independently before traffic can pass.
	_, e = b.db.Exec(ctx, `INSERT INTO mesh.machine(machine_id,authority_id,site_id,peer_id,credential_sha256,approval_sha256,sequence,cutoff,enabled)
 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5,$6,1,now()+interval '10 minutes',true)`, s.registration["machine_id"], c.Authority, c.Site, s.registration["peer_id"], exchange.Hash(c.Credential), exchange.Hash(stationID(t)))
	stationMust(t, e)
	run(z, "gateway.verify", nil)
	transition(a, "verified")
	transition(z, "active")
	list(a, "credential generation 1 · verified generation 1")

	service := func(action string) { t.Helper(); stationMust(t, exec.Command("systemctl", action, stationUnit).Run()) }
	t.Cleanup(func() { _ = exec.Command("systemctl", "stop", stationUnit).Run() })
	var prior uint64
	installed := func(ssh bool) mesh.SignedTopology {
		t.Helper()
		end := time.Now().Add(22 * time.Second)
		for time.Now().Before(end) {
			var output bytes.Buffer
			var v status
			if p.control("status", "", "", nil, &output) == nil && json.Unmarshal(output.Bytes(), &v) == nil && v.Installed && v.Serial > prior && v.State == "installed" {
				s.mu.Lock()
				snap := s.applied[v.Serial]
				s.mu.Unlock()
				if snap.Plan.Serial == v.Serial && ((!ssh && len(snap.Plan.OpenSSH) == 0) || (ssh && len(snap.Plan.OpenSSH) == 1 && snap.Plan.OpenSSH[0] == netip.MustParseAddr(siteA))) {
					prior = v.Serial
					return snap
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("no matching signed plan installed")
		return mesh.SignedTopology{}
	}
	service("start")
	first := installed(false)
	stationDatagram(t, s.lan.local, s.lan.peer, 64, true)
	service("stop")
	c.Credential = stationID(t)
	c.Revision++
	stationMust(t, save(stationConfig, c, false))
	s.mu.Lock()
	s.c = c
	s.mu.Unlock()
	_, e = b.db.Exec(ctx, `UPDATE mesh.machine SET generation=2,sequence=2,credential_sha256=$1 WHERE site_id=$2::text::uuid AND generation=1`, exchange.Hash(c.Credential), c.Site)
	stationMust(t, e)
	list(z, "credential generation 2 · verified generation 1")
	run(a, "gateway.verify", nil)
	list(z, "credential generation 2 · verified generation 2")
	service("start")
	next := installed(false)
	if next.GrantGeneration == first.GrantGeneration || next.Session.SessionID == first.Session.SessionID {
		t.Fatal("rotation reused grant")
	}
	t.Log("SITE_ROTATION generation 1 to 2 visible and reverified, fresh installed session")
	sshd := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", "/etc/site-ssh/server")
	sshd.Stderr = os.Stderr
	inStationNS(t, s.lan.lan, func() { stationMust(t, sshd.Start()) })
	t.Cleanup(func() { _ = sshd.Process.Kill(); _ = sshd.Wait() })
	login := func(want bool) {
		t.Helper()
		// Application traffic in both directions proves a failing login is
		// not explained by the whole station or remote transport being down.
		stationDatagram(t, s.lan.local, s.lan.peer, 64, true)
		stationDatagram(t, s.lan.visitor, s.lan.local, 64, true)
		var output []byte
		var err error
		inStationNS(t, s.lan.wan, func() {
			output, err = exec.Command("/usr/bin/ssh", "-F", "/etc/site-ssh/client", "station-service").CombinedOutput()
		})
		if want {
			if err != nil || strings.TrimSpace(string(output)) != "site-operator" {
				t.Fatal("approved login", err, string(output))
			}
		} else if err == nil || !strings.Contains(strings.ToLower(string(output)), "timed out") {
			t.Fatal("expected effective firewall denial", err, string(output))
		}
		stationDatagram(t, s.lan.visitor, s.lan.local, 64, true)
		t.Logf("SITE_OPENSSH allowed=%v unrelated_udp=live plan=%d", want, prior)
	}
	login(false)
	list(a, "active")
	run(a, "service.publish", siteFields{"destination": siteA, "dns_name": "host.station1.wavenet.lan"})
	stationMust(t, p.control("connect", "", "", nil, io.Discard))
	installed(true)
	login(true)
	list(z, "172.29.1.9:22/tcp")
	run(z, "service.withdraw", nil)
	stationMust(t, p.control("connect", "", "", nil, io.Discard))
	installed(false)
	login(false)
	list(a, "0 service rules")
	transition(z, "draining")
	s.mu.Lock()
	s.denied = true
	s.mu.Unlock()
	if p.control("connect", "", "", nil, io.Discard) == nil {
		t.Fatal("draining site renewed")
	}
	s.lan.denied(t, "draining")
	service("stop")
	transition(a, "pending_isolation")
	run(z, "gateway.isolate", nil)
	transition(a, "retired")
	list(z, "retired")
	b.run(t, z, "site.rename", siteFields{"site": c.Site, "revision": revision, "fields": siteFields{"label": "Frozen", "location_label": "Station"}, "expect": "Revision or allocation conflict."})
	var frozen bool
	stationMust(t, b.db.QueryRow(ctx, `SELECT s.status='retired' AND s.retired_at IS NOT NULL AND NOT a.active
 AND NOT g.enabled AND g.isolated_at IS NOT NULL AND p.revoked AND NOT m.enabled
 AND EXISTS (SELECT FROM mesh.plan_delivery d WHERE d.peer_id=p.peer_id AND d.applied_serial>0 AND d.applied_digest IS NOT NULL)
 AND NOT EXISTS (SELECT FROM mesh.network_grant ng WHERE ng.peer_id=p.peer_id AND NOT ng.terminal)
 AND (SELECT count(*) FROM mesh.prefix x WHERE x.site_id=s.site_id AND retired)=2
 AND (SELECT count(*) FROM mesh.key_reservation WHERE peer_id=p.peer_id)=3
 AND (SELECT count(*) FROM mesh.service x WHERE x.site_id=s.site_id AND NOT exposed)=1
 AND (SELECT count(*) FROM mesh.operation WHERE resource=s.site_id AND action='site.reserve')=1
 FROM mesh.site s JOIN mesh.authority a USING(site_id) JOIN mesh.gateway_member g USING(site_id)
 JOIN mesh.peer p USING(site_id,peer_id) JOIN mesh.machine m USING(site_id,peer_id)
 WHERE s.site_id=$1::text::uuid`, c.Site).Scan(&frozen))
	if !frozen {
		t.Fatal("retirement tombstones missing")
	}
	t.Log("SITE_BROWSER_PASS origins=2 activated=1 retired=1 reserved_prefixes=2 reserved_keys=3")
}

// The issuer and stream are disposable fixtures. Stage the delivered grant
// and challenge before returning the signed topology. Only the production
// mesh.apply_plan transaction may renew the elected gateway's health.
func (b *siteBrowser) deliver(s mesh.SignedTopology, g mesh.PeerGrant) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	receipt, e := s.Receipt()
	if e != nil || g.Generation != s.GrantGeneration || g.PeerID != s.PeerID || g.Cutoff < s.Plan.Deadline*1000 {
		return control.ErrDenied
	}
	if _, e = b.feeds.Exec(ctx, `UPDATE mesh.stream SET cursor=$2,acknowledged=$2,digest=$3,blocked=false,
 issued_ms=floor(extract(epoch FROM now())*1000),expires_ms=floor(extract(epoch FROM now())*1000)+15000
 WHERE authority_id=$1::text::uuid AND audience='netbranch-cli' AND cursor<$2 AND NOT terminal`, s.AuthorityID, s.Cursor, receipt.Digest); e != nil {
		return e
	}
	tx, e := b.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `UPDATE mesh.network_grant SET terminal=true WHERE peer_id=$1::text::uuid AND generation<>$2::text::uuid AND NOT terminal`, s.PeerID, g.Generation); e != nil {
		return e
	}
	// A new synthetic grant receives an independent operation. Fetching a
	// second map for it can neither modify nor extend the existing cutoff.
	_, e = tx.Exec(ctx, `WITH fresh AS (
 INSERT INTO mesh.operation(operation_id,authority_id,actor_ref,action,resource,expected_revision,
 request_sha256,decision_id,proof_sha256,decision_sha256,issued_ms,expires_ms,result,generation)
 VALUES($1::text::uuid,$2::text::uuid,$3,'fixture.grant',$4::text::uuid,0,$5,$1::text::uuid,$5,$5,
 floor(extract(epoch FROM now())*1000),floor(extract(epoch FROM now())*1000)+4000,'{}',$6)
 ON CONFLICT (operation_id) DO NOTHING RETURNING operation_id)
 INSERT INTO mesh.network_grant(authority_id,org_id,actor_ref,generation,peer_id,wireguard_key,issued_at,cutoff,operation_id)
 SELECT a.authority_id,a.org_id,$3,f.operation_id,p.peer_id,p.wireguard_key,now(),$7::timestamptz,f.operation_id
 FROM fresh f CROSS JOIN mesh.peer p JOIN mesh.authority a USING(site_id)
 WHERE a.active AND a.authority_id=$2::text::uuid AND p.peer_id=$4::text::uuid AND NOT p.revoked`,
		g.Generation, s.AuthorityID, exchange.Hash(s.PeerID), s.PeerID, exchange.Hash(g.Generation), s.Plan.Generation, time.UnixMilli(g.Cutoff))
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO mesh.plan_delivery AS prior(peer_id,authority_id,grant_generation,network_generation,
 serial,epoch,cursor,origin,boot_id,session_id,digest,challenge,deadline)
 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6,$7,$8,$9::text::uuid,$10::text::uuid,$11,$12,$13)
 ON CONFLICT (peer_id) DO UPDATE SET grant_generation=excluded.grant_generation,network_generation=excluded.network_generation,
 serial=excluded.serial,epoch=excluded.epoch,cursor=excluded.cursor,origin=excluded.origin,boot_id=excluded.boot_id,
 session_id=excluded.session_id,digest=excluded.digest,challenge=excluded.challenge,deadline=excluded.deadline
 WHERE prior.serial<excluded.serial AND prior.network_generation<=excluded.network_generation`,
		s.PeerID, s.AuthorityID, g.Generation, s.Plan.Generation, s.Plan.Serial, s.Epoch, s.Cursor, s.Origin, s.Session.BootID, s.Session.SessionID,
		receipt.Digest, receipt.Challenge, time.Unix(s.Plan.Deadline, 0))
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (b *siteBrowser) acknowledge(s mesh.SignedTopology, r mesh.PlanReceipt) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	key, e := base64.StdEncoding.DecodeString(s.Plan.Subject.Key)
	if e != nil {
		return e
	}
	var accepted bool
	e = b.db.QueryRow(ctx, `SELECT mesh.apply_plan($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,
 $6::text::uuid,$7::text::uuid,$8,$9,$10)`, s.PeerID, s.AuthorityID, s.GrantGeneration, hex.EncodeToString(key), s.Origin,
		s.Session.BootID, s.Session.SessionID, r.Serial, r.Digest, r.Challenge).Scan(&accepted)
	if e != nil {
		return e
	}
	if !accepted {
		return control.ErrDenied
	}
	fmt.Printf("SITE_APPLIED serial=%d generation=%d ingress=%d\n", r.Serial, s.Plan.Generation, len(s.Plan.OpenSSH))
	return nil
}
