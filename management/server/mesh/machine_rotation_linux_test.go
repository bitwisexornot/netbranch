// machine_rotation_linux_test.go|management/server/mesh/machine_rotation_linux_test.go|rev 5.0.0
//go:build integration && linux && !android

package mesh

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/google/uuid"
)

// Run before bootstrap on a disposable empty store. This exercises the real
// writer transaction and its constraints. The listener tests own the signed
// exchanges. The approval inputs here are local test values.
func TestMachineRotation(t *testing.T) {
	s, ctx := labOpen(t)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := tx.Exec(ctx, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec(ddl("schema.sql"))
	id := uuid.NewString
	a := Authority{ID: id(), OrgID: id(), SiteID: id(), ValidUntil: time.Now().Add(time.Minute).UnixMilli()}
	p := Credential{NetworkID: s.c.NetworkID, AuthorityID: a.ID, SiteID: a.SiteID, PeerID: id(), MachineID: id(),
		CredentialID: id(), Subject: id(), OperationID: id(), Revision: 1, Action: "machine_enroll", Expires: a.ValidUntil}
	install, address := id(), "100.90.0.2"
	wg, signal, attest := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	exec(`INSERT INTO mesh.network(network_id,cluster_id,contract,schema_version,schema_sha256,
 installation_sha256,bootstrap_id,bootstrap_digest,overlay)
 VALUES($1::text::uuid,gen_random_uuid(),'netbranch-5.0',5,repeat('1',64),repeat('2',64),
 gen_random_uuid(),repeat('3',64),'100.90.0.0/16')`, p.NetworkID)
	exec(`INSERT INTO mesh.site(site_id,network_id,slug,label,location_label,entry_origin,private_zone,
 resolver_a,resolver_b,status,revision,last_operation) SELECT $1::text::uuid,network_id,'test','Test','Test',
 'https://site.example','test.example','100.90.0.3','100.90.0.4','active',1,$2::text::uuid FROM mesh.network`, p.SiteID, p.OperationID)
	exec(`INSERT INTO mesh.authority(authority_id,site_id,deployment_id,org_id,issuer,login_origin,admin_origin,
 jwks_url,trust_sha256,signer_sha256,jwks_epoch,jwks_sha256,valid_until)
 SELECT $1::text::uuid,site_id,gen_random_uuid(),$2::text::uuid,'https://issuer.example','https://login.example',
 'https://admin.example','https://issuer.example/keys',$3,repeat('4',64),1,repeat('5',64),
 clock_timestamp()+interval '1 minute' FROM mesh.site`, a.ID, a.OrgID, a.Digest())
	exec(`INSERT INTO mesh.peer(peer_id,site_id,installation_id,kind,overlay_address,wireguard_key,signal_key)
 SELECT $1::text::uuid,site_id,$2::text::uuid,'gateway',$3::text::inet,$4,$5 FROM mesh.site`, p.PeerID, install, address, wg, signal)
	exec(`INSERT INTO mesh.gateway_member(gateway_id,site_id,peer_id,arm,fault_domain,public_address,attestation_key)
 SELECT gen_random_uuid(),site_id,peer_id,'A','test','192.0.2.1',$1 FROM mesh.peer`, attest)
	raw, _ := hex.DecodeString(attest)
	r := machineRequest{Cursor: 1, Digest: strings.Repeat("6", 64), Proof: exchange.SHA256(raw),
		Scope: exchange.Hash(network.Contract, "machine", p.NetworkID, a.ID, p.SiteID, p.PeerID, p.MachineID, install, wg, signal)}
	now := time.Now().UnixMilli()
	exec(`INSERT INTO mesh.stream(authority_id,audience,stream_id,epoch,cursor,digest,issued_ms,expires_ms,acknowledged,blocked)
 SELECT authority_id,'netbranch-cli',gen_random_uuid(),1,1,$1,$2,$3,1,false FROM mesh.authority`, r.Digest, now, now+15000)
	state := machineState{Active: true}
	prepare := func(seq int64) {
		state.Decision, state.Sequence = id(), seq
		state.Hash, r.Intent = exchange.Hash(id()), exchange.Hash(p.OperationID)
		state.Issued = time.Now().UnixMilli()
		state.Expires = state.Issued + 2000
	}
	apply := func(name string) network.PeerGrant {
		t.Helper()
		grant, e := bindMachineTx(ctx, tx, p, a, r, state, exchange.Hash(id()), wg, address)
		if e != nil {
			t.Fatalf("%s: %v", name, e)
		}
		exec("SET CONSTRAINTS ALL IMMEDIATE; SET CONSTRAINTS ALL DEFERRED")
		return grant
	}
	reject := func(name string, change func()) {
		t.Helper()
		before, request, decision := p, r, state
		exec("SAVEPOINT rejected")
		change()
		_, e := bindMachineTx(ctx, tx, p, a, r, state, exchange.Hash(id()), wg, address)
		if !errors.Is(e, ErrConflict) {
			t.Fatalf("%s: expected conflict, got %v", name, e)
		}
		exec("ROLLBACK TO rejected; RELEASE rejected")
		p, r, state = before, request, decision
	}
	original := p.CredentialID
	prepare(1)
	apply("enroll")
	exec(`UPDATE mesh.gateway_member SET enabled=true,health_until=clock_timestamp()+interval '30 seconds',
 observed_revision=1,verified_machine_generation=1`)
	p.Action, p.OperationID = "machine_connect", id()
	prepare(2)
	apply("reconnect")
	p.CredentialID, p.Revision, p.OperationID = id(), 2, id()
	prepare(3)
	reject("generation gap", func() { p.Revision++ })
	reject("same credential", func() { p.CredentialID = original })
	reject("subject", func() { p.Subject = id() })
	reject("scope", func() { r.Scope = exchange.Hash(id()) })
	reject("attestation", func() { r.Proof = exchange.Hash(id()) })
	reject("sequence", func() { state.Sequence = 2 })
	reject("disabled", func() { exec("UPDATE mesh.machine SET enabled=false") })
	reject("withdrawn", func() { exec("UPDATE mesh.network_grant SET terminal=true") })
	reject("missing history", func() { exec("DELETE FROM mesh.credential_history") })
	// A late failure must roll back the CAS, new history and prior grant retirement.
	reject("duplicate decision", func() {
		if e := tx.QueryRow(ctx, "SELECT generation::text FROM mesh.network_grant WHERE NOT terminal").Scan(&state.Decision); e != nil {
			t.Fatal(e)
		}
	})
	prepare(3)
	grant := apply("rotate")
	state.Issued = time.Now().UnixMilli()
	state.Expires = state.Issued + 2000
	if again := apply("recover"); again != grant {
		t.Fatal("recovery changed the grant")
	}
	reject("unrelated receipt", func() { p.OperationID = id() })
	reject("expired receipt", func() { exec("UPDATE mesh.machine SET cutoff=clock_timestamp()") })
	reject("stale", func() { p.CredentialID, p.Revision, state.Sequence = original, 1, 4 })
	reject("retired reuse", func() { p.CredentialID, p.Revision, state.Sequence = original, 3, 4 })
	p.OperationID = id()
	prepare(4)
	apply("successor reconnect")
	var ok bool
	err = tx.QueryRow(ctx, `SELECT m.enabled AND m.generation=2 AND m.revocation_floor=1 AND m.sequence=4
 AND g.verified_machine_generation=1 AND (SELECT count(*)=2 FROM mesh.credential_history)
 AND (SELECT count(*)=4 FROM mesh.operation) AND (SELECT count(*)=4 FROM mesh.outbox)
 AND (SELECT count(*)=4 AND count(*) FILTER (WHERE NOT terminal)=1 FROM mesh.network_grant)
 FROM mesh.machine m JOIN mesh.gateway_member g USING(peer_id,site_id)`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("generation, history, receipts or prior verification changed", err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("MACHINE_ROTATION writer=1 enroll=1 reconnect=2 rotate=1 recovered=1 denied=14 history=2 operations=4 outbox=4 rollback=1")
}
