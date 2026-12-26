// machine.go|management/server/authority/machine.go|rev 4.3.0
package authority

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/bitwisexornot/netbranch/shared/machine"
)

// MachineSession exists only for a single proved RPC. It cannot be recovered
// by supplying a WireGuard key, a human token, or a different grant generation.
type MachineSession struct {
	store             *Store
	key               string
	generation, login int64
}
type machineContext struct{}

func (m *MachineSession) Bind(ctx context.Context) context.Context {
	return context.WithValue(ctx, machineContext{}, m)
}
func Machine(ctx context.Context) *MachineSession {
	m, _ := ctx.Value(machineContext{}).(*MachineSession)
	return m
}

const siteMachine = `EXISTS(SELECT FROM authority_site a CROSS JOIN authority_deployment d
 WHERE a.tenant=$2 AND a.issuer=$3 AND a.version=2 AND d.active AND d.config_digest=$4 AND NOT pg_is_in_recovery())`

func (s *Store) ProveMachine(ctx context.Context, method, key, server string, body []byte, proof, authKey, sshKey string) (*MachineSession, error) {
	if s == nil || s.Version() != 2 || !s.profile.Placed() || proof == "" {
		return nil, ErrDenied
	}
	db := s.db.Statement.ConnPool
	var g machine.Grant
	var floor int64
	e := db.QueryRowContext(ctx, `SELECT site,common_name,ca_pem,leaf_sha256,generation,login_ns,proof_floor
 FROM authority_machine_grants WHERE peer_key=$1 AND `+siteMachine+` AND
 ($5 IN ('Sync','SyncMeta') OR (auth_pub_key=$6 AND ssh_key=$7))`, key, s.tenant, s.issuer, s.profile.Digest, method, authKey, sshKey).
		Scan(&g.Site, &g.Name, &g.CA, &g.SHA256, &g.Generation, &g.LoginNS, &floor)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, ErrDenied
	}
	if e != nil {
		return nil, ErrUnavailable
	}
	stamp, e := g.Verify(method, key, server, body, proof, time.Now())
	if e != nil || stamp <= floor {
		return nil, ErrDenied
	}
	// The conditional update is the cluster-wide replay boundary. It serializes
	// with a concurrent operator action even when the proof is verified on B.
	query := `UPDATE authority_machines SET login_ns=$7,sync_ns=0,meta_ns=0 WHERE peer_key=$1 AND ` + siteMachine +
		` AND generation=$5 AND enabled AND login_ns=$6 AND proof_floor<$7 AND login_ns<$7`
	if method == machine.Sync {
		query = `UPDATE authority_machines SET sync_ns=$7 WHERE peer_key=$1 AND ` + siteMachine +
			` AND generation=$5 AND enabled AND login_ns=$6 AND login_ns>0 AND sync_ns=0`
	}
	if method == machine.SyncMeta {
		query = `UPDATE authority_machines SET meta_ns=$7 WHERE peer_key=$1 AND ` + siteMachine +
			` AND generation=$5 AND enabled AND login_ns=$6 AND login_ns>0 AND sync_ns>0 AND sync_ns<$7 AND meta_ns<$7`
	}
	r, e := db.ExecContext(ctx, query, key, s.tenant, s.issuer, s.profile.Digest, g.Generation, g.LoginNS, stamp)
	if e != nil {
		return nil, ErrUnavailable
	}
	if !changedOne(r, e) {
		return nil, ErrDenied
	}
	if method == machine.Login {
		g.LoginNS = stamp
	}
	return &MachineSession{s, key, g.Generation, g.LoginNS}, nil
}
func (m *MachineSession) Check(ctx context.Context, key string) error {
	if m == nil || m.key != key {
		return ErrDenied
	}
	s := m.store
	var enabled bool
	e := s.db.Statement.ConnPool.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM authority_machine_grants WHERE
 peer_key=$1 AND `+siteMachine+` AND generation=$5 AND login_ns=$6)`, key, s.tenant, s.issuer, s.profile.Digest, m.generation, m.login).Scan(&enabled)
	if e != nil {
		return ErrUnavailable
	}
	if !enabled {
		return ErrDenied
	}
	return nil
}
