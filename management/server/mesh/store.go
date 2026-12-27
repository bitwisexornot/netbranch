// store.go|management/server/mesh/store.go|rev 5.0.0
package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"embed"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

//go:embed schema.sql events.sql feed/schema.sql
var sqlFiles embed.FS

func ddl(file string) string {
	raw, err := sqlFiles.ReadFile(file)
	if err != nil {
		panic("missing embedded schema")
	}
	return string(raw)
}

func SchemaDigest() string {
	return exchange.Hash(network.Contract, "schema", ddl("schema.sql"), ddl("events.sql"), ddl("feed/schema.sql"))
}

type Store struct {
	c           Config
	db, events  *pgxpool.Pool
	redis       *redis.Client
	topologyKey ed25519.PrivateKey
	peerMu      sync.RWMutex
	closed      bool
}

func (s *Store) Close() {
	// Shutdown can force-close a slow TLS connection while its handler
	// is finishing. Drain these handlers before erasing the signer.
	s.peerMu.Lock()
	s.closed = true
	clear(s.topologyKey)
	s.peerMu.Unlock()
	if s.redis != nil {
		_ = s.redis.Close()
	}
	if s.db != nil {
		s.db.Close()
	}
	if s.events != nil {
		s.events.Close()
	}
}

func dbError(err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrConflict
	case errors.As(err, &pg):
		switch pg.Code {
		case "23505", "23P01", "23514", "23503", "40001", "40P01":
			return ErrConflict
		case "42501":
			return ErrDenied
		case "22023", "22P02":
			return ErrInvalid
		}
	}
	return ErrUnavailable
}
func openDB(ctx context.Context, u *url.URL, role string, owner bool) (*pgxpool.Pool, error) {
	cfg, e := pgxpool.ParseConfig(u.String())
	if e != nil || len(cfg.ConnConfig.Fallbacks) > 0 || cfg.ConnConfig.TLSConfig == nil ||
		cfg.ConnConfig.TLSConfig.InsecureSkipVerify || cfg.ConnConfig.TLSConfig.RootCAs == nil ||
		cfg.ConnConfig.User != u.User.Username() || !owner && cfg.ConnConfig.User != role {
		return nil, ErrInvalid
	}
	cfg.ConnConfig.ConnectTimeout = 3 * time.Second
	cfg.ConnConfig.TLSConfig.MinVersion = tls.VersionTLS13
	cfg.ConnConfig.RuntimeParams = map[string]string{"search_path": "pg_catalog", "statement_timeout": "4000", "lock_timeout": "1500", "idle_in_transaction_session_timeout": "5000", "application_name": "netbranch-mesh"}
	cfg.MaxConns = 16
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		var ok bool
		err := c.QueryRow(ctx, `SELECT current_user=$1::text AND session_user=current_user AND NOT r.rolsuper AND NOT r.rolbypassrls
 AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT pg_is_in_recovery()
 AND current_setting('transaction_read_only')='off' AND current_setting('server_encoding')='UTF8'
 AND current_setting('server_version_num')::int BETWEEN 170011 AND 179999
 AND current_setting('full_page_writes')='on' AND current_setting('fsync')='on'
 AND current_setting('synchronous_commit') IN ('on','remote_apply')
 AND current_setting('password_encryption')='scram-sha-256'
 AND (pg_has_role(current_user,d.datdba,'MEMBER')=$2::boolean)
 AND ($2 OR (NOT has_database_privilege(current_user,d.oid,'CREATE')
  AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid)))
 FROM pg_roles r,pg_database d WHERE r.rolname=current_user AND d.datname=current_database()`, u.User.Username(), owner).Scan(&ok)
		if err != nil || !ok {
			return ErrDenied
		}
		return nil
	}
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, ErrInvalid
	}
	if db.Ping(ctx) != nil {
		db.Close()
		return nil, ErrUnavailable
	}
	return db, nil
}

func Open(ctx context.Context, c Config, owner bool) (*Store, error) {
	m, e := endpoint(c.Management, "postgresql")
	if e != nil {
		return nil, e
	}
	v, e := endpoint(c.Events, "postgresql")
	if e != nil || v.Path == m.Path {
		return nil, ErrInvalid
	}
	s := &Store{c: c}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	if c.TopologyPin != "" {
		s.topologyKey, e = signingKey(c.TopologyKeyFile, c.TopologyPin)
		if e != nil {
			return nil, e
		}
	}
	if s.db, e = openDB(ctx, m, "mesh_runtime", owner); e != nil {
		return nil, e
	}
	if s.events, e = openDB(ctx, v, "mesh_events", owner); e != nil {
		return nil, e
	}
	if c.HA {
		u, err := endpoint(c.Redis, "rediss")
		if err != nil {
			return nil, err
		}
		pool, err := roots(c.RedisCA, "")
		if err != nil {
			return nil, err
		}
		password, present := u.User.Password()
		if !present || password == "" || u.User.Username() == "default" {
			return nil, ErrInvalid
		}
		s.redis = redis.NewClient(&redis.Options{Addr: u.Host, Username: u.User.Username(), Password: password,
			TLSConfig:       &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: u.Hostname()},
			DisableIdentity: true, MaxRetries: -1, PoolSize: 8, ContextTimeoutEnabled: true,
			DialTimeout: 2 * time.Second, WriteTimeout: time.Second, ReadTimeout: time.Second})
	}
	ok = true
	return s, nil
}
func (s *Store) redisKey() string { return "netbranch-5.0:" + s.c.ClusterID + ":binding" }
func (s *Store) checkRedis(ctx context.Context, allowEmpty bool) error {
	if !s.c.HA {
		return nil
	}
	if s.redis == nil {
		return ErrUnavailable
	}
	for _, k := range []string{"appendonly", "appendfsync", "maxmemory-policy"} {
		m, e := s.redis.ConfigGet(ctx, k).Result()
		if e != nil || len(m) != 1 {
			return ErrUnavailable
		}
		if k == "appendonly" && m[k] != "yes" || k == "appendfsync" && m[k] != "always" || k == "maxmemory-policy" && m[k] != "noeviction" {
			return ErrDenied
		}
	}
	role, e := s.redis.Info(ctx, "replication").Result()
	if e != nil || !strings.Contains(role, "role:master\r\n") {
		return ErrUnavailable
	}
	key := s.redisKey()
	v, e := s.redis.Get(ctx, key).Result()
	if errors.Is(e, redis.Nil) && allowEmpty {
		n, e := s.redis.DBSize(ctx).Result()
		if e == nil && n == 0 {
			return nil
		}
		return ErrForeign
	}
	if e != nil {
		return ErrUnavailable
	}
	if v != s.c.fingerprint() {
		return ErrForeign
	}
	ttl, e := s.redis.PTTL(ctx, key).Result()
	if e != nil || ttl != -1 {
		return ErrForeign
	}
	return nil
}
func (s *Store) bindRedis(ctx context.Context) error {
	if !s.c.HA {
		return nil
	}
	// A dedicated store. Never claim a Redis database that already contains
	// another key. A retry may only observe the exact existing binding.
	n, e := s.redis.Eval(ctx, `if redis.call('GET',KEYS[1])==ARGV[1] then return 1 end
 if redis.call('DBSIZE')~=0 then return 0 end
 redis.call('SET',KEYS[1],ARGV[1],'NX')
 return 1`, []string{s.redisKey()}, s.c.fingerprint()).Int()
	if e != nil {
		return ErrUnavailable
	}
	if n != 1 {
		return ErrForeign
	}
	return s.checkRedis(ctx, false)
}

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *Store) matches(ctx context.Context, q queryer, events bool) error {
	var ok bool
	var e error
	if events {
		e = q.QueryRow(ctx, `SELECT contract='netbranch-5.0' AND schema_version=5 AND network_id::text=$1 AND installation_sha256=$2 AND NOT pg_is_in_recovery() FROM mesh_events.installation WHERE singleton`, s.c.NetworkID, s.c.fingerprint()).Scan(&ok)
	} else {
		e = q.QueryRow(ctx, `SELECT contract='netbranch-5.0' AND schema_version=5 AND network_id::text=$1 AND installation_sha256=$2
 AND cluster_id::text=$3 AND schema_sha256=$4 AND NOT pg_is_in_recovery()
 AND EXISTS(SELECT FROM mesh.operation o WHERE o.operation_id=n.bootstrap_id AND o.request_sha256=n.bootstrap_digest)
 AND (SELECT count(*) FROM pg_trigger WHERE (tgrelid,tgname) IN (
 ('mesh.operation'::regclass,'check_deadline'),('mesh.operation'::regclass,'audit_change'),('mesh.site'::regclass,'site_fence'),
 ('mesh.stream'::regclass,'stream_fence'),('mesh.authority'::regclass,'issuer_fence')) AND tgenabled IN ('O','A'))=5
 FROM mesh.network n WHERE singleton`, s.c.NetworkID, s.c.fingerprint(), s.c.ClusterID, SchemaDigest()).Scan(&ok)
	}
	if e != nil || !ok {
		return ErrForeign
	}
	return nil
}
func (s *Store) Verify(ctx context.Context) error {
	if e := s.matches(ctx, s.db, false); e != nil {
		return e
	}
	if e := s.matches(ctx, s.events, true); e != nil {
		return e
	}
	return s.checkRedis(ctx, false)
}

// Deliver a durable outbox row across the separate events DB boundary. The
// second writer never gets credentials or raw subjects. Retries compare the
// original receipt before acknowledging an already committed event.
func (s *Store) deliver(ctx context.Context) (bool, error) {
	var id, lease, authority, actor, action, resource, request, decision string
	var generation int64
	var at time.Time
	err := s.db.QueryRow(ctx, `WITH picked AS (
 SELECT operation_id FROM mesh.outbox WHERE delivered_at IS NULL AND next_attempt<=clock_timestamp()
 AND (lease_until IS NULL OR lease_until<clock_timestamp()) ORDER BY next_attempt,operation_id LIMIT 1 FOR UPDATE SKIP LOCKED
 ), claimed AS (
 UPDATE mesh.outbox b SET lease_id=gen_random_uuid(),lease_until=clock_timestamp()+interval '10 seconds',attempts=attempts+1
 FROM picked p WHERE p.operation_id=b.operation_id RETURNING b.operation_id,b.lease_id)
 SELECT o.operation_id::text,c.lease_id::text,o.authority_id::text,o.actor_ref::text,o.action,o.resource::text,o.generation,
 o.request_sha256::text,o.decision_sha256::text,o.committed_at FROM claimed c JOIN mesh.operation o USING(operation_id)`).
		Scan(&id, &lease, &authority, &actor, &action, &resource, &generation, &request, &decision, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	args := []any{id, s.c.NetworkID, authority, actor, action, resource, generation, request, decision, at}
	_, err = s.events.Exec(ctx, `INSERT INTO mesh_events.audit(operation_id,network_id,authority_id,actor_ref,action,resource,generation,
 request_sha256,decision_sha256,committed_at) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6::text::uuid,$7,$8,$9,$10)
 ON CONFLICT(operation_id) DO NOTHING`, args...)
	if err != nil {
		return false, ErrUnavailable
	}
	var ok bool
	err = s.events.QueryRow(ctx, `SELECT (network_id,authority_id,actor_ref,action,resource,generation,request_sha256,decision_sha256,committed_at)=
 ($2::text::uuid,$3::text::uuid,$4,$5,$6::text::uuid,$7::bigint,$8,$9,$10::timestamptz) FROM mesh_events.audit WHERE operation_id=$1::text::uuid`, args...).Scan(&ok)
	if err != nil || !ok {
		return false, ErrConflict
	}
	if s.c.HA {
		if err := s.checkRedis(ctx, false); err != nil {
			return false, err
		}
		if s.redis.Publish(ctx, network.Contract+":"+s.c.ClusterID+":changes", id).Err() != nil {
			return false, ErrUnavailable
		}
	}
	tag, err := s.db.Exec(ctx, `UPDATE mesh.outbox SET delivered_at=clock_timestamp(),lease_until=NULL,lease_id=NULL
 WHERE operation_id=$1::text::uuid AND lease_id=$2::text::uuid AND lease_until>clock_timestamp()`, id, lease)
	if err != nil || tag.RowsAffected() != 1 {
		return false, ErrUnavailable
	}
	return true, nil
}

func (s *Store) Dispatch(ctx context.Context) {
	for ctx.Err() == nil {
		work, stop := context.WithTimeout(ctx, 5*time.Second)
		more, err := s.deliver(work)
		stop()
		if !more || err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}
