// database.go|management/server/mesh/v6/database.go|rev 4.0.1
package v6

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	_ "embed"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pelletier/go-toml/v2"
)

//go:embed 001_private.sql
var migration string

//go:embed 002_runtime.sql
var runtimePrivileges string

//go:embed 003_devices.sql
var devices string

//go:embed 004_web.sql
var webSchema string

//go:embed 005_sites.sql
var siteSchema string

//go:embed 006_operations.sql
var operationsSchema string

//go:embed 007_delivery.sql
var deliverySchema string

//go:embed 008_resume.sql
var resumeSchema string

var errDatabase = errors.New("v6 requires a dedicated PostgreSQL 17.11+ writer, verified TLS and the correct database role")
var errMigration = errors.New("v6 schema migration failed, verify owner rights, existing schemas and mesh_v6_runtime")

type databaseProfile struct {
	Schema   int    `toml:"schema"`
	Host     string `toml:"host"`
	Address  string `toml:"hostaddr"`
	Port     uint16 `toml:"port"`
	Database string `toml:"database"`
	User     string `toml:"user"`
	Password string `toml:"password"`
	CAFile   string `toml:"ca_file"`
}

// Commit consumes the transaction. Every earlier return still needs rollback.
// Map unexpected driver failures to the owning command's stable error.
func finishTransaction(tx *sql.Tx, result *error, failed error) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		*result = failed
	}
}

func rootCA(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, ErrProfile
	}
	stat, err := os.Stat(path)
	if err != nil || !filepath.IsAbs(path) || !stat.Mode().IsRegular() || stat.Mode().Perm()&0022 != 0 || stat.Size() > 2<<20 {
		return nil, ErrProfile
	}
	data, err := os.ReadFile(path)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(data) {
		return nil, ErrProfile
	}
	return pool, nil
}

func loadDatabase(file string) (*pgx.ConnConfig, error) {
	var d databaseProfile
	data, err := protected(file, true)
	defer clear(data)
	id := regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$`)
	if err != nil || toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&d) != nil ||
		d.Schema != 1 || d.Host == "" || len(d.Host) > 253 || strings.ContainsAny(d.Host, " \t/@:\n\r") ||
		d.Port == 0 || !id.MatchString(d.Database) || !id.MatchString(d.User) || d.Password == "" || d.CAFile == "" {
		return nil, ErrProfile
	}
	pool, err := rootCA(d.CAFile)
	if err != nil {
		return nil, err
	}
	target := d.Host
	if d.Address != "" {
		addr, err := netip.ParseAddr(d.Address)
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
			return nil, ErrProfile
		}
		target = d.Address
	}
	cfg, err := pgx.ParseConfig("host=127.0.0.1 port=5432 dbname=postgres user=postgres sslmode=require")
	if err != nil {
		return nil, errDatabase
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = d.Host, d.Port, d.Database, d.User, d.Password
	cfg.Fallbacks = nil
	cfg.ConnectTimeout = 10 * time.Second
	cfg.RuntimeParams = map[string]string{"application_name": "netbranch-v6", "search_path": "pg_catalog"}
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: d.Host, RootCAs: pool}
	cfg.LookupFunc = func(ctx context.Context, host string) ([]string, error) { return []string{target}, nil }
	cfg.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(target, strconv.Itoa(int(d.Port))))
	}
	return cfg, nil
}

func openDatabase(ctx context.Context, config *pgx.ConnConfig, owner bool) (*sql.DB, error) {
	db := stdlib.OpenDB(*config, stdlib.OptionAfterConnect(func(ctx context.Context, conn *pgx.Conn) error {
		var safe bool
		err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int BETWEEN 170011 AND 179999
        AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
        AND current_setting('server_encoding')='UTF8'
        AND EXISTS (SELECT FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl)
        AND NOT rolsuper AND NOT rolbypassrls AND NOT rolreplication AND NOT rolcreaterole
        AND ($1 OR (NOT rolcreatedb AND pg_has_role(current_user,'mesh_v6_runtime','USAGE')
          AND NOT has_database_privilege(current_user,current_database(),'CREATE')
          AND NOT has_schema_privilege(current_user,'netbranch_v6','CREATE')
          AND NOT has_schema_privilege(current_user,'netbranch_browser','CREATE')))
        FROM pg_roles WHERE rolname=current_user`, owner).Scan(&safe)
		if err != nil || !safe {
			return errDatabase
		}
		return nil
	}))
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, errDatabase
	}
	return db, nil
}

// Migrate applies the full schema on an empty database in one transaction.
// An existing complete base can be upgraded. Unknown partial schemas stop.
func Migrate(ctx context.Context, path string) (result error) {
	cfg, err := loadDatabase(path)
	if err != nil {
		return err
	}
	db, err := openDatabase(ctx, cfg, true)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return errDatabase
	}
	defer finishTransaction(tx, &result, errMigration)
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(86733073)`); err != nil {
		return errMigration
	}
	var pending, base, complete, web, sites, ops, delivery bool
	if err = tx.QueryRowContext(ctx, `SELECT to_regclass('netbranch_browser.pending') IS NOT NULL,
        to_regclass('netbranch_v6.peer') IS NOT NULL,to_regclass('netbranch_v6.delivery') IS NOT NULL,to_regclass('netbranch_v6.web_session') IS NOT NULL,
        to_regclass('netbranch_v6.gateway_by_site') IS NOT NULL,
        to_regclass('netbranch_v6.operation') IS NOT NULL,
        to_regclass('netbranch_v6.invite_delivery') IS NOT NULL`).Scan(&pending, &base, &complete, &web, &sites, &ops, &delivery); err != nil || pending != base || complete && !base || web && !complete || sites && !web || ops && !sites || delivery && !ops {
		return errMigration
	}
	scripts := []string{}
	if !base {
		scripts = append(scripts, browser.PendingSchema(), migration, runtimePrivileges)
	}
	if !complete {
		scripts = append(scripts, devices)
	}
	if !web {
		scripts = append(scripts, webSchema)
	}
	if !sites {
		scripts = append(scripts, siteSchema)
	}
	if !ops {
		scripts = append(scripts, operationsSchema)
	}
	if !delivery {
		scripts = append(scripts, deliverySchema)
	}
	scripts = append(scripts, resumeSchema)
	for _, script := range scripts {
		_, body, ok := strings.Cut(script, "BEGIN;")
		body, tail, end := strings.Cut(body, "COMMIT;")
		if !ok || !end || strings.TrimSpace(tail) != "" {
			return errMigration
		}
		if _, err = tx.ExecContext(ctx, body); err != nil {
			return errMigration
		}
	}
	var valid bool
	if err = tx.QueryRowContext(ctx, `SELECT has_table_privilege('mesh_v6_runtime','netbranch_v6.delivery','SELECT')
        AND has_table_privilege('mesh_v6_runtime','netbranch_v6.invitation','INSERT')
        AND has_table_privilege('mesh_v6_runtime','netbranch_browser.pending','INSERT')
        AND has_column_privilege('mesh_v6_runtime','netbranch_v6.machine','checked_at','UPDATE')
        AND has_column_privilege('mesh_v6_runtime','netbranch_v6.machine','gateway_site','UPDATE')
        AND has_table_privilege('mesh_v6_runtime','netbranch_v6.operation','INSERT')
        AND has_table_privilege('mesh_v6_runtime','netbranch_v6.revocation','DELETE')
        AND has_table_privilege('mesh_v6_runtime','netbranch_v6.invite_delivery','DELETE')
        AND has_table_privilege('mesh_v6_runtime','netbranch_v6.continuation','DELETE')
        AND has_column_privilege('mesh_v6_runtime','netbranch_v6.continuation','binding_digest','UPDATE')
        AND NOT has_column_privilege('mesh_v6_runtime','netbranch_v6.continuation','draft','UPDATE')
        AND has_column_privilege('mesh_v6_runtime','netbranch_v6.web_session','last_mfa','UPDATE')
        AND NOT has_table_privilege('mesh_v6_runtime','netbranch_v6.network','DELETE')`).Scan(&valid); err != nil || !valid {
		return errMigration
	}
	if tx.Commit() != nil {
		return errMigration
	}
	return nil
}
