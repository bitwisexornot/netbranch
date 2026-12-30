// runtime.go|management/server/mesh/v6/runtime.go|rev 6.0.1
package v6

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	rpc "github.com/bitwisexornot/netbranch/shared/management/proto/v6"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Inputs struct {
	profile          Profile
	db               *pgx.ConnConfig
	roots            *x509.CertPool
	pairing          string
	wrap, management [32]byte
	transport        ed25519.PrivateKey
}

func keyFile(path string) ([32]byte, error) {
	var key [32]byte
	body, err := protected(path, true)
	defer clear(body)
	if err != nil {
		return key, ErrProfile
	}
	text := strings.TrimSuffix(string(body), "\n")
	data, err := base64.StdEncoding.Strict().DecodeString(text)
	defer clear(data)
	if err != nil || len(data) != 32 || base64.StdEncoding.EncodeToString(data) != text || [32]byte(data) == key {
		return key, ErrProfile
	}
	return [32]byte(data), nil
}

// Check validates the protected local inputs, without migration, registration
// or a network call. Only Serve opens the coordinator listeners.
func Check(path string) (Inputs, error) {
	var in Inputs
	p, err := Inspect(path)
	if err != nil {
		return in, err
	}
	in.profile = p
	if in.db, err = loadDatabase(p.DatabaseFile); err != nil {
		return Inputs{}, err
	}
	if in.roots, err = rootCA(p.IssuerCAFile); err != nil {
		return Inputs{}, err
	}
	if in.wrap, err = keyFile(p.WrappingKeyFile); err != nil {
		return Inputs{}, err
	}
	if in.management, err = keyFile(p.ManagementKeyFile); err != nil || in.management == in.wrap {
		return Inputs{}, ErrProfile
	}
	pem, err := protected(p.TransportKey, true)
	if err != nil {
		return Inputs{}, ErrProfile
	}
	in.transport, err = peerauth.ParseSigningKeyPEM(pem)
	clear(pem)
	if err != nil {
		return Inputs{}, ErrProfile
	}
	pair, err := protected(p.PairingFile, true)
	if err != nil {
		return Inputs{}, ErrProfile
	}
	in.pairing = strings.TrimSuffix(string(pair), "\n")
	clear(pair)
	return in, nil
}

func (in Inputs) start(ctx context.Context) (*Coordinator, func(), error) {
	db, err := openDatabase(ctx, in.db, false)
	if err != nil {
		return nil, nil, err
	}
	var provisioned bool
	if err = db.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,'netbranch_v6.delivery','INSERT')
        AND has_table_privilege(current_user,'netbranch_v6.web_session','SELECT')
        AND has_column_privilege(current_user,'netbranch_v6.machine','gateway_site','UPDATE')
        AND has_table_privilege(current_user,'netbranch_v6.operation','SELECT')
        AND has_table_privilege(current_user,'netbranch_v6.invite_delivery','DELETE')
        AND has_table_privilege(current_user,'netbranch_v6.invitation','SELECT')`).Scan(&provisioned); err != nil || !provisioned {
		db.Close()
		return nil, nil, errMigration
	}
	b := Bootstrap{DB: db, Roots: in.roots, Issuer: in.profile.Issuer, Origin: in.profile.Origin, AllToAll: *in.profile.AllToAll,
		WrappingKey: in.wrap, ManagementKey: in.management}
	c, err := b.Connect(ctx, in.pairing)
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	c.transport = in.transport
	return c, func() { db.Close() }, nil
}

func (in Inputs) InviteFile(ctx context.Context, path string) error {
	return in.InviteGatewayFile(ctx, path, nil)
}

func (in Inputs) InviteGatewayFile(ctx context.Context, path string, site *int) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrProfile
	}
	c, closeDB, err := in.start(ctx)
	if err != nil {
		return err
	}
	defer closeDB()
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("invitation requires a new protected file")
	}
	token, err := c.invite(ctx, site)
	if err == nil {
		_, err = fmt.Fprintln(out, token)
	}
	if err == nil {
		err = out.Sync()
	}
	closeErr := out.Close()
	if err != nil || closeErr != nil {
		os.Remove(path)
		return errors.New("could not issue or store invitation")
	}
	return nil
}

func (c *Coordinator) ready(ctx context.Context) bool {
	var ok bool
	return c.db.QueryRowContext(ctx, `SELECT n.enabled AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
        FROM netbranch_v6.network n JOIN netbranch_v6.policy p ON n.id=p.network WHERE n.id=$1 AND n.revision=$2`, c.networkID, c.binding.Revision).Scan(&ok) == nil && ok
}

// discoveryLimit bounds outstanding unauthenticated database work across
// all HTTP/2 channels, including clients behind one local reverse proxy.
func discoveryLimit() grpc.UnaryServerInterceptor {
	var mu sync.Mutex
	var window time.Time
	var count int
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		if info.FullMethod == rpc.Management_GetServerKey_FullMethodName {
			mu.Lock()
			if time.Since(window) >= time.Second {
				window = time.Now()
				count = 0
			}
			count++
			allowed := count <= 128
			mu.Unlock()
			if !allowed {
				return nil, status.Error(codes.ResourceExhausted, "discovery busy")
			}
		}
		return next(ctx, req)
	}
}

func (in Inputs) Serve(ctx context.Context) error {
	start, cancel := context.WithTimeout(ctx, 90*time.Second)
	c, closeDB, err := in.start(start)
	cancel()
	if err != nil {
		return err
	}
	defer closeDB()
	g, err := net.Listen("tcp4", in.profile.RPC)
	if err != nil {
		return fmt.Errorf("management RPC bind: %w", err)
	}
	defer g.Close()
	w, err := net.Listen("tcp4", in.profile.Web)
	if err != nil {
		return fmt.Errorf("management web bind: %w", err)
	}
	defer w.Close()
	server := grpc.NewServer(grpc.MaxRecvMsgSize(8192), grpc.MaxConcurrentStreams(1024), grpc.UnaryInterceptor(discoveryLimit()))
	rpc.RegisterManagementServer(server, c.RPC())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		probe, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if !c.ready(probe) {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ready")
	})
	c.RegisterWeb(mux)
	web := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 100 * time.Second,
		IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16384}
	done := make(chan error, 2)
	go func() { done <- server.Serve(g) }()
	go func() { done <- web.Serve(w) }()
	defer func() {
		server.Stop()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = web.Shutdown(shutdown)
	}()
	clean := time.NewTicker(5 * time.Minute)
	defer clean.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-clean.C:
			bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = (browser.PostgresPending{DB: c.db}).Sweep(bounded)
			c.retryRevocations(bounded)
			cancel()
		}
	}
}
