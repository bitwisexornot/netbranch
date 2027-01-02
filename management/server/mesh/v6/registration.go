// registration.go|management/server/mesh/v6/registration.go|rev 6.0.2

// Package v6 contains the opt-in PostgreSQL-backed coordinator core.
// No HTTP or gRPC listener is opened here.
package v6

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	ErrDenied      = errors.New("v6 request denied or expired")
	ErrConflict    = errors.New("v6 identity or operation conflict")
	ErrUnavailable = errors.New("v6 writer or authorization service unavailable")
	ErrPending     = errors.New("device authorization pending")
)

type authority interface {
	Register(context.Context, string) (browser.Connection, error)
	Connection(context.Context) (browser.Connection, error)
	StartLogin(context.Context, browser.PendingStore, browser.Connection, string, browser.Login) (string, error)
	CompleteLogin(context.Context, browser.PendingStore, *http.Request) (browser.Grant, error)
	Introspect(context.Context, string, string, string, string) (browser.Claims, error)
	Revoke(context.Context, string) error
}

type Coordinator struct {
	db        *sql.DB
	transport ed25519.PrivateKey
	key       wgtypes.Key
	wrap      cipher.AEAD
	auth      authority
	networkID string
	binding   browser.Connection
}

// Bootstrap belongs to a single installation. HA members require the same
// fenced writer, service wrapping key and private management box key.
type Bootstrap struct {
	Roots          *x509.CertPool
	DB             *sql.DB
	Issuer, Origin string
	AllToAll       bool
	WrappingKey    [32]byte
	ManagementKey  wgtypes.Key
}

func (b Bootstrap) Connect(ctx context.Context, pairing string) (*Coordinator, error) {
	return b.connect(ctx, pairing, func(cred browser.Credentials) (authority, error) {
		return browser.New(b.Issuer, b.Origin, cred, b.Roots)
	})
}

func (b Bootstrap) connect(ctx context.Context, pairing string, client func(browser.Credentials) (authority, error)) (*Coordinator, error) {
	if b.DB == nil || b.WrappingKey == [32]byte{} || b.ManagementKey == (wgtypes.Key{}) ||
		b.WrappingKey == [32]byte(b.ManagementKey) {
		return nil, ErrDenied
	}
	block, err := aes.NewCipher(b.WrappingKey[:])
	if err != nil {
		return nil, ErrDenied
	}
	wrap, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrDenied
	}
	c := &Coordinator{db: b.DB, key: b.ManagementKey, wrap: wrap}
	if !browser.ValidPairing(b.Issuer, b.Origin, pairing) && pairing != "" {
		return nil, ErrDenied
	}
	digest := sha256.Sum256([]byte(pairing))
	firstAttempt := false
	// The first commit must precede any call to the issuer. Concurrent
	// bootstrap attempts reload the same operation and client credential.
	if pairing != "" {
		initial := browser.NewCredentials()
		sealed := wrap.Seal(nil, nil, []byte(initial.ClientSecret), []byte("client:"+initial.ClientID))
		result, err := b.DB.ExecContext(ctx, `INSERT INTO netbranch_v6.link(issuer,origin,client_id,operation_id,encrypted_secret,pairing_digest)
            VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (singleton) DO NOTHING`, b.Issuer, b.Origin, initial.ClientID, initial.OperationID, sealed, digest[:])
		if err != nil {
			return nil, ErrUnavailable
		}
		count, err := result.RowsAffected()
		if err != nil {
			return nil, ErrUnavailable
		}
		firstAttempt = count == 1
	}
	var issuer, origin string
	var stored, sealed []byte
	var cred browser.Credentials
	var committed bool
	err = b.DB.QueryRowContext(ctx, `SELECT issuer,origin,client_id::text,operation_id::text,encrypted_secret,pairing_digest,
        EXISTS(SELECT FROM netbranch_v6.network) FROM netbranch_v6.link`).Scan(&issuer, &origin, &cred.ClientID, &cred.OperationID, &sealed, &stored, &committed)
	if err != nil {
		return nil, ErrUnavailable
	}
	if issuer != b.Issuer || origin != b.Origin || (pairing != "" && !bytes.Equal(stored, digest[:])) {
		return nil, ErrConflict
	}
	secret, err := wrap.Open(nil, nil, sealed, []byte("client:"+cred.ClientID))
	if err != nil {
		return nil, ErrDenied
	}
	cred.ClientSecret = string(secret)
	clear(secret)
	c.auth, err = client(cred)
	if err != nil {
		return nil, ErrDenied
	}
	var binding browser.Connection
	if !firstAttempt {
		binding, err = c.auth.Connection(ctx)
		if errors.Is(err, browser.ErrInactive) {
			return nil, ErrDenied
		}
	}
	if firstAttempt || (err != nil && !committed && pairing != "") {
		registered, postErr := c.auth.Register(ctx, pairing)
		binding, err = c.auth.Connection(ctx)
		if err == nil && postErr == nil && (registered.OrganizationID != binding.OrganizationID || registered.Revision != binding.Revision) {
			return nil, ErrConflict
		}
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if !binding.Enabled || binding.ClientID != cred.ClientID || binding.Origin != origin || binding.Issuer != issuer {
		return nil, ErrDenied
	}
	c.binding = binding
	if err = c.ensurePrivateNetwork(ctx, b.AllToAll); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Coordinator) ensurePrivateNetwork(ctx context.Context, all bool) (failure error) {
	id, err := network.NewID()
	if err != nil {
		return ErrUnavailable
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer finishTransaction(tx, &failure, ErrUnavailable)
	b := c.binding
	result, err := tx.ExecContext(ctx, `INSERT INTO netbranch_v6.network(id,client_id,organization,revision,suffix)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(singleton) DO NOTHING`, id, b.ClientID, b.OrganizationID, b.Revision, "nb."+strings.TrimPrefix(b.Origin, "https://"))
	if err != nil {
		return ErrUnavailable
	}
	if n, _ := result.RowsAffected(); n == 1 {
		if _, err = tx.ExecContext(ctx, `INSERT INTO netbranch_v6.policy(network,bidirectional_allow_all) VALUES($1,$2)`, id, all); err != nil {
			return ErrUnavailable
		}
	}
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM netbranch_v6.network n JOIN netbranch_v6.policy p ON p.network=n.id
       WHERE client_id=$1 AND organization=$2 AND revision=$3 AND enabled`, b.ClientID, b.OrganizationID, b.Revision).Scan(&c.networkID)
	if err != nil {
		return ErrConflict
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	return nil
}

// A disabled binding cannot be silently re-enabled by restarting a member.
func (c *Coordinator) current(ctx context.Context) error {
	current, err := c.auth.Connection(ctx)
	if err != nil && !errors.Is(err, browser.ErrInactive) {
		return ErrUnavailable
	}
	if err != nil || current != c.binding || !current.Enabled {
		if _, e := c.db.ExecContext(ctx, `UPDATE netbranch_v6.network SET enabled=false,generation=generation+1
            WHERE id=$1 AND enabled`, c.networkID); e != nil {
			return ErrUnavailable
		}
		return ErrDenied
	}
	return nil
}

func (c *Coordinator) revoke(ctx context.Context, token string) {
	child, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = c.auth.Revoke(child, token)
}
