// join.go|management/server/mesh/v6/join.go|rev 6.0.1

package v6

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/bitwisexornot/netbranch/libraries/security/encryption"
	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Discovery struct {
	Origin, Network, Challenge string
	PublicKey                  wgtypes.Key
	ExpiresAt                  time.Time
}

func (c *Coordinator) Discover(ctx context.Context) (Discovery, error) {
	var nonce [32]byte
	rand.Read(nonce[:])
	value := base64.RawURLEncoding.EncodeToString(nonce[:])
	digest := sha256.Sum256([]byte(value))
	var expiry time.Time
	err := c.db.QueryRowContext(ctx, `WITH expired AS (DELETE FROM netbranch_v6.challenge WHERE digest IN (
        SELECT digest FROM netbranch_v6.challenge WHERE expires_at<=clock_timestamp() ORDER BY expires_at LIMIT 500))
        INSERT INTO netbranch_v6.challenge(digest) VALUES($1) RETURNING expires_at`, digest[:]).Scan(&expiry)
	if err != nil {
		return Discovery{}, ErrUnavailable
	}
	return Discovery{c.binding.Origin, c.networkID, value, c.key.PublicKey(), expiry}, nil
}

type Request = wire.Request
type Receipt = wire.Receipt
type Reply = wire.Reply

func (c *Coordinator) Exchange(ctx context.Context, method string, key wgtypes.Key, packet []byte) ([]byte, error) {
	req, err := c.receive(ctx, method, key, packet)
	if err != nil {
		return nil, err
	}
	return c.respond(ctx, key, req)
}

func (c *Coordinator) receive(ctx context.Context, method string, key wgtypes.Key, packet []byte) (*Request, error) {
	if len(packet) > 4096 || key == c.key.PublicKey() {
		return nil, ErrDenied
	}
	data, err := encryption.Decrypt(packet, key, c.key)
	if err != nil {
		return nil, ErrDenied
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var req Request
	if decoder.Decode(&req) != nil || decoder.Decode(new(any)) != io.EOF || req.Method != method ||
		req.Network != c.networkID || len(req.Challenge) != 43 ||
		len(req.TransportKey) != 0 && (method != "Sync" || len(req.TransportKey) != ed25519.PublicKeySize) ||
		!network.ValidID(req.Installation) || !network.ValidID(req.Operation) {
		return nil, ErrDenied
	}
	hash := sha256.Sum256([]byte(req.Challenge))
	result, err := c.db.ExecContext(ctx, `DELETE FROM netbranch_v6.challenge WHERE digest=$1 AND expires_at>clock_timestamp()`, hash[:])
	if err != nil {
		return nil, ErrUnavailable
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return nil, ErrDenied
	}
	return &req, nil
}

func (c *Coordinator) respond(ctx context.Context, key wgtypes.Key, in *Request) ([]byte, error) {
	req := *in
	var err error
	if !wire.ValidSite(req.GatewaySite) || req.GatewaySite != nil && req.Invitation == "" || req.Method != "BeginJoin" && (req.Invitation != "" || req.Label != "" || req.Endpoint != "") || req.Method != "Acknowledge" && req.Receipt != nil {
		return nil, ErrDenied
	}
	reply := Reply{Challenge: req.Challenge, Operation: req.Operation, Join: req.Join}
	switch req.Method {
	case "BeginJoin":
		if req.Join != "" || !network.ValidSlug(req.Label) || !wire.ValidEndpoint(req.Endpoint) {
			return nil, ErrDenied
		}
		if req.Invitation != "" {
			reply.Join, reply.Lease, err = c.redeem(ctx, key, req)
		} else {
			reply.Join, err = c.begin(ctx, key, req)
			reply.ReviewURL = c.binding.Origin + "/join/" + reply.Join
			reply.DisplayCode = reviewCode(reply.Join)
		}
	case "ReceiptStatus":
		if req.Join != "" {
			return nil, ErrDenied
		}
		reply.Join, err = c.receipt(ctx, key, req)
	case "Acknowledge":
		err = c.ack(ctx, key, req)
	case "Logout":
		err = c.logout(ctx, key, req)
	case "FinishJoin", "Login", "Sync":
		if !network.ValidID(req.Join) || req.Label != "" {
			return nil, ErrDenied
		}
		reply.Lease, err = c.lease(ctx, key, req)
	default:
		return nil, ErrDenied
	}
	if err != nil {
		return nil, err
	}
	response, err := json.Marshal(reply)
	if err != nil {
		return nil, ErrUnavailable
	}
	return encryption.Encrypt(response, key, c.key)
}

func (c *Coordinator) begin(ctx context.Context, key wgtypes.Key, req Request) (string, error) {
	if req.Join != "" || !network.ValidSlug(req.Label) {
		return "", ErrDenied
	}
	if err := c.current(ctx); err != nil {
		return "", err
	}
	id, err := network.NewID()
	if err != nil {
		return "", ErrUnavailable
	}
	// Reuse an operation ID only for exactly the original device and label.
	err = c.db.QueryRowContext(ctx, `INSERT INTO netbranch_v6.admission AS a(id,network,operation_id,installation_id,device_key,label,endpoint)
        SELECT $1,id,$3,$4,$5,$6,$7 FROM netbranch_v6.network WHERE id=$2 AND enabled
        ON CONFLICT(operation_id) DO UPDATE SET label=EXCLUDED.label WHERE
         a.network=EXCLUDED.network AND a.installation_id=EXCLUDED.installation_id AND a.device_key=EXCLUDED.device_key
         AND a.label=EXCLUDED.label AND a.endpoint=EXCLUDED.endpoint AND NOT EXISTS(SELECT FROM netbranch_v6.machine WHERE admission=a.id) AND a.expires_at>clock_timestamp() AND NOT a.revoked
        RETURNING id::text`, id, c.networkID, req.Operation, req.Installation, key[:], req.Label, req.Endpoint).Scan(&id)
	if err != nil {
		return "", ErrConflict
	}
	return id, nil
}

// StartLogin follows explicit confirmation of this device and join ID. The
// browser continuation carries no credentials and cannot claim the lease.
func (c *Coordinator) StartLogin(ctx context.Context, join, binding string) (string, error) {
	if !network.ValidID(join) {
		return "", ErrDenied
	}
	if err := c.current(ctx); err != nil {
		return "", err
	}
	var exists bool
	if err := c.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM netbranch_v6.admission a JOIN netbranch_v6.network n
      ON n.id=a.network WHERE a.id=$1 AND a.network=$2 AND n.enabled AND NOT a.revoked AND a.subject IS NULL
      AND a.expires_at>clock_timestamp() AND NOT EXISTS(SELECT FROM netbranch_v6.machine WHERE admission=a.id))`, join, c.networkID).Scan(&exists); err != nil || !exists {
		return "", ErrDenied
	}
	return c.auth.StartLogin(ctx, browser.PostgresPending{DB: c.db}, c.binding, binding, browser.Login{Scope: browser.Join, ContinuationID: join})
}

func (c *Coordinator) CompleteLogin(ctx context.Context, r *http.Request) error {
	if err := c.current(ctx); err != nil {
		return err
	}
	grant, err := c.auth.CompleteLogin(ctx, browser.PostgresPending{DB: c.db}, r)
	if err != nil {
		return err
	}
	if err = c.approve(ctx, grant); err != nil {
		c.revoke(ctx, grant.AccessToken)
	}
	return err
}

func (c *Coordinator) approve(ctx context.Context, g browser.Grant) error {
	claim := g.Claims
	if !claim.Active || claim.ClientID != c.binding.ClientID || claim.OrganizationID != c.binding.OrganizationID ||
		claim.Issuer != c.binding.Issuer || claim.Scope != browser.Join || claim.Subject == "" ||
		!network.ValidID(g.ContinuationID) || g.AccessToken == "" {
		return ErrDenied
	}
	sealed := c.wrap.Seal(nil, nil, []byte(g.AccessToken), []byte("grant:"+g.ContinuationID))
	expires := g.Expires
	if t := time.Unix(claim.Expires, 0); t.Before(expires) {
		expires = t
	}
	result, err := c.db.ExecContext(ctx, `UPDATE netbranch_v6.admission SET subject=$1,encrypted_grant=$2,
        grant_expires=least($3::timestamptz,clock_timestamp()+interval '24 hours'),checked_at=clock_timestamp()
        WHERE id=$4 AND network=$5 AND subject IS NULL AND NOT revoked AND expires_at>clock_timestamp()
        AND $3::timestamptz>clock_timestamp() AND EXISTS(SELECT FROM netbranch_v6.network WHERE enabled)`,
		claim.Subject, sealed, expires, g.ContinuationID, c.networkID)
	if err != nil {
		return ErrUnavailable
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrDenied
	}
	return nil
}

func (c *Coordinator) refresh(ctx context.Context, key wgtypes.Key, req Request) error {
	if machine, err := c.refreshMachine(ctx, key, req); machine || err != nil {
		return err
	}
	var token []byte
	var subject string
	var beforeLookup time.Time
	var approved, fresh, active bool
	err := c.db.QueryRowContext(ctx, `SELECT a.encrypted_grant,coalesce(a.subject,''),a.subject IS NOT NULL,
        coalesce(a.checked_at>clock_timestamp()-interval '60 seconds',false),p.id IS NOT NULL,clock_timestamp()
        FROM netbranch_v6.admission a JOIN netbranch_v6.network n ON n.id=a.network
        LEFT JOIN netbranch_v6.peer p ON a.id=p.admission
        WHERE a.id=$1 AND a.installation_id=$2 AND a.device_key=$3 AND n.id=$4 AND n.enabled AND NOT a.revoked
        AND (a.expires_at>clock_timestamp() OR p.id IS NOT NULL)
        AND (a.grant_expires IS NULL OR a.grant_expires>clock_timestamp())`,
		req.Join, req.Installation, key[:], c.networkID).Scan(&token, &subject, &approved, &fresh, &active, &beforeLookup)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if !approved {
		return ErrPending
	}
	if !active && req.Method != "FinishJoin" {
		return ErrDenied
	}
	if active && fresh {
		return nil
	}
	if err = c.current(ctx); err != nil {
		return err
	}
	plain, err := c.wrap.Open(nil, nil, token, []byte("grant:"+req.Join))
	if err != nil {
		return ErrDenied
	}
	defer clear(plain)
	claim, err := c.auth.Introspect(ctx, string(plain), c.binding.OrganizationID, subject, browser.Join)
	if errors.Is(err, browser.ErrInactive) {
		_, err = c.db.ExecContext(ctx, `WITH owner AS (
          SELECT id FROM netbranch_v6.network WHERE id=$2 FOR UPDATE), withdrawn AS (
          UPDATE netbranch_v6.admission SET revoked=true,encrypted_grant=NULL WHERE id=$1
           AND network IN (SELECT id FROM owner) AND NOT revoked RETURNING network)
        UPDATE netbranch_v6.network SET generation=generation+1 WHERE id IN (SELECT network FROM withdrawn)`, req.Join, c.networkID)
		if err != nil {
			return ErrUnavailable
		}
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	_, err = c.db.ExecContext(ctx, `UPDATE netbranch_v6.admission SET checked_at=greatest(checked_at,$3::timestamptz),
        grant_expires=least(grant_expires,$1) WHERE id=$2 AND NOT revoked AND grant_expires>clock_timestamp()`,
		time.Unix(claim.Expires, 0), req.Join, beforeLookup)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
