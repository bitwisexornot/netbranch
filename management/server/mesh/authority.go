// authority.go|management/server/mesh/authority.go|rev 5.0.1
package mesh

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

type jwk struct {
	KID   string `json:"kid"`
	KTY   string `json:"kty"`
	Use   string `json:"use"`
	Alg   string `json:"alg"`
	Curve string `json:"crv"`
	X     string `json:"x"`
	Y     string `json:"y"`
}
type keySet struct {
	Issuer  string
	Epoch   int64
	Digest  string
	Keys    map[string]*ecdsa.PublicKey
	Fetched time.Time
}

// Match the published ES256 signing identifier profile in bytes.
func signingID(kid string) bool {
	if len(kid) < 1 || len(kid) > 128 {
		return false
	}
	for i := range len(kid) {
		if kid[i] < 0x21 || kid[i] > 0x7e {
			return false
		}
	}
	return true
}

// Require the same current issuer and configured floor at every use. The
// transaction also applies the potentially higher durable database floor.
func (k keySet) current(a Authority, now time.Time) bool {
	return len(k.Keys) != 0 && k.Issuer == a.Issuer && a.JWKSEpoch > 0 &&
		(k.Epoch > a.JWKSEpoch || k.Epoch == a.JWKSEpoch && k.Digest == a.JWKSDigest) &&
		!k.Fetched.IsZero() && !k.Fetched.After(now) && now.Sub(k.Fetched) < 300*time.Second &&
		now.UnixMilli() < a.ValidUntil
}

func segment(value string) []byte {
	raw, e := base64.RawURLEncoding.Strict().DecodeString(value)
	if e != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil
	}
	return raw
}
func publication(a Authority, headers http.Header, b []byte) (keySet, error) {
	var keys struct {
		Keys []jwk `json:"keys"`
	}
	one := func(k string) string {
		v := headers.Values(k)
		if len(v) != 1 {
			return ""
		}
		return v[0]
	}
	h := exchange.SHA256(b)
	epoch, e := strconv.ParseInt(one("X-WAVE-JWKS-Epoch"), 10, 64)
	if len(b) == 0 || len(b) > 128<<10 || b[len(b)-1] != '\n' || exchange.Decode(b, &keys) != nil || len(keys.Keys) == 0 || len(keys.Keys) > 256 ||
		e != nil || epoch < a.JWKSEpoch || strconv.FormatInt(epoch, 10) != one("X-WAVE-JWKS-Epoch") ||
		h != one("X-WAVE-JWKS-SHA256") || epoch == a.JWKSEpoch && h != a.JWKSDigest || one("X-WAVE-JWKS-Issuer") != a.Issuer ||
		one("X-WAVE-JWKS-Purpose") != "sig" || one("X-WAVE-JWKS-Version") != "1" {
		return keySet{}, ErrDenied
	}
	result := keySet{Issuer: a.Issuer, Epoch: epoch, Digest: h, Keys: make(map[string]*ecdsa.PublicKey)}
	last := ""
	for _, j := range keys.Keys {
		x, y := segment(j.X), segment(j.Y)
		if j.KID <= last || !signingID(j.KID) || j.KTY != "EC" || j.Alg != "ES256" || j.Use != "sig" ||
			j.Curve != "P-256" || len(x) != 32 || len(y) != 32 {
			return keySet{}, ErrDenied
		}
		point := append([]byte{4}, x...)
		point = append(point, y...)
		key, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if e != nil {
			return keySet{}, ErrDenied
		}
		result.Keys[j.KID] = key
		last = j.KID
	}
	return result, nil
}
func (a Authority) fetch(ctx context.Context) (keySet, error) {
	pool, e := a.roots()
	if e != nil {
		return keySet{}, e
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
		DisableKeepAlives: true, DisableCompression: true, TLSHandshakeTimeout: 2 * time.Second, MaxResponseHeaderBytes: 4096}
	client := http.Client{Timeout: 3 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, a.JWKSURL, nil)
	if e != nil {
		return keySet{}, ErrInvalid
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Accept-Encoding", "identity")
	r.Header.Set("Cache-Control", "no-cache")
	start := time.Now()
	response, e := client.Do(r)
	if e != nil {
		return keySet{}, ErrUnavailable
	}
	defer response.Body.Close()
	h := response.Header
	if response.StatusCode != http.StatusOK || response.ContentLength > 128<<10 || len(h.Values("Content-Type")) != 1 ||
		h.Get("Content-Type") != "application/json" && h.Get("Content-Type") != "application/json; charset=utf-8" ||
		len(h.Values("Content-Encoding")) != 0 || len(h.Values("Age")) != 0 && !(len(h.Values("Age")) == 1 && h.Get("Age") == "0") ||
		len(h.Values("Set-Cookie")) != 0 || len(h.Values("Location")) != 0 {
		return keySet{}, ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, (128<<10)+1))
	if e != nil || len(response.Trailer) > 0 {
		return keySet{}, ErrUnavailable
	}
	k, e := publication(a, h, b)
	k.Fetched = start
	return k, e
}
func (a Authority) observe(ctx context.Context, tx pgx.Tx, k keySet) error {
	if !k.current(a, time.Now()) {
		return ErrDenied
	}
	row, e := tx.Exec(ctx, `UPDATE mesh.authority SET jwks_epoch=$2,jwks_sha256=$3
 WHERE authority_id=$1::text::uuid AND active AND valid_until>clock_timestamp() AND trust_sha256=$4
 AND (jwks_epoch<$2 OR (jwks_epoch=$2 AND jwks_sha256=$3))`, a.ID, k.Epoch, k.Digest, a.Digest())
	if e != nil {
		return dbError(e)
	}
	if row.RowsAffected() != 1 {
		return ErrDenied
	}
	_, e = tx.Exec(ctx, `INSERT INTO mesh.key_history(authority_id,epoch,digest) VALUES ($1::text::uuid,$2,$3)
  ON CONFLICT(authority_id,epoch) DO NOTHING`, a.ID, k.Epoch, k.Digest)
	if e != nil {
		return dbError(e)
	}
	for _, key := range k.Keys {
		b, e := key.Bytes()
		if e != nil {
			return ErrDenied
		}
		var ok bool
		pin := exchange.SHA256(b)
		_, e = tx.Exec(ctx, `INSERT INTO mesh.signing_key(fingerprint,authority_id)
   VALUES ($1,$2::text::uuid) ON CONFLICT DO NOTHING`, pin, a.ID)
		if e != nil {
			return dbError(e)
		}
		e = tx.QueryRow(ctx, `SELECT authority_id=$2::text::uuid FROM mesh.signing_key WHERE fingerprint=$1`, pin, a.ID).Scan(&ok)
		if e != nil || !ok {
			return ErrDenied
		}
	}
	return nil
}

func addAuthority(ctx context.Context, tx pgx.Tx, a Authority, keys keySet) error {
	_, e := tx.Exec(ctx, `INSERT INTO mesh.authority (authority_id,site_id,deployment_id,org_id,issuer,login_origin,admin_origin,
 jwks_url,trust_sha256,signer_sha256,jwks_epoch,jwks_sha256,valid_until)
 VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		a.ID, a.SiteID, a.DeploymentID, a.OrgID, a.Issuer, a.LoginOrigin, a.AdminOrigin, a.JWKSURL, a.Digest(), a.Decision.SigningSHA256,
		a.JWKSEpoch, a.JWKSDigest, time.UnixMilli(a.ValidUntil))
	if e != nil {
		return dbError(e)
	}
	_, e = tx.Exec(ctx, `INSERT INTO mesh.stream (authority_id,audience,stream_id,epoch)
 VALUES ($1::text::uuid,'netbranch-cli',$2::text::uuid,$3),($1::text::uuid,'netbranch-admin',$4::text::uuid,$5)`,
		a.ID, a.CLIStream, a.CLIEpoch, a.AdminStream, a.AdminEpoch)
	if e != nil {
		return dbError(e)
	}
	return a.observe(ctx, tx, keys)
}

// CLIClaims is transient. Directory display attributes are accepted for WAVE
// conformance and never used to grant privileges or persisted by Management.
type CLIClaims struct {
	publication string
	Issuer      string `json:"iss"`
	Audience    string `json:"aud"`
	Subject     string `json:"sub"`
	Generation  string `json:"jti"`
	Issued      int64  `json:"iat"`
	Expires     int64  `json:"exp"`
	Peer        string `json:"peer_sha256"`
	Predecessor string `json:"previous_jti,omitempty"`
	AuthTime    int64  `json:"auth_time,omitempty"`
}

func verifyCLI(a Authority, k keySet, compact, peerDigest string, now time.Time) (CLIClaims, error) {
	var hdr struct {
		Type      string `json:"typ"`
		Algorithm string `json:"alg"`
		ID        string `json:"kid"`
	}
	var payload struct {
		CLIClaims
		Email    string   `json:"email,omitempty"`
		Name     string   `json:"name,omitempty"`
		Username string   `json:"preferred_username"`
		Groups   []string `json:"groups"`
	}
	if len(compact) > 7168 || !digest(peerDigest) || !k.current(a, now) {
		return CLIClaims{}, ErrDenied
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || exchange.Decode(segment(parts[0]), &hdr) != nil || hdr.Type != "JWT" || hdr.Algorithm != "ES256" || k.Keys[hdr.ID] == nil {
		return CLIClaims{}, ErrDenied
	}
	sig := segment(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	raw := segment(parts[1])
	if len(sig) != 64 || !verifySignature(k.Keys[hdr.ID], sum[:], sig) || exchange.Decode(raw, &payload) != nil ||
		payload.Username == "" || strings.ContainsRune(payload.Username, 0) || strings.ContainsRune(payload.Name, 0) ||
		strings.ContainsRune(payload.Email, 0) || payload.Groups == nil || len(payload.Groups) > 64 {
		return CLIClaims{}, ErrDenied
	}
	seen := make(map[string]bool, len(payload.Groups))
	for _, group := range payload.Groups {
		if group == "" || strings.ContainsRune(group, 0) || seen[group] {
			return CLIClaims{}, ErrDenied
		}
		seen[group] = true
	}
	// Decode already refuses duplicate, unknown, missing required and null
	// fields. Distinguish omitted optional fields from explicit zero values.
	var present map[string]json.RawMessage
	if json.Unmarshal(raw, &present) != nil || present["name"] != nil && payload.Name == "" ||
		present["previous_jti"] != nil && payload.Predecessor == "" || present["auth_time"] != nil && payload.AuthTime == 0 {
		return CLIClaims{}, ErrDenied
	}
	p := payload.CLIClaims
	p.publication = k.Digest
	if p.Issuer != a.Issuer || p.Audience != "netbranch-cli" || !waveID(p.Subject) || !waveID(p.Generation) || p.Issued < 1 ||
		p.Issued > now.Unix() || p.Expires <= now.Unix() || p.Expires-p.Issued > 3600 || p.Peer != peerDigest ||
		(p.Predecessor == "") != (p.AuthTime == 0) || p.Predecessor != "" && (!waveID(p.Predecessor) || p.Generation == p.Predecessor ||
		p.AuthTime < 1 || p.AuthTime > p.Issued || p.Expires-p.AuthTime > 28800) {
		return CLIClaims{}, ErrDenied
	}
	return p, nil
}

// VerifyCLI checks token authenticity and durable signer floors only. Peer
// possession and the live generation are separate required admission checks.
func (s *Store) VerifyCLI(ctx context.Context, authorityID, compact string, peerKey []byte) (CLIClaims, error) {
	if !network.ValidID(authorityID) || len(peerKey) != 32 || bytes.Equal(peerKey, make([]byte, 32)) {
		return CLIClaims{}, ErrInvalid
	}
	var pin string
	if s.db.QueryRow(ctx, `SELECT trust_sha256::text FROM mesh.authority WHERE authority_id=$1::text::uuid AND active AND valid_until>clock_timestamp()`, authorityID).Scan(&pin) != nil {
		return CLIClaims{}, ErrDenied
	}
	a, e := s.c.authority(authorityID, pin)
	if e != nil {
		return CLIClaims{}, e
	}
	k, e := a.fetch(ctx)
	if e != nil {
		return CLIClaims{}, e
	}
	p, e := verifyCLI(a, k, compact, exchange.SHA256(append([]byte("netbranch/resource-peer\x00"), peerKey...)), time.Now())
	if e != nil {
		return CLIClaims{}, e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return CLIClaims{}, ErrUnavailable
	}
	defer txguard.Rollback(ctx, tx)
	if e = a.observe(ctx, tx, k); e != nil {
		return CLIClaims{}, e
	}
	if tx.Commit(ctx) != nil {
		return CLIClaims{}, ErrUnknown
	}
	return p, nil
}

func verifySignature(key *ecdsa.PublicKey, hash, sig []byte) bool {
	return len(sig) == 64 && ecdsa.Verify(key, hash, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}
