// fixture_site.go|management/server/mesh/fixture_site.go|rev 5.0.0
//go:build integration

package mesh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/jackc/pgx/v5"
)

// Exercise the actual page, preview, mutations, readback, receipts,
// deferred constraints and packet policy with synthetic issuer decisions.
func FixtureSiteManager(origin, networkID string) http.Handler {
	s := Store{c: Config{Member: origin, NetworkID: networkID}}
	return s.Handler()
}

func FixtureSitePolicy(ctx context.Context, tx pgx.Tx, plan *network.Plan) error {
	return readOpenSSH(ctx, tx, plan)
}

// The caller first matches one-use approvals to the preview and origin.
// This fixture has no production endpoint and is never built into a role.
func FixtureSiteOperation(ctx context.Context, tx pgx.Tx, r Request, serial, issued int64, joining Authority) (json.RawMessage, error) {
	i := r.Intent
	hash, err := i.Digest()
	if err != nil || !r.Proof.valid() || (i.Action == "site.enroll") != (r.JoinProof != nil) {
		return nil, ErrInvalid
	}
	var a approval
	a.DecisionID = r.Proof.Generation
	a.Params.RequestDigest = hash
	a.Params.ProofDigest = exchange.Hash(r.Proof.Nonce)
	a.Actor = exchange.Hash(r.Proof.Subject)
	a.Evidence = exchange.Hash(a.DecisionID, hash)
	a.Issued = issued
	a.Expires = a.Issued + 4000
	var join *enrollment
	if r.JoinProof != nil {
		var enrollmentFields Enrollment
		if !r.JoinProof.valid() || r.JoinProof.Subject == r.Proof.Subject || exchange.Decode(i.Payload, &enrollmentFields) != nil ||
			joining.SiteID != i.Resource || enrollmentFields.AuthorityID != joining.ID || enrollmentFields.Trust != joining.Digest() {
			return nil, ErrDenied
		}
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		join = &enrollment{a: joining, approved: a, keys: keySet{Issuer: joining.Issuer, Epoch: joining.JWKSEpoch,
			Digest: joining.JWKSDigest, Fetched: time.Now(), Keys: map[string]*ecdsa.PublicKey{"generated": &key.PublicKey}}}
		join.approved.Evidence = exchange.Hash(r.JoinProof.Generation, hash)
	}
	var body json.RawMessage
	if i.Action == "site.list" || i.Action == "operation.status" {
		body, err = read(ctx, tx, i)
	} else {
		s := Store{}
		body, err = s.mutate(ctx, tx, i, serial, join)
	}
	if err != nil {
		return nil, err
	}
	if e := receipt(ctx, tx, i, a, join, serial, body); e != nil {
		return nil, e
	}
	return body, commit(ctx, tx)
}
