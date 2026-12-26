// renewal_test.go|management/server/authority/renewal_test.go|rev 4.3.0
package authority

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/deployment"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Exercise both owner locks, the v2 issuer correlation and exact receipts
// against the disposable QEMU PostgreSQL fixture.
func TestRenewalRequiresLivePredecessor(t *testing.T) {
	s, db, exec := upgradedSite(t)
	exerciseRenewal(t, s, db, exec)
}

func exerciseRenewal(t *testing.T, s *Store, db *gorm.DB, exec func(string, ...any)) string {
	t.Helper()
	ctx := t.Context()
	keyBytes := strings.Repeat("b", 32)
	key := base64.StdEncoding.EncodeToString([]byte(keyBytes))
	peerID := uuid.NewString()
	stream := s.profile.CLIStream
	exec(`INSERT INTO issuer_subject(stream_id,subject,revision,digest,complete,mapped,mapping_version) VALUES(?,?,3,repeat('d',64),true,true,1)`, stream, subject)
	initial := assertion()
	initial.SigningKeyID = "fixture"
	initial.Groups = nil
	initial.PeerSHA256 = deployment.SHA([]byte("netbranch/resource-peer\x00" + keyBytes))
	previous := ""
	for i := 0; i < 3; i++ {
		token := initial
		kind := "register"
		if i > 0 {
			kind = "extend"
			token.TokenID = uuid.NewString()
			token.PreviousTokenID = previous
			token.AuthenticatedAt = initial.IssuedAt
			token.IssuedAt = initial.IssuedAt.Add(time.Duration(i) * 15 * time.Second)
		}
		token.ExpiresAt = initial.IssuedAt.Add(time.Duration(2+5*i) * time.Minute)
		correlation := fingerprint("token", issuer, token.Audience, token.TokenID)
		exec(`INSERT INTO issuer_generation(stream_id,correlation,subject,revision,entitlement,horizon_ms,complete) VALUES(?,?,?,3,repeat('d',64),?,true)`, stream, correlation, subject, token.ExpiresAt.Unix()*1000)
		user, err := s.Resolve(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		reconcile(t, db, user)
		if i > 0 {
			if _, err := s.Begin(ctx, user, uuid.NewString(), key, "register", []byte("fixture")); !errors.Is(err, ErrDenied) {
				t.Fatal("successor registered a peer", err)
			}
			stale := user
			stale.PreviousTokenID = uuid.NewString()
			if i == 2 {
				stale.PreviousTokenID = initial.TokenID
			}
			if _, err := s.Begin(ctx, stale, uuid.NewString(), key, kind, []byte("fixture")); !errors.Is(err, ErrDenied) {
				t.Fatal("stale predecessor admitted", err)
			}
		}
		op := uuid.NewString()
		claim, err := s.Begin(ctx, user, op, key, kind, []byte("fixture"))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := claim.LockPeer(ctx, tx, key, kind); err != nil {
				return err
			}
			if i == 0 {
				if err := tx.Exec("INSERT INTO peers(id,account_id,user_id,key) VALUES(?,'account','owner',?)", peerID, key).Error; err != nil {
					return err
				}
			}
			return claim.CommitPeer(ctx, tx, peerID, key)
		}); err != nil {
			t.Fatal(err)
		}
		if err := claim.Commit(ctx, peerID); err != nil {
			t.Fatal(err)
		}
		expected := token.ExpiresAt
		if i == 2 {
			expected = initial.IssuedAt.Add(s.maxLease)
		}
		if !claim.Deadline.Equal(expected) {
			t.Fatalf("generation %d deadline %v, want %v", i, claim.Deadline, expected)
		}
		replay, err := s.Begin(ctx, user, op, key, kind, []byte("fixture"))
		if err != nil || !replay.Committed || !replay.Deadline.Equal(expected) {
			t.Fatal("lost exact receipt", err)
		}
		previous = token.TokenID
	}
	return key
}
