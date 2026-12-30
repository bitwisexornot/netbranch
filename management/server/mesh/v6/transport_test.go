// transport_test.go|management/server/mesh/v6/transport_test.go|rev 6.0.1

package v6

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestTransportLease(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &Coordinator{transport: signer}
	c.binding.Origin = "https://connect.example.org"
	checkTransport(t, c, pub)
}

func checkTransport(t *testing.T, c *Coordinator, pub ed25519.PublicKey) {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	proof, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Method: "Sync", TransportKey: proof}
	l := &Lease{Self: Peer{Key: key.PublicKey()}, Expires: time.Now().Add(time.Minute)}
	if c.authorizeTransport(req, l) != nil || l.Transport == nil {
		t.Fatal("missing transport")
	}
	item := l.Transport
	if !bytes.Equal(item.VerificationKey, pub) || item.Signal != "https://connect.example.org" || item.Relay != "wss://connect.example.org/relay" || item.STUN != "stun:connect.example.org:3478" {
		t.Fatal("unexpected installation endpoints")
	}
	keys, err := peerauth.NewEd25519Keys([]ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	got, err := peerauth.VerifyToken(item.Ticket, keys, time.Now())
	if err != nil || got.WGPub != key.PublicKey() || !bytes.Equal(got.AuthPub, proof) || got.Expiry.Unix() != l.Expires.Unix() {
		t.Fatal("socket credentials differ from lease")
	}
	if _, err := peerauth.VerifyToken(item.Ticket, keys, l.Expires); err == nil {
		t.Fatal("token lives beyond lease")
	}
	req.Method = "Login"
	if c.authorizeTransport(req, l) != ErrDenied {
		t.Fatal("issued ticket outside Sync")
	}
	req.Method = "Sync"
	req.TransportKey = proof[:31]
	if c.authorizeTransport(req, l) != ErrDenied {
		t.Fatal("accepted short proof key")
	}
}

// Called inside the disposable PostgreSQL and gRPC fixture. Two different
// installations race one invitation. Only its consuming operation can recover.
func exerciseSharedInvitation(t *testing.T, c *Coordinator, d deviceFixture, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	token, err := c.Invite(ctx)
	if err != nil {
		t.Fatal(err)
	}
	type claim struct {
		r     Request
		key   wgtypes.Key
		reply Reply
		err   error
	}
	start := make(chan struct{})
	results := make(chan claim, 2)
	for i := range 2 {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		x := claim{r: Request{Method: "BeginJoin", Installation: id(t), Operation: id(t), Invitation: token, Label: []string{"candidate-a", "candidate-b"}[i], Endpoint: "10.77.0.12:51820"}, key: key}
		go func() {
			<-start
			x.reply, x.err = d.call(x.r, x.key)
			results <- x
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	if winner.err != nil || winner.reply.Lease == nil || loser.err != ErrDenied {
		t.Fatal("single shared invitation did not yield one winner", winner.err, loser.err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE netbranch_v6.invitation SET expires_at=clock_timestamp()-interval '1 minute' WHERE consumed_by=$1`, winner.reply.Join); err != nil {
		t.Fatal(err)
	}
	req := Request{Method: "ReceiptStatus", Installation: winner.r.Installation, Operation: winner.r.Operation}
	receipt, err := d.call(req, winner.key)
	if err != nil || receipt.Join != winner.reply.Join {
		t.Fatal("lost receipt after invitation expiry", err)
	}
	req.Method, req.Join, req.Operation = "Login", receipt.Join, id(t)
	active, err := d.call(req, winner.key)
	if err != nil || active.Lease == nil || active.Lease.Self.Address != winner.reply.Lease.Self.Address {
		t.Fatal("invitation expiry affected an enrolled machine", err)
	}
	req.Method = "Logout"
	for range 2 {
		req.Operation = id(t)
		if _, err := d.call(req, winner.key); err != nil {
			t.Fatal("logout replay", err)
		}
	}
	if _, err := d.call(winner.r, winner.key); err != ErrDenied {
		t.Fatal("reused retired machine invitation", err)
	}
	if _, err := d.call(loser.r, loser.key); err != ErrDenied {
		t.Fatal("second device claimed retired invitation", err)
	}
	t.Log("PASS single invitation race, durable identity after invitation expiry, logout replay and retirement")
}

// The production loader supplies the signer before serving. The disposable
// coordinator fixture has no filesystem profile, so supply a fresh test key.
func bindTestTransport(t *testing.T, c *Coordinator, req *Request) func(*Lease) {
	t.Helper()
	verification, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c.transport = signer
	proof, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	req.TransportKey = proof
	keys, err := peerauth.NewEd25519Keys([]ed25519.PublicKey{verification})
	if err != nil {
		t.Fatal(err)
	}
	return func(l *Lease) {
		t.Helper()
		if l.Transport == nil || l.Transport.Signal != c.binding.Origin || l.Session != req.Operation || l.MTU != 1380 ||
			!bytes.Equal(l.Transport.VerificationKey, verification) {
			t.Fatal("stream did not supply its authenticated transport")
		}
		token, err := peerauth.VerifyToken(l.Transport.Ticket, keys, time.Now())
		if err != nil || token.WGPub != l.Self.Key || !bytes.Equal(token.AuthPub, proof) || token.Expiry.Unix() != l.Expires.Unix() {
			t.Fatal("stream ticket was not bound to both keys and the cutoff", err)
		}
	}
}
