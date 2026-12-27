// reader.go|management/server/mesh/feed/reader.go|rev 5.0.1

// Package feed verifies independent current-only streams with durable receipts.
package feed

import (
	"context"
	"encoding/json"
	"errors"
	transport "github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/internal/txguard"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"strconv"
	"strings"
	"time"
)

const domain = "wave-exchange/netbranch-5.0"

var errInvalid = errors.New("invalid mesh feed")
var ErrBusy = errors.New("stream has another reader")

func validUUID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s
}
func dec(i int64) string { return strconv.FormatInt(i, 10) }
func unbox(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

type Scope struct {
	Contract     string `json:"contract"`
	Protocol     int    `json:"protocol"`
	StreamID     string `json:"stream_id"`
	DeploymentID string `json:"deployment_id"`
	OrgID        string `json:"org_id"`
	Issuer       string `json:"issuer"`
	Audience     string `json:"audience"`
	Epoch        int64  `json:"epoch"`
}

type Checkpoint struct {
	Cursor  int64  `json:"cursor"`
	Digest  string `json:"digest"`
	Issued  int64  `json:"issued_ms"`
	Expires int64  `json:"expires_ms"`
}

func (p Checkpoint) valid(now, margin int64) bool {
	return p.Cursor >= 0 && transport.Digest(p.Digest) && (p.Cursor == 0) == (p.Digest == Zero) &&
		p.Issued > 0 && p.Issued <= now && p.Expires > now+margin && p.Expires-p.Issued <= 15000
}
func (p Checkpoint) follows(old Checkpoint) bool {
	return p.Cursor >= old.Cursor && p.Issued >= old.Issued &&
		(old.Digest == "" || p.Cursor != old.Cursor || p.Digest == old.Digest) &&
		(p.Issued != old.Issued || p.Expires <= old.Expires)
}

type Event struct {
	Cursor      int64   `json:"cursor"`
	Previous    string  `json:"previous"`
	ID          string  `json:"event_id"`
	OperationID string  `json:"operation_id"`
	Reason      string  `json:"reason"`
	Scope       string  `json:"scope"`
	Target      string  `json:"target"`
	Subject     *string `json:"subject"`
	Revision    int64   `json:"revision"`
	Effective   int64   `json:"effective_ms"`
	Horizon     int64   `json:"horizon_ms"`
	Group       *string `json:"group_digest"`
	Complete    bool    `json:"complete"`
	Digest      string  `json:"digest"`
}

func (e Event) hash(s Scope) string {
	return transport.Hash(domain, "event", s.StreamID, dec(s.Epoch), dec(e.Cursor), e.Previous, e.ID, e.OperationID, e.Reason, e.Scope, e.Target, unbox(e.Subject), dec(e.Revision), dec(e.Effective), dec(e.Horizon), unbox(e.Group), strconv.FormatBool(e.Complete))
}

type cursor struct {
	Cursor int64  `json:"cursor"`
	Digest string `json:"digest"`
}
type acknowledgment struct {
	cursor
	OperationID string `json:"operation_id"`
}
type receipt struct {
	acknowledgment
	Recorded int64 `json:"recorded_ms"`
}
type snapshot struct {
	cursor
	ID    string  `json:"snapshot_id"`
	Page  int64   `json:"page"`
	Pages int64   `json:"pages"`
	Chunk string  `json:"chunk_digest"`
	Final string  `json:"final_digest"`
	Items []Event `json:"items"`
}

var Zero = strings.Repeat("0", 64)

type client interface {
	Post(context.Context, string, []byte) ([]byte, error)
}
type envelope struct {
	Scope
	Head     Checkpoint      `json:"checkpoint"`
	Events   json.RawMessage `json:"events,omitempty"`
	Receipt  json.RawMessage `json:"receipt,omitempty"`
	Snapshot json.RawMessage `json:"snapshot,omitempty"`
}
type state struct {
	Scope
	Checkpoint
	authority string
	ack       int64
	c         client
}

func (e Event) valid(s Scope) bool {
	if !validUUID(e.ID) || !validUUID(e.OperationID) || e.Revision < 1 || e.Horizon < 0 || e.Effective <= 0 ||
		(e.Subject != nil && !validUUID(*e.Subject)) || (e.Group != nil && !transport.Digest(*e.Group)) ||
		e.hash(s) != e.Digest {
		return false
	}
	switch e.Scope {
	case "generation":
		if e.Subject == nil || !validUUID(e.Target) {
			return false
		}
		switch e.Reason {
		case "issued":
			return e.Horizon > e.Effective
		case "rotated", "bearer_retired", "expired", "signer_retired", "grant_retired":
			return true
		}
	case "application":
		switch e.Reason {
		case "commissioned":
			return e.Target == s.StreamID && e.Cursor == 1
		case "organization_disabled", "signer_withdrawn", "grant_withdrawn", "registry_withdrawn", "scope_suspended":
			return true
		}
	case "peer":
		return e.Reason == "peer_withdrawn" && transport.Digest(e.Target)
	case "subject":
		if e.Subject == nil || *e.Subject != e.Target {
			return false
		}
		switch e.Reason {
		case "disabled", "credentials_changed", "role_changed", "subject_suspended":
			return true
		}
	}
	return false
}

func (s state) fetch(ctx context.Context, action string, params, dst any) (Checkpoint, error) {
	b, e := json.Marshal(struct {
		Scope
		Params any `json:"params"`
	}{s.Scope, params})
	var r envelope
	if e != nil {
		return Checkpoint{}, e
	}
	raw, e := s.c.Post(ctx, "/private/"+action, append(b, '\n'))
	if e != nil {
		return Checkpoint{}, e
	}
	if transport.Decode(raw, &r) != nil || r.Scope != s.Scope || !r.Head.valid(time.Now().UnixMilli(), 0) ||
		!r.Head.follows(s.Checkpoint) || (action == "poll") != (r.Events != nil) || (action == "ack") != (r.Receipt != nil) ||
		(action == "snapshot") != (r.Snapshot != nil) {
		return Checkpoint{}, errInvalid
	}
	payload := map[string]json.RawMessage{"poll": r.Events, "snapshot": r.Snapshot, "ack": r.Receipt}[action]
	if transport.Decode(payload, dst) != nil {
		return Checkpoint{}, errInvalid
	}
	return r.Head, nil
}
func (s state) verify(rows []Event, cp Checkpoint) (Checkpoint, error) {
	next := s.Checkpoint
	for _, row := range rows {
		if row.Cursor != next.Cursor+1 || row.Cursor > cp.Cursor || row.Previous != next.Digest ||
			row.Effective > cp.Issued || !row.valid(s.Scope) {
			return Checkpoint{}, errInvalid
		}
		next.Cursor, next.Digest = row.Cursor, row.Digest
	}
	if next.Cursor == cp.Cursor && next.Digest != cp.Digest {
		return Checkpoint{}, errInvalid
	}
	next.Issued, next.Expires = cp.Issued, cp.Expires
	return next, nil
}

// Check the entire snapshot, including the committed prefix, before disclosure.
func (s state) restore(ctx context.Context) ([]Event, Checkpoint, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, Checkpoint{}, err
	}
	t := s
	t.Cursor = 0
	t.Digest = Zero
	var all []Event
	var chunks strings.Builder
	var root snapshot
	var latest Checkpoint
	for n := int64(0); ; n++ {
		var p snapshot
		head, err := s.fetch(ctx, "snapshot", map[string]any{"snapshot_id": id.String(), "page": n}, &p)
		if err != nil {
			return nil, Checkpoint{}, err
		}
		if n == 0 {
			root = p
		}
		if p.ID != id.String() || p.Page != n || p.Pages < 1 || p.Pages > 4096 || p.Pages != root.Pages || p.Cursor != root.Cursor ||
			p.Cursor > head.Cursor || p.Cursor < s.Cursor || p.Digest != root.Digest || p.Final != root.Final ||
			p.Pages != (p.Cursor+31)/32 || int64(len(p.Items)) != min(int64(32), p.Cursor-n*32) ||
			!head.follows(latest) {
			return nil, Checkpoint{}, errInvalid
		}
		latest = head
		next, err := t.verify(p.Items, head)
		if err != nil {
			return nil, Checkpoint{}, err
		}
		t.Checkpoint = next
		var part strings.Builder
		for _, e := range p.Items {
			part.WriteString(e.Digest)
			if e.Cursor == s.Cursor && e.Digest != s.Digest {
				return nil, Checkpoint{}, errInvalid
			}
			if e.Cursor > s.Cursor {
				all = append(all, e)
			}
		}
		if p.Chunk != transport.SHA256([]byte(part.String())) {
			return nil, Checkpoint{}, errInvalid
		}
		chunks.WriteString(p.Chunk)
		if n+1 == p.Pages {
			break
		}
	}
	if root.Digest != t.Digest || root.Cursor != t.Cursor || root.Final != transport.SHA256([]byte(chunks.String())) {
		return nil, Checkpoint{}, errInvalid
	}
	return all, latest, nil
}

// Commit the accepted prefix and acknowledgment intent together. No network
// activity occurs inside the SQL transaction.
func (s *state) apply(ctx context.Context, db *pgxpool.Conn, rows []Event, head Checkpoint) error {
	next, err := s.verify(rows, head)
	if err != nil {
		return err
	}
	if next.Cursor == 0 || next.Cursor == s.Cursor && head.Cursor > next.Cursor {
		return errInvalid
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer txguard.Rollback(ctx, tx)
	if len(rows) > 0 {
		for _, e := range rows {
			var actor any
			target := e.Target
			if e.Subject != nil {
				actor = transport.Hash(s.authority, s.OrgID, *e.Subject)
				if e.Scope == "subject" {
					target = actor.(string)
				}
			}
			if _, err = tx.Exec(ctx, `INSERT INTO mesh.grant_event(authority_id,audience,cursor,digest,event_id,reason,scope,target,actor_ref,horizon_ms)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, s.authority, s.Audience, e.Cursor, e.Digest, e.ID, e.Reason, e.Scope, target, actor, e.Horizon); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mesh.feed_receipt(authority_id,audience,cursor,digest) VALUES($1,$2,$3,$4)`, s.authority, s.Audience, next.Cursor, next.Digest); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE mesh.stream SET cursor=$3,digest=$4,issued_ms=$5,expires_ms=$6,
 blocked=($3::bigint<>$7 OR acknowledged<>$3) WHERE authority_id=$1 AND audience=$2 AND cursor=$8 AND digest=$9 AND NOT terminal
 AND $6::bigint>floor(extract(epoch FROM clock_timestamp())*1000)
 AND EXISTS (SELECT FROM mesh.authority WHERE authority_id=$1 AND active AND valid_until>clock_timestamp())`, s.authority, s.Audience, next.Cursor, next.Digest, next.Issued, next.Expires, head.Cursor, s.Cursor, s.Digest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errInvalid
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	s.Checkpoint = next
	return nil
}

func (s *state) acknowledge(ctx context.Context, db *pgxpool.Conn) error {
	var op string
	err := db.QueryRow(ctx, `SELECT operation_id::text FROM mesh.feed_receipt WHERE authority_id=$1 AND audience=$2 AND cursor=$3 AND digest=$4 AND recorded_ms IS NULL`, s.authority, s.Audience, s.Cursor, s.Digest).Scan(&op)
	if err != nil {
		return err
	}
	var a receipt
	head, err := s.fetch(ctx, "ack", map[string]any{"operation_id": op, "cursor": s.Cursor, "digest": s.Digest}, &a)
	if err != nil {
		return err
	}
	if a.OperationID != op || a.Digest != s.Digest || a.Cursor != s.Cursor || a.Recorded < 1 || a.Recorded > time.Now().UnixMilli() {
		return errInvalid
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer txguard.Rollback(ctx, tx)
	tag, err := tx.Exec(ctx, `UPDATE mesh.feed_receipt SET recorded_ms=$2 WHERE operation_id=$1 AND recorded_ms IS NULL`, op, a.Recorded)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errInvalid
	}
	tag, err = tx.Exec(ctx, `UPDATE mesh.stream SET acknowledged=$3,issued_ms=$4,expires_ms=$5,blocked=($3::bigint<>$6)
 WHERE authority_id=$1 AND audience=$2 AND cursor=$3 AND NOT terminal AND $5::bigint>floor(extract(epoch FROM clock_timestamp())*1000)
 AND EXISTS (SELECT FROM mesh.authority WHERE authority_id=$1 AND active AND valid_until>clock_timestamp())`, s.authority, s.Audience, s.Cursor, head.Issued, head.Expires, head.Cursor)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errInvalid
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	s.ack = s.Cursor
	s.Issued = head.Issued
	s.Expires = head.Expires
	return nil
}

// Cycle uses a session lock to serialize readers across coordinator replicas.
// Never return a connection to the pool with an uncertain lock disposition.
func Cycle(ctx context.Context, pool *pgxpool.Pool, authority, audience, trust string, c *transport.Client) (err error) {
	if !validUUID(authority) || !transport.Digest(trust) || c == nil || (audience != "netbranch-admin" && audience != "netbranch-cli") {
		return errInvalid
	}
	db, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer db.Release()
	key := "mesh5/feed/" + authority + "/" + audience
	var ok bool
	if err = db.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtextextended($1,0))", key).Scan(&ok); err != nil {
		db.Conn().Close(context.Background())
		return err
	}
	if !ok {
		return ErrBusy
	}
	defer func() {
		done, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err != nil {
			_, _ = db.Exec(done, "UPDATE mesh.stream SET blocked=true WHERE authority_id=$1 AND audience=$2", authority, audience)
		}
		var unlocked bool
		if db.QueryRow(done, "SELECT pg_advisory_unlock(hashtextextended($1,0))", key).Scan(&unlocked) != nil || !unlocked {
			db.Conn().Close(done)
		}
	}()
	s := state{authority: authority, c: c}
	s.Contract = "netbranch-5.0"
	s.Protocol = 5
	s.Audience = audience
	err = db.QueryRow(ctx, `SELECT b.stream_id::text,b.epoch,a.org_id::text,a.deployment_id::text,a.issuer,b.cursor,b.digest,b.issued_ms,b.expires_ms,b.acknowledged
 FROM mesh.stream b JOIN mesh.authority a USING(authority_id)
 WHERE b.authority_id=$1 AND b.audience=$2 AND a.trust_sha256=$3 AND NOT b.terminal AND a.active AND a.valid_until>clock_timestamp()`, authority, audience, trust).Scan(&s.StreamID, &s.Epoch, &s.OrgID, &s.DeploymentID, &s.Issuer, &s.Cursor, &s.Digest, &s.Issued, &s.Expires, &s.ack)
	if err != nil {
		return err
	}
	if s.Cursor > s.ack {
		if err = s.acknowledge(ctx, db); err != nil {
			return err
		}
	}
	for i := 0; i < 16; i++ {
		var rows []Event
		var head Checkpoint
		if s.Cursor == 0 {
			rows, head, err = s.restore(ctx)
		} else {
			head, err = s.fetch(ctx, "poll", map[string]any{"cursor": s.Cursor, "digest": s.Digest, "limit": 64}, &rows)
			if err == nil && int64(len(rows)) != min(int64(64), head.Cursor-s.Cursor) {
				rows, head, err = s.restore(ctx)
			}
		}
		if err != nil {
			return err
		}
		if err = s.apply(ctx, db, rows, head); err != nil {
			return err
		}
		if s.Cursor > s.ack {
			if err = s.acknowledge(ctx, db); err != nil {
				return err
			}
		}
		if s.Cursor == head.Cursor {
			return nil
		}
	}
	return transport.ErrUnavailable
}
