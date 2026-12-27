// fixture_snapshot.go|management/server/mesh/feed/fixture_snapshot.go|rev 5.0.1
//go:build integration

package feed

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
)

// FixtureSnapshot supplies two synthetic pages to the real reader. The
// in-memory Post adapter substitutes only for the private exchange. The
// caller owns the simulated commit, receipt and downstream grant decision.
type FixtureSnapshot struct {
	Scope    Scope
	Rows     []Event
	Fault    string
	Requests int
	id       string
	head     Checkpoint
	chunks   [2]string
}

func (f *FixtureSnapshot) Append(row Event) {
	row.Cursor = int64(len(f.Rows) + 1)
	row.Previous = Zero
	if len(f.Rows) > 0 {
		row.Previous = f.Rows[len(f.Rows)-1].Digest
	}
	row.Digest = row.hash(f.Scope)
	f.Rows = append(f.Rows, row)
}

func (f *FixtureSnapshot) Restore(ctx context.Context, committed Checkpoint) ([]Event, Checkpoint, error) {
	if len(f.Rows) < 33 || len(f.Rows) > 64 {
		return nil, Checkpoint{}, errInvalid
	}
	f.id, f.Requests = "", 0
	issued := time.Now().UnixMilli()
	last := f.Rows[len(f.Rows)-1]
	f.head = Checkpoint{Cursor: last.Cursor, Digest: last.Digest, Issued: issued, Expires: issued + 15000}
	for n := range f.chunks {
		var part strings.Builder
		for _, row := range f.page(n) {
			part.WriteString(row.Digest)
		}
		f.chunks[n] = exchange.SHA256([]byte(part.String()))
	}
	s := state{Scope: f.Scope, Checkpoint: committed, c: f}
	return s.restore(ctx)
}

func (f *FixtureSnapshot) page(n int) []Event {
	return f.Rows[32*n : min(32*(n+1), len(f.Rows))]
}

func (f *FixtureSnapshot) Post(ctx context.Context, path string, b []byte) ([]byte, error) {
	var req struct {
		Scope
		Params struct {
			ID   string `json:"snapshot_id"`
			Page int    `json:"page"`
		} `json:"params"`
	}
	n := f.Requests
	if ctx.Err() != nil || path != "/private/snapshot" || exchange.Decode(b, &req) != nil || req.Scope != f.Scope ||
		!validUUID(req.Params.ID) || req.Params.Page != n || n > 1 || n > 0 && req.Params.ID != f.id {
		return nil, errors.New("unexpected snapshot request")
	}
	f.id = req.Params.ID
	f.Requests++
	out := envelope{Scope: f.Scope, Head: f.head}
	p := snapshot{cursor: cursor{f.head.Cursor, f.head.Digest}, ID: f.id, Page: int64(n), Pages: 2, Chunk: f.chunks[n],
		Final: exchange.SHA256([]byte(f.chunks[0] + f.chunks[1])), Items: f.page(n)}
	if n == 1 {
		switch f.Fault {
		case "lost":
			return nil, io.ErrUnexpectedEOF
		case "digest":
			p.Chunk = Zero
		case "missing-checkpoint":
			return json.Marshal(struct {
				Scope
				Snapshot snapshot `json:"snapshot"`
			}{f.Scope, p})
		case "":
		default:
			return nil, errors.New("unknown snapshot fault")
		}
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	out.Snapshot = payload
	return json.Marshal(out)
}
