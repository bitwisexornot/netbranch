// reader_test.go|management/server/mesh/feed/reader_test.go|rev 5.0.0
package feed

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	transport "github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/google/uuid"
)

type responder func([]byte) []byte

func (r responder) Post(_ context.Context, _ string, b []byte) ([]byte, error) { return r(b), nil }
func makeState() (state, Event, Checkpoint) {
	n := time.Now().UnixMilli() - 10
	s := state{Scope: Scope{"netbranch-5.0", 5, uuid.NewString(), uuid.NewString(), uuid.NewString(), "https://wave.invalid", "netbranch-cli", 1}, Checkpoint: Checkpoint{Digest: Zero}}
	e := Event{ID: uuid.NewString(), OperationID: uuid.NewString(), Cursor: 1, Previous: Zero, Reason: "commissioned", Scope: "application", Target: s.StreamID, Revision: 1, Effective: n}
	e.Digest = e.hash(s.Scope)
	return s, e, Checkpoint{1, e.Digest, n, n + 15000}
}
func TestCurrentSnapshot(t *testing.T) {
	for _, fault := range []string{"", "chunk", "root", "scope", "event", "wrongPage", "expired", "wrongID", "extra", "badCursor", "contract"} {
		t.Run("case-"+fault, func(t *testing.T) {
			s, e, h := makeState()
			s.c = responder(func(b []byte) []byte {
				var p struct {
					Params struct {
						ID string `json:"snapshot_id"`
					} `json:"params"`
				}
				if err := json.Unmarshal(b, &p); err != nil || !validUUID(p.Params.ID) {
					t.Fatal("snapshot request")
				}
				chunk := transport.SHA256([]byte(e.Digest))
				part := snapshot{cursor{1, e.Digest}, p.Params.ID, 0, 1, chunk, transport.SHA256([]byte(chunk)), []Event{e}}
				out := envelope{Scope: s.Scope, Head: h}
				switch fault {
				case "chunk":
					part.Chunk = Zero
				case "root":
					part.Final = Zero
				case "scope":
					out.OrgID = uuid.NewString()
				case "event":
					part.Items[0].Reason = "disabled"
				case "wrongPage":
					part.Page++
				case "expired":
					out.Head.Expires = out.Head.Issued
				case "wrongID":
					part.ID = uuid.NewString()
				case "extra":
					out.Receipt = json.RawMessage("{}")
				case "badCursor":
					part.Cursor = 2
				case "contract":
					out.Protocol = 4
				}
				out.Snapshot, _ = json.Marshal(part)
				msg, _ := json.Marshal(out)
				return msg
			})
			items, head, err := s.restore(context.Background())
			if fault != "" {
				if err == nil || items != nil {
					t.Fatal("unverified data returned")
				}
				return
			}
			if err != nil || len(items) != 1 || items[0].Digest != e.Digest || head != h {
				t.Fatalf("rejected valid snapshot %v", err)
			}
		})
	}
}
func TestChainAndExpiry(t *testing.T) {
	s, e, h := makeState()
	n, err := s.verify([]Event{e}, h)
	if err != nil {
		t.Fatal(err)
	}
	if !h.valid(h.Issued, 14999) || h.valid(h.Issued, 15000) || h.valid(h.Issued-1, 0) {
		t.Fatal("freshness boundary")
	}
	s.Checkpoint = n
	if _, err = s.verify([]Event{e}, h); err == nil {
		t.Fatal("accepted duplicate")
	}
	h.Digest = Zero
	if h.follows(n) {
		t.Fatal("accepted fork")
	}
	h = n
	h.Expires++
	if h.follows(n) {
		t.Fatal("extended fixed cutoff")
	}
	a := receipt{acknowledgment{cursor{n.Cursor, n.Digest}, uuid.NewString()}, n.Issued}
	b, _ := json.Marshal(a)
	var dst receipt
	if transport.Decode(b, &dst) != nil || dst != a {
		t.Fatal("receipt round trip")
	}
}
