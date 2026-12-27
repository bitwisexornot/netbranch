// main.go|management/server/mesh/exchange/testdata/trial/main.go|rev 5.0.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	ex "github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/feed"
	"github.com/google/uuid"
)

type config struct {
	Endpoint ex.Config
	Scope    feed.Scope
}
type receipt struct {
	Cursor    int64  `json:"cursor"`
	Digest    string `json:"digest"`
	Operation string `json:"operation_id"`
	Recorded  int64  `json:"recorded_ms"`
}
type snapshot struct {
	Cursor int64        `json:"cursor"`
	Digest string       `json:"digest"`
	ID     string       `json:"snapshot_id"`
	Page   int64        `json:"page"`
	Pages  int64        `json:"pages"`
	Chunk  string       `json:"chunk_digest"`
	Final  string       `json:"final_digest"`
	Items  []feed.Event `json:"items"`
}
type envelope struct {
	feed.Scope
	Checkpoint feed.Checkpoint `json:"checkpoint"`
	Events     []feed.Event    `json:"events,omitempty"`
	Receipt    *receipt        `json:"receipt,omitempty"`
	Snapshot   *snapshot       `json:"snapshot,omitempty"`
}

func ensure(ok bool) {
	if !ok {
		panic("exchange interop assertion")
	}
}
func main() {
	var cfg config
	data, err := os.ReadFile("/etc/wave/test/client.json")
	ensure(err == nil && json.Unmarshal(data, &cfg) == nil)
	client, err := ex.New(cfg.Endpoint)
	if err != nil {
		panic(fmt.Sprintf("setup: %v", err))
	}
	send := func(op string, params any) envelope {
		b, _ := json.Marshal(struct {
			feed.Scope
			Params any `json:"params"`
		}{cfg.Scope, params})
		raw, err := client.Post(context.Background(), "/private/"+op, b)
		if err != nil {
			panic(fmt.Sprintf("%s failed: %v", op, err))
		}
		var r envelope
		if err := ex.Decode(raw, &r); err != nil {
			panic(fmt.Sprintf("%s returned invalid body: %v", op, err))
		}
		t := time.Now().UnixMilli()
		ensure(r.Scope == cfg.Scope && r.Checkpoint.Cursor >= 1 && r.Checkpoint.Issued <= t && t < r.Checkpoint.Expires && r.Checkpoint.Expires-r.Checkpoint.Issued <= 15000)
		fmt.Printf("verified %s at cursor %d\n", op, r.Checkpoint.Cursor)
		return r
	}
	first := map[string]any{"cursor": 0, "digest": strings.Repeat("0", 64), "limit": 64}
	var group sync.WaitGroup
	group.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer group.Done()
			r := send("poll", first)
			ensure(len(r.Events) == 1 && r.Events[0].Reason == "commissioned" && r.Events[0].Digest == r.Checkpoint.Digest)
		}()
	}
	group.Wait()
	id := uuid.NewString()
	r := send("snapshot", map[string]any{"snapshot_id": id, "page": 0})
	ensure(r.Snapshot != nil && r.Snapshot.ID == id && r.Snapshot.Pages == 1 && len(r.Snapshot.Items) == 1 && r.Snapshot.Digest == r.Checkpoint.Digest && r.Snapshot.Chunk == ex.SHA256([]byte(r.Checkpoint.Digest)) && r.Snapshot.Final == ex.SHA256([]byte(r.Snapshot.Chunk)))
	op := uuid.NewString()
	ack := map[string]any{"cursor": r.Checkpoint.Cursor, "digest": r.Checkpoint.Digest, "operation_id": op}
	a, b := send("ack", ack), send("ack", ack)
	ensure(a.Receipt != nil && b.Receipt != nil && *a.Receipt == *b.Receipt && a.Receipt.Operation == op)
	_, err = client.Post(context.Background(), "/private/poll", []byte(`{"contract":"wrong"}`))
	ensure(errors.Is(err, ex.ErrInvalid))
	fmt.Println("PASS native Exchange with Go mTLS transport, concurrent polls, snapshot, repeated ACK and wrong-contract rejection")
}
