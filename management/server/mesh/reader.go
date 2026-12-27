// reader.go|management/server/mesh/reader.go|rev 5.0.0
package mesh

import (
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	"github.com/bitwisexornot/netbranch/management/server/mesh/feed"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

// The feed login never runs as a management writer. Its private channels are
// commissioned independently of CLI, administrator and credential listeners.
type feedProfile struct {
	Contract string       `toml:"contract"`
	Version  int          `toml:"schema_version"`
	Network  string       `toml:"network_id"`
	Cluster  string       `toml:"cluster_id"`
	DSN      string       `toml:"management_dsn_file"`
	Streams  []feedStream `toml:"stream"`
}
type feedStream struct {
	Authority string          `toml:"authority_id"`
	Audience  string          `toml:"audience"`
	Trust     string          `toml:"trust_sha256"`
	Channel   exchange.Config `toml:"channel"`
}
type consumer struct {
	stream    feedStream
	transport *exchange.Client
	due       time.Time
	busy      bool
}

func (p feedProfile) valid() bool {
	if p.Contract != network.Contract || p.Version != network.SchemaVersion ||
		!network.ValidID(p.Network) || !network.ValidID(p.Cluster) || len(p.Streams) == 0 || !clean(p.DSN) {
		return false
	}
	pairs := map[[2]string]bool{}
	pins := map[string]bool{}
	for _, s := range p.Streams {
		k := [2]string{s.Authority, s.Audience}
		if !network.ValidID(s.Authority) || !exchange.Digest(s.Trust) || pairs[k] ||
			(s.Audience != "netbranch-admin" && s.Audience != "netbranch-cli") {
			return false
		}
		pairs[k] = true
		for _, pin := range []string{s.Channel.ServerSHA256, s.Channel.ClientSHA256, s.Channel.SigningSHA256} {
			if !exchange.Digest(pin) || pins[pin] {
				return false
			}
			pins[pin] = true
		}
	}
	return true
}

// RunReaders keeps at most one pending job per configured stream. One
// dispatcher owns the due/busy state. Bounded workers never wait for a
// specific issuer before serving its neighbors. PostgreSQL arbitrates A/B.
func RunReaders(ctx context.Context, path string) error {
	var p feedProfile
	if parse(path, &p) != nil || !p.valid() {
		return ErrInvalid
	}
	d, e := endpoint(p.DSN, "postgresql")
	if e != nil {
		return e
	}
	start, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pool, e := openDB(start, d, "mesh_feed", false)
	if e != nil {
		return e
	}
	defer pool.Close()
	var ok bool
	if pool.QueryRow(start, `SELECT EXISTS(SELECT FROM mesh.network WHERE network_id=$1::text::uuid AND cluster_id=$2::text::uuid AND contract=$3 AND schema_version=5 AND schema_sha256=$4)`, p.Network, p.Cluster, p.Contract, SchemaDigest()).Scan(&ok) != nil || !ok {
		return ErrDenied
	}
	readers := make([]consumer, len(p.Streams))
	for i, stream := range p.Streams {
		c, err := exchange.New(stream.Channel)
		if err != nil {
			return ErrInvalid
		}
		readers[i] = consumer{stream, c, time.Now().Add(rand.N(2 * time.Second)), false}
	}
	cancel()
	jobs := make(chan int, len(readers))
	done := make(chan int, len(readers))
	var wg sync.WaitGroup
	for range min(len(readers), int(pool.Config().MaxConns)) {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case i := <-jobs:
					if ctx.Err() != nil {
						return
					}
					stream := readers[i].stream
					tick, stop := context.WithTimeout(ctx, 4*time.Second)
					err := feed.Cycle(tick, pool, stream.Authority, stream.Audience, stream.Trust, readers[i].transport)
					stop()
					if err != nil && !errors.Is(err, feed.ErrBusy) && ctx.Err() == nil {
						log.Printf("reader unavailable authority=%s audience=%s", stream.Authority, stream.Audience)
					}
					done <- i
				}
			}
		})
	}
	t := time.NewTicker(25 * time.Millisecond)
	defer t.Stop()
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return nil
		case i := <-done:
			readers[i].busy = false
		case now := <-t.C:
			for i := range readers {
				r := &readers[i]
				if r.busy || now.Before(r.due) {
					continue
				}
				r.busy = true
				r.due = now.Add(1900*time.Millisecond + rand.N(200*time.Millisecond))
				jobs <- i
			}
		}
	}
}
