// config_linux_test.go|client/internal/meshagent/v6/config_linux_test.go|rev 4.0.0
//go:build linux && !android

package v6

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/pelletier/go-toml/v2"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestProtectedState(t *testing.T) {
	dir := t.TempDir()
	id, _ := network.NewID()
	cfg := config{Schema: 1, Installation: id, Origin: "https://connect.example.org", Label: "device", Role: "human", Endpoint: "10.77.0.12:51820", Directory: dir}
	name := filepath.Join(dir, "agent.toml")
	b, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := readConfig(name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.load(true)
	if err != nil {
		t.Fatal(err)
	}
	back, err := c.load(false)
	if err != nil || s.Secret != back.Secret || s.Operation != back.Operation {
		t.Fatal("replaced durable identity", err)
	}
	c.Endpoint = "10.77.0.12:51821"
	if _, err := c.load(false); err == nil {
		t.Fatal("accepted endpoint change without enrollment")
	}
	if os.Chmod(name, 0644) != nil {
		t.Fatal("changing test mode")
	}
	if _, err = readConfig(name); err == nil {
		t.Fatal("accepted public config")
	}
}

func TestBoundedMap(t *testing.T) {
	for _, value := range []string{"[::1]:51820", "127.0.0.1:51820", "100.65.1.2:1111", "0.0.0.0:51820", "10.77.0.12:0", "10.77.0.12:01", "10.77.0.12"} {
		if wire.ValidEndpoint(value) {
			t.Fatalf("invalid endpoint accepted %s", value)
		}
	}
	key, _ := wgtypes.GeneratePrivateKey()
	other, _ := wgtypes.GeneratePrivateKey()
	id, _ := network.NewID()
	remote, _ := network.NewID()
	s := &state{Network: id, Secret: key, Generation: 3, Serial: 4, Address: "100.64.0.1"}
	c := config{Endpoint: "10.77.0.12:51820"}
	l := wire.Lease{Network: id, Issued: time.Now(), Generation: 3, Serial: 5, RefreshSeconds: 120, Self: wire.Peer{
		ID: id, Key: key.PublicKey(), Endpoint: c.Endpoint, Address: s.Address}, Peers: []wire.Peer{{ID: remote, Key: other.PublicKey(), Endpoint: "10.77.0.11:51820", Address: "100.64.0.2"}}}
	l.Expires = l.Issued.Add(600 * time.Second)
	if err := validate(c, s, &l); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*wire.Lease){
		func(l *wire.Lease) { l.Generation-- }, func(l *wire.Lease) { l.Serial-- }, func(l *wire.Lease) { l.Self.Key = other.PublicKey() },
		func(l *wire.Lease) { l.Expires = l.Issued.Add(601 * time.Second) }, func(l *wire.Lease) { l.Expires = l.Issued.Add(-time.Second) },
		func(l *wire.Lease) { l.Network = remote }, func(l *wire.Lease) { l.Self.Address = "10.1.1.1" }, func(l *wire.Lease) { l.Peers = append(l.Peers, l.Self) },
	} {
		changed := l
		mutate(&changed)
		if validate(c, s, &changed) == nil {
			t.Fatal("invalid, repeated or stale map was accepted")
		}
	}
}
