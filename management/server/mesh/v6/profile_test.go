// profile_test.go|management/server/mesh/v6/profile_test.go|rev 4.0.1
//go:build unix

package v6

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/pelletier/go-toml/v2"
)

func TestProfile(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "central.toml")
	site, all := 0, true
	p := Profile{Schema: 1, Origin: "https://connect.example.org", Issuer: "https://login.example.org",
		Site: &site, Network: "100.64.0.0/10", AllToAll: &all, HTTPSMode: "auto", Email: "ops@example.org",
		InstallationID: id(t), Web: "127.0.0.1:33080", RPC: "127.0.0.1:33073", PairingFile: filepath.Join(dir, "wave.link"),
		TransportKey: filepath.Join(dir, "transport.pem")}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data, err := peerauth.MarshalSigningKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(p.TransportKey, data)
	write(p.PairingFile, []byte("WAV1."+base64.RawURLEncoding.EncodeToString([]byte(p.Issuer))+"."+strings.Repeat("A", 43)+"\n"))
	check := func(candidate Profile, ok bool) {
		t.Helper()
		raw, err := toml.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		write(filename, raw)
		_, err = Inspect(filename)
		if (err == nil) != ok {
			t.Fatal("unexpected profile acceptance", err)
		}
	}
	check(p, true)
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Site = nil }, func(p *Profile) { p.AllToAll = nil },
		func(p *Profile) { p.Issuer = p.Origin }, func(p *Profile) { p.Network = "10.1.0.0/16" },
		func(p *Profile) { p.Web = "0.0.0.0:33080" }, func(p *Profile) { p.RPC = "[::1]:33073" },
		func(p *Profile) { p.Origin += "/path" }, func(p *Profile) { p.InstallationID = "" }} {
		invalid := p
		change(&invalid)
		check(invalid, false)
	}
	if err = os.Chmod(p.PairingFile, 0644); err != nil {
		t.Fatal(err)
	}
	check(p, false)
}
