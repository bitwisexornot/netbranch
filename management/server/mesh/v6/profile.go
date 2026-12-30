// profile.go|management/server/mesh/v6/profile.go|rev 4.0.0
package v6

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/bitwisexornot/netbranch/management/server/mesh/browser"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/bitwisexornot/netbranch/shared/peerauth"
	"github.com/pelletier/go-toml/v2"
)

var ErrProfile = errors.New("invalid protected v6 coordinator configuration")

type Profile struct {
	DatabaseFile      string `toml:"database_file"`
	WrappingKeyFile   string `toml:"wrapping_key_file"`
	ManagementKeyFile string `toml:"management_key_file"`
	IssuerCAFile      string `toml:"issuer_ca_file"`
	Schema            int    `toml:"schema"`
	Origin            string `toml:"public_url"`
	Issuer            string `toml:"issuer"`
	Site              *int   `toml:"site"`
	Network           string `toml:"network"`
	AllToAll          *bool  `toml:"all_to_all"`
	HTTPSMode         string `toml:"https_mode"`
	Email             string `toml:"email"`
	InstallationID    string `toml:"installation_id"`
	Web               string `toml:"web_listen"`
	RPC               string `toml:"grpc_listen"`
	PairingFile       string `toml:"pairing_file"`
	TransportKey      string `toml:"transport_key_file"`
}

func protected(path string, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrProfile
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, ErrProfile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrProfile
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrProfile
	}
	raw, ok := info.Sys().(*syscall.Stat_t)
	if !ok || raw.Nlink != 1 || !authorizedOwner(raw.Uid) {
		return nil, ErrProfile
	}
	m := info.Mode().Perm()
	if m != 0400 && m != 0600 && (secret || m != 0640) {
		return nil, ErrProfile
	}
	body, err := io.ReadAll(io.LimitReader(f, 65536))
	if err != nil || len(body) == 65536 {
		return nil, ErrProfile
	}
	return body, nil
}

// Inspect validates the exact installer profile and files without side effects.
// It never posts an approval or advertises that a listener is available.
func Inspect(path string) (Profile, error) {
	var p Profile
	cfg, err := protected(path, false)
	if err != nil {
		return Profile{}, ErrProfile
	}
	if toml.NewDecoder(bytes.NewReader(cfg)).DisallowUnknownFields().Decode(&p) != nil ||
		p.Schema != 1 || p.Site == nil || *p.Site < 0 || *p.Site > 1 || p.AllToAll == nil ||
		p.Network != "100.64.0.0/10" || !network.ValidID(p.InstallationID) ||
		p.Web != "127.0.0.1:33080" || p.RPC != "127.0.0.1:33073" ||
		(p.HTTPSMode != "existing" && p.HTTPSMode != "auto") ||
		p.HTTPSMode == "auto" && !regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`).MatchString(p.Email) {
		return Profile{}, ErrProfile
	}
	link, err := protected(p.PairingFile, true)
	if err != nil || !browser.ValidPairing(p.Issuer, p.Origin, strings.TrimSuffix(string(link), "\n")) {
		return Profile{}, ErrProfile
	}
	clear(link)
	key, err := protected(p.TransportKey, true)
	if err != nil {
		return Profile{}, ErrProfile
	}
	defer clear(key)
	parsed, err := peerauth.ParseSigningKeyPEM(key)
	if err != nil {
		return Profile{}, ErrProfile
	}
	clear(parsed)
	return p, nil
}

func authorizedOwner(uid uint32) bool {
	if uid == 0 || int(uid) == os.Geteuid() {
		return true
	}
	if os.Geteuid() != 0 {
		return false
	}
	account, err := user.Lookup("netbranch-mesh")
	return err == nil && account.Uid == strconv.Itoa(int(uid))
}
