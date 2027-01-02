// config_linux.go|client/internal/meshagent/v6/config_linux.go|rev 6.0.2
//go:build linux && !android

// Package v6 implements the IPv4 Linux device service.
package v6

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
	wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"
	"github.com/pelletier/go-toml/v2"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	errConfig    = errors.New("invalid v6 configuration or protected state")
	errAuthority = errors.New("device admission or lease refused")
	errTransport = errors.New("coordinator unavailable")
	errDevice    = errors.New("cannot apply or withdraw the managed WireGuard interface")
)

type config struct {
	Schema       int    `toml:"schema"`
	Origin       string `toml:"coordinator"`
	Installation string `toml:"installation_id"`
	Directory    string `toml:"state_dir"`
	Role         string `toml:"role"`
	Invitation   string `toml:"invitation_file"`
	CA           string `toml:"ca_file"`
	Endpoint     string `toml:"endpoint"`
	Label        string `toml:"label"`
	GatewaySite  *int   `toml:"gateway_site,omitempty"`
	roots        *x509.CertPool
	uid          uint32
	paths        *paths
	dns          *peerDNS
	owner        string
	ready        *atomic.Bool
}

type state struct {
	Installation, Origin, Role, Label, Endpoint, Operation, Network, Join string
	Secret, Management                                                    wgtypes.Key
	Serial, Generation                                                    int64
	Address, ReviewURL, DisplayCode                                       string
	Expires                                                               time.Time
	// Each explicitly authorized desktop login owns a separate enrollment.
	// The host ID continues to identify the single kernel interface.
	Enrollment, Owner string
	Reauthorize       bool
	Routes            []string
}

func secureFile(path string, allowGroup bool) ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(path) || resolved != path {
		return nil, errConfig
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errConfig
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
		return nil, errConfig
	}
	meta := st.Sys().(*syscall.Stat_t)
	if meta.Nlink != 1 || int(meta.Uid) != os.Geteuid() && meta.Uid != 0 {
		return nil, errConfig
	}
	if m := st.Mode().Perm(); m != 0600 && m != 0400 && (!allowGroup || m != 0640) {
		return nil, errConfig
	}
	return io.ReadAll(io.LimitReader(file, 65536))
}

func readConfig(path string) (config, error) {
	var c config
	raw, err := secureFile(path, true)
	if err != nil || toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&c) != nil ||
		c.Schema != 1 || !network.ValidOrigin(c.Origin) || strings.Contains(strings.TrimPrefix(c.Origin, "https://"), ":") ||
		!network.ValidID(c.Installation) || !network.ValidSlug(c.Label) || !wire.ValidEndpoint(c.Endpoint) ||
		!filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) != c.Directory || c.Directory == "/" ||
		!wire.ValidSite(c.GatewaySite) || c.GatewaySite != nil && c.Role != "machine" || c.Role != "machine" && c.Role != "human" || c.Role == "human" && c.Invitation != "" {
		return config{}, errConfig
	}
	if c.CA != "" {
		st, err := os.Stat(c.CA)
		if err != nil || !filepath.IsAbs(c.CA) || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 2<<20 {
			return config{}, errConfig
		}
		data, err := os.ReadFile(c.CA)
		c.roots = x509.NewCertPool()
		if err != nil || !c.roots.AppendCertsFromPEM(data) {
			return config{}, errConfig
		}
	}
	return c, nil
}

func (c config) invite() (string, error) {
	raw, err := secureFile(c.Invitation, false)
	defer clear(raw)
	token := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !wire.ValidInvitation(token, c.Origin) {
		return "", errConfig
	}
	return token, nil
}

func (c config) save(s *state) error {
	tmp, err := os.CreateTemp(c.Directory, ".pending-")
	if err != nil {
		return errConfig
	}
	defer os.Remove(tmp.Name())
	if json.NewEncoder(tmp).Encode(s) != nil || tmp.Sync() != nil {
		tmp.Close()
		return errConfig
	}
	if tmp.Close() != nil || os.Rename(tmp.Name(), filepath.Join(c.Directory, "device.json")) != nil {
		return errConfig
	}
	dir, err := os.Open(c.Directory)
	if err != nil {
		return errConfig
	}
	defer dir.Close()
	return dir.Sync()
}

func (c config) load(create bool) (*state, error) {
	name := filepath.Join(c.Directory, "device.json")
	if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) && create {
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, errConfig
		}
		op, err := network.NewID()
		if err != nil {
			return nil, errConfig
		}
		s := &state{Installation: c.Installation, Origin: c.Origin, Role: c.Role, Label: c.Label, Endpoint: c.Endpoint, Operation: op, Secret: key}
		if c.uid != 0 {
			s.Owner = c.owner
			s.Enrollment, err = network.NewID()
			if err != nil {
				return nil, errConfig
			}
		}
		return s, c.save(s)
	}
	raw, err := secureFile(name, false)
	defer clear(raw)
	var s state
	if err != nil || json.Unmarshal(raw, &s) != nil || s.Installation != c.Installation || s.Origin != c.Origin || s.Role != c.Role ||
		s.Endpoint != c.Endpoint || s.Label != c.Label || s.Secret == (wgtypes.Key{}) || !network.ValidID(s.Operation) ||
		c.uid != 0 && (!network.ValidID(s.Enrollment) || s.Owner == "") || c.uid == 0 && s.Enrollment != "" ||
		s.Network != "" && !network.ValidID(s.Network) || s.Join != "" && !network.ValidID(s.Join) {
		return nil, errConfig
	}
	return &s, nil
}

func (c config) lock() (*os.File, error) {
	if os.MkdirAll(c.Directory, 0700) != nil {
		return nil, errConfig
	}
	resolved, err := filepath.EvalSymlinks(c.Directory)
	st, e := os.Stat(c.Directory)
	if err != nil || e != nil || resolved != c.Directory || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errConfig
	}
	dir, err := os.Open(c.Directory)
	if err != nil {
		return nil, errConfig
	}
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		dir.Close()
		return nil, errors.New("v6 state is already in use")
	}
	return dir, nil
}

func (c config) localEndpoint() bool {
	endpoint, _ := netip.ParseAddrPort(c.Endpoint)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if addr, ok := a.(*net.IPNet); ok && addr.IP.Equal(net.IP(endpoint.Addr().AsSlice())) {
			return true
		}
	}
	return false
}
