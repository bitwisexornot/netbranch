// profile_linux.go|client/internal/meshagent/profile_linux.go|rev 5.0.1
//go:build linux && !android

// Package meshagent owns one provisioned Linux v5 endpoint. A different
// role or installation never inherits keys, receipts or an existing device.
package meshagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/client/internal/routemanager/routed"
	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var (
	errConfig  = errors.New("invalid or unprotected mesh profile")
	errState   = errors.New("invalid or unavailable installation state")
	errCommand = errors.New("operation unavailable for this role or state")
)

type paths struct {
	role                         mesh.Role
	name, config, state, runtime string
}

func locations(config string) (paths, error) {
	name := strings.TrimSuffix(filepath.Base(config), ".toml")
	roles := map[string]mesh.Role{"station-agent": mesh.Station, "human-client": mesh.Human, "machine-client": mesh.Machine}
	if roles[name] == "" || !filepath.IsAbs(config) || filepath.Clean(config) != config || filepath.Base(config) != name+".toml" {
		return paths{}, errConfig
	}
	return paths{roles[name], name, config, "/var/lib/netbranch/" + name, "/run/netbranch/" + name}, nil
}

type profile struct {
	Local       *routed.LocalZone `toml:"local"`
	Contract    string            `toml:"contract"`
	Version     int               `toml:"schema_version"`
	Role        string            `toml:"role"`
	Location    string            `toml:"location_label"`
	Network     string            `toml:"network_id"`
	Cluster     string            `toml:"cluster_id"`
	Authority   string            `toml:"authority_id"`
	Site        string            `toml:"site_id"`
	LoginOrigin string            `toml:"login_origin"`
	EntryOrigin string            `toml:"entry_origin"`
	HA          bool              `toml:"ha"`
	Origins     []string          `toml:"origins"`
	CA          string            `toml:"ca_file"`
	CADigest    string            `toml:"-"`
	Management  string            `toml:"management_key"`
	Interface   string            `toml:"interface"`
	MTU         int               `toml:"mtu"`
	Port        uint16            `toml:"gateway_port"`
	Attempt     int               `toml:"attempt_ms"`
	Refresh     int               `toml:"refresh_ms"`
	UID         uint32            `toml:"operator_uid"`
	Credential  string            `toml:"credential_id"`
	Subject     string            `toml:"subject"`
	Revision    int64             `toml:"revision"`
}

func waveID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s
}
func (c profile) valid(p paths) bool {
	if c.Local != nil && (p.role != mesh.Station || c.Local.LAN == c.Interface || !c.Local.Valid()) {
		return false
	}
	if c.Contract != mesh.Contract || c.Version != mesh.SchemaVersion || c.Role != p.name || c.Location == "" || len(c.Location) > 256 || strings.TrimSpace(c.Location) != c.Location || strings.IndexFunc(c.Location, unicode.IsControl) >= 0 ||
		!mesh.ValidID(c.Network) || !mesh.ValidID(c.Site) || !mesh.ValidID(c.Cluster) || !mesh.ValidID(c.Authority) ||
		!strings.HasPrefix(c.Interface, "nb") || !mesh.ValidSlug(c.Interface) || len(c.Interface) >= unix.IFNAMSIZ ||
		c.MTU < 1280 || c.MTU > 9000 || c.Port == 0 || c.Attempt < 100 || c.Attempt > 5000 || c.Refresh < 250 || c.Refresh > 8000 ||
		len(c.Origins) < 1 || len(c.Origins) > 2 || c.HA != (len(c.Origins) == 2) {
		return false
	}
	for _, o := range c.Origins {
		if !mesh.ValidOrigin(o) {
			return false
		}
	}
	if p.role == mesh.Human {
		if c.LoginOrigin != "" || c.EntryOrigin != "" {
			if !mesh.ValidOrigin(c.LoginOrigin) || !mesh.ValidOrigin(c.EntryOrigin) {
				return false
			}
		}
		return c.UID > 0 && c.UID < 1<<31 && c.Credential == "" && c.Subject == "" && c.Revision == 0
	}
	return c.LoginOrigin == "" && c.EntryOrigin == "" && c.UID == 0 && waveID(c.Credential) && waveID(c.Subject) && c.Revision > 0
}
func (c profile) timeout() time.Duration { return time.Duration(c.Attempt) * time.Millisecond }
func (c profile) cluster() mesh.Cluster {
	return mesh.Cluster{NetworkID: c.Network, ClusterID: c.Cluster, ManagementKey: c.Management, Origins: c.Origins, HA: c.HA, Attempt: c.timeout(), Recovery: 2 * c.timeout()}
}
func (p paths) load() (profile, *x509.CertPool, error) {
	c := profile{MTU: 1380, Port: 51820, Attempt: 2000, Refresh: 4000}
	// A human login may need to wait for a complete issuance poll.
	// An explicit commissioned attempt budget always takes precedence.
	if p.role == mesh.Human {
		c.Attempt = 5000
	}
	if decode(p.config, &c) != nil || !c.valid(p) {
		return profile{}, nil, errConfig
	}
	raw, e := read(c.CA, false)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(raw) {
		return profile{}, nil, errConfig
	}
	c.CADigest = fingerprint(raw)
	key, e := base64.StdEncoding.Strict().DecodeString(c.Management)
	if e != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != c.Management {
		return profile{}, nil, errConfig
	}
	return c, roots, nil
}

// Every ancestor is root controlled. Do not follow symlinks, wait on a
// special file or accept a hard-linked secret. State survives service restarts.
func secureDir(dir string, mode os.FileMode) bool {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	for d := dir; ; d = filepath.Dir(d) {
		s, e := os.Lstat(d)
		if e != nil || !s.IsDir() || s.Sys().(*syscall.Stat_t).Uid != 0 || s.Mode().Perm()&0022 != 0 ||
			d == dir && mode != 0 && s.Mode().Perm() != mode {
			return false
		}
		if d == "/" {
			return true
		}
	}
}
func read(path string, secret bool) ([]byte, error) {
	if filepath.Clean(path) != path || !secureDir(filepath.Dir(path), 0) {
		return nil, errState
	}
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() <= 0 || s.Size() > 4<<20 || s.Mode().Perm()&0022 != 0 || s.Sys().(*syscall.Stat_t).Uid != 0 || s.Sys().(*syscall.Stat_t).Nlink != 1 ||
		secret && s.Mode().Perm() != 0600 && s.Mode().Perm() != 0400 {
		return nil, errState
	}
	b, e := io.ReadAll(io.LimitReader(f, s.Size()+1))
	if e != nil || int64(len(b)) != s.Size() {
		clear(b)
		return nil, errState
	}
	return b, nil
}
func decode(path string, v any) error {
	b, e := read(path, true)
	if e != nil {
		return e
	}
	defer clear(b)
	if toml.NewDecoder(bytes.NewReader(b)).DisallowUnknownFields().Decode(v) != nil {
		return errState
	}
	return nil
}

// Grant the attended UID read access without giving it ownership (which
// would allow chmod). The owning group receives no permission.
func grantRead(f *os.File, uid uint32) error {
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range [][3]uint32{{1, 6, ^uint32(0)}, {2, 4, uid}, {4, 0, ^uint32(0)}, {16, 4, ^uint32(0)}, {32, 0, ^uint32(0)}} {
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[0]))
		acl = binary.LittleEndian.AppendUint16(acl, uint16(entry[1]))
		acl = binary.LittleEndian.AppendUint32(acl, entry[2])
	}
	const attr = "system.posix_acl_access"
	if err := unix.Fsetxattr(int(f.Fd()), attr, acl, 0); err != nil {
		return err
	}
	applied := make([]byte, len(acl))
	if n, err := unix.Fgetxattr(int(f.Fd()), attr, applied); err != nil || n != len(acl) || !bytes.Equal(acl, applied) {
		return errState
	}
	return nil
}
func write(path string, b []byte, mode os.FileMode, exclusive bool, uid uint32) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".mesh-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Chmod(mode)
	}
	if e == nil && uid != 0 {
		e = grantRead(f, uid)
	}
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	if exclusive {
		e = unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	} else {
		e = os.Rename(f.Name(), path)
	}
	if e != nil {
		return e
	}
	parent, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer parent.Close()
	return parent.Sync()
}
func save(path string, v any, newOnly bool) error {
	b, e := toml.Marshal(v)
	if e != nil || len(b) > 4<<20 {
		return errState
	}
	defer clear(b)
	return write(path, b, 0600, newOnly, 0)
}

type identity struct {
	Contract     string `toml:"contract"`
	Role         string `toml:"role"`
	Installation string `toml:"installation_id"`
	Peer         string `toml:"peer_id,omitempty"`
	Machine      string `toml:"machine_id,omitempty"`
	Gateway      string `toml:"gateway_id,omitempty"`
	Private      string `toml:"wireguard_private"`
	Signal       string `toml:"signal_seed"`
	Attestation  string `toml:"attestation_seed,omitempty"`
}
type device struct {
	id     identity
	wg     wgtypes.Key
	signal [32]byte
	attest ed25519.PrivateKey
}

func (p paths) initialize() error {
	if os.Geteuid() != 0 {
		return errCommand
	}
	parent := filepath.Dir(p.state)
	if !secureDir(filepath.Dir(parent), 0) {
		return errState
	}
	if err := os.Mkdir(parent, 0755); err != nil && !os.IsExist(err) {
		return errState
	}
	if !secureDir(parent, 0) {
		return errState
	}
	if err := os.Mkdir(p.state, 0700); err != nil && !os.IsExist(err) {
		return errState
	}
	if !secureDir(p.state, 0700) {
		return errState
	}
	entries, e := os.ReadDir(p.state)
	if e != nil || len(entries) != 0 {
		return errState
	}
	wg, e := wgtypes.GeneratePrivateKey()
	if e != nil {
		return e
	}
	id := identity{Contract: mesh.Contract, Role: p.name, Private: wg.String()}
	seed := func() string { return base64.StdEncoding.EncodeToString(randomSeed()) }
	id.Signal = seed()
	ids := []*string{&id.Installation}
	if p.role != mesh.Human {
		id.Attestation = seed()
		ids = append(ids, &id.Peer, &id.Machine)
		if p.role == mesh.Station {
			ids = append(ids, &id.Gateway)
		}
	}
	for _, v := range ids {
		if *v, e = mesh.NewID(); e != nil {
			return e
		}
	}
	if err := save(p.state+"/identity.toml", &id, true); err != nil {
		return err
	}
	return save(p.state+"/checkpoint.toml", checkpoint{Contract: mesh.Contract, Installation: id.Installation}, true)
}
func randomSeed() []byte {
	b := make([]byte, ed25519.SeedSize)
	rand.Read(b)
	return b
}
func (p paths) device() (device, error) {
	var d device
	if !secureDir(p.state, 0700) || decode(p.state+"/identity.toml", &d.id) != nil {
		return d, errState
	}
	id := d.id
	wg, e := wgtypes.ParseKey(id.Private)
	if e != nil || wg == (wgtypes.Key{}) || wg.String() != id.Private || id.Contract != mesh.Contract || id.Role != p.name || !mesh.ValidID(id.Installation) {
		return d, errState
	}
	d.wg = wg
	sk, e := seedKey(id.Signal)
	if e != nil {
		return d, e
	}
	copy(d.signal[:], sk.Public().(ed25519.PublicKey))
	clear(sk)
	if p.role == mesh.Human {
		if id.Peer != "" || id.Machine != "" || id.Gateway != "" || id.Attestation != "" {
			return d, errState
		}
	} else {
		if !mesh.ValidID(id.Peer) || !mesh.ValidID(id.Machine) || p.role == mesh.Station && !mesh.ValidID(id.Gateway) || p.role != mesh.Station && id.Gateway != "" || id.Signal == id.Attestation {
			return d, errState
		}
		d.attest, e = seedKey(id.Attestation)
		if e != nil {
			return d, e
		}
	}
	return d, nil
}
func seedKey(s string) (ed25519.PrivateKey, error) {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	defer clear(b)
	if e != nil || len(b) != ed25519.SeedSize || base64.StdEncoding.EncodeToString(b) != s || [32]byte(b) == [32]byte{} {
		return nil, errState
	}
	return ed25519.NewKeyFromSeed(b), nil
}
func (d device) public() map[string]string {
	wg := d.wg.PublicKey()
	sum := sha256.Sum256(append([]byte("netbranch/resource-peer\x00"), wg[:]...))
	fields := map[string]string{"installation_id": d.id.Installation, "wireguard_key": hex.EncodeToString(wg[:]), "peer_sha256": hex.EncodeToString(sum[:]), "signal_key": hex.EncodeToString(d.signal[:])}
	if d.id.Peer != "" {
		fields["attestation_key"] = hex.EncodeToString(d.attest.Public().(ed25519.PublicKey))
		fields["machine_id"], fields["peer_id"] = d.id.Machine, d.id.Peer
		if d.id.Gateway != "" {
			fields["gateway_id"] = d.id.Gateway
		}
	}
	return fields
}

type checkpoint struct {
	Contract           string         `toml:"contract"`
	Installation       string         `toml:"installation_id"`
	Network            string         `toml:"network_id"`
	Cluster            string         `toml:"cluster_id"`
	Authority          string         `toml:"authority_id"`
	Site               string         `toml:"site_id"`
	Interface          string         `toml:"interface"`
	UID                uint32         `toml:"operator_uid"`
	Generation         uint64         `toml:"generation"`
	Serial             uint64         `toml:"serial"`
	Epoch              uint64         `toml:"epoch"`
	Cursor             uint64         `toml:"cursor"`
	Protected          []netip.Prefix `toml:"protected"`
	Enrolled           int64          `toml:"enrolled_revision"`
	CredentialBinding  string         `toml:"credential_binding,omitempty"`
	CredentialRevision int64          `toml:"credential_revision,omitempty"`
	Recovery           string         `toml:"uncertain_enrollment,omitempty"`
	Pending            string         `toml:"pending_operation,omitempty"`
	Kind               string         `toml:"pending_action,omitempty"`
	PendingUntil       int64          `toml:"pending_until_ms,omitempty"`
	Grant              mesh.PeerGrant `toml:"grant,omitempty"`
}

// Credential changes are accepted only with a new approved revision. A
// pending proof must be reconciled under the profile which produced it.
func (c profile) credentialBinding() string {
	if c.Revision == 0 {
		return ""
	}
	b, _ := json.Marshal([]any{mesh.Contract, c.Credential, c.Subject, c.Revision})
	return fingerprint(b)
}

func validGrant(g mesh.PeerGrant) bool {
	ip, e := netip.ParseAddr(g.Address)
	return e == nil && ip.Is4() && mesh.ValidatePrefix(netip.PrefixFrom(ip, 32)) == nil &&
		mesh.ValidID(g.PeerID) && waveID(g.Generation) && g.Cutoff > 0
}

// A durable operation ID, action and expiration form one record. Accepting
// a torn record here could repeat first enrollment or drop a replay floor.
func (v checkpoint) consistent(c profile, d device, role mesh.Role) bool {
	if v.Serial == 0 {
		if v.Generation != 0 || v.Epoch != 0 || v.Cursor != 0 || len(v.Protected) != 0 {
			return false
		}
	} else if v.Generation == 0 || v.Epoch == 0 || v.Cursor == 0 || len(v.Protected) == 0 {
		return false
	}
	if v.Pending == "" {
		if v.Kind != "" || v.PendingUntil != 0 {
			return false
		}
	} else if !mesh.ValidID(v.Pending) || v.PendingUntil <= 0 {
		return false
	}
	hasGrant := v.Grant != (mesh.PeerGrant{})
	if hasGrant && !validGrant(v.Grant) {
		return false
	}
	if role == mesh.Human {
		return v.Enrolled == 0 && v.CredentialRevision == 0 && v.CredentialBinding == "" && v.Recovery == "" &&
			(v.Pending == "" || v.Kind == "login" || v.Kind == "renew" && hasGrant)
	}
	if v.Enrolled < 0 || v.Enrolled > v.CredentialRevision || v.CredentialRevision <= 0 || v.CredentialRevision > c.Revision || hasGrant != (v.Enrolled > 0) ||
		hasGrant && v.Grant.PeerID != d.id.Peer || v.Serial > 0 && !hasGrant {
		return false
	}
	if v.Recovery != "" && (v.Enrolled != 0 || !mesh.ValidID(v.Recovery) || v.Recovery == v.Pending) {
		return false
	}
	digest, err := hex.DecodeString(v.CredentialBinding)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != v.CredentialBinding {
		return false
	}
	if v.CredentialRevision == c.Revision {
		if v.CredentialBinding != c.credentialBinding() {
			return false
		}
	} else if v.Enrolled == 0 || v.Pending != "" {
		return false
	}
	if v.Pending == "" {
		return true
	}
	if v.Enrolled == 0 && v.Recovery == "" {
		return v.Kind == "machine_enroll"
	}
	return v.Kind == "machine_connect"
}

func (p paths) checkpoint(c profile, d device) (checkpoint, error) {
	state := checkpoint{Contract: mesh.Contract, Installation: d.id.Installation, Network: c.Network, Cluster: c.Cluster, Authority: c.Authority, Site: c.Site, Interface: c.Interface, UID: c.UID, CredentialBinding: c.credentialBinding(), CredentialRevision: c.Revision}
	var v checkpoint
	if decode(p.state+"/checkpoint.toml", &v) != nil || v.Contract != state.Contract || v.Installation != state.Installation {
		return checkpoint{}, errState
	}
	if v.Network == "" {
		if v.Cluster != "" || v.Authority != "" || v.Site != "" || v.Interface != "" || v.UID != 0 ||
			v.Enrolled != 0 || v.CredentialRevision != 0 || v.CredentialBinding != "" || v.Recovery != "" || v.Serial != 0 || v.Generation != 0 || v.Cursor != 0 || v.Epoch != 0 ||
			len(v.Protected) != 0 || v.Pending != "" || v.Kind != "" || v.PendingUntil != 0 || v.Grant != (mesh.PeerGrant{}) {
			return checkpoint{}, errState
		}
		return state, p.save(state)
	}
	if v.Network != c.Network || v.Cluster != c.Cluster || v.Authority != c.Authority || v.Site != c.Site || v.Interface != c.Interface || v.UID != c.UID || !v.consistent(c, d, p.role) {
		return checkpoint{}, errState
	}
	return v, nil
}

func (p paths) save(v checkpoint) error { return save(p.state+"/checkpoint.toml", &v, false) }

type visibleSite struct {
	Site      string    `json:"site_id"`
	Zone      string    `json:"private_zone"`
	Prefix    string    `json:"service_prefix"`
	Resolvers [2]string `json:"resolvers"`
	Until     int64     `json:"until"`
}
type view struct {
	Network    string        `json:"network_id"`
	Interface  string        `json:"interface"`
	Address    string        `json:"address"`
	Generation uint64        `json:"generation"`
	Serial     uint64        `json:"serial"`
	Deadline   int64         `json:"deadline"`
	Sites      []visibleSite `json:"sites"`
}

func (p paths) publish(name string, plan mesh.Plan, uid uint32) error {
	v := view{plan.NetworkID, name, plan.Subject.Address.String(), plan.Generation, plan.Serial, entryCutoff(plan), []visibleSite{}}
	now := time.Now().Unix()
	if now >= v.Deadline {
		return mesh.ErrUnavailable
	}
	for _, d := range plan.Destinations {
		if len(d.Resolvers) != 2 || d.Until <= now {
			continue
		}
		for _, b := range d.Blocks {
			if b.Purpose == "service" {
				v.Sites = append(v.Sites, visibleSite{d.SiteID, d.Zone, b.Prefix.String(), [2]string{d.Resolvers[0].String(), d.Resolvers[1].String()}, min(d.Until, v.Deadline)})
			}
		}
	}
	payload, e := json.Marshal(v)
	if e != nil {
		return errState
	}
	mode := os.FileMode(0644)
	if uid != 0 {
		mode = 0600
	}
	path := p.runtime + "/network.json"
	payload = append(payload, '\n')
	if e := write(path, payload, mode, false, uid); e != nil {
		return e
	}
	applied, e := read(path, false)
	if e != nil || !bytes.Equal(applied, payload) {
		return errState
	}
	if !time.Now().Before(time.Unix(v.Deadline, 0).Add(-250 * time.Millisecond)) {
		return mesh.ErrUnavailable
	}
	return nil
}
func (p paths) unpublish() error {
	e := os.Remove(p.runtime + "/network.json")
	if os.IsNotExist(e) {
		return nil
	}
	return e
}
