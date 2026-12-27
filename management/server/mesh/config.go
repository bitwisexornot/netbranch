// config.go|management/server/mesh/config.go|rev 5.0.1
package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
	network "github.com/bitwisexornot/netbranch/shared/mesh"
	"github.com/pelletier/go-toml/v2"
)

type Config struct {
	Contract           string   `toml:"contract" json:"contract"`
	Version            int      `toml:"schema_version" json:"schema_version"`
	NetworkID          string   `toml:"network_id" json:"network_id"`
	ClusterID          string   `toml:"cluster_id" json:"cluster_id"`
	Overlay            string   `toml:"overlay" json:"overlay"`
	Origins            []string `toml:"origins" json:"origins"`
	HA                 bool     `toml:"ha" json:"ha"`
	BootstrapID        string   `toml:"bootstrap_id" json:"bootstrap_id"`
	BootstrapSite      string   `toml:"bootstrap_site_id" json:"bootstrap_site_id"`
	BootstrapAuthority string   `toml:"bootstrap_authority_id" json:"bootstrap_authority_id"`
	BootstrapTrust     string   `toml:"bootstrap_trust_sha256" json:"bootstrap_trust_sha256"`
	Member             string   `toml:"member_origin" json:"-"`
	Listen             string   `toml:"listen" json:"-"`
	Certificate        string   `toml:"certificate_file" json:"-"`
	PrivateKey         string   `toml:"key_file" json:"-"`
	TrustDir           string   `toml:"trust_directory" json:"-"`
	Management         string   `toml:"management_dsn_file" json:"-"`
	Events             string   `toml:"events_dsn_file" json:"-"`
	Redis              string   `toml:"redis_url_file" json:"-"`
	RedisCA            string   `toml:"redis_ca_file" json:"-"`
	BootstrapIntent    string   `toml:"bootstrap_intent_file" json:"-"`
	BootstrapProof     string   `toml:"bootstrap_proof_file" json:"-"`
	TopologyKeyFile    string   `toml:"topology_key_file" json:"-"`
	TopologyPin        string   `toml:"topology_key_sha256" json:"topology_key_sha256,omitempty"`
}

// The descriptor hash is common across A and B. Local private paths and the
// per-member TLS client certificate are intentionally outside this commitment.
type Authority struct {
	Contract          string           `toml:"contract" json:"contract"`
	Version           int              `toml:"schema_version" json:"schema_version"`
	ID                string           `toml:"authority_id" json:"authority_id"`
	SiteID            string           `toml:"site_id" json:"site_id"`
	DeploymentID      string           `toml:"deployment_id" json:"deployment_id"`
	OrgID             string           `toml:"org_id" json:"org_id"`
	Issuer            string           `toml:"issuer" json:"issuer"`
	LoginOrigin       string           `toml:"login_origin" json:"login_origin"`
	AdminOrigin       string           `toml:"admin_origin" json:"admin_origin"`
	JWKSURL           string           `toml:"jwks_url" json:"jwks_url"`
	CABundle          string           `toml:"ca_file" json:"-"`
	CADigest          string           `toml:"ca_sha256" json:"ca_sha256"`
	JWKSEpoch         int64            `toml:"jwks_epoch" json:"jwks_epoch"`
	JWKSDigest        string           `toml:"jwks_sha256" json:"jwks_sha256"`
	AdminStream       string           `toml:"admin_stream_id" json:"admin_stream_id"`
	AdminEpoch        int64            `toml:"admin_epoch" json:"admin_epoch"`
	CLIStream         string           `toml:"cli_stream_id" json:"cli_stream_id"`
	CLIEpoch          int64            `toml:"cli_epoch" json:"cli_epoch"`
	ValidUntil        int64            `toml:"valid_until_ms" json:"valid_until_ms"`
	Machine           *exchange.Config `toml:"machine" json:"-"`
	ManagementKeyFile string           `toml:"management_key_file" json:"-"`
	ManagementSHA256  string           `toml:"management_key_sha256" json:"management_key_sha256,omitempty"`
	Decision          exchange.Config  `toml:"decision" json:"-"`
}

func parse(path string, v any) error {
	b, e := exchange.ReadFile(path, true)
	if e != nil {
		return ErrInvalid
	}
	defer clear(b)
	if toml.NewDecoder(bytes.NewReader(b)).DisallowUnknownFields().Decode(v) != nil {
		return ErrInvalid
	}
	return nil
}
func clean(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }
func LoadConfig(path string) (Config, error) {
	var c Config
	if parse(path, &c) != nil || c.Contract != network.Contract || c.Version != network.SchemaVersion || !network.ValidID(c.NetworkID) ||
		!network.ValidID(c.ClusterID) || !network.ValidID(c.BootstrapID) || !network.ValidID(c.BootstrapSite) ||
		!network.ValidID(c.BootstrapAuthority) || !digest(c.BootstrapTrust) || !clean(c.TrustDir) || !clean(c.Management) || !clean(c.Events) ||
		!clean(c.Certificate) || !clean(c.PrivateKey) || c.Management == c.Events || c.NetworkID == c.ClusterID ||
		len(c.Origins) < 1 || len(c.Origins) > 2 || !slices.Contains(c.Origins, c.Member) || c.HA != (len(c.Origins) == 2) ||
		c.HA && (!clean(c.Redis) || !clean(c.RedisCA)) || !c.HA && (c.Redis != "" || c.RedisCA != "") {
		return Config{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, o := range c.Origins {
		u, e := url.Parse(o)
		if e != nil || !network.ValidOrigin(o) || seen[u.Hostname()] {
			return Config{}, ErrInvalid
		}
		seen[u.Hostname()] = true
	}
	addr, e := netip.ParseAddrPort(c.Listen)
	if e != nil || addr.Port() == 0 || addr.Addr().IsMulticast() || addr.Addr().IsUnspecified() {
		return Config{}, ErrInvalid
	}
	pool, e := netip.ParsePrefix(c.Overlay)
	if e != nil || network.ValidatePrefix(pool) != nil || pool.Bits() > 28 || pool.String() != c.Overlay {
		return Config{}, ErrInvalid
	}
	if (c.TopologyKeyFile != "" || c.TopologyPin != "") && (!clean(c.TopologyKeyFile) || !digest(c.TopologyPin) || c.TopologyKeyFile == c.PrivateKey) {
		return Config{}, ErrInvalid
	}
	return c, nil
}

func signingKey(path, pin string) (ed25519.PrivateKey, error) {
	raw, e := exchange.ReadFile(path, true)
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(raw)
	seed := segment(strings.TrimSuffix(string(raw), "\n"))
	defer clear(seed)
	if len(seed) != ed25519.SeedSize || bytes.Equal(seed, make([]byte, ed25519.SeedSize)) {
		return nil, ErrInvalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	if exchange.SHA256(key.Public().(ed25519.PublicKey)) != pin {
		clear(key)
		return nil, ErrDenied
	}
	return key, nil
}
func (c Config) fingerprint() string {
	b, _ := Canonical(c)
	return exchange.Hash(network.Contract, "coordinator", SchemaDigest(), exchange.SHA256(b))
}
func (a Authority) Digest() string {
	b, _ := Canonical(a)
	fields := []string{network.Contract, "authority", exchange.SHA256(b), a.Decision.Host, a.Decision.ServerSHA256, a.Decision.SigningSHA256}
	if a.Machine != nil {
		fields = append(fields, a.Machine.Host, a.Machine.ServerSHA256, a.Machine.SigningSHA256)
	}
	return exchange.Hash(fields...)
}
func ReadAuthority(path string) (Authority, error) {
	var a Authority
	if parse(path, &a) != nil || a.Contract != network.Contract || a.Version != network.SchemaVersion ||
		!network.ValidID(a.ID) || !network.ValidID(a.SiteID) || !waveID(a.DeploymentID) || !waveID(a.OrgID) ||
		!network.ValidOrigin(a.Issuer) || len(a.Issuer) > 128 || !network.ValidOrigin(a.LoginOrigin) || !network.ValidOrigin(a.AdminOrigin) ||
		a.LoginOrigin == a.AdminOrigin || !waveID(a.CLIStream) || !waveID(a.AdminStream) || a.CLIStream == a.AdminStream ||
		a.CLIEpoch < 1 || a.AdminEpoch < 1 || a.JWKSEpoch < 1 || !digest(a.JWKSDigest) || !digest(a.CADigest) || a.ValidUntil <= time.Now().UnixMilli() {
		return Authority{}, ErrInvalid
	}
	host, ok := strings.CutSuffix(a.JWKSURL, "/.well-known/jwks.json")
	if !ok || !network.ValidOrigin(host) {
		return Authority{}, ErrInvalid
	}
	if _, e := exchange.New(a.Decision); e != nil {
		return Authority{}, ErrInvalid
	}
	if a.Machine != nil {
		if !digest(a.ManagementSHA256) || !clean(a.ManagementKeyFile) || a.Machine.ClientSHA256 == a.Decision.ClientSHA256 ||
			a.Machine.SigningSHA256 == a.Decision.SigningSHA256 || a.Machine.ServerSHA256 == a.Decision.ServerSHA256 {
			return Authority{}, ErrInvalid
		}
		if _, e := exchange.New(*a.Machine); e != nil {
			return Authority{}, ErrInvalid
		}
	} else if a.ManagementSHA256 != "" || a.ManagementKeyFile != "" {
		return Authority{}, ErrInvalid
	}
	if _, e := a.roots(); e != nil {
		return Authority{}, e
	}
	return a, nil
}
func (c Config) authority(id, trust string) (Authority, error) {
	if !network.ValidID(id) || !digest(trust) {
		return Authority{}, ErrDenied
	}
	a, e := ReadAuthority(filepath.Join(c.TrustDir, id+".toml"))
	if e != nil || a.ID != id || a.Digest() != trust ||
		c.TopologyPin != "" && (c.TopologyPin == a.ManagementSHA256 || c.TopologyPin == a.Decision.SigningSHA256 ||
			a.Machine != nil && c.TopologyPin == a.Machine.SigningSHA256) {
		return Authority{}, ErrDenied
	}
	return a, nil
}

func roots(path, want string) (*x509.CertPool, error) {
	b, e := exchange.ReadFile(path, false)
	pool := x509.NewCertPool()
	if e != nil || want != "" && exchange.SHA256(b) != want || !pool.AppendCertsFromPEM(b) {
		return nil, ErrInvalid
	}
	return pool, nil
}
func (a Authority) roots() (*x509.CertPool, error) { return roots(a.CABundle, a.CADigest) }
func (c Config) listenerTLS() (*tls.Config, error) {
	cert, e := exchange.ReadFile(c.Certificate, false)
	if e != nil {
		return nil, ErrInvalid
	}
	key, e := exchange.ReadFile(c.PrivateKey, true)
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return nil, ErrInvalid
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	u, _ := url.Parse(c.Member)
	if e != nil || leaf.IsCA || leaf.VerifyHostname(u.Hostname()) != nil || !slices.Contains(leaf.DNSNames, u.Hostname()) ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, ErrInvalid
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			// Keep the original TLS configuration unless the handshake is denied.
			var refusal error
			if h.ServerName != u.Hostname() || time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
				refusal = ErrDenied
			}
			return nil, refusal
		}}, nil
}

// Reject all implicit connection settings, including pgx service/profile
// overrides. Only the explicitly installed secret file selects a target.
func endpoint(path, scheme string) (*url.URL, error) {
	for _, field := range os.Environ() {
		if strings.HasPrefix(field, "PG") {
			return nil, ErrInvalid
		}
	}
	raw, e := exchange.ReadFile(path, true)
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(raw)
	s := strings.TrimSuffix(string(raw), "\n")
	u, e := url.Parse(s)
	if e != nil || strings.ContainsAny(s, "\n\r") || u.User == nil || u.User.Username() == "" ||
		u.Scheme != scheme || u.Fragment != "" || u.Hostname() == "" || u.Port() == "" || strings.ContainsAny(u.Hostname(), ",%/") ||
		net.JoinHostPort(u.Hostname(), u.Port()) != u.Host {
		return nil, ErrInvalid
	}
	if scheme == "rediss" {
		if u.RawQuery != "" || u.Path != "/0" {
			return nil, ErrInvalid
		}
	} else {
		if len(u.Path) < 2 || strings.Contains(u.Path[1:], "/") {
			return nil, ErrInvalid
		}
		q, e := url.ParseQuery(u.RawQuery)
		if e != nil || q.Get("sslmode") != "verify-full" || q.Get("sslrootcert") == "" {
			return nil, ErrInvalid
		}
		for k, v := range q {
			if len(v) != 1 || k != "sslmode" && k != "sslrootcert" && k != "sslkey" && k != "sslcert" {
				return nil, ErrInvalid
			}
			if k != "sslmode" {
				if _, e := exchange.ReadFile(v[0], k == "sslkey"); e != nil {
					return nil, ErrInvalid
				}
			}
		}
		if (q.Get("sslkey") == "") != (q.Get("sslcert") == "") {
			return nil, ErrInvalid
		}
	}
	return u, nil
}
