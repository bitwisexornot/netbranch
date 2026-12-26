// proof.go|shared/machine/proof.go|rev 4.3.0

// Package machine authenticates a single encrypted Management request.
// Certificate ownership never substitutes for WireGuard peer authentication.
package machine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	Header   = "netbranch-machine-login-v1-bin"
	Login    = "Login"
	Sync     = "Sync"
	SyncMeta = "SyncMeta"
	maxDER   = 3072
)

var ErrNotEnrolled = errors.New("no machine enrollment")
var ErrDenied = errors.New("machine credential refused")

type Grant struct {
	Site, Name, CA, SHA256 string
	Generation, LoginNS    int64
}
type Credential struct {
	leaf []byte
	key  ed25519.PrivateKey
}

// Only the local per-peer directory opts into machine mode. An incomplete
// enrollment must never silently switch back to interactive login.
func Load(peer []byte) (*Credential, error) {
	if runtime.GOOS == "js" {
		return nil, ErrNotEnrolled
	}
	return load(pathFor(peer))
}
func pathFor(peer []byte) string {
	return filepath.Join("/etc/netbranch/machines", fmt.Sprintf("%x", sha256.Sum256(peer)))
}

// Enrolled selects a dedicated device only with a matching, locally pinned
// HTTPS origin. Malformed enrollment must not fall back to user sign-in.
func Enrolled(peer []byte, management string) (bool, error) {
	_, err := Load(peer)
	if errors.Is(err, ErrNotEnrolled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return checkOrigin(pathFor(peer), management)
}
func checkOrigin(dir, management string) (bool, error) {
	f := filepath.Join(dir, "management.origin")
	st, err := os.Lstat(f)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 512 {
		return false, ErrDenied
	}
	data, err := os.ReadFile(f)
	if err != nil {
		return false, ErrDenied
	}
	origin := strings.TrimSuffix(string(data), "\n")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false, ErrDenied
	}
	// The profile manager adds :443 to a bare HTTPS origin. Permit that
	// single equivalence and the root slash, never a changed host or port.
	configured := strings.TrimSuffix(management, "/")
	if configured != origin && !(u.Port() == "" && configured == origin+":443") && !(u.Port() == "443" && configured == strings.TrimSuffix(origin, ":443")) {
		return false, ErrDenied
	}
	return true, nil
}
func load(dir string) (*Credential, error) {
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrDenied
	}
	read := func(name, typ string) []byte {
		path := filepath.Join(dir, name)
		s, e := os.Lstat(path)
		if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() > 8192 {
			return nil
		}
		data, e := os.ReadFile(path)
		if e != nil {
			return nil
		}
		return block(data, typ)
	}
	der := read("machine.pem", "CERTIFICATE")
	leaf, err := x509.ParseCertificate(der)
	if err != nil || len(der) > maxDER {
		return nil, ErrDenied
	}
	k, err := x509.ParsePKCS8PrivateKey(read("machine.key", "PRIVATE KEY"))
	key, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok || !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return nil, ErrDenied
	}
	return &Credential{der, key}, nil
}
func block(data []byte, typ string) []byte {
	b, rest := pem.Decode(data)
	if b == nil || b.Type != typ || len(bytes.TrimSpace(rest)) != 0 || len(b.Headers) != 0 || !bytes.HasPrefix(data, []byte("-----BEGIN "+typ+"-----")) {
		return nil
	}
	return b.Bytes
}

func message(method, peer, server string, body, head []byte) []byte {
	digest := sha256.Sum256(body)
	v := []byte("netbranch-machine-login-v1\x00" + method + "\x00" + peer + "\x00" + server + "\x00")
	v = append(v, digest[:]...)
	return append(v, head...)
}

// The outer wire record consists of two big-endian nanosecond times,
// DER certificate and 64-byte Ed25519 signature. Sync is bound to the
// accepted Login and consumes it exactly once across Management replicas.
func (c *Credential) Sign(method, peer, server string, body []byte, loginNS int64, now time.Time) string {
	b := binary.BigEndian.AppendUint64(nil, uint64(now.UnixNano()))
	b = binary.BigEndian.AppendUint64(b, uint64(loginNS))
	b = append(b, c.leaf...)
	return string(append(b, ed25519.Sign(c.key, message(method, peer, server, body, b))...))
}
func (g Grant) Verify(method, peer, server string, body []byte, proof string, now time.Time) (int64, error) {
	if len(proof) <= 16+ed25519.SignatureSize || len(proof) > 16+maxDER+ed25519.SignatureSize || len(body) == 0 || peer == "" || server == "" || g.Generation <= 0 {
		return 0, ErrDenied
	}
	b := []byte(proof)
	raw, sig := b[:len(b)-64], b[len(b)-64:]
	ns, prior := int64(binary.BigEndian.Uint64(raw)), int64(binary.BigEndian.Uint64(raw[8:]))
	delta := now.Sub(time.Unix(0, ns))
	if ns <= 0 || delta < -30*time.Second || delta > 30*time.Second {
		return 0, ErrDenied
	}
	switch method {
	case Login:
		if prior != 0 || ns <= g.LoginNS {
			return 0, ErrDenied
		}
	case SyncMeta:
		if prior <= 0 || prior != g.LoginNS || ns <= prior {
			return 0, ErrDenied
		}
	case Sync:
		if prior <= 0 || prior != g.LoginNS || ns < prior || ns-prior > int64(2*time.Minute) {
			return 0, ErrDenied
		}
	default:
		return 0, ErrDenied
	}
	digest := sha256.Sum256(raw[16:])
	if hex.EncodeToString(digest[:]) != g.SHA256 {
		return 0, ErrDenied
	}
	cert, e := x509.ParseCertificate(raw[16:])
	if e != nil || cert.IsCA || cert.Subject.CommonName != g.Name || len(cert.URIs) != 1 ||
		cert.URIs[0].String() != "urn:netbranch:machine:"+g.Site+":"+g.Name ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || (method != SyncMeta && !now.Before(cert.NotAfter)) {
		return 0, ErrDenied
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !ed25519.Verify(pub, message(method, peer, server, body, raw), sig) {
		return 0, ErrDenied
	}
	// Metadata belongs to the previously verified Login and live Sync.
	// Its signed bytes must match the immutable leaf pin. It neither starts
	// a new session nor changes the authorized lifetime of this one.
	if method == SyncMeta {
		return ns, nil
	}
	ca, e := x509.ParseCertificate(block([]byte(g.CA), "CERTIFICATE"))
	if e != nil || ca.Subject.CommonName != g.Site || !ca.IsCA || !ca.MaxPathLenZero || ca.CheckSignatureFrom(ca) != nil || ca.PublicKeyAlgorithm != x509.Ed25519 || !now.Before(ca.NotAfter) {
		return 0, ErrDenied
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	chains, e := cert.Verify(x509.VerifyOptions{CurrentTime: now, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if e != nil || len(chains) != 1 || len(chains[0]) != 2 {
		return 0, ErrDenied
	}
	return ns, nil
}
