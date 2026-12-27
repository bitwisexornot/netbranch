// manifest.go|shared/mesh/maintenance/manifest.go|rev 5.0.0

// Package maintenance controls same-contract NetBranch application updates.
// The station holds the verification key only. The signed artifact has no
// fields for commands, service names, URLs, installation paths or trust.
package maintenance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var (
	ErrManifest = errors.New("untrusted or incompatible NetBranch release")
	ErrFence    = errors.New("maintenance lease, revision or authorization mismatch")
	ErrStorage  = errors.New("unsafe or incomplete NetBranch release storage")
	ErrHealth   = errors.New("maintenance health or availability gate failed")
)

const (
	MaxManifest = 64 << 10
	MaxArtifact = 512 << 20
	MaxRelease  = 1 << 30
)

type Role string

const (
	Coordinator Role = "coordinator"
	Station     Role = "station"
	Client      Role = "client"
)

func (r Role) binary() string {
	switch r {
	case Coordinator:
		return "netbranch-mesh"
	case Station:
		return "netbranch-station"
	case Client:
		return "netbranch"
	}
	return ""
}

// Policy is installed separately by the protected provisioner.
type Policy struct {
	NetworkID                    string
	Role                         Role
	ContractSHA256, SchemaSHA256 string
	Key                          ed25519.PublicKey
}

func (p Policy) valid() bool {
	return mesh.ValidID(p.NetworkID) && p.Role.binary() != "" && digest(p.ContractSHA256) && digest(p.SchemaSHA256) &&
		len(p.Key) == ed25519.PublicKeySize && !bytes.Equal(p.Key, make([]byte, ed25519.PublicKeySize))
}

type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Contract       string `json:"contract"`
	SchemaVersion  int    `json:"schema_version"`
	ContractSHA256 string `json:"contract_sha256"`
	SchemaSHA256   string `json:"schema_sha256"`
	NetworkID      string `json:"network_id"`
	Product        string `json:"product"`
	Role           Role   `json:"role"`
	Version        string `json:"version"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Sequence       uint64 `json:"sequence"`
	Issued         int64  `json:"issued"`
	Expires        int64  `json:"expires"`
	Files          []File `json:"files"`
}

type Envelope struct {
	Manifest  Manifest `json:"manifest"`
	Signature []byte   `json:"signature"`
}

// SigningBytes is used by the separate offline publisher. No signing key
// is accepted by this package.
func (m Manifest) SigningBytes() ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > MaxManifest {
		return nil, ErrManifest
	}
	return append([]byte("netbranch-5.0/release\x00"), raw...), nil
}

type Release struct {
	manifest Manifest
	hash     string
	raw      []byte
}

func (r Release) Digest() string   { return r.hash }
func (r Release) Sequence() uint64 { return r.manifest.Sequence }

func digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size && strings.ToLower(s) == s && !bytes.Equal(b, make([]byte, sha256.Size))
}
func hash(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }

func (p Policy) Verify(raw []byte, floor uint64, now time.Time) (Release, error) {
	var envelope Envelope
	if !p.valid() || len(raw) == 0 || len(raw) > MaxManifest || json.Unmarshal(raw, &envelope) != nil {
		return Release{}, ErrManifest
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Release{}, ErrManifest
	}
	m := envelope.Manifest
	b, err := m.SigningBytes()
	if err != nil || len(envelope.Signature) != ed25519.SignatureSize || !ed25519.Verify(p.Key, b, envelope.Signature) {
		return Release{}, ErrManifest
	}
	patch := strings.TrimPrefix(m.Version, "5.0.")
	number, err := strconv.ParseUint(patch, 10, 32)
	if err != nil || m.Version != "5.0."+strconv.FormatUint(number, 10) || m.Product != "netbranch" || m.Role != p.Role ||
		m.OS != runtime.GOOS || m.Arch != runtime.GOARCH || m.NetworkID != p.NetworkID || m.Contract != mesh.Contract ||
		m.SchemaVersion != mesh.SchemaVersion || m.ContractSHA256 != p.ContractSHA256 || m.SchemaSHA256 != p.SchemaSHA256 ||
		m.Sequence <= floor || m.Issued <= 0 || m.Issued > now.Unix() || m.Expires <= now.Unix() || m.Expires-m.Issued > 30*86400 ||
		len(m.Files) < 1 || len(m.Files) > 2 {
		return Release{}, ErrManifest
	}
	permitted := []string{p.Role.binary(), p.Role.binary() + ".toml"}
	var size int64
	for i, f := range m.Files {
		if f.Name != permitted[i] || f.Size <= 0 || f.Size > MaxArtifact || !digest(f.SHA256) {
			return Release{}, ErrManifest
		}
		size += f.Size
	}
	if size > MaxRelease {
		return Release{}, ErrManifest
	}
	return Release{manifest: m, hash: hash(canonical), raw: slices.Clone(canonical)}, nil
}
