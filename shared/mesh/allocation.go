// allocation.go|shared/mesh/allocation.go|rev 5.0.0

// Package mesh specifies NetBranch's routed network contract. Persistent
// reservations and identities are owned by the coordinator's database.
package mesh

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	Contract      = "netbranch-5.0"
	SchemaVersion = 5
)

var (
	ErrPrefix    = errors.New("noncanonical or unsupported mesh prefix")
	ErrOverlap   = errors.New("overlapping mesh reservations")
	ErrExhausted = errors.New("no available mesh prefix")
	private      = [...]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
	}
)

// NewID must be called once at resource creation, never during map rebuild.
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// ValidID is only for NetBranch-owned IDs. WAVE identifiers have separate types.
func ValidID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' || s[14] != '4' ||
		!strings.ContainsRune("89ab", rune(s[19])) || strings.ToLower(s) != s {
		return false
	}
	raw := strings.ReplaceAll(s, "-", "")
	_, err := hex.DecodeString(raw)
	return len(raw) == 32 && err == nil
}

func ValidSlug(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func validName(name string) bool {
	if !strings.Contains(name, ".") || len(name) > 253 {
		return false
	}
	parts := strings.Split(name, ".")
	for _, part := range parts {
		if !ValidSlug(part) {
			return false
		}
	}
	return strings.ContainsAny(parts[len(parts)-1], "abcdefghijklmnopqrstuvwxyz")
}

// ValidOrigin accepts only a canonical HTTPS origin, never a redirect, path,
// address literal, inherited port, or credential-bearing URL.
func ValidOrigin(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || !validName(u.Hostname()) {
		return false
	}
	origin := "https://" + u.Hostname()
	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 || n == 443 || port != strconv.FormatUint(n, 10) {
			return false
		}
		origin += ":" + port
	}
	return s == origin
}

func contains(pool, p netip.Prefix) bool {
	return pool.Bits() <= p.Bits() && pool.Contains(p.Addr())
}

// ValidatePrefix applies to advertised service, return and overlay prefixes.
// IPv6 may be reserved but cannot be advertised in this profile.
func ValidatePrefix(p netip.Prefix) error {
	if p.IsValid() && p.Addr().Is4() && p == p.Masked() {
		for _, pool := range private {
			if contains(pool, p) {
				return nil
			}
		}
	}
	return fmt.Errorf("%w: %s", ErrPrefix, p)
}

func reservation(p netip.Prefix) error {
	if p.IsValid() && p.Addr().Is6() && p == p.Masked() && p.Addr().IsPrivate() && !p.Addr().Is4In6() && p.Bits() >= 7 {
		return nil
	}
	return ValidatePrefix(p)
}

func ordered(prefixes []netip.Prefix) []netip.Prefix {
	out := slices.Clone(prefixes)
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

func ValidateReservations(prefixes []netip.Prefix) error {
	var prev netip.Prefix
	for _, p := range ordered(prefixes) {
		if err := reservation(p); err != nil {
			return err
		}
		if prev.Overlaps(p) {
			return fmt.Errorf("%w: %s and %s", ErrOverlap, prev, p)
		}
		prev = p
	}
	return nil
}

func start(p netip.Prefix) uint64 { return uint64(binary.BigEndian.Uint32(p.Addr().AsSlice())) }
func size(bits int) uint64        { return uint64(1) << (32 - bits) }

// Allocate returns the lowest aligned free block without enumerating hosts.
// The caller must include exclusions and tombstones, serialize on the owning
// pool, and insert under the database overlap constraint in that transaction.
// Occupied ranges may intersect each other (e.g., LAN and DHCP exclusions).
func Allocate(pool netip.Prefix, bits int, occupied []netip.Prefix) (netip.Prefix, error) {
	if ValidatePrefix(pool) != nil || bits < pool.Bits() || bits > 32 {
		return netip.Prefix{}, ErrPrefix
	}
	candidate, stride, limit := start(pool), size(bits), start(pool)+size(pool.Bits())
	for _, p := range ordered(occupied) {
		if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() {
			return netip.Prefix{}, ErrPrefix
		}
		if !pool.Overlaps(p) {
			continue
		}
		lo := start(p)
		hi := lo + size(p.Bits())
		if lo < candidate+stride && hi > candidate {
			candidate = (hi + stride - 1) &^ (stride - 1)
		}
	}
	if candidate+stride > limit {
		return netip.Prefix{}, ErrExhausted
	}
	var addr [4]byte
	binary.BigEndian.PutUint32(addr[:], uint32(candidate))
	return netip.PrefixFrom(netip.AddrFrom4(addr), bits), nil
}
