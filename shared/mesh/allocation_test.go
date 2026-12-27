// allocation_test.go|shared/mesh/allocation_test.go|rev 5.0.0

package mesh

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	a, e := NewID()
	b, f := NewID()
	if e != nil || f != nil || a == b || !ValidID(a) || !ValidID(b) {
		t.Fatal("invalid UUID generation")
	}
	for _, s := range []string{"", "0", "AAAAAAAA-aaaa-4aaa-baaa-aaaaaaaaaaaa", a[:14] + "8" + a[15:], a[:19] + "7" + a[20:], a + "\n"} {
		if ValidID(s) {
			t.Fatalf("accepted %q", s)
		}
	}
	if !ValidSlug("a-1") || ValidSlug("-ab") || ValidSlug("ab-") || ValidSlug("a.b") || ValidSlug(strings.Repeat("a", 64)) {
		t.Fatal("slug")
	}
	if !ValidOrigin("https://station-a.example.org:8443") {
		t.Fatal("origin")
	}
	for _, s := range []string{"https://site.example.org/", "https://a.example.org?", "https://a.example.org#", "https://a.example.org:443", "https://a.example.org:023", "https://a.example.org.", "https://user@a.example.org", "https://127.0.0.1", "https://[::1]", "http://a.example.org", "https://A.example.org"} {
		if ValidOrigin(s) {
			t.Fatalf("unexpected origin %q", s)
		}
	}
}

func TestDisjointReservations(t *testing.T) {
	parse := netip.MustParsePrefix
	blocks := []netip.Prefix{parse("fd00::/48"), parse("172.22.1.0/24"), parse("100.90.0.0/16"), parse("172.22.0.0/24")}
	if err := ValidateReservations(blocks); err != nil {
		t.Fatal(err)
	}
	for _, dup := range []string{"172.22.0.1/32", "172.22.0.0/23", "100.90.0.0/16", "fd00::/64"} {
		if !errors.Is(ValidateReservations(append(blocks, parse(dup))), ErrOverlap) {
			t.Fatal(dup)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "100.64.0.1/10", "fd00::/64", "::ffff:10.0.0.1/128", "127.0.0.0/8", "224.0.0.0/4", "1.1.1.0/24"} {
		if ValidatePrefix(parse(bad)) == nil {
			t.Fatal(bad)
		}
	}
	pool := parse("172.22.0.0/16")
	got, err := Allocate(pool, 24, append(blocks, parse("172.22.2.128/25"), parse("172.22.2.193/32"), parse("172.22.4.0/22")))
	if err != nil || got != parse("172.22.3.0/24") {
		t.Fatalf("allocated %v: %v", got, err)
	}
	if _, err := Allocate(pool, 32, []netip.Prefix{parse("172.16.0.0/12")}); !errors.Is(err, ErrExhausted) {
		t.Fatal(err)
	}
	if _, err := Allocate(pool, 15, nil); !errors.Is(err, ErrPrefix) {
		t.Fatal(err)
	}
}
