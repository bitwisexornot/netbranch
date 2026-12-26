// wave_guest_linux_test.go|client/internal/portal/wave_guest_linux_test.go|rev 4.3.0
//go:build linux && !android && integration

package portal

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var pairedGuest = flag.Bool("paired-wave-guest", false, "exercise an isolated QEMU WAVE fixture with a disposable user")

// The fixture supplies one current login form on a root-only tmpfs. Exercise
// the production CLI exchange with a live WAVE issuer and both key mirrors.
// The local callbacks check the daemon's verification boundary without
// mutating a real peer. Management admission is tested in authority.
func TestPairedWAVEGuest(t *testing.T) {
	if !*pairedGuest {
		t.Skip("requires a disposable paired QEMU fixture")
	}
	vm, err := exec.Command("/usr/bin/systemd-detect-virt", "--vm").Output()
	if err != nil || strings.TrimSpace(string(vm)) != "qemu" || os.Geteuid() != 0 {
		t.Fatal("requires an isolated root-owned QEMU guest")
	}
	const form = "/run/netbranch-wave-guest.json"
	st, err := os.Lstat(form)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 4096 ||
		st.Sys().(*syscall.Stat_t).Uid != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		t.Fatal("invalid test form")
	}
	raw, err := os.ReadFile(form)
	if err != nil || os.Remove(form) != nil {
		t.Fatal("cannot consume test form")
	}
	defer clear(raw)
	var c Credentials
	if json.Unmarshal(raw, &c) != nil {
		t.Fatal("bad test form")
	}
	const management = "https://management.lab"
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	site, err := Load(ctx, management)
	if err != nil || site.Origin() != "https://cli.lab:18443" || site.config.Identity.Issuer != "https://authority.lab" ||
		site.config.Identity.JWKSURL != "https://dashboard.lab:18444/.well-known/jwks.json" {
		t.Fatal("unexpected fixture placement")
	}
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := PeerDigest(private.String())
	if err != nil {
		t.Fatal(err)
	}
	session, err := site.NewSession(peer)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err = session.Login(ctx, c); err != nil {
		t.Fatal(err)
	}
	previous := session.current.tokenID
	original := session.current.issued
	deadline := session.current.signed
	calls := 0
	next := func(ctx context.Context) (Extension, error) {
		return Extension{Management: management, Handle: NewHandoff(true, time.Now().Add(time.Minute), peer),
			Submit: func(ctx context.Context, token string) (time.Time, error) {
				claims, err := site.VerifyPeer(ctx, token, private.String())
				if err != nil || !claims.AuthenticatedAt.Equal(original) || claims.PreviousTokenID != previous ||
					!claims.ExpiresAt.After(deadline) || claims.ExpiresAt.Sub(original) > 8*time.Hour {
					return time.Time{}, ErrIdentity
				}
				calls++
				previous = claims.TokenID
				return claims.ExpiresAt, nil
			}}, nil
	}
	for range 2 {
		// WAVE and the admission DB use whole-second issue times.
		time.Sleep(1500 * time.Millisecond)
		deadline, err = session.rotate(ctx, next, func() bool { return true }, deadline)
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || session.current.tokenID != previous || !session.current.signed.Equal(deadline) {
		t.Fatal("handoff mismatch")
	}
	if err := session.Logout(ctx); err != nil {
		t.Fatal(err)
	}
}
