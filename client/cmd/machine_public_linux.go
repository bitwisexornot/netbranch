// machine_public_linux.go|client/cmd/machine_public_linux.go|rev 4.3.0
package cmd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/ssh"
)

func init() {
	profileCmd.AddCommand(&cobra.Command{
		Use:   "machine-public /absolute/profile.json",
		Short: "Print the three public TOML fields for a provisioned Linux routing peer",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return writeMachinePublic(c.OutOrStdout(), args[0])
		},
	})
}

var errMachineProfile = errors.New("expected a provisioned owner-only machine profile and matching identity receipt")

// This command never creates an identity, rewrites a profile, or sends it to
// the daemon. GetExistingConfig checks the three public keys against both pins.
func writeMachinePublic(out io.Writer, path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(path) || resolved != path {
		return errMachineProfile
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 {
		return errMachineProfile
	}
	for _, file := range []string{path, path + ".identity"} {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > 1<<20 {
			return errMachineProfile
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != os.Geteuid() || st.Nlink != 1 {
			return errMachineProfile
		}
	}
	cfg, err := profilemanager.GetExistingConfig(path)
	if err != nil || cfg.IdentityPin == "" {
		return errMachineProfile
	}
	receipt, err := os.ReadFile(path + ".identity")
	if err != nil || string(receipt) != cfg.IdentityPin {
		return errMachineProfile
	}
	wg, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil || wg == (wgtypes.Key{}) {
		return errMachineProfile
	}
	signing, err := cfg.AuthSigningKey()
	if err != nil {
		return errMachineProfile
	}
	sshPub, err := ssh.GeneratePublicKey([]byte(cfg.SSHKey))
	if err != nil || !bytes.HasPrefix(sshPub, []byte("ssh-ed25519 ")) {
		return errMachineProfile
	}
	public := base64.StdEncoding.EncodeToString(signing.Public().(ed25519.PublicKey))
	_, err = fmt.Fprintf(out, "peer_key = %q\nauth_pub_key = %q\nssh_key = %q\n", wg.PublicKey().String(), public, sshPub)
	return err
}
