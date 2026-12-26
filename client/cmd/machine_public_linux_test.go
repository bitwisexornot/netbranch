// machine_public_linux_test.go|client/cmd/machine_public_linux_test.go|rev 4.3.0
package cmd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/bitwisexornot/netbranch/client/internal/profilemanager"
	"github.com/bitwisexornot/netbranch/client/ssh"
)

func TestMachinePublic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine.json")
	var out bytes.Buffer
	deny := func(p string) {
		t.Helper()
		out.Reset()
		require.ErrorIs(t, writeMachinePublic(&out, p), errMachineProfile)
		require.Zero(t, out.Len())
	}
	deny(path)
	require.NoFileExists(t, path)
	cfg, err := profilemanager.UpdateOrCreateConfig(profilemanager.ConfigInput{ConfigPath: path, ManagementURL: "https://mgmt.example.test:443"})
	require.NoError(t, err)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	wg, err := wgtypes.ParseKey(cfg.PrivateKey)
	require.NoError(t, err)
	signing, err := cfg.AuthSigningKey()
	require.NoError(t, err)
	sshPub, err := ssh.GeneratePublicKey([]byte(cfg.SSHKey))
	require.NoError(t, err)
	require.NoError(t, writeMachinePublic(&out, path))
	expected := fmt.Sprintf("peer_key = %q\nauth_pub_key = %q\nssh_key = %q\n", wg.PublicKey().String(), base64.StdEncoding.EncodeToString(signing.Public().(ed25519.PublicKey)), sshPub)
	if out.String() != expected {
		t.Fatal("unexpected public field set")
	}
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	if !bytes.Equal(data, after) {
		t.Fatal("export modified the profile")
	}
	require.NoError(t, os.Symlink(path, path+".link"))
	deny(path + ".link")
	require.NoError(t, os.Chmod(path, 0644))
	deny(path)
	require.NoError(t, os.Chmod(path, 0600))
	require.NoError(t, os.WriteFile(path+".identity", bytes.Repeat([]byte{'a'}, 43), 0600))
	deny(path)
	require.NoError(t, os.Remove(path+".identity"))
	deny(path)
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0600))
	deny(path)
}
