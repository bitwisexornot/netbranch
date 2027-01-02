// owner_other_test.go|management/server/mesh/v6/owner_other_test.go|rev 1.0.0
//go:build !unix

package v6

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectUnverifiableCoordinatorFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.toml")
	if err := os.WriteFile(path, []byte("schema = 1"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := protected(path, true); err != ErrProfile {
		t.Fatal("unverified profile admitted", err)
	}
}
