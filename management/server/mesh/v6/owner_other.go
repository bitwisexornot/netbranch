// owner_other.go|management/server/mesh/v6/owner_other.go|rev 1.0.0
//go:build !unix

package v6

import "os"

// The coordinator requires POSIX user, mode and hard-link checks.
// Cross-platform clients may import v6, but cannot admit a coordinator file.
func protectedOwner(os.FileInfo) bool { return false }
