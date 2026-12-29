//go:build ios

package NetBranchSDK

import "github.com/bitwisexornot/netbranch/libraries/platform/version"

// GoClientVersion returns the NetBranch Go client version that was baked into
// the framework at compile time via
// -ldflags "-X github.com/bitwisexornot/netbranch/libraries/platform/version.version=<version>".
func GoClientVersion() string {
	return version.NetbranchVersion()
}
