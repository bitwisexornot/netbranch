package desktop

import "github.com/bitwisexornot/netbranch/libraries/platform/version"

// GetUIUserAgent returns the Desktop ui user agent
func GetUIUserAgent() string {
	return "netbranch-desktop-ui/" + version.NetbranchVersion()
}
