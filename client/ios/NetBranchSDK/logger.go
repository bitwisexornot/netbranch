//go:build ios

package NetBranchSDK

import (
	"github.com/bitwisexornot/netbranch/libraries/platform/util"
)

// InitializeLog initializes the log file.
func InitializeLog(logLevel string, filePath string) error {
	return util.InitLog(logLevel, filePath)
}
