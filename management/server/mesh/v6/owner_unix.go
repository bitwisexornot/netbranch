// owner_unix.go|management/server/mesh/v6/owner_unix.go|rev 1.0.0
//go:build unix

package v6

import (
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func protectedOwner(info os.FileInfo) bool {
	raw, ok := info.Sys().(*syscall.Stat_t)
	return ok && raw.Nlink == 1 && authorizedOwner(raw.Uid)
}

func authorizedOwner(uid uint32) bool {
	if uid == 0 || int(uid) == os.Geteuid() {
		return true
	}
	if os.Geteuid() != 0 {
		return false
	}
	account, err := user.Lookup("netbranch-mesh")
	return err == nil && account.Uid == strconv.Itoa(int(uid))
}
