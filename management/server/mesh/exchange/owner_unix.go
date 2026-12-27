// owner_unix.go|management/server/mesh/exchange/owner_unix.go|rev 5.0.0
//go:build unix

package exchange

import (
	"os"
	"syscall"
)

func openRegular(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func owned(f os.FileInfo) bool {
	stat, ok := f.Sys().(*syscall.Stat_t)
	return ok && (f.IsDir() || stat.Nlink == 1) && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid()))
}
