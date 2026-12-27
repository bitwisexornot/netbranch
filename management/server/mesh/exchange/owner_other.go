// owner_other.go|management/server/mesh/exchange/owner_other.go|rev 5.0.0
//go:build !unix

package exchange

import "os"

func openRegular(string) (*os.File, error) { return nil, ErrInvalid }
func owned(os.FileInfo) bool               { return false }
