// tunnel_other.go|client/android/mobilejoin/tunnel_other.go|rev 6.1.0
//go:build !linux

package mobilejoin

import wire "github.com/bitwisexornot/netbranch/shared/mesh/v6"

type unavailable struct{}

func newTunnel(Platform) tunnel                     { return unavailable{} }
func (unavailable) apply(*state, *wire.Lease) error { return errTunnel }
func (unavailable) close()                          {}
