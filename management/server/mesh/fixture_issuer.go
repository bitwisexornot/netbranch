// fixture_issuer.go|management/server/mesh/fixture_issuer.go|rev 5.0.0
//go:build integration

package mesh

import (
	"context"
	"time"

	"github.com/bitwisexornot/netbranch/management/server/mesh/exchange"
)

// FixtureVerifyCLI exercises the live publication fetch, peer binding and
// signature checks only. It cannot substitute for admission, the database
// signer floor or the withdrawal reader. Only disposable test listeners use it.
func FixtureVerifyCLI(ctx context.Context, authority Authority, token string, peer [32]byte) (CLIClaims, error) {
	keys, err := authority.fetch(ctx)
	if err != nil {
		return CLIClaims{}, err
	}
	return verifyCLI(authority, keys, token, exchange.SHA256(append([]byte("netbranch/resource-peer\x00"), peer[:]...)), time.Now())
}
