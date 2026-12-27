// grant_binding_linux_test.go|client/internal/meshagent/grant_binding_linux_test.go|rev 5.0.0
//go:build linux && !android

package meshagent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

func TestConditionalGrant(t *testing.T) {
	a := agent{paths: paths{role: mesh.Human}, want: true, attended: true}
	if a.grantHash() != "" {
		t.Fatal("unissued grant")
	}
	a.state.Grant = mesh.PeerGrant{Generation: "aa5567f1-195b-4ce9-90bb-e726c52a1527", Cutoff: 2000000000000}
	old := a.grantHash()
	if !validPin(old) || validPin(strings.ToUpper(old)) || validPin(old+"0") {
		t.Fatal("grant format")
	}
	a.state.Grant.Generation = "bdfff0ce-0912-4bbc-b9da-b6da87c5ae59"
	for _, action := range []string{"renew", "logout", "connect", "login", "disconnect", "status"} {
		err := a.execute(context.Background(), command{action: action, confirm: strings.Repeat("0", 64), expected: old})
		if !errors.Is(err, errSelection) || !a.want || !a.attended {
			t.Fatal("stale grant mutated state", action)
		}
	}
	if a.grantHash() == old {
		t.Fatal("replacement kept previous pin")
	}
	a.role = mesh.Machine
	if a.grantHash() != "" {
		t.Fatal("machine exposed human grant pin")
	}
}
