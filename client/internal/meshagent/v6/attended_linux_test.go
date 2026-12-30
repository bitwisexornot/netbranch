// attended_linux_test.go|client/internal/meshagent/v6/attended_linux_test.go|rev 6.0.2
//go:build linux && !android

package v6

import (
	"context"
	"testing"
	"time"

	network "github.com/bitwisexornot/netbranch/shared/mesh"
)

func TestForegroundRetirement(t *testing.T) {
	for _, command := range []string{"down", "logout"} {
		t.Run(command, func(t *testing.T) {
			done := make(chan struct{})
			f := &foreground{cancel: func() { close(done) }, done: done}
			a := attendant{current: f}
			for i := 0; i < 2; i++ {
				got, handled := a.handleForeground(command)
				if !f.finished() || a.current != nil {
					t.Fatal("kernel withdrawal did not complete")
				}
				if command == "logout" && (handled || got.State != "") {
					t.Fatal("logout must continue to credential retirement, including with a foreground session")
				}
				if command == "down" && (!handled || got.State != "down") {
					t.Fatal("disconnect must preserve enrollment")
				}
			}
		})
	}
}

func TestLocalRetirementClearsStaleMap(t *testing.T) {
	id, err := network.NewID()
	if err != nil {
		t.Fatal(err)
	}
	c := config{Directory: t.TempDir(), Installation: id, Origin: "https://connect.example.org", Role: "human", owner: "local:1000:tty1", uid: 1000}
	s, err := c.load(true)
	if err != nil {
		t.Fatal(err)
	}
	s.Network = id
	s.Management[0] = 42
	s.Reauthorize = true
	s.Address = "100.64.0.1"
	s.Routes = []string{"172.16.2.0/24"}
	s.Serial, s.Generation = 8, 3
	s.Expires = time.Now().Add(5 * time.Minute)
	s.ReviewURL, s.DisplayCode = "stale", "stale"
	for i := 0; i < 2; i++ {
		old := *s
		if err := c.retire(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		current, err := c.load(false)
		if err != nil {
			t.Fatal(err)
		}
		if current.Management != old.Management || current.Network != old.Network || current.Owner != old.Owner || current.Installation != old.Installation {
			t.Fatal("lost pinned management or local session")
		}
		if current.Secret == old.Secret || current.Enrollment == old.Enrollment || current.Operation == old.Operation {
			t.Fatal("retirement left reusable device identity")
		}
		if current.Reauthorize || current.Join != "" || current.ReviewURL != "" || current.DisplayCode != "" ||
			current.Address != "" || len(current.Routes) != 0 || current.Serial != 0 || current.Generation != 0 || !current.Expires.IsZero() {
			t.Fatal("retirement retained a map or pending approval")
		}
		s = current
	}
}
