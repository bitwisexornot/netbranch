// attended_linux_test.go|client/internal/meshagent/attended_linux_test.go|rev 6.0.2
//go:build linux && !android

package meshagent

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestAttendance(t *testing.T) {
	path := dbus.ObjectPath("/org/freedesktop/login1/session/_31")
	for _, name := range []string{"lock", "switch", "sleep", "logout", "offline", "timeout", "inactive", "query-error", "slow-success"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ticks := make(chan time.Time)
				signals := make(chan *dbus.Signal)
				offline := make(chan struct{})
				result := make(chan error, 1)
				queries := make(chan context.Context, 4)
				reply := make(chan error)
				go func() {
					result <- watchForeground(ctx, path, offline, ticks, signals, func(request context.Context) error {
						queries <- request
						select {
						case err := <-reply:
							return err
						case <-request.Done():
							return request.Err()
						}
					})
				}()
				ticks <- time.Now()
				first := <-queries
				// An unrelated SSH login or a delayed service response must
				// not displace an active local user or stack liveness probes.
				signals <- &dbus.Signal{Name: loginManager + ".SessionRemoved", Body: []any{"2", dbus.ObjectPath("/unrelated")}}
				ticks <- time.Now()
				time.Sleep(time.Second)
				if len(queries) != 0 || len(result) != 0 || first.Err() != nil {
					t.Fatal("concurrent check or premature withdrawal")
				}
				want := errLoginEvent
				start := time.Now()
				switch name {
				case "lock":
					signals <- &dbus.Signal{Name: loginSession + ".Lock"}
				case "switch":
					signals <- &dbus.Signal{Name: properties + ".PropertiesChanged", Body: []any{loginSession, map[string]dbus.Variant{"Active": dbus.MakeVariant(false)}, []string{}}}
				case "sleep":
					signals <- &dbus.Signal{Name: loginManager + ".PrepareForSleep", Body: []any{true}}
				case "logout":
					signals <- &dbus.Signal{Name: loginManager + ".SessionRemoved", Body: []any{"1", path}}
				case "offline":
					close(offline)
					want = errLoginBus
				case "timeout":
					time.Sleep(attendanceTimeout)
					want = errLoginDeadline
				case "inactive":
					reply <- errForeground
					want = errForeground
				case "query-error":
					reply <- errLoginQuery
					want = errLoginQuery
				case "slow-success":
					reply <- nil
					synctest.Wait()
					ticks <- time.Now()
					next := <-queries
					if next.Err() != nil || first.Err() == nil {
						t.Fatal("did not replace completed check")
					}
					cancel()
					want = nil
				}
				if got := <-result; got != want {
					t.Fatalf("got %v, want %v", got, want)
				}
				if first.Err() == nil {
					t.Fatal("live check leaked")
				}
				if name != "timeout" && !time.Now().Equal(start) {
					t.Fatal("waited for liveness timeout before withdrawing")
				}
			})
		})
	}
}
