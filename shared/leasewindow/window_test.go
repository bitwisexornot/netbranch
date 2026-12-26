// window_test.go|shared/leasewindow/window_test.go|rev 4.3.0
package leasewindow

import (
	"testing"
	"time"
)

func TestOriginalLimit(t *testing.T) {
	a := time.Unix(1_900_000_000, 0)
	for _, c := range []struct{ issued, expiry, site, account, want int }{
		{0, 28800, 28800, 0, 28800}, {0, 900, 28800, 0, 900}, {500, 1400, 900, 0, 900},
		{500, 1400, 28800, 650, 650}, {500, 1400, 28800, 480, 480},
		{-1, 900, 28800, 0, 0}, {300, 28801, 28800, 0, 0}, {300, 840, 28801, 0, 0},
		{100, 100, 28800, 0, 0}, {0, 100, 0, 0, 0}, {0, 100, 100, -1, 0},
	} {
		sec := func(d int) time.Duration { return time.Duration(d) * time.Second }
		got := Limit(a, a.Add(sec(c.issued)), a.Add(sec(c.expiry)), sec(c.site), sec(c.account))
		if c.want == 0 && !got.IsZero() || c.want != 0 && !got.Equal(a.Add(sec(c.want))) {
			t.Fatalf("limits %+v produced %v", c, got)
		}
	}
}
func TestRenewalClock(t *testing.T) {
	start := time.Unix(1_900_000_000, 0)
	end := start.Add(Maximum)
	now := start
	for i := 0; i < 40; i++ {
		expiry := Limit(start, now, now.Add(min(15*time.Minute, end.Sub(now))), Maximum, 0)
		due, ok := Due(now, expiry, end)
		if !ok {
			if expiry != end || i < 30 {
				t.Fatalf("stopped before shift end on cycle %d", i)
			}
			return
		}
		if !due.After(now) || !due.Before(expiry) {
			t.Fatal("out of window")
		}
		now = due
	}
	t.Fatal("unbounded renewal")
}
func TestNoResurrection(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	if due, ok := Due(now, now.Add(16*time.Second), now.Add(time.Hour)); !ok || due.Sub(now) != 8*time.Second {
		t.Fatal("bad short window")
	}
	for _, ttl := range []time.Duration{-1, 0, 2 * time.Second, time.Hour, 2 * time.Hour} {
		if _, ok := Due(now, now.Add(ttl), now.Add(time.Hour)); ok {
			t.Fatal(ttl)
		}
	}
}
