// window.go|shared/leasewindow/window.go|rev 4.3.0

// Package leasewindow defines the wall shared by peer enrollment and renewal.
// Authentication and admission remain the responsibility of each caller.
package leasewindow

import "time"

const (
	MaxSeconds = 8 * 60 * 60
	Maximum    = MaxSeconds * time.Second
)

// Limit clips a signed expiration to the original interactive authorization.
// A later iat never resets either the account or the site budget.
func Limit(auth, issued, expires time.Time, site, account time.Duration) time.Time {
	if auth.IsZero() {
		auth = issued
	}
	if issued.IsZero() || auth.After(issued) || !expires.After(issued) ||
		expires.Sub(auth) > Maximum || site <= 0 || site > Maximum || account < 0 {
		return time.Time{}
	}
	if account > 0 {
		site = min(site, account)
	}
	if bound := auth.Add(site); bound.Before(expires) {
		return bound
	}
	return expires
}

// Due leaves time for TLS, a new signing epoch and a committed issuer
// checkpoint. A very short lease has less headroom and cannot be retried.
func Due(now, deadline, absolute time.Time) (time.Time, bool) {
	if !deadline.After(now) || !deadline.Before(absolute) || absolute.Sub(now) > Maximum {
		return time.Time{}, false
	}
	lead := min(60*time.Second, deadline.Sub(now)/2)
	if lead < 2*time.Second || absolute.Sub(deadline) < time.Second {
		return time.Time{}, false
	}
	return deadline.Add(-lead), true
}
