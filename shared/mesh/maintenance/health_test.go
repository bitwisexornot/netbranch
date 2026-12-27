// health_test.go|shared/mesh/maintenance/health_test.go|rev 5.0.0

package maintenance

import "testing"

func TestPostActivationHealth(t *testing.T) {
	// Preflight checks the alternate and workload drain separately.
	ready := Health{Management: true, PrivateDNS: true, Routes: true, WAVEIdentity: true, AudioCapacity: true}
	if !ready.healthy() {
		t.Fatal("all five post-activation checks passed but the worker rejected the installation")
	}

	for _, check := range []struct {
		name string
		fail func(*Health)
	}{
		{"management", func(h *Health) { h.Management = false }},
		{"private DNS", func(h *Health) { h.PrivateDNS = false }},
		{"routes", func(h *Health) { h.Routes = false }},
		{"identity", func(h *Health) { h.WAVEIdentity = false }},
		{"audio capacity", func(h *Health) { h.AudioCapacity = false }},
	} {
		h := ready
		check.fail(&h)
		if h.healthy() {
			t.Errorf("accepted an installation with a failed %s check", check.name)
		}
	}
}
