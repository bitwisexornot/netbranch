// coordinator_test.go|shared/mesh/coordinator_test.go|rev 5.0.0

package mesh

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestCoordinatorChoice(t *testing.T) {
	const a, b = "https://central-a.example.org", "https://central-b.example.org"
	c := Cluster{NetworkID: testID(1), ClusterID: testID(2), ManagementKey: testKey(2), Origins: []string{a, b}, HA: true, Attempt: time.Second, Recovery: time.Second}
	raw := []byte(fmt.Sprintf("{\"cluster_id\":%q,\"contract\":%q,\"network_id\":%q,\"ready\":true,\"schema_version\":5}\n", c.ClusterID, Contract, c.NetworkID))
	if !c.matches(raw) || c.matches(append(raw, ' ')) {
		t.Fatal("contract mismatch")
	}
	s, err := NewCoordinator(c, x509.NewCertPool(), func(context.Context, string) (string, error) { return c.ManagementKey, nil })
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	failure := ErrUnavailable
	s.probe = func(ctx context.Context, origin string) error {
		calls++
		if origin == a {
			return failure
		}
		return nil
	}
	if choice, e := s.Select(t.Context()); e != nil || choice != b || calls != 2 {
		t.Fatal("cold B")
	}
	failure = nil
	s.retryAt[a] = time.Time{}
	if choice, e := s.Select(t.Context()); e != nil || choice != b || calls != 3 {
		t.Fatal("flapped")
	}
	if !errors.Is(s.Interrupted(b, ErrUnavailable, false), ErrReconcile) {
		t.Fatal("unsafe retry")
	}
	if choice, e := s.Select(t.Context()); e != nil || choice != a {
		t.Fatal("failed reverse recovery")
	}
	s.retryAt[b] = time.Time{}
	failure = ErrDenied
	calls = 0
	if _, e := s.Select(t.Context()); e != ErrDenied || calls != 1 {
		t.Fatal("denial retried")
	}
	failure = ErrIdentity
	if choice, e := s.Select(t.Context()); e != nil || choice != b || !s.quarantined[a] {
		t.Fatal("identity mismatch")
	}
}

func TestOutageProbeWindow(t *testing.T) {
	for _, ha := range []bool{false, true} {
		origins := []string{"https://a.example.org"}
		if ha {
			origins = append(origins, "https://b.example.org")
		}
		c := Cluster{NetworkID: testID(1), ClusterID: testID(2), ManagementKey: testKey(2), Origins: origins, HA: ha, Attempt: time.Second, Recovery: time.Minute}
		s, e := NewCoordinator(c, x509.NewCertPool(), func(context.Context, string) (string, error) { return c.ManagementKey, nil })
		if e != nil {
			t.Fatal(e)
		}
		n := 0
		s.probe = func(context.Context, string) error { n++; return ErrUnavailable }
		begin := time.Now()
		if _, e = s.Select(t.Context()); !errors.Is(e, ErrUnavailable) || n != len(origins) {
			t.Fatal("initial probes", e, n)
		}
		due := s.NextProbe()
		if due.Before(begin.Add(5*time.Second)) || due.After(time.Now().Add(10*time.Second)) {
			t.Fatal("probe deadline")
		}
		s.probe = func(context.Context, string) error { n++; return nil }
		for i := 0; i < 100; i++ {
			if _, e = s.Select(t.Context()); !errors.Is(e, ErrUnavailable) || s.NextProbe() != due || n != len(origins) {
				t.Fatal("probe storm")
			}
		}
		s.nextProbe = time.Now().Add(-time.Millisecond)
		if got, e := s.Select(t.Context()); e != nil || got != origins[0] || !s.NextProbe().IsZero() {
			t.Fatal("recovery")
		}
		if e := s.Interrupted(origins[0], ErrDenied, true); e != ErrDenied || !s.NextProbe().IsZero() {
			t.Fatal("denial retried")
		}
	}
}
