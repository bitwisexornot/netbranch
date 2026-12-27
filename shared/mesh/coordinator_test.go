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
