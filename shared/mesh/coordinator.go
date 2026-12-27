// coordinator.go|shared/mesh/coordinator.go|rev 5.0.0

package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"
)

var (
	ErrIdentity  = errors.New("coordinator membership mismatch")
	ErrDenied    = errors.New("operation denied; do not retry")
	ErrReconcile = errors.New("outcome uncertain; reconcile original operation")
)

type Cluster struct {
	NetworkID, ClusterID, ManagementKey string
	Origins                             []string
	HA                                  bool
	Attempt, Recovery                   time.Duration
}

// ManagementIdentity returns the RPC public key observed over a verified
// transport at this exact origin before sending any peer proof. The separate
// readiness check cannot substitute for Management identity verification.
type ManagementIdentity func(context.Context, string) (string, error)

type Coordinator struct {
	mu          sync.Mutex
	cluster     Cluster
	active      string
	changed     time.Time
	quarantined map[string]bool
	retryAt     map[string]time.Time
	nextProbe   time.Time
	probe       func(context.Context, string) error
}

// NextProbe is nonzero only when no member was reachable. The station
// daemon and interactive callers share this deadline. A status read must
// never trigger traffic or postpone recovery.
func (s *Coordinator) NextProbe() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextProbe
}

func recoveryInterval() time.Duration {
	return 5*time.Second + rand.N(5*time.Second+time.Nanosecond)
}

// A full outage has one timer per installation, not an independent loop
// per peer, route or member. Both configured names are eligible on wakeup.
func (s *Coordinator) isolated() {
	s.nextProbe = time.Now().Add(recoveryInterval())
	clear(s.retryAt)
}

func NewCoordinator(c Cluster, roots *x509.CertPool, identity ManagementIdentity) (*Coordinator, error) {
	if roots == nil || identity == nil || !ValidID(c.ClusterID) || !ValidID(c.NetworkID) || c.ClusterID == c.NetworkID ||
		!validKey(c.ManagementKey) || len(c.Origins) < 1 || len(c.Origins) > 2 || c.HA != (len(c.Origins) == 2) ||
		c.Attempt < 100*time.Millisecond || c.Attempt > 10*time.Second || c.Recovery < c.Attempt || c.Recovery > time.Minute {
		return nil, ErrTopology
	}
	hosts := map[string]bool{}
	for _, origin := range c.Origins {
		u, err := url.Parse(origin)
		if err != nil || !ValidOrigin(origin) || hosts[u.Hostname()] {
			return nil, ErrTopology
		}
		hosts[u.Hostname()] = true
	}
	c.Origins = slices.Clone(c.Origins)
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone()},
			DialContext: (&net.Dialer{Timeout: c.Attempt}).DialContext, TLSHandshakeTimeout: c.Attempt, ResponseHeaderTimeout: c.Attempt,
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	s := &Coordinator{cluster: c, quarantined: map[string]bool{}, retryAt: map[string]time.Time{}}
	s.probe = func(ctx context.Context, origin string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v5/ready", nil)
		if err != nil {
			return ErrIdentity
		}
		response, err := client.Do(req)
		if err != nil {
			var verification *tls.CertificateVerificationError
			if errors.As(err, &verification) {
				return ErrIdentity
			}
			return ErrUnavailable
		}
		defer response.Body.Close()
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			return ErrIdentity
		}
		switch response.StatusCode {
		case http.StatusOK:
		case http.StatusUnauthorized, http.StatusForbidden:
			return ErrDenied
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout, http.StatusTooManyRequests:
			return ErrUnavailable
		default:
			return ErrIdentity
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 2049))
		if err != nil {
			return ErrUnavailable
		}
		if !c.matches(data) {
			return ErrIdentity
		}
		key, err := identity(ctx, origin)
		if err != nil {
			return err
		}
		if key != c.ManagementKey {
			return ErrIdentity
		}
		return nil
	}
	return s, nil
}

func (c Cluster) matches(data []byte) bool {
	// Match the canonical server response exactly, including a final LF.
	expected, err := json.Marshal(map[string]any{"contract": Contract, "schema_version": SchemaVersion,
		"cluster_id": c.ClusterID, "network_id": c.NetworkID, "ready": true})
	return err == nil && bytes.Equal(data, append(expected, '\n'))
}

func (s *Coordinator) Status() (string, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active, s.changed
}

// Select probes configured names only. No operation payload, bearer, issuer
// or destination is accepted here, so choosing B cannot replay a proof for A.
// A healthy active member stays first even after the original name returns.
func (s *Coordinator) Select(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if time.Now().Before(s.nextProbe) {
		return "", ErrUnavailable
	}
	s.nextProbe = time.Time{}
	origins := slices.Clone(s.cluster.Origins)
	if len(origins) == 2 && s.active == origins[1] {
		origins[0], origins[1] = origins[1], origins[0]
	}
	var cause error = ErrUnavailable
	for _, origin := range origins {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if s.quarantined[origin] {
			cause = ErrIdentity
			continue
		}
		if time.Now().Before(s.retryAt[origin]) {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, s.cluster.Attempt)
		err := s.probe(attempt, origin)
		if err == nil {
			err = attempt.Err()
		}
		cancel()
		if err == nil {
			if s.active != origin {
				s.active = origin
				s.changed = time.Now()
			}
			return origin, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if s.active == origin {
			s.active = ""
			s.changed = time.Now()
		}
		switch {
		case errors.Is(err, ErrIdentity):
			s.quarantined[origin] = true
			cause = ErrIdentity
		case errors.Is(err, ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
			s.retryAt[origin] = time.Now().Add(s.cluster.Recovery + rand.N(s.cluster.Recovery/4))
		default:
			return "", err
		}
	}
	if errors.Is(cause, ErrUnavailable) {
		s.isolated()
	}
	return "", cause
}

// Interrupted never executes or replays the interrupted operation. The
// original ID and content digest are required for outcome lookup after a
// possibly committed write. A credential rejection is always terminal.
func (s *Coordinator) Interrupted(origin string, reason error, readOnly bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if reason == nil || !slices.Contains(s.cluster.Origins, origin) {
		return ErrIdentity
	}
	if !errors.Is(reason, ErrUnavailable) && !errors.Is(reason, ErrIdentity) {
		return reason
	}
	if errors.Is(reason, ErrIdentity) {
		s.quarantined[origin] = true
	} else {
		s.retryAt[origin] = time.Now().Add(s.cluster.Recovery)
	}
	if s.active == origin {
		s.active = ""
		s.changed = time.Now()
	}
	if errors.Is(reason, ErrUnavailable) && s.active == "" && s.nextProbe.IsZero() {
		// An alternate must be tried immediately on first loss. If all
		// members have already failed, wait for a randomized recovery.
		wait := true
		for _, candidate := range s.cluster.Origins {
			if s.quarantined[candidate] || !time.Now().Before(s.retryAt[candidate]) {
				wait = false
				break
			}
		}
		if wait {
			s.isolated()
		}
	}
	if !readOnly {
		return ErrReconcile
	}
	return reason
}
