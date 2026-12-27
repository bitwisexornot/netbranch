// selection_linux_test.go|tests/meshcontrol/selection_linux_test.go|rev 5.0.0
//go:build linux && integration

// Package meshcontrol exercises installed, isolated coordinator instances.
// Do not run it in the namespace containing the synthetic forwarding lab.
package meshcontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/bitwisexornot/netbranch/shared/mesh"
)

var enabled = flag.Bool("installed-members", false, "exercise two dedicated guest loopback members")

func TestSelection(t *testing.T) {
	if !*enabled {
		t.Skip("requires the isolated guest driver")
	}
	const signals = "/run/nb-lab-"
	var p struct{ Network, Cluster, Public string }
	data, err := os.ReadFile("/etc/coordlab/members.json")
	if err != nil || json.Unmarshal(data, &p) != nil {
		t.Fatal("missing member inventory")
	}
	roots := x509.NewCertPool()
	ca, err := os.ReadFile("/etc/coordlab/root.pem")
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatal("no trial trust anchor")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(p.Public)
	if err != nil || len(key) != ed25519.PublicKeySize {
		t.Fatal("bad test public key")
	}
	origins := []string{}
	for i, name := range []string{"control.internal.example", "backup.internal.example"} {
		ips, e := net.LookupHost(name)
		if e != nil || len(ips) != 1 || ips[0] != fmt.Sprintf("127.0.0.%d", i+1) {
			t.Fatal("unexpected guest address")
		}
		origins = append(origins, "https://"+name+":9443")
	}
	client := mesh.TopologyClient{NetworkID: p.Network, ClusterID: p.Cluster, ManagementKey: key, Roots: roots}
	selector, err := mesh.NewCoordinator(mesh.Cluster{NetworkID: p.Network, ClusterID: p.Cluster, Origins: origins, HA: true,
		ManagementKey: p.Public, Attempt: 5 * time.Second, Recovery: 5 * time.Second}, roots, client.Identity)
	if err != nil {
		t.Fatal(err)
	}
	for i, arm := range []string{"A", "B"} {
		if i == 1 {
			deadline := time.Now().Add(60 * time.Second)
			for {
				_, e := os.Stat(signals + "a-down")
				if e == nil {
					break
				}
				if !os.IsNotExist(e) || time.Now().After(deadline) {
					t.Fatal("no stop signal")
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		selected, e := selector.Select(ctx)
		cancel()
		active, _ := selector.Status()
		if e != nil || selected != origins[i] || active != selected || !selector.NextProbe().IsZero() {
			t.Fatal("failed selection", arm, e)
		}
		fmt.Printf("MEMBER_SELECTED arm=%s select_us=%d\n", arm, time.Since(start).Microseconds())
		marker, e := os.OpenFile(signals+"verified-"+arm, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil || marker.Close() != nil {
			t.Fatal("member marker")
		}
	}
}
