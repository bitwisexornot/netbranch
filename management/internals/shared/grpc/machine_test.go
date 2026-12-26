// machine_test.go|management/internals/shared/grpc/machine_test.go|rev 4.3.0
package grpc

import (
	"testing"

	rpc "github.com/bitwisexornot/netbranch/shared/management/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestMachineUpdate(t *testing.T) {
	p := &endpointSession{disabled: true, machine: true}
	cached := &rpc.PeerConfig{SshConfig: &rpc.SSHConfig{}}
	m := &rpc.SyncResponse{SessionExpiresAt: timestamppb.Now(), PolicyExpiresAt: 42, Endpoint: &rpc.EndpointFrame{},
		PeerConfig: cached, NetworkMap: &rpc.NetworkMap{PeerConfig: cached, Serial: 3}}
	if err := p.issue(t.Context(), "key", m); err != nil {
		t.Fatal(err)
	}
	if m.SessionExpiresAt != nil || m.PolicyExpiresAt != 0 || m.Endpoint != nil || m.PeerConfig.SshConfig != nil ||
		m.NetworkMap.PeerConfig.SshConfig != nil || m.NetworkMap.Serial != 3 || cached.SshConfig == nil {
		t.Fatal("machine projection corrupted or overprivileged")
	}
	if err := p.issue(t.Context(), "key", &rpc.SyncResponse{}); err != nil {
		t.Fatal(err)
	}
	m.NetworkMapEnvelope = &rpc.NetworkMapEnvelope{}
	if p.issue(t.Context(), "key", m) == nil {
		t.Fatal("conflicting map encodings accepted")
	}
}
