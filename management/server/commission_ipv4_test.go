// commission_ipv4_test.go|management/server/commission_ipv4_test.go|rev 5.0.1
package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	nbpeer "github.com/bitwisexornot/netbranch/management/server/peer"
	"github.com/bitwisexornot/netbranch/management/server/types"
)

func TestIPv4NativeCommissioning(t *testing.T) {
	manager, _ := createManagerWithNetworkMapStore(t)
	ctx := context.Background()
	account := newAccountWithId(ctx, "test_ipv4_native", userID, "", "", "", false)
	require.Equal(t, "100.64.0.0/10", account.Network.Net.String())
	require.Empty(t, account.Network.NetV6.IP)
	require.Empty(t, account.Settings.IPv6EnabledGroups)
	require.Len(t, account.Policies, 1)
	require.NoError(t, manager.Store.SaveAccount(ctx, account))
	key, err := manager.seedSetupKey(ctx, account.Id, "test-ipv4-only", types.SetupKeyReusable, time.Hour, nil, 3, userID, false, false)
	require.NoError(t, err)
	addresses := make(map[string]bool)
	for _, name := range []string{"north", "central", "south"} {
		privateKey, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		device, _, _, _, err := manager.AddPeer(ctx, "", key.Key, "", &nbpeer.Peer{
			Key:    privateKey.PublicKey().String(),
			Meta:   nbpeer.PeerSystemMeta{Hostname: name},
			Status: &nbpeer.PeerStatus{Connected: true, LastSeen: time.Now().UTC()},
		}, false)
		require.NoError(t, err)
		require.True(t, account.Network.Net.Contains(device.IP.AsSlice()))
		require.False(t, device.IPv6.IsValid())
		require.False(t, addresses[device.IP.String()])
		addresses[device.IP.String()] = true
	}
	loaded, err := manager.Store.GetAccount(ctx, account.Id)
	require.NoError(t, err)
	require.Len(t, loaded.Peers, 3)
	require.Empty(t, loaded.Settings.IPv6EnabledGroups)
	require.Equal(t, account.Network.Net.String(), loaded.Network.Net.String())
	group, err := loaded.GetGroupAll()
	require.NoError(t, err)
	require.Len(t, group.Peers, 3)
	require.Len(t, loaded.Policies, 1)
	require.True(t, loaded.Policies[0].Enabled)
	require.Len(t, loaded.Policies[0].Rules, 1)
	rule := loaded.Policies[0].Rules[0]
	require.True(t, rule.Enabled && rule.Bidirectional)
	require.Equal(t, []string{group.ID}, rule.Sources)
	require.Equal(t, []string{group.ID}, rule.Destinations)
	require.Equal(t, types.PolicyRuleProtocolALL, rule.Protocol)
	require.Equal(t, types.PolicyTrafficActionAccept, rule.Action)
}
