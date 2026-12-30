<!-- TRANSPORT.md|client/internal/meshagent/v6/TRANSPORT.md|rev 6.0.2 -->

# IPv4 peer connectivity

The Linux agent uses one kernel WireGuard interface for every authorized
path. Management selects permitted device keys, peer /32s and approved site
/24s. An ICE candidate and a Relay session cannot grant a route. The
WireGuard private key remains on the enrolled host.

## From a map to an authenticated receive

1. The agent includes a transient Ed25519 public key in the encrypted
   `Sync` request. Management returns the session operation ID, MTU 1380,
   endpoints and a signed transport ticket. The agent validates the
   session, enrolled origin, both device keys and the ticket cutoff before
   applying the map. An empty authorized list removes all other peers.
2. After the firewall closes the old permissions the agent reconciles the
   kernel peers and routes. A renewal preserves established paths. The agent
   installs timed address sets and saves the applied serial. The next
   acknowledgement reports success or failure.
3. The first candidate is the peer's published IPv4 endpoint. Kernel
   persistent keepalives run every ten seconds. The monitor starts an
   alternate path after eight seconds without an initial authenticated
   receive or thirty seconds without a further receive on a direct path.
4. The peers use the installed Signal service and their existing
   authenticated encryption to exchange short-lived ICE credentials and
   IPv4 candidates. The lower WireGuard public key sends the offer. An
   authenticated peer can request a fresh offer on one-way loss. STUN
   provides a server-reflexive candidate when available. ICE uses UDP4
   host and server-reflexive candidates only.
5. If UDP remains unavailable, the agent opens a peer stream through the
   authenticated Relay WebSocket. Relay carries WireGuard ciphertext
   without learning the site routing configuration. ICE continues to
   negotiate and takes preference when it becomes usable. Each local
   carrier uses a dedicated loopback UDP socket connected only to the
   WireGuard port. The kernel validates the encrypted datagram.
6. On map replacement the agent cancels workers for removed peers and
   renews tickets only from Management. Losing Signal or Relay does not
   invalidate a working direct path. A management interruption cannot
   extend an existing lease. The systemd service and the firewall deadline
   independently limit access if the client stops.

## Ingress contract

For `https://connect.example.org`, use these public destinations. An
existing TLS proxy must support both streaming HTTP/2 and WebSocket
upgrade. Both central installations must use the same protected signing
identity. Signal and Relay receive its public verification key only.

| Service | Public endpoint | Private destination |
| --- | --- | --- |
| Management | `https://connect.example.org/netbranch.v6.Management/*` | HTTP/2 on `127.0.0.1:33073` |
| Signal | `https://connect.example.org/signalexchange.SignalExchange/*` | HTTP/2 on `127.0.0.1:33074` |
| Relay | `wss://connect.example.org/relay` | HTTP/1.1 upgrade on `127.0.0.1:33075` |
| STUN | `stun:connect.example.org:3478` | UDP4 outside the HTTPS proxy |

For an active/standby deployment, route all Relay connections to the same
healthy Relay instance. A WebSocket cannot move between hosts. Reconnect
both endpoints to the replacement when changing the active service. A
split across unrelated Relay instances does not establish a common relay
path. The service origin stays constant during a change of writer.

## Private peer names

The local resolver owns `100.127.255.254/32` on the IPv4-only dummy link
`nb6peer-dns`. The address is reserved outside the allocatable peer range.
Its TCP and UDP listeners bind only to this local dummy interface. The only positive
answers are A records for peers in the current authenticated map, including
the local device. A zero TTL limits stale names after a policy change.

While the daemon runs, a disconnected workstation retains a local
negative answer for `nb.connect.example.org`. With systemd-resolved the
agent requests a route-only domain on its own resolver link. Existing
default DNS servers keep their ordinary scope. If the host uses an
independent local resolver, route only this suffix to `100.127.255.254`
and disable forwarding of this private suffix to public resolvers. A log
message indicates when automatic attachment was unavailable. Numbered
`wave.lan` service names remain under the site's own DNS policy.

## Operator checks

Use a permitted destination address on the active map in place of
`100.64.0.2`. A human enrollment runs application checks as the local
operator. Use an administrator shell for system service diagnostics.

```bash
ip -4 route get 100.64.0.2
ping -c 3 100.64.0.2
getent ahostsv4 build.nb.connect.example.org
sudo journalctl -u netbranch-mesh-agent --since "10 minutes ago" \
  --grep 'Authenticated WireGuard receive'
```

| Observation | What to verify |
| --- | --- |
| `path=direct` | A peer receive counter advanced on the fixed UDP path. |
| `path=ice4` | UDP connectivity was established through the selected ICE carrier. |
| `path=relay` | Relay carried encrypted peer traffic through the managed WebSocket. |
| No receive | Verify the peer's applied generation, routes, firewall and bidirectional reachability. Check Signal registration, STUN availability and the common Relay service. |
| Overlap | The activation error identifies the conflicting prefix and interface. Review that route explicitly. Never change a committed Private network on the fly. |

On disposable QEMU peers only, confirm a bidirectional transfer first.
Restrict the fixed UDP port between those two peers while allowing STUN
and ephemeral UDP. Confirm ICE and repeat the transfer. Then restrict
peer-to-peer UDP on the isolated link, preserving the HTTPS ingress.
Require a Relay receive event and a second transfer in both directions.
Restore ordinary UDP and verify direct or ICE recovery. Withdraw the
peer, verify removal of its route and confirm its DNS name disappears.
Keep the operator console, Management and SSH independent of the test
overlay. Never paste invitation contents or device state into evidence.
