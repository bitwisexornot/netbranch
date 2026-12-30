<!-- README.md|client/README.md|rev 6.1.2 -->
# Endpoint software

The [Linux v6 agent](internal/meshagent/v6/README.md) joins an Ubuntu
26.04 amd64 host to the enrolled coordinator. One protected host recipe
supports either the active local user or an unattended machine. A
gateway is a machine with one additional, site-specific authorization.
The coordinator supplies addresses, authorized peers and routes.

## Install the appropriate role

For a [guided endpoint installation](../installers/native/netbranch-install/README.md#guided-installation), complete step 1, then run `./setup` as an ordinary user in the reviewed checkout. Choose `join` or, on the coordinator itself, `companion`. The guide handles preparation, installation and the service check. Continue with the user or machine enrollment checks below. The separate commands remain available.

1. Commission the [coordinator and WAVE connection](../management/server/mesh/v6/README.md).
   Confirm the public IPv4 DNS name, trusted HTTPS origin, Signal, Relay
   and STUN endpoints. See the [firewall requirements](../installers/native/FIREWALL.md).
2. On the endpoint, run `./setup build` from a reviewed checkout as an
   ordinary user. Use `./setup build --offline` with the
   [local prerequisites](../installers/native/netbranch-install/README.md#1-compile-from-the-checkout).
   For a gateway, first obtain a site-specific invitation and verify
   ownership of `172.16.N.254/24`. Follow the
   [numbered site procedure](../docs/installation/central-sites.md).
3. Run `sudo ./setup prepare join /root/join.toml`. Supply the HTTPS
   coordinator for an attended device or the one-use invitation for a
   machine. Set `gateway_site` only on the authorized site gateway.
   Keep the generated private files together and review the plan.
4. Run `sudo ./setup install /root/join.toml`. For an agent on a
   commissioned central server, use `sudo ./setup install /root/join.toml --companion`
   with a separate recipe and identity. The `netbranch-mesh-agent` service
   reads `/etc/netbranch/agent.toml` and owns `/var/lib/netbranch/agent`.
   Confirm [WAVE approval and peer access](../installers/native/netbranch-install/README.md#verify-the-wave-connection).

## Use the attended CLI

Run these commands as the local user. The privileged service authenticates
each request using kernel process credentials and the active logind session.
It keeps the registration and private keys in a separate root-only directory
for each UID. An operator never edits a per-user connection profile.

| Command | Result |
| --- | --- |
| `netbranch doctor` | Verify the local session, configured address and overlay route compatibility before connecting. |
| `netbranch up` | Enter or resume the current session. On first approval compare the displayed device and code in the browser, then approve once. |
| `netbranch status` | Display the pending confirmation or the applied address, generation, serial and UTC expiration. |
| `netbranch status --json` | Obtain active session data for a local application, including UID, role, coordinator, address, authorized site routes and expiry. |
| `netbranch down` | Withdraw local connectivity while retaining the current enrollment. |
| `netbranch logout` | Retire this enrollment and request revocation of its WAVE grant. |

A desktop may open the review URL using `xdg-open`. A local TTY displays
it for manual review. On **Join Private**, check the device name and code
before selecting **Codes match · Sign in with WAVE**. Use the original
device URL even when [Site Manager](../management/server/mesh/v6/README.md#use-site-manager)
has a private shortcut. Keep pending URLs and codes private. The browser
can close after approval. A lock, sleep request, login change or loss of
logind monitoring closes access. Unlock and run `netbranch up` to reconnect.
A new login needs a new approval. SSH does not qualify as the active
local console. Local application traffic through the overlay is limited
to the enrolled UID. The machine role supports unattended services.

## Inspect a machine or gateway

A server redeems its private invitation once. A restart uses its protected
device key and committed enrollment receipt. Preserve the original state
directory. Never copy that directory to a new host.

```bash
agent=/usr/local/libexec/netbranch/netbranch-mesh-agent
sudo "$agent" -action status-v6 -config /etc/netbranch/agent.toml
ip -4 address show dev netbranch6
ip -4 route show dev netbranch6
sudo journalctl -u netbranch-mesh-agent --since "10 minutes ago"
```

A new Private network uses `100.64.0.0/10` with bidirectional access
between enrolled peers by default. The agent checks explicit IPv4 routes
across routing tables, including existing VPN routes, before activation.
It owns only the approved peer /32 and numbered LAN /24 routes.
Check an approved service in both directions after a join or policy change.

| Observation | Interpretation |
| --- | --- |
| `path=direct` | The kernel received traffic over the peer's UDP path. |
| `path=ice4` | Signal and ICE negotiated an IPv4 path using local or STUN-mapped candidates. |
| `path=relay` | The Relay WebSocket transported encrypted WireGuard packets. |
| No peer route | Check enrollment, the latest map, reachability policy and reported overlaps. |
| A missing private name | Check the applied map and resolver routing for `nb.<coordinator-host>` to `100.127.255.254` on the local `nb6peer-dns` dummy interface. |

See [transport and DNS](internal/meshagent/v6/TRANSPORT.md) for path
selection, split DNS and recovery. The WAVE site's numbered service names
remain under PowerDNS. A coordinator interruption cannot extend a map.
Approval withdrawal or expiry removes the affected permissions.
Read the [upgrade order](internal/meshagent/v6/README.md#upgrade-order)
before replacing an earlier v6 installation.

## Source map

The v6 executable starts in [cmd/mesh-agent](cmd/mesh-agent/) and uses
the [v6 controller](internal/meshagent/v6/). Its authenticated Management
stream, firewall, resolver and foreground-session guard are distinct
from the standalone desktop client. The following tree also includes the
earlier agents and other platform products.

| Area | Code and scope |
| --- | --- |
| [Commands](cmd/README.md) | Agent, device and maintenance entry points alongside the standalone client CLI and signer. |
| [Status](status/), [errors](errors/) and [anonymize](anonymize/) | Connection reports, client errors and diagnostic redaction. |
| [Mesh agent](internal/meshagent/README.md) | Station, attended and machine identities, protected profiles, approval, enrollment, renewal and withdrawal. |
| [Route installation](internal/routemanager/routed/) and [lease guard](internal/leaseguard/README.md) | Apply authenticated routes, DNS and time-limited enforcement. |
| [Network interface](iface/) and [firewall](firewall/) | WireGuard, packet filters and OS-specific backends. `net/` holds socket hooks and `netevents/` observes link state. |
| [Daemon](server/), [gRPC](grpc/), [protocols](proto/) | Standalone client RPC surface and generated local bindings. |
| [Applications](ui/) | Desktop frontend, tray assets, services, translations and updater. See also [Android](android/), [iOS](ios/), [mobile](mobile/), [WebAssembly](wasm/) and [embedded](embed/) targets. |
| [Android VPN](android/app-integration/v6/README.md) and [mobilejoin](android/mobilejoin/) | Separate Android v6 build, browser approval, resumable enrollment, encrypted maps and direct IPv4 WireGuard. The service owns VPN consent and key storage. |
| [SSH](ssh/), [VNC](vnc/), [link](link/README.md) and [jobs](jobexec/) | Standalone client services. Enabling the routed endpoint does not start them. |
| [System](system/), [MDM](mdm/), [configuration](configs/) and [fixtures](testdata/) | Platform detection, policy, defaults and package-local test inputs. |

## Compatibility

The [existing packaged installation guide](../installers/README.md)
covers protocol 5 installations on Ubuntu 26.04 and Debian 13. It
retains `cmd/mesh-role`, station identities and their original
[endpoint setup](../installers/native/mesh/ENDPOINTS.md). Keep those
profiles and stores separate. Changing the enrolled coordinator, endpoint
or identity requires explicit reprovisioning. Desktop, Android, iOS and
embedded clients have their own build and enrollment procedures.
