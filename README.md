<!-- README.md|README.md|rev 6.0.0 -->
# NetBranch 6.0.0

NetBranch connects Linux workstations, servers and numbered site LANs
over an IPv4 WireGuard network. Install the coordinator first and pair it
with the WAVE site that authenticates operators. The coordinator creates
**Private**, assigns peer addresses and publishes encrypted maps. A
workstation user approves a device in one browser tab. A server redeems
one invitation and keeps its identity across restarts.

The first traffic path is direct UDP. If that path is unavailable, the
Linux agent negotiates IPv4 ICE candidates through Signal and STUN. It
can also carry WireGuard packets through Relay over HTTPS WebSocket.
These paths use the same approved peer keys and permissions.

**Plan for open peer connectivity.** A new Private network uses
`100.64.0.0/10` and permits bidirectional traffic between all enrolled
peers by default. Resolve overlaps with existing carrier or VPN routes
first. Review `all_to_all` before first activation. Restrict services at
the host and application boundaries. Joining a peer does not publish
the LAN behind it automatically.

[Version 6.0.0](VERSION) introduces a new source installer and a separate
coordinator protocol. The initial target is **Ubuntu Server 26.04 LTS
amd64 with systemd**. Build from a clean, reviewed Git revision.
The current endpoint uses Linux systemd, logind for attended sessions,
kernel WireGuard and nftables. The desktop and mobile application trees
have separate build and enrollment contracts.

## Start here

| Task | Guide |
| --- | --- |
| Configure and deploy a coordinator or endpoint | [C++20 installer](installers/native/netbranch-install/README.md) and [installation sequence](installers/README.md) |
| Find inputs, generated files and permissions | [Configuration inventory](installers/native/netbranch-install/CONFIGURATION.md) and [examples](examples/installers/README.md) |
| Prepare Management, pair WAVE and approve devices | [Coordinator](management/server/mesh/v6/README.md) and [browser client](management/server/mesh/browser/README.md) |
| Reserve a branch, import its inventory or check DNS | [Central sites](docs/installation/central-sites.md) and [generated files](examples/installers/generated/README.md) |
| Allow the required listeners and verify HTTPS ownership | [Packages and central firewall](installers/native/FIREWALL.md) |
| Start a local session, check a gateway or retire an endpoint | [Linux client](client/README.md) and [agent runbook](client/internal/meshagent/v6/README.md) |
| Build the Android VPN and resume browser approval | [Android v6 application](client/android/app-integration/v6/README.md) and [mobile Go binding](client/android/mobilejoin/) |
| Trace an IPv4 route, private peer name or fallback path | [Transport and split DNS](client/internal/meshagent/v6/TRANSPORT.md) |
| Build, test or inspect the repository | [Development](CONTRIBUTING.md), [QEMU lab](tests/labs/README.md) and [source map](#repository-map) |

## Choose the network profile

| Host | Installer selection | Activation |
| --- | --- | --- |
| Central A | `central`, site 0 | Commission the first network and register the approved issuer. Bind local DNS at `172.16.0.254` when enabled. |
| Central B | `central`, site 1 | Use the same approved origins, securely transferred identity material and a common fenced database writer. DNS uses `172.16.1.254`. |
| Attended Linux host | `join`, human | Enter the HTTPS coordinator origin. Run `netbranch up` from an unlocked local session and confirm the label and code at WAVE sign-in. |
| Android application | Separate v6 application build | Enter the coordinator origin, grant VPN permission and check the code in the system browser. This client uses direct IPv4 peer endpoints. Android builds and device tests are outside Ubuntu qualification. |
| Unattended Linux host | `join`, machine | Leave the guided origin blank and supply the server invitation when prompted. The installer reads the coordinator origin from the invitation. |
| Site gateway | `join`, machine with `gateway_site` | Request an invitation bound to the assigned site. Select that number on the host with its local `172.16.N.254/24` interface. |
| Peer on a central host | `join --companion` after `central` | Use a separate join recipe and enrollment. The local agent and coordinator each have their own release receipt. |

The overlay is independent of site LANs. Site numbers 0 and 1 are reserved
for the central locations. A branch receives a number from 2 through 254,
its `172.16.N.0/24` subnet and a scoped DNS update key. Reserve .252 for
PostgreSQL, .253 for Unbound and .254 for the site gateway. Dynamic DHCP
uses .100 through .199. An enrolled service uses a fixed name such as
`2.waveaudio.wave.lan`. Dynamic hostnames are scoped to `dhcp2.wave.lan`.
Only the assigned gateway may own .254. At sites 0 and 1, that address
already belongs to the central DNS host. A second machine must never claim
it. Keep a reviewed central return route when the central host is not a
gateway agent. The gateway role is opt-in. Ordinary workstations and servers keep
`gateway_site = -1` in the recipe. Ensure the authority can receive DNS
updates over the intended route before enabling DHCP.

## Prepare the deployment

1. Choose exact HTTPS origins such as `https://login.example.org` for WAVE
   and `https://connect.example.org` for NetBranch. Replace these reserved
   examples with your DNS names. The issuer administrator approves the
   pair and supplies a private `wave.link` file. Keep the [WAVE
   deployment](https://github.com/bitwisexornot/WAVE_Platform) separate.
2. Prepare a dedicated PostgreSQL 17.11 or newer 17.x Management database
   and trusted server CA. Use a separate migration owner and a restricted
   login with CONNECT and inherited membership in `mesh_v6_runtime`.
   Give PowerDNS its own database and user on the writer. Keep WAVE
   identity storage separate from both. Follow the [role requirements](management/server/mesh/v6/README.md#database-and-identity-boundary).
3. Choose one HTTPS owner. Automatic mode builds Caddy 2.11.9 from
   pinned source and uses ZeroSSL ACME with your email, EAB ID and HMAC.
   Existing-proxy mode leaves the public listener with its current owner.
   Check HTTP, HTTPS, gRPC forwarding and DNS reachability before pairing.
4. Reserve the central LAN address before enabling PowerDNS. Assign each
   agent a stable **local** IPv4 endpoint outside the overlay. The guided
   default uses the outbound interface address and UDP 51820. Set the
   address explicitly on a multi-homed host or one without a default route.
   Permit TCP 443 and UDP 3478 to the coordinator. Direct paths also need
   the chosen UDP port or ICE's ephemeral UDP traffic between hosts.
   Check the [ingress and firewall contract](installers/native/FIREWALL.md).
5. For two central servers, keep one trusted ingress origin. Route both
   peers to the same active Signal and Relay services. Use the same
   transport signing identity on the central pair, one fenced PostgreSQL
   writer and the shared PowerDNS database. A standby needs its own tested
   ingress and promotion procedure. A central installation alone provides
   no local WireGuard endpoint.

## Build and install from source

Install Git and CA certificates if absent. Substitute your reviewed
revision before running any installer from a checkout that can be changed
by other users. Run bootstrap as the ordinary build user. It requests
sudo for missing Ubuntu prerequisites.

```bash
sudo apt-get -o Acquire::ForceIPv4=true update
sudo apt-get -o Acquire::ForceIPv4=true install --no-install-recommends git ca-certificates
git clone https://github.com/bitwisexornot/netbranch.git
cd netbranch
git rev-parse HEAD
bash installers/native/netbranch-install/bootstrap.sh
installer=./installers/native/netbranch-install/netbranch-install
"$installer" --help
```

On A, give the wizard an absolute file path in a root-owned directory.
It can start with a missing or partially completed TOML file. It generates
IDs, keys, service profiles and units. Keep its private inputs together.
An offline build needs the [prepared dependencies](installers/README.md#3-stage).

```bash
sudo "$installer" configure-source --role central --config /root/central.toml
sudo "$installer" plan --config /root/central.toml --non-interactive --json
sudo "$installer" render --config /root/central.toml --output /root/central-preview --non-interactive
```

Review the plan and protect both TOML and preview as root-only data.
The installer generates UUIDs, key material, TOML profiles, units and
service settings from the answers. Provide issued files and credentials
as received. The first live installation builds from source and stages
binaries under `/netbranch-build/releases` and private host data under
`/netbranch-build/transactions` while activation is in progress. The installer
creates dedicated service accounts and validates the staged runtime
before deploying to `/usr/local/libexec/netbranch` and `/etc/netbranch`.
System packages supply prerequisites. No prebuilt NetBranch installer
package is needed.

```bash
sudo "$installer" central --config /root/central.toml --non-interactive
sudo "$installer" source-status --json
curl --fail http://127.0.0.1:33080/readyz
```

## Bring the first site online

1. Confirm Management readiness and public HTTPS through the selected
   proxy. A local readiness check alone cannot establish end-to-end access.
2. On A, use `reserve-site` to create a new branch. Deliver `lan.toml`
   and `tsig.key` securely at the same absolute path on the WAVE host.
   Import the reservation there with `wave-install import-lan`. Return
   only the generated `hosts.json` to the reserved directory on A.
3. Run `enroll-site` on A. Send the resulting `hosts.tsv` back to WAVE
   for comparison before applying host fallback and activating DHCP and
   Unbound. An initial central site uses `enroll-central` with its own
   private inventory directory in place of branch reservation.

```bash
# On A, before provisioning the branch
sudo "$installer" reserve-site --config /root/central.toml --request /root/cedar.toml
# On A, after receiving the branch inventory
sudo "$installer" enroll-site --config /root/central.toml --request /root/cedar.toml
```

For a server, create an invitation in Site Manager or use the local
coordinator command below. Transfer the resulting private file once.
For a workstation, use the browser flow directly.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 \
  --config /etc/netbranch/central.toml --output /root/build.invite
```

For an authorized site gateway, issue the invitation below **instead of**
the ordinary server invitation. This example uses the already assigned
site 2. Check that the gateway owns `172.16.2.254/24`, use the matching
invitation and select `2` when prompted. A site reservation and a gateway
invitation are separate operations. The reservation allocates addresses
and DNS. The invitation authorizes the gateway role. Use a WireGuard
endpoint outside the site LAN. Forwarded traffic reaches the site with
the source address of the gateway, so preserve access control at the
service level. See the [routing checks](installers/native/netbranch-install/README.md#4-stage-or-activate).

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 \
  --config /etc/netbranch/central.toml --output /root/site-2.invite --site 2
```

## Activate an endpoint

Repeat checkout and bootstrap on the endpoint. A `join` recipe selects
one of two enrollment paths. Enter the coordinator origin for a workstation
or provide the issued invitation for a server. Keep the generated
`/etc/netbranch/agent.toml` and its state directory on this one host.

```bash
installer=./installers/native/netbranch-install/netbranch-install
sudo "$installer" configure-source --role join --config /root/join.toml
sudo "$installer" plan --config /root/join.toml --non-interactive --json
```

Choose **one** activation command according to the existing installation.

| Host | Command |
| --- | --- |
| Ordinary endpoint or gateway | `sudo "$installer" join --config /root/join.toml --non-interactive` |
| Already commissioned central host | `sudo "$installer" join --companion --config /root/join.toml --non-interactive` |

### Workstation

The installer starts the service. Sign in locally to an unlocked console,
X11 or Wayland session. As that user, run the following commands in order.
Finish the approval before checking status.

```bash
netbranch doctor
netbranch up
netbranch status
netbranch status --json
ip -4 route show dev netbranch6
```

A graphical session can open the review page through `xdg-open`. A console
prints the address. Verify the device name and displayed code before
accepting. The tab may close after approval. No browser heartbeat or
personal TOML is needed. The daemon checks the caller's Unix credentials
and logind session and retains ownership of the device keys.

Locking, suspending, switching away or ending the session withdraws access.
Run `netbranch up` when the session is active again. A different login
needs its own approval. `netbranch down` disconnects locally.
`netbranch logout` retires the registration and starts grant revocation.
SSH sessions cannot control the foreground enrollment. The attended
firewall restricts locally initiated overlay traffic to the active UID.
Use a machine role for inbound application services.

### Server or gateway

The service uses its private invitation on first enrollment. A durable
receipt lets that machine reconnect after the unused-invitation lifetime
of 24 hours. For a gateway, verify the remote LAN from another approved
host and check the return path to a real service.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh-agent \
  -action status-v6 -config /etc/netbranch/agent.toml
ip -4 route show dev netbranch6
sudo nft list table ip netbranch_lease
```

### Check the active map

| Check | Expected result |
| --- | --- |
| Address and routes | Each allowed peer has a /32. An authorized gateway adds a site /24. The agent leaves Internet default routes alone. |
| Peer DNS | A label such as `build` becomes `build.nb.connect.example.org` with the example coordinator. A local resolver on `100.127.255.254` answers for authorized peers and the current device. |
| Site DNS | PowerDNS holds numbered service records such as `2.postgresql.wave.lan`. Unbound, Kea and the WAVE workstation kit handle their own site configuration. |
| Path | In the agent journal, `path=direct`, `path=ice4` or `path=relay` identifies observed WireGuard receive activity. Verify traffic in both directions. |
| Withdrawal | Removed peers lose their routes and peer DNS entries. A brief management outage cannot extend an existing lease. Denial or expiry closes the affected path. |

With systemd-resolved the agent requests a route-only DNS suffix. Hosts
using another resolver need an equivalent local rule. Follow the
[transport procedure](client/internal/meshagent/v6/TRANSPORT.md) for
resolver setup and packet-path diagnostics. A peer label alone grants
no service authorization.

## Operate and recover

- **Verify traffic.** Check the active lease, peer routes, DNS and a real
  service from the intended peer. Test the reverse direction separately.
  The agent withdraws stale network state on loss of authorization.
- **Recover an interrupted installation.** Run `source-status --json` and
  inspect the affected systemd unit and its journal. Preserve the receipt,
  enrollment files, staged release and service state. For an interrupted
  activation, use `resume-install --config` with the same approved recipe.
  Add `--companion` when operating on the local agent of a central host.
- **Change binaries.** Stage a reviewed checkout for the same role and
  use the [upgrade and rollback procedure](installers/README.md#6-replace-or-roll-back-source-built-binaries).
  Protect the previous release and manifest. Binary rollback leaves
  database changes, runtime configuration and device identity in place.
  Migrate and update the coordinator before deploying transport-aware
  agents. Retire a legacy unscoped human enrollment before starting the
  foreground-session service. See the [agent migration steps](client/internal/meshagent/v6/README.md#upgrade-order).
- **Recover a writer.** Quiesce writers, verify replica replay, fence the
  old primary and promote the chosen standby. Confirm the writer endpoint
  and certificate identity, then check Management readiness, authoritative
  updates and renewed peer leases. Two DNS servers alone do not provide
  database failover.
- **Retire a peer.** Stopping its service permits later reconnection.
  Use the agent's [logout procedure](client/internal/meshagent/v6/README.md#operator-actions)
  for permanent retirement.

### Earlier deployments

For v5, use [reviewed migration](installers/native/netbranch-install/MIGRATION.md).
Start with the [migration inventory](examples/installers/migration.toml).
Run `migrate --plan`, resolve conflicts and approve the proposed mapping.
Use `migrate --apply` to stage the reviewed settings in a fresh directory.
An approved branch number must still be available at reservation time.
Keep the original network isolated, pair the destination through a new
link and enroll each identity again. Existing grants and proofs stay
with the original deployment.

| Release family | Compatibility boundary |
| --- | --- |
| 6.x | Source-built Linux coordinator and agent with new stores and a separate v6 device protocol. |
| 5.x | Existing coordinator, station, certificate-request, mobile, device-manager and fleet packages retain their original package versions, database schema and protocol. Keep their deployments separate. There is no in-place v5 conversion. |

## Repository map

| Domain | What lives here |
| --- | --- |
| [client](client/README.md) | Endpoint commands, Linux mesh agent, authentication, routing, firewall, DNS and platform integrations. |
| [management](management/README.md) | Coordinator, browser approval and registration, PostgreSQL storage, peer leases and Site Manager. |
| [services](services/README.md) | Signal, Relay, proxy, upload and Combined service implementations. |
| [shared](shared/README.md) | Wire contracts, peer authentication, generated RPC bindings and shared clients. |
| [libraries](libraries/README.md) | Networking, observability, cryptography and platform helpers. |
| [tools](tools/README.md) and [magefiles](magefiles/) | Development, migration, test reporting and build automation. |
| [installers](installers/README.md) | Native C++20 front end, deployment helpers, systemd integration and release handling. |
| [examples](examples/README.md) | Installer recipes and generated artifacts, lab topologies and policy examples. |
| [tests](tests/README.md) | Installer, integration and QEMU qualification suites. |
| [docs](docs/README.md) and [retired](retired/README.md) | Operation and development guidance, with historical materials retained separately. |
| [third_party](third_party/) and [LICENSES](LICENSES/) | Dependency provenance, license notices and build inputs. |
| [.github](.github/WORKFLOWS.md) and [.githooks](.githooks/) | Repository automation and local checks. |

See the [source migration guide](docs/development/LAYOUT.md) for stable
module roots and changes to Go import paths.

## Release history

Dates follow GitHub merge records in UTC. See the [source comparison](retired/releases/ALTERATIONS.md) for file-level changes from the upstream baseline. Earlier entries describe their own releases. Use the installation and recovery sections above for the current tree.

| Date | Pull requests | Changes |
| --- | --- | --- |
| 2026-12-13 | [#1](https://github.com/bitwisexornot/netbranch/pull/1) · [#2](https://github.com/bitwisexornot/netbranch/pull/2) · [#3](https://github.com/bitwisexornot/netbranch/pull/3) · [#4](https://github.com/bitwisexornot/netbranch/pull/4) | Established the native QEMU lab, imported NetBird v0.85.1, isolated client DNS and integrated the native installer and dependencies. |
| 2026-12-13 | [#5](https://github.com/bitwisexornot/netbranch/pull/5) · [#6](https://github.com/bitwisexornot/netbranch/pull/6) · [#7](https://github.com/bitwisexornot/netbranch/pull/7) | Added Signal leases in Redis and exercised Management availability, the edge, TURN and Dashboard. |
| 2026-12-13 | [#8](https://github.com/bitwisexornot/netbranch/pull/8) · [#9](https://github.com/bitwisexornot/netbranch/pull/9) | Repaired startup, activation and recovery during upgrades. Qualified the native HA baseline. |
| 2026-12-14 | [#10](https://github.com/bitwisexornot/netbranch/pull/10) · [#11](https://github.com/bitwisexornot/netbranch/pull/11) | Refined installer behavior and notices. Qualified Ubuntu setup and TLS to a remote PostgreSQL writer. |
| 2026-12-15 | [#12](https://github.com/bitwisexornot/netbranch/pull/12) · [#13](https://github.com/bitwisexornot/netbranch/pull/13) · [#14](https://github.com/bitwisexornot/netbranch/pull/14) | Introduced bounded user leases, signed issuer decisions, site observations and reproducible protobuf bindings. |
| 2026-12-16 | [#15](https://github.com/bitwisexornot/netbranch/pull/15) · [#16](https://github.com/bitwisexornot/netbranch/pull/16) | 3.0.0 added scoped private reads and withdrawal. 4.0.0 bound sessions to peers and narrowed HA withdrawal. |
| 2026-12-16 | [#17](https://github.com/bitwisexornot/netbranch/pull/17) | 4.1.0 added policy-based Linux host access. |
| 2026-12-17 | [#18](https://github.com/bitwisexornot/netbranch/pull/18) | 4.2.0 recorded the qualified source release, including management, client, proxy and infrastructure changes. |
| 2026-12-26 | [#19](https://github.com/bitwisexornot/netbranch/pull/19) | 4.3.0 added external identity integration and machine enrollment. |
| 2026-12-27 | [#20](https://github.com/bitwisexornot/netbranch/pull/20) | 5.0.0 introduced site networking and delegated authorization under the version 5 protocol. |
| 2026-12-29 | [#21](https://github.com/bitwisexornot/netbranch/pull/21) | Grouped domain sources and centralized Ubuntu 26.04 installation materials. |
| In development | [#22](https://github.com/bitwisexornot/netbranch/pull/22) | 6.0.0 adds source installation, numbered networks, browser approval, one-use server invitations and live IPv4 map delivery. |

## Source and licenses

NetBranch is a fork of NetBird v0.85.1. See the
[upstream authors](AUTHORS) and [license and asset inventory](docs/governance/licenses-v0.85.1.md).
The [root license](LICENSE) credits NetBird GmbH and contributors and applies
BSD 3-Clause by default. [Management](management/LICENSE), [Signal](services/transport/signal/LICENSE),
[Relay](services/transport/relay/LICENSE) and [Combined](services/composition/combined/LICENSE) carry AGPLv3 terms.
The [proxy](services/edge/proxy/LICENSE) and [IDP migration tool](tools/idp-migrate/LICENSE)
also include AGPLv3 license texts.

The [Android integration](client/android/app-integration/LICENSE) and
[Management integrations](management/internals/integrations/LICENSE) carry
GPLv3 texts. The [Signal dispatcher](services/transport/signal/dispatcher/LICENSE) has its own
BSD 3-Clause notice. Preserve applicable notices and review the corresponding
source obligations for the components you distribute or operate.

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo
are registered trademarks of Jason A. Donenfeld. Upstream NetBird acknowledges
support from Germany's StartUpSecure program and the CISPA Helmholtz Center
for Information Security.
