<!-- README.md|README.md|rev 5.0.1 -->
# NetBranch 5.0.0

NetBranch connects Linux clients and site gateways to private IPv4 services
over WireGuard. Operators use **Site Manager** to reserve address ranges,
enroll gateways and control which services a site publishes. Each endpoint
checks a signed, time-limited network plan and applies its routes, firewall
rules and private DNS settings locally.

A user can sign in through one site and enter the network through another.
The destination still controls access to its application and host accounts.

**Use a fresh Ubuntu 26.04 LTS amd64 system with systemd.** Debian 13 (Trixie) amd64 is also supported. Version 5.0.0
requires empty stores, new identities, contract `netbranch-5.0` and schema
`5`. There is no in-place upgrade or import path from earlier versions.

## Preview the source installer on Ubuntu 26.04

Review [central sites](docs/installation/central-sites.md), the [installer](installers/README.md) and [commented examples](examples/installers/README.md). The source path supports configuration preview and checks for the new runtime before deployment. Full enrollment and service activation are pending qualification. The operating procedures below describe the existing 5.0 release.

From the repository root, compile the [NetBranch C++20 installer](installers/native/netbranch-install/README.md) as an ordinary user. Run configuration and deployment commands with sudo. The private TOML recipe retains answers between runs.

```bash
make -C installers/native/netbranch-install -j2
./installers/native/netbranch-install/netbranch-install --help
```

**New account defaults change connectivity.** Each freshly commissioned account gets the entire `100.64.0.0/10` shared block, IPv4 only. The All policy allows bidirectional traffic between every enrolled peer in the same account. Set `disableDefaultPolicy` in the account commissioning input, or `all_to_all = false` in the new central recipe, for a restricted deployment. Existing stored policies are unchanged. LAN exports remain separate.

## Start here

| Task | Guide |
| --- | --- |
| Select a host role and commission it | [Installer](installers/README.md) and [file examples](examples/installers) |
| Configure identity and approvals | [Trust](docs/identity/IDENTITY_TRUST.md) and [Site Manager](docs/identity/WAVE_LOGIN.md) |
| Start, inspect, fail over or retire a site | [Operations runbook](docs/operations/RUNBOOK.md) |
| Build and test | [Development](CONTRIBUTING.md), [QEMU lab](tests/labs/README.md) and [qualification](docs/qualification/README.md) |
| Locate code or an older report | [Source map](#repository-map), [documentation index](docs/README.md) and [historical records](retired/README.md) |

## Choose the network profile

Run `installers/install profiles` from a checkout. The commissioning TOML
selects the role, topology, network and dependency source. The separate
runtime TOML carries the enrolled identity and actual origins.

| Role | Network | What to activate |
| --- | --- | --- |
| `coordinator` | `single` | One HTTPS origin and one pair of coordinator and reader services. Omit Redis. |
| `coordinator` | `ha-a`, `ha-b` | Commission A once, then join B to the same stores. Use two ordered origins, separate TLS keys and dedicated Redis. |
| `station-agent` | `single`, `ha` | One enrolled site gateway with forwarding and return paths. |
| `human-client`, `machine-client` | `single`, `ha` | Pick one endpoint. Human access uses the active local session. Machines use a provisioned machine grant. |
| `station-csr`, `mobile-client`, `device-manager`, `fleet-updater` | `local` | Request a certificate or commission one local service. These roles do not install a routed endpoint. |

Only coordinators accept `topology`. Set it to `"mesh"` for signed network
plans or `"control-only"` to omit topology signing. Each profile supports
`offline` (preinstalled prerequisites) and `apt` (install dependencies from
configured repositories). The `resolver` phase restarts Unbound. Only
`activate` starts NetBranch services. An installed endpoint still needs
authorization, a current plan and a reachable gateway.

## Choose the packages

Choose the [packages](installers/native/mesh/roles.json) for each host.

| Package | Where it runs | What it does |
| --- | --- | --- |
| `netbranch-mesh` | Coordinator | Serves the HTTPS API and Site Manager, reads revocations and records operations and audit events. Includes the setup and administration CLI. |
| `netbranch-request` | Station being provisioned | Creates a private key and certificate signing request locally. Verifies the returned certificate against a pinned CA. |
| `netbranch-mesh-agent` | Dedicated Linux host | Runs one station gateway, attended user client or unattended machine client. |
| `netbranch-mobile-client` | One enrolled device | Records signed assignments and handoffs for that device. |
| `netbranch-device-manager` | Home site | Manages signed assignments for all devices registered at that site. |
| `netbranch-fleet-updater` | One site member (A or B) | Verifies a coordinator release and its approved maintenance operation before requesting local activation. |

The [device and update services](installers/native/mesh/ROLES.md)
use separate accounts and protected local sockets. The mobile service needs
a separate network client. Fleet activation requires a local maintenance
authority and application health checks. Signal and Relay are separate
services. The optional `--transport-checks` build produces diagnostic
executables outside the packages.

## Prepare the deployment

- **Identity.** Pair NetBranch with a compatible third-party environment
  that provides user authentication, administrative approvals, machine
  authorization and revocation feeds. NetBranch has no local administrator
  login. **A full administrator at any trusted issuer can manage every
  site in the network.** Review that scope before adding an issuer.
- **Storage.** Create separate, empty Management and Events databases on
  PostgreSQL 17.11 or a later 17.x release. Use verified TLS 1.3, restricted
  database owners and separate runtime accounts. The [database role script](installers/native/mesh/roles.sql)
  revokes public access in the selected database. Run it only on the new stores.
- **Availability.** A single coordinator uses one HTTPS origin and no Redis.
  For high availability, configure two distinct HTTPS origins with separate
  TLS keys, the same network identity and the same databases. Use a dedicated
  Redis database 0 over TLS with AOF, `appendfsync always` and `noeviction`.
  Enforce a single writable PostgreSQL primary independently of the coordinators.
- **Configuration.** Synchronize clocks. Keep TOML profiles, keys, approvals
  and database connection files in protected absolute paths. Keep secrets
  out of command lines, environment variables and logs.

## Build and install

On an Ubuntu 26.04 or Debian 13 amd64 build host, prepare Go 1.26.10 or 1.26.12, a verified
module cache, GCC 15 or 14 with C++20 support, OpenSSL 3 development files, GNU
Make, Git, binutils, Python 3.11 or later and Debian packaging tools. Keep
the toolchain copyright files installed. The [native build guide](installers/native/mesh/README.md)
describes the offline build and its outputs. To rebuild the retained HTTP
and daemon bindings, follow the [generator setup and comparison guide](tests/integration/native/README.md#retained-generators).

From a clean checkout, choose a new absolute output path outside the
repository. Its parent directory must already exist and be writable.

```sh
set -eu
out=/srv/build/netbranch-5.0.0
installers/native/build.sh "$out"
sha256sum --check --quiet "$out/SOURCES.sha256"
(cd "$out" && sha256sum --check --quiet SHA256SUMS)
```

Authenticate the build manifest through a trusted channel and verify the
transferred installer and packages against it. As root on the coordinator,
create a protected commissioning file from the [example](examples/installers/coordinator.toml)
with the approved manifest digest and absolute package and profile paths.
Run the following from the verified package directory.

```sh
set -eu
./install plan /root/commission.toml
./install check /root/commission.toml
./install install /root/commission.toml
netbranch-mesh version
```

Installation creates service accounts and configuration directories.
It leaves both services stopped. Follow the [role-specific phases](installers/README.md) through bootstrap, configuration, activation and status. The sequence below describes the underlying operations.

## Bring the first site online

1. Follow the [trust setup](docs/identity/IDENTITY_TRUST.md) and [coordinator guide](management/server/mesh/README.md).
   Pin the issuer and topology signing keys, record the installation
   fingerprint and review the bootstrap plan. Obtain a one-use approval
   for that exact request. Initialize the network once. A second coordinator
   joins the same installation.
2. Remove installer credentials and bootstrap approval files from the
   service host. Give the coordinator and readers separate runtime
   credentials. Install their profiles at `/etc/netbranch/mesh/coordinator/runtime.toml`
   and `/etc/netbranch/mesh/readers/readers.toml`. On each configured member,
   run as root. Allow the readers to synchronize before checking status.

   ```sh
   systemctl enable --now netbranch-readers.service netbranch-mesh.service
   runuser -u netbranch-mesh -- netbranch-mesh status /etc/netbranch/mesh/coordinator/runtime.toml
   ```

3. Open `/v5/sites` at a configured HTTPS origin. Select the issuer and
   load the sites. Reserve nonoverlapping service and return subnets.
   Place both private resolvers inside the service subnet. Move the bootstrap
   site to `enrollment_pending`. Additional sites require approval from both
   the administrator's issuer and the joining site's issuer.
4. Follow the [endpoint installation guide](installers/native/mesh/ENDPOINTS.md)
   and [agent enrollment guide](client/internal/meshagent/README.md).
   Install `netbranch-mesh-agent` and generate keys on the destination.
   Prepare kernel WireGuard, nftables and a dedicated Unbound resolver.
   For gateways, configure IPv4 forwarding, the approved UDP port and
   LAN return routes. Register the gateway and advance the site through
   `installed`, `verified` and `active`.
5. Start the enrolled station and check its plan and expiration.

   ```sh
   systemctl enable --now netbranch-station-agent.service
   netbranch-mesh-agent -config /etc/netbranch/station-agent.toml -action status
   ```

   Verify private DNS, WireGuard counters, an authorized application
   request and its return path. The coordinator's `/v5/live` and
   `/v5/ready` checks cover process health and control readiness only.

## Operate and recover

**Coordinator outage.** The station can switch immediately to a healthy
alternate. If all configured origins are unreachable, it waits a random
5 to 10 seconds between probe cycles. The signed plan still expires on
schedule. Keep the agent running during recovery.

**Lost response.** Save the operation ID and request digest before
submitting a change. If the response is lost, request `operation.status`
with a fresh approval at a healthy member. Compare the returned digest
before deciding whether to retry. Each approval belongs to one origin.

**OpenSSH access.** Gateways deny mesh-to-LAN traffic on TCP port 22 by default.
Approve a specific destination in Site Manager and wait for the new plan
to take effect. The host still authenticates each login. After withdrawal,
confirm the new plan or wait for the earlier lease to expire and verify
that access has stopped.

**Site retirement.** Withdraw published services, resolve device assignments
and drain the site. Confirm isolation of every gateway before retiring it.
Keep the reserved keys, prefixes, identity history and private DNS guards
through decommissioning.

## Repository map

| Domain | What lives here |
| --- | --- |
| [client](client/README.md) | Endpoint commands, session management, routing, firewall, DNS, mobile and desktop integrations. |
| [management](management/README.md) | Coordinator, readers, Site Manager, stores, policy services and administrative commands. |
| [services](services/README.md) | Transport (Signal and Relay), edge (Proxy and upload server) and the separate Combined launcher. |
| [shared](shared/README.md) | Mesh model, transport contracts, identity checks, generated APIs and common clients. |
| [libraries](libraries/README.md) | Networking, observability, encryption, versioning and platform helpers. |
| [tools](tools/README.md) and [magefiles](magefiles/) | Certificate tooling, migration and test-report utilities, and Go code generation. |
| [installers](installers/README.md) | Role installer, native amd64 packaging, systemd files and platform release scripts. |
| [examples](examples/README.md) | Commissioning profiles, guest topologies, policy examples, client configuration and dashboards. |
| [tests](tests/README.md) | Cross-package checks, end-to-end harnesses, QEMU fixtures, package verification and test inventory. |
| [docs](docs/README.md) and [retired](retired/README.md) | Current operational guidance and separately identified archival material. |
| [LICENSES](LICENSES/), [.github](.github/WORKFLOWS.md), [.githooks](.githooks/) | Component terms, read-only workflow checks and optional developer hooks. |

This layout keeps the Go module name, client, Management and shared protocol
roots stable. Consumers importing reorganized Go packages must use the new
paths in the [source migration guide](docs/development/LAYOUT.md).
No installed CLI, service name, schema number or wire identifier changes as
a result of the moves.

## Source and licenses

NetBranch is a fork of NetBird v0.85.1. See the [change history](retired/releases/ALTERATIONS.md),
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
