<!-- README.md|README.md|rev 5.0.0 -->
# NetBranch 5.0.0

NetBranch connects Linux clients and site gateways to private IPv4 services
over WireGuard. Operators use **Site Manager** to reserve address ranges,
enroll gateways and control which services a site publishes. Each endpoint
checks a signed, time-limited network plan and applies its routes, firewall
rules and private DNS settings locally.

A user can sign in through one site and enter the network through another.
The destination still controls access to its application and host accounts.

**Use a fresh Debian 13 amd64 installation with systemd.** Version 5.0.0
requires empty stores, new identities, contract `netbranch-5.0` and schema
`5`. There is no in-place upgrade or import path from earlier versions.

## Choose the packages

Choose the [packages](infrastructure_files/native/mesh/roles.json) for each host.

| Package | Where it runs | What it does |
| --- | --- | --- |
| `netbranch-mesh` | Coordinator | Serves the HTTPS API and Site Manager, reads revocations and records operations and audit events. Includes the setup and administration CLI. |
| `netbranch-request` | Station being provisioned | Creates a private key and certificate signing request locally. Verifies the returned certificate against a pinned CA. |
| `netbranch-mesh-agent` | Dedicated Linux host | Runs one station gateway, attended user client or unattended machine client. |
| `netbranch-mobile-client` | One enrolled device | Records signed assignments and handoffs for that device. |
| `netbranch-device-manager` | Home site | Manages signed assignments for all devices registered at that site. |
| `netbranch-fleet-updater` | One site member (A or B) | Verifies a coordinator release and its approved maintenance operation before requesting local activation. |

The [device and update services](infrastructure_files/native/mesh/ROLES.md)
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
  database owners and separate runtime accounts. The [database role script](infrastructure_files/native/mesh/roles.sql)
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

On a Debian 13 amd64 build host, prepare Go 1.26.10 or 1.26.12, a verified
module cache, GCC 14 with C++20 support, OpenSSL 3 development files, GNU
Make, Git, binutils, Python 3.11 or later and Debian packaging tools. Keep
the toolchain copyright files installed. The [native build guide](infrastructure_files/native/mesh/README.md)
describes the offline build and its outputs. To rebuild the retained HTTP
and daemon bindings, follow the [generator setup and comparison guide](tests/integration/native/README.md#retained-generators).

From a clean checkout, choose a new absolute output path outside the
repository. Its parent directory must already exist and be writable.

```sh
set -eu
out=/srv/build/netbranch-5.0.0
infrastructure_files/native/build.sh "$out"
sha256sum --check --quiet "$out/SOURCES.sha256"
(cd "$out" && sha256sum --check --quiet SHA256SUMS)
```

Authenticate the build manifest through a trusted channel and verify the
transferred packages against it. On the coordinator, install the system
dependencies first. Then run as root from the verified package directory.

```sh
set -eu
dpkg -i ./netbranch-mesh_5.0.0_amd64.deb
(cd / && sha256sum --check --quiet /usr/share/doc/netbranch-mesh/SHA256SUMS)
netbranch-mesh version
```

Installation creates service accounts and configuration directories.
It leaves both services stopped.

## Bring the first site online

1. Follow the [trust setup](docs/IDENTITY_TRUST.md) and [coordinator guide](management/server/mesh/README.md).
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
4. Follow the [endpoint installation guide](infrastructure_files/native/mesh/ENDPOINTS.md)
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

## Source and licenses

NetBranch is a fork of NetBird v0.85.1. See the [change history](ALTERATIONS.md),
[upstream authors](AUTHORS) and [license and asset inventory](docs/ha-parity/licenses-v0.85.1.md).
The [root license](LICENSE) credits NetBird GmbH and contributors and applies
BSD 3-Clause by default. [Management](management/LICENSE), [Signal](signal/LICENSE),
[Relay](relay/LICENSE) and [Combined](combined/LICENSE) carry AGPLv3 terms.
The [proxy](proxy/LICENSE) and [IDP migration tool](tools/idp-migrate/LICENSE)
also include AGPLv3 license texts.

The [Android integration](client/android/app-integration/LICENSE) and
[Management integrations](management/internals/integrations/LICENSE) carry
GPLv3 texts. The [Signal dispatcher](signal/dispatcher/LICENSE) has its own
BSD 3-Clause notice. Preserve applicable notices and review the corresponding
source obligations for the components you distribute or operate.

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo
are registered trademarks of Jason A. Donenfeld. Upstream NetBird acknowledges
support from Germany's StartUpSecure program and the CISPA Helmholtz Center
for Information Security.
