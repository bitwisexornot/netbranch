<!-- README.md|README.md|rev 5.0.0 -->
# NetBranch 5.0.0

**Development preview for fresh installations.** The Debian 13 amd64 packages
provide a WAVE-authorized coordinator and Site Manager, a station request
utility, a routed endpoint and three local services. Use an isolated lab.
The [current engineering results](docs/mesh5/continuation-06.md) describe
the verified scope. Keep production networks and their stores separate.

[NetBranch](https://github.com/bitwisexornot/netbranch) is a fork of
[NetBird v0.85.1](https://github.com/netbirdio/netbird/tree/v0.85.1) descended
from NetBird HA. Its 5.0 design connects users and machines to private WAVE
services across sites. A user's issuing site and the site they enter can
differ. Services retain their own authorization. A network grant never
supplies a host account or permission to call an application.

## What runs today

| Component | Scope |
| --- | --- |
| `netbranch-mesh` | Installs fresh schemas, runs the HTTPS coordinator and Site Manager, consumes separate WAVE feeds, and submits administrative requests. |
| `netbranch-request` | Generates a station key and certificate signing request locally. Checks the returned leaf against a pinned CA. Certificate issuance and machine approval are separate steps. |
| [netbranch-mesh-agent](infrastructure_files/native/mesh/ENDPOINTS.md) | Runs one dedicated station, attended or unattended endpoint with WireGuard, approved routes, nftables and Unbound. |
| [netbranch-mobile-client and netbranch-device-manager](infrastructure_files/native/mesh/ROLES.md) | Keep signed device assignments and handoff journals under separate local accounts. |
| [netbranch-fleet-updater](infrastructure_files/native/mesh/ROLES.md) | Checks site, arm, operation, approval and release bindings before requesting activation from a separate local adapter. |
| PostgreSQL | Stores site and location labels, address reservations, issuer history, grants and operation receipts. A durable outbox delivers audit records to a separate Events database. |
| A/B control and Redis | Two configured HTTPS origins share the installation, PostgreSQL stores and a dedicated TLS Redis database for cluster binding and change notifications. Single-member mode omits Redis. The guest trials cover selection and recovery using generated identities. |

[WAVE Platform](https://github.com/bitwisexornot/WAVE_Platform) can run
independently. Pairing is optional for WAVE. NetBranch requires a matching
WAVE authority and Exchange services for enrollment and administration.
There is no NetBranch password database, independent administrator list or
local recovery login. **A current WAVE platform administrator at any trusted
issuer can administer the entire network.** Trusting another site expands
who can change every site.

## Start a lab

Use contract `netbranch-5.0` and schema `5`. Create new stores, identities,
TOML profiles and enrollments. There is no import, in-place upgrade or
compatibility listener for earlier installations. Use only the following
5.0 instructions for this package set.

1. Follow the [native build and package guide](infrastructure_files/native/mesh/README.md).
   Build on a prepared Linux amd64 host using a new output directory outside
   the checkout. Review the [role manifest](infrastructure_files/native/mesh/roles.json).

   ```sh
   infrastructure_files/native/build.sh /srv/build/netbranch-5.0-001
   (cd /srv/build/netbranch-5.0-001 && sha256sum --check SHA256SUMS)
   ```

2. Authenticate the manifest and verify transferred artifacts on the target.
   As root, install the coordinator from the verified package directory.

   ```sh
   dpkg -i ./netbranch-mesh_5.0.0_amd64.deb
   (cd / && sha256sum --check /usr/share/doc/netbranch-mesh/SHA256SUMS)
   netbranch-mesh version
   ```

3. Prepare dedicated databases and [enroll the first WAVE authority](docs/IDENTITY_TRUST.md).
   The package creates service accounts and directories. The operator supplies
   the protected profiles and completes bootstrap before starting either unit.
4. Open `/v5/sites` at a configured origin. Follow the [approval and site
   workflow](docs/WAVE_LOGIN.md). A working WAVE approval issuer is required.
   Installing a coordinator alone cannot create an administrator.
5. For a station, install the separate request package on the destination
   and follow [station certificate handling](infrastructure_files/native/mesh/README.md#station-certificate-handling).
   Keep the machine private key on that host.

## Deployment limits

Site Manager records approved intent and signed gateway evidence. The
installed gateway applies the approved map. Operators still provision
the hosts, profiles, keys and site services. Mobile assignments require
a separate authorized capture service. Fleet activation requires the
local maintenance authority. Signal and Relay have separate qualification
records. The builder's optional transport checks produce diagnostic
binaries only.

This profile omits the general Dashboard, Combined launcher, browser desktop,
VNC, embedded SSH and MCP interfaces. Ordinary OpenSSH uses a site firewall
rule and the destination host's own authentication. Broad access to published
services is the routing goal. It does not expose every LAN or remove
application-level access checks.

The [acceptance catalog](docs/mesh5/acceptance.json) separates installed
guest results from synthetic workloads. See the [coordinator protocol](management/server/mesh/README.md)
for the credential and site lifecycle rules. A successful package installation
does not authorize an endpoint or approve a release.

For fork history see [changes from upstream](ALTERATIONS.md). Report defects
to [the fork issue tracker](https://github.com/bitwisexornot/netbranch/issues)
without credentials, identities or private traffic.

## Licenses and acknowledgements

NetBranch retains the attribution to NetBird GmbH and the upstream [AUTHORS](AUTHORS). The [root license](LICENSE) names BSD 3-Clause as the default and identifies `management/`, `signal/`, `relay/` and `combined/` as AGPLv3 components. The [proxy](proxy/LICENSE) and [IDP migration tool](tools/idp-migrate/LICENSE) also carry AGPLv3 license texts.

The [Android integration](client/android/app-integration/LICENSE) and [Management integrations](management/internals/integrations/LICENSE) carry GPLv3 texts. The [Signal dispatcher](signal/dispatcher/LICENSE) carries its own BSD 3-Clause notice. See [upstream provenance and asset notices](docs/ha-parity/licenses-v0.85.1.md) for the corresponding source paths, local adaptations and third-party terms.

NetBird builds on WireGuard, Pion ICE and Rosenpass. WireGuard and its logo are registered trademarks of Jason A. Donenfeld. [WireGuard](https://www.wireguard.com/) · [Pion ICE](https://github.com/pion/ice) · [Rosenpass](https://rosenpass.eu) · [WireGuard trademark policy](https://www.wireguard.com/trademark-policy/)

Upstream NetBird acknowledges support from Germany's StartUpSecure program and the CISPA Helmholtz Center for Information Security. [Upstream acknowledgement](https://github.com/netbirdio/netbird/blob/v0.85.1/README.md#support-acknowledgement)
