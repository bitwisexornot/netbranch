<!-- README.md|installers/native/mesh/README.md|rev 5.0.2 -->
# Native packages for Ubuntu 26.04 and Debian 13 amd64

Ubuntu 26.04 LTS is the primary target. Debian 13 (Trixie) remains supported.
Build against the deployment ABI or the oldest supported ABI. Check the
generated package dependencies before moving a build between distributions.

In a checkout, start with the [commissioning guide](../../README.md).
The build exports the same installer at `<output>/install`. After validating
the authenticated manifest, use `./install profiles` to list the role and
network options. The package commands below describe manual provisioning.

| Files | Purpose |
| --- | --- |
| `package.sh`, `notices.py`, `toolchain-notices.py`, `roles.json` | Produce packages, preserve notices and enumerate roles. |
| `postinst`, `prerm`, `roles.sql`, service and account files | Set up coordinator accounts, reader units and database grants. |
| `agent.*`, `install-resolver`, `netbranch.conf`, `unbound.apparmor` | Install mutually exclusive endpoint units and protect private DNS zones. |
| `role.*` | Instantiate the three local service units and their lifecycle hooks. |
| `request.mk`, `request.cpp` | Build the endpoint request utility using the separately scoped certificate helpers. |

The host uses dpkg-deb with Zstandard level 3 and two compression threads. Both target distributions support this package format.

This builder stages six Debian packages. The coordinator package supplies
the HTTPS Site Manager, CLI, readers and schema installer. A separate station
utility creates a local machine key and CSR and verifies the returned leaf.
The Linux [endpoint package](ENDPOINTS.md) runs one of the station, attended
or unattended roles. None installs a signing authority. The [local services](ROLES.md) provide separate mobile,
device manager and fleet updater packages. Read `roles.json` for the roster. Identity enrollment is a separate step.

## Build and inspect

On a clean Linux amd64 build host, select Go 1.26.10 or 1.26.12 and a matching
populated module cache. Use a C++20 compiler, GNU make, OpenSSL 3 development
headers, binutils, Git, Python 3.11+ and Debian packaging tools. Use one build lane. The
builder disables module downloads and uses the checked-in module checksums,
replacements and native lock. No application test runs during staging.

```sh
installers/native/build.sh /srv/build/netbranch-5.0-001
cd /srv/build/netbranch-5.0-001
sha256sum --check SHA256SUMS
cat roles.json
dpkg-deb --contents netbranch-mesh_5.0.0_amd64.deb
dpkg-deb --contents netbranch-request_5.0.0_amd64.deb
dpkg-deb --contents netbranch-mesh-agent_5.0.0_amd64.deb
for role in mobile-client device-manager fleet-updater; do
    dpkg-deb --contents "netbranch-${role}_5.0.0_amd64.deb"
done
```

Supply a new absolute output directory outside the checkout for every attempt.
Optional `--transport-checks` builds separate Signal and Relay executables in
`check-only`. These do not enter a package or gain a 5.0 compatibility claim.
The previous Dashboard, Combined launcher, proxy and auxiliary tooling are
absent from the installable set. Check the ABI reports, dependency manifests,
build revision and flags before guest installation. Reproduce the clean source
build and retain the corresponding source and applicable dependency licenses
with distributed artifacts. Management is AGPL-3.0. The request utility uses
the repository BSD-3-Clause nb-cert helpers with OpenSSL as a shared library.

### Offline dependency notices

Each Go package includes a separate
`/usr/share/doc/<package>/third-party/modules.json` index and byte-exact
notice files under `third-party/<module>@<version>/`. The builder checks
each linked module against both `go.sum` and `MODULES.txt`, recomputes the
cached ZIP's Go h1 digest, and copies common license, attribution, patent
and notice filenames at every depth. The ordinary package `SHA256SUMS`
covers the index and all copied files. The build stops for an unpinned
dependency, a replacement, a missing root license or altered archive.
Keep these artifacts outside the checkout. File matching alone leaves
source-level attribution and distribution review outstanding.

## Fresh installation

Authenticate the artifact manifest over a trusted channel before verifying
the package checksums. A local checksum alone cannot attest the publisher.
On the guest install the coordinator from a trusted local package.

```sh
dpkg -i ./netbranch-mesh_5.0.0_amd64.deb
(cd / && sha256sum --check /usr/share/doc/netbranch-mesh/SHA256SUMS)
netbranch-mesh version
```

The package creates separate non-login service accounts and configuration
directories. It does not start services, assign a machine identity or create
a database. Use fresh dedicated databases with restricted login owners,
separate from existing installations. In each empty database run the role
script once as its cluster administrator. It revokes public database access
and schema creation in the selected database, creates the restricted runtime
logins without passwords, and grants CONNECT to their designated database.

```sh
psql -X -d mesh_management -v role_set=management -f /usr/share/doc/netbranch-mesh/roles.sql
psql -X -d mesh_events -v role_set=events -f /usr/share/doc/netbranch-mesh/roles.sql
```

Configure SCRAM or independently controlled client certificates and verified
TLS for every login. Follow [the installation protocol](../../../management/server/mesh/README.md)
or the installed `/usr/share/doc/netbranch-mesh/README.md` for trust, bootstrap
and reader configuration. Run the offline owner workflow separately. Install
the online profiles in `/etc/netbranch/mesh/coordinator/runtime.toml` and
`/etc/netbranch/mesh/readers/readers.toml`. Use mode 0400 with owner
`netbranch-mesh` and `netbranch-readers` respectively for each service's
private files. Use protected root-owned parent directories. Give each service
only its intended TLS material and runtime database credentials.

```sh
systemctl enable --now netbranch-readers.service netbranch-mesh.service
runuser -u netbranch-mesh -- netbranch-mesh status /etc/netbranch/mesh/coordinator/runtime.toml
```

Repeat the online verification on the second origin with its own leaves,
bound to the original stores and network. Readiness indicates control health.
Validate all route, DNS and application paths independently.

## Station certificate handling

```sh
dpkg -i ./netbranch-request_5.0.0_amd64.deb
(cd / && sha256sum --check /usr/share/doc/netbranch-request/SHA256SUMS)
netbranch-request version
netbranch-request request /var/lib/netbranch/station-01 gateway-a
```

Run request as the destination identity under a protected existing parent,
selecting a new destination directory. Only transfer the public request
to the isolated issuer after the identity authority approves it. Review its SHA-256 and peer
independently. Run `netbranch-request install DEVICE CA_PEM CA_SHA256 LEAF_PEM`
with absolute paths and an independently verified CA digest. A retry accepts
only identical verified files. A certificate never authorizes forwarding.

## Recovery and removal

Check the second member before draining this member. Stop its coordinator
and readers, then apply a verified same-contract package. Verify the checksums,
the committed schema identity and the original trust and reader floors before
reactivating. The pre-removal hook blocks an upgrade while a unit is active.
If activation fails, keep the member stopped. Restore only a previously
authorized package with identical data and contract compatibility. Never reset
the store or trust history. For permanent removal withdraw authority and
confirm site isolation through Site Manager first. Disable and stop both units
and remove only the intended packages with `dpkg --remove netbranch-mesh`
or `dpkg --remove netbranch-request`. Service identities, credentials and
operational records need deliberate retention or destruction under site policy.
