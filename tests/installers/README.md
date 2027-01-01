<!-- README.md|tests/installers/README.md|rev 5.4.0 -->
# Installer checks

For end-to-end routing follow [the approved site gateway test](site-lan.md) after the installer and kernel preflights. Keep the two isolated endpoint states and one LAN host separate. Verify removal as well as admission.

## Source setup

In a disposable Ubuntu 26.04 amd64 QEMU guest, copy the source checkout to
a guest-local directory. From its root, run the unprivileged test suite.

```bash
/usr/bin/python3 -IB tests/installers/browser_entry_test.py -v
/usr/bin/python3 -IB tests/installers/entry_firewall_test.py -v
/usr/bin/python3 -IB tests/installers/guide_test.py -v
/usr/bin/python3 -IB tests/installers/source_test.py -v
```

The guide test uses a pseudo-terminal with stand-ins for sudo and the installer.
It checks source and reviewed-release activation, confirmation, status and
recovery. It makes no changes to the actual installation.

Add `--native` to `source_test.py` and to `configure_test.py` below to select the
[compiled C++20 installer](../../installers/native/netbranch-install/README.md)
in the checkout. The same assertions cover both clients.

This exercises the CLI, validates example TOML and origin bindings, reads
test enrollment files, renders private directories and rejects unsafe inputs.
It needs no Internet access or live credentials. Empty output directories
must be new. A failing renderer must leave no partial root.

Source staging separately requires a clean Git checkout, a compatible compiler
and Go module cache in the guest, and a writable disk at `/netbranch-build`.
Use [the staging procedure](../../installers/README.md) and inspect the manifest,
owners, modes, absence of credentials from the release, and unit files in the
transaction. A renderer pass does not establish a successful build, installed
services, database replication, certificates or enrollment.

## Host master

From the same reviewed checkout on a disposable Ubuntu 26.04 QEMU guest,
run the root-only [master checks](master_test.py). Include OpenSSL, Python
with tomllib, the example templates and `third_party/caddy/source.toml`.
Place the matching compiled native installer in the checkout to include
the generated central-to-runtime render assertion.

```bash
sudo /usr/bin/python3 -IB tests/installers/master_test.py -v
```

These tests cover the host-role projections, inline and existing enrollment,
site derivation, request rewrites, repeated publication, read-only verification,
file ownership, conflict rejection,
rollback, private gateway certificates and the noninteractive install dispatch.
The dispatch test intercepts execution before any service can start.
Temporary fixture files live under a private guest directory.

## Short native commands

Use a disposable Ubuntu 26.04 amd64 guest with four vCPUs and 1536 MiB
RAM. Place the host-built executable under
`installers/native/netbranch-install/netbranch-install` in the matching
checkout, including the helpers, examples and `third_party/caddy/source.toml`.
Run from its root.

```bash
./setup --help
sudo /usr/bin/python3 -IB tests/installers/short_commands_test.py -v
```

The [short command tests](short_commands_test.py) prepare a partial join
recipe and a central recipe, inspect the saved file, compare plans and
render a private preview. Separate isolated helpers record the deployment
sequence and exercise failures before publication or activation, role
selection, companion handling, release reuse and site arguments. Those
checks never deploy a service. Use the
[live WAVE connection procedure](../../installers/native/netbranch-install/README.md#verify-the-wave-connection)
on a commissioned pair to check sign-in, authorization and peer traffic.

## Required file matrix

Use the matching compiled C++ installer in the guest. Run these from the
checkout root. Neither test enables a service or accesses a public CA.

```sh
python3 -IB tests/installers/edge_test.py -v
python3 -IB tests/installers/file_matrix_test.py -v
```

The edge tests compare the catalog to the actual renderer. They exercise
missing and malformed external account bindings, account placeholders,
external proxy ownership, package version checks and both downloader paths.
The file matrix compares exact relative paths for both central numbers,
two HTTPS owners, DNS on and off, both default policies and two dependency
modes. It also covers both join types in each dependency mode and checks
the eight legacy package recipe names against the package roster. This is
a rendering test. It does not install legacy packages or redeem credentials.

## IPv4 policy and package tests

Use a disposable Ubuntu guest with systemd, iproute2, nftables, util-linux
and an empty initial NetBranch installation. The package tests inspect
dpkg and use mocked APT calls. They check that endpoint installation
explicitly includes `dns-root-data` when APT recommendations are disabled
and reports a missing trust anchor package offline. The root fixture requires the lab marker
`/run/paired-lab` and separates both test endpoints into fresh network
namespaces. It never installs its table in the guest's main namespace.

```bash
python3 -IB tests/installers/packages_test.py -v
sudo python3 -IB tests/installers/firewall_test.py
```

The [central policy](../../installers/native/FIREWALL.md) test checks
both sites, managed and external HTTPS, optional DNS, owner conflicts,
traffic across paired veth links, replay, drift and scoped rollback.

## Coordinator and device envelope

Run the [v6 coordinator qualification](../../management/server/mesh/v6/README.md#qualification)
with the dedicated PostgreSQL harness. The [profile test](coordinator_profile_test.py)
runs a real Management binary, accepts the generated local configuration and
checks both activation commands remain unavailable.

## Offline Go toolchain fixture

Use a verified official Go archive on the guest's own filesystem. The
fixture extracts it into temporary space under `/tmp` and leaves the
existing host compiler untouched. It also tests digest mismatch, a
symlinked archive, an invalid executable and refusal to replace a compiler.

```bash
sudo /usr/bin/python3 -IB tests/installers/toolchain_test.py \
  --archive /srv/seed/toolchain/go1.26.12.linux-amd64.tar.gz
```

## Runtime checks in an isolated guest

The guided setup regression uses a pseudo-terminal to complete a partial
central recipe, produce an unattended join invitation file and verify that
missing or invalid input is handled without replacing the original recipe.
The preflight regression runs a local fixture that rejects the proposed
agent contract and verifies that deployment and activation are never
called. Run it as root in a disposable QEMU guest.

```bash
sudo /usr/bin/python3 -IB tests/installers/configure_test.py -v
sudo /usr/bin/python3 -IB tests/installers/source_preflight_test.py -v
```

[transport_test.py](transport_test.py) requires the paired laboratory's
`/run/paired-lab` marker, systemd, a fresh guest and an absolute directory
holding the four reviewed target binaries. It creates the service accounts
and installs only the two temporary transport units. The test stops the
units and removes their binaries and files before exit. Discard the overlay
afterward to discard accounts and service state.

```bash
sudo /usr/bin/python3 -IB tests/installers/transport_test.py --bindir /tmp/qa-go
```

The fixture expects both v5 application binaries to decline the v6 startup
contract. It independently verifies and starts the rendered Signal and Relay
units. It checks local listeners, metrics, Relay readiness and an IPv4 STUN
binding request, then repeats the checks after a systemd restart. There
is no external network or peer enrollment in this test. Replace the expected
rejections with positive v6 startup tests when actual v6 entry points land.

The [authorization client](../../management/server/mesh/browser/README.md)
describes its standalone TLS and PostgreSQL tests. The tagged binary runs
through [browser_postgresql_test.py](browser_postgresql_test.py) using the
same temporary cluster lifecycle as the DNS fixture.

## PostgreSQL DNS fixture

In the same isolated guest, make the PostgreSQL 17 server programs and
`psql` available. Run the following as an unprivileged user, adjusting
the absolute binary path to the guest installation.

```bash
/usr/bin/python3 -IB tests/installers/dns_postgresql_test.py --bindir /usr/lib/postgresql/17/bin
```

The fixture exercises the SQL in a disposable database. A successful run
does not demonstrate authoritative DNS, signed DHCP updates or failover
between separate sites.

## Reviewed v5 migration

Use a fresh Ubuntu 26.04 guest with the native installer built in its
checkout. Run the file and CLI cases as root. Run the reservation cases
as the unprivileged guest account with a PostgreSQL 17 installation.

```bash
sudo /usr/bin/python3 -IB tests/installers/migration_test.py --native -v
/usr/bin/python3 -IB tests/installers/dns_postgresql_test.py --migration-only --bindir /usr/lib/postgresql/17/bin
```

The first command creates private synthetic v5 profiles under `/root`,
plans and stages an approved inventory through the C++ entry point,
and checks the generated v6 recipes and handoff records. It covers
mixed versions, duplicate sites, address conflicts, approval changes,
revocation, interruption before publication and modified DNS responses.
It leaves active services alone. Users and machines require fresh enrollment.

The second command starts an isolated TLS database and exercises concurrent
claims, exact replay, address retention, disabled authorities and ordinary
first-free assignment. Supply `--schema /absolute/path/to/schema.sql` to use
the reviewed PowerDNS PostgreSQL DDL. The full DNS fixture already includes
these checks, so run only one mode for a given revision.

## Packaged v5 checks

[guest.py](guest.py) runs as root in a **disposable full-system QEMU
guest**. The [lab runner](../labs/qemu/run.py) creates a temporary disk
overlay for each node. Start with the [commissioning guide](../../installers/README.md)
and a verified Ubuntu 26.04 amd64 cloud image. Debian 13 is a separate run.
Keep builds, module caches and signing keys off the guest.

| Mode | Coverage |
| --- | --- |
| No arguments | Lists roles, checks all 32 plans, compares the selected topology with synthetic runtime fields, rejects role and network mismatches, unsafe paths and modes, overlapping DNS parents, an invalid manifest and bootstrap on B. |
| `--packages` | Adds six package installs and payload checks, inactive coordinator and reader units, three endpoint identity initializations, CSR creation, duplicate refusal, CA pin rejection, leaf verification and local role configuration, activation, status and shutdown. |
| `--packages --resolver` | Adds the live Unbound static guard for `lab.internal` on a dedicated guest. Keep this separate from any other resolver exercise. |
| `--packages --apt` | Uses the target's configured APT sources during the installs. Use a signed, isolated lab mirror or a preprovisioned package cache. The default dependency mode is offline. |
| `--packages --exclude-endpoints` | Explicitly skips endpoint installation when Unbound is unavailable. |
| `--request-only` | Installs only the certificate request package, checks CSR creation, refusal of an incorrect CA and replay of a verified certificate. |

The 32 plans combine six coordinator variants (single, HA A and HA B,
each with mesh or control-only topology), six endpoint variants (station,
human and machine with one or two origins) and four local roles with
two dependency policies. The package run installs each shared binary once.
The CSR fixture uses the OpenSSL 3 CLI to create a temporary test issuer.
Use a new overlay for each policy. A pair of guests runs independent
installations and checks its private link. It does not bootstrap shared
production stores or issue a live grant.

## Stage and run

From the repository root, choose an empty directory outside the checkout
for artifacts and another new path for the result. Verify the image
against its authenticated release record. The image lock below selects
one specific release. Use an independently authenticated digest for a
different image.

```sh
set -eu
stage=/srv/lab/installer-stage
mkdir -m 0700 "$stage"
cp installers/install tests/installers/guest.py "$stage/"
pin=$(awk 'length($1) == 64 { print $1 }' tests/labs/qemu/ubuntu26-amd64.image.sha256)
python3 -IB tests/labs/qemu/run.py \
  --image /srv/lab/ubuntu-26.04-server-cloudimg-amd64.img \
  --image-sha256 "$pin" --artifacts "$stage" \
  --topology examples/labs/qemu/installer-plans.json \
  --output /srv/lab/installer-results
```

For package checks first authenticate the build manifest off the guest.
The guest calculates its fixture pin from that trusted staging input. A
locally calculated pin alone does not establish publisher authenticity.
Stage only the original manifest, matched installer and package files.
Use an image with all OS dependencies installed, or provision them from
a signed distribution mirror before invoking the test in the guest.

```sh
set -eu
out=/srv/build/netbranch-5.0.0
(cd "$out" && sha256sum --check --quiet SHA256SUMS)
mkdir -m 0700 "$stage/packages"
cp "$out/install" "$stage/install"
cp "$out/SHA256SUMS" "$out"/*_5.0.0_amd64.deb "$stage/packages/"
```

Select [one package guest](../../examples/labs/qemu/installer-packages.json)
or [two package guests](../../examples/labs/qemu/installer-packages-pair.json).
A [two-guest plan](../../examples/labs/qemu/installer-plans-pair.json)
is also available. For optional modes, copy the topology outside the
checkout and append the selected switches to each guest's command array.
Record the image digest, package manifest digest, mode, source revision,
guest logs and failures together. Discard each overlay after collecting
the results.

## Offline Ubuntu prerequisites

The [preload topology](../../examples/labs/qemu/installer-preload.json)
runs [preload.py](preload.py) before the six package checks and the
dedicated resolver exercise. Use this with the pinned Ubuntu 26.04 amd64
cloud image. Its base system supplies `iproute2`, `nftables`, `kmod` and
the core shared libraries. The [endpoint lock](ENDPOINTS.sha256) records
Unbound, WireGuard tools, root DNS data and three additional libraries.
These are distribution inputs. Keep the packages in the private lab stage.

After staging the NetBranch packages above, on an Ubuntu 26.04 amd64
build host with authenticated main and universe indices, run the following
from the repository root. A matching signed archive snapshot can supply
a version that has left the current mirror.

```sh
set -eu
mkdir -m 0700 "$stage/ubuntu"
cp tests/installers/preload.py "$stage/"
cp tests/installers/ENDPOINTS.sha256 "$stage/ubuntu/"
(
  cd "$stage/ubuntu"
  while read -r digest file; do
    package=${file%%_*}
    rest=${file#*_}
    apt-get download "$package=${rest%_*}"
  done < ENDPOINTS.sha256
  sha256sum --check --strict ENDPOINTS.sha256
)
python3 -IB tests/labs/qemu/run.py \
  --image /srv/lab/ubuntu-26.04-server-cloudimg-amd64.img \
  --image-sha256 "$pin" --artifacts "$stage" \
  --topology examples/labs/qemu/installer-preload.json \
  --output /srv/lab/installer-preload-results
```

To exercise both policies on two new guests choose
[installer-preload-pair.json](../../examples/labs/qemu/installer-preload-pair.json)
and a new results directory. Each guest checks the six Ubuntu inputs
and runs the plan and package suite with the live resolver. The first
uses the APT dependency path with preloaded packages. The second uses
offline mode. Two ping actions verify the private link. This checks APT
with locally available prerequisites. Mirror access and downloading new
dependencies need their own networked test.

The helper checks the guest, the complete manifest and every package
before invoking `dpkg` on root-owned copies. It rejects extra files,
wrong versions and redirected package inputs. Discard the overlay on
failure. Never edit a checksum to work around a mismatch. Refresh both
the helper pin and lock after reviewing replacement distribution inputs.
Use the regular package topology with matching Debian dependencies for
Trixie.

## Additional operational checks

A successful package run establishes local behavior only. Review the
[coordinator protocol](../../management/server/mesh/README.md) for the
separate database owner, issuer, approval and failover work. Follow the
[agent contract](../../client/internal/meshagent/README.md) for attestation,
sign-in, withdrawal and applied-map checks. Verify real application access,
the return path, both DNS transports and lease expiry before deployment.
The local service tests create disposable verification inputs and exercise
socket readiness. They do not authorize a device assignment or a fleet
update.
