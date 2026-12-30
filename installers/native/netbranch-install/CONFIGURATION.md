<!-- CONFIGURATION.md|installers/native/netbranch-install/CONFIGURATION.md|rev 4.0.0 -->
# Installer configuration and artifact inventory

This inventory covers the NetBranch C++20 installer and its shared Python
deployment helpers on Ubuntu 26.04 amd64. One role recipe supplies both
the build and deployment phases. A separate branch request is reusable
across reservation and enrollment. The authority keeps its own credentials,
sessions and deployment configuration.

## Shared build inputs

| TOML setting | Default and validation | Used by |
| --- | --- | --- |
| `schema` | Integer 1. Reject duplicate or unknown keys. | Both roles |
| `role` | `central` or `join`, matching the selected role. | Both roles |
| `dependencies` | `apt` uses Ubuntu prerequisites. `offline` uses a prepared host and a local module proxy. | Source compiler, Caddy and PowerDNS |
| `go_bin` | `/usr/local/go/bin/go`. Missing default provisions Go 1.26.12. A custom executable must already exist. | NetBranch and Caddy |
| `source_cache` | Optional absolute Go file proxy root. Supplying it selects offline mode. The build account needs read and directory traversal access. | NetBranch and Caddy |

The source build requires a clean checked-out Git revision. Build in a
reviewed, private tree. The selected executable and its directories must
be root-owned and protected against unprivileged writes. The installer
verifies its ELF format, x86-64 machine type, Linux host ABI and Go version.
It accepts Go 1.26.10 or 1.26.12. Do not replace an existing distribution
compiler to satisfy this check.

When `/usr/local/go/bin/go` is absent and no existing `/usr/local/go`
directory or link conflicts, online setup downloads the
[official Go 1.26.12 Linux amd64 toolchain](https://go.dev/dl/go1.26.12.linux-amd64.tar.gz)
over IPv4 HTTPS. The archive SHA-256 must equal
`625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f`.
The installer verifies a private copy before extracting and checks the
compiler, version, runtime sources and license. It preserves a conflicting
destination. It runs application compilers under `nb-build`.

For offline use, a single cache selection also locates the toolchain.
With `source_cache = "/srv/seed/proxy"`, place the exact tarball at
`/srv/seed/toolchain/go1.26.12.linux-amd64.tar.gz`. An existing approved
compiler needs no tarball. Populate the proxy with the modules required
by the selected applications and Caddy. A guest bundle alone does not
contain these module dependencies. Keep sufficient writable space for
the compiler, working tree and release before building.

## Central server

| TOML setting | Source, default and consumer |
| --- | --- |
| `public_url` | Required public origin. Use `https://connect.example.org` format. Derives the web and RPC host, relay path and transport verifier hostname. |
| `pairing_file` | Absolute private file or a pasted WAV1 value. The installer stores prompted input once and writes a reference. |
| `issuer` | Derived from WAV1. An explicit value must match. A single approved origin serves the coordinator. |
| `site` | Integer 0 or 1. Derives `172.16.0.254` or `172.16.1.254` for PowerDNS. Bind the address on the central LAN before activation. |
| `network` | Fixed at `100.64.0.0/10`. Check for an overlapping carrier network before deploying. |
| `all_to_all` | Boolean, true by default for enrolled peers. No implicit LAN route sharing. |
| `https_mode` | `auto` manages Caddy. `existing` generates a fragment for the selected external proxy and skips managed HTTPS. |
| `email` | Required ZeroSSL ACME contact in auto mode. |
| `zerossl_eab_kid`, `zerossl_eab_hmac` | Required ZeroSSL ACME EAB identifier and MAC key pasted exactly as supplied in auto mode. The dashboard password is never needed. Example values are for rendering only. |
| `caddy_source_zip` | Optional absolute path to the pinned source ZIP. Without an explicit path, search `sources/caddy-2.11.9.zip` beside `proxy/`, then `third_party/caddy/caddy-2.11.9.zip` before online download. Offline automatic HTTPS needs the archive. |
| `dns_enabled` | True by default. Reserve and enroll require a configured central DNS authority. Disable only for isolated configuration tests or a separately provisioned authority. |
| `dns_site_count` | 2–255, including the two central slots. Defaults to 255. Each branch uses its index for both LAN and DNS. |
| `pg_host`, `pg_port` | Stable verified PostgreSQL writer endpoint and port 5432. Confirm that both central hosts resolve the same writer. |
| `pg_database`, `pg_user` | Dedicated database and database role. Both default to `netbranch_dns`. Provision these on the shared PostgreSQL deployment first. |
| `pg_password` | Database password in the private recipe. Required for DNS configuration and activation, optional in preview-only plans. |
| `pg_ca` | Absolute trusted CA bundle. Defaults to `/etc/ssl/certs/ca-certificates.crt`. PostgreSQL requires full hostname verification and a writable target. |

The [central example](../../../examples/installers/central.toml) provides
a complete field reference. The sample EAB and pairing values are inert.
Interactive setup asks for real replacements. Unattended runs must supply
real values for activation. The recipe is root:root 0600.

See [managed HTTPS operations](../../../docs/installation/managed-https.md)
for automatic ZeroSSL renewal, state retention, monitoring and recovery.
Caddy uses the same public origin and Go toolchain. It owns TCP 80 and
443 in managed mode. The generated Caddyfile turns off the admin endpoint,
binds IPv4 and enables HTTP/1.1 and HTTP/2. ACME uses the ZeroSSL DV90
directory and the configured EAB pair. Preserve the service state under
`/var/lib/netbranch-caddy`. Validate changes before restarting
`netbranch-caddy.service`. There is no admin API reload.

PowerDNS uses its own PostgreSQL schema and the existing shared writer
failover arrangement. Online activation obtains PowerDNS Authoritative
5.1 and its matching gpgsql backend. Offline activation verifies locally
installed compatible packages and psql before proceeding. Offline package
preparation does not make public ACME issuance available without network
access. Use a separately managed trusted ingress in an isolated deployment.

## Endpoints and branch requests

| Inputs | How the installer uses them |
| --- | --- |
| `role = "join"` and `coordinator` | An attended Linux workstation uses a public origin. Each person signs in through the browser service. |
| `role = "join"` and `invitation_file` | An unattended host uses NBI1. The coordinator is decoded and checked against any supplied value. |
| `--request` with `schema`, `label`, `interface`, `output` | A branch administrator chooses a stable name and dedicated LAN device. Output defaults to the request's parent plus the label. |
| `request.json`, `lan.toml`, `tsig.key` | Central generates and preserves these together. Reuse the request for retries. The site gets its assigned number and a private update key. |
| `hosts.json` | The site's return inventory goes into the same private handoff directory before enrollment. Central verifies the request and assigned site, then loads DNS metadata. |

The coordinator derives the LAN, forward and reverse zones from the
assigned index. The site installer owns the gateway address, DHCP pool
and service inventory. The operator never copies a human profile or enters
a network UUID.

## Derived files and fixed paths

| Owner | Generated or checked files |
| --- | --- |
| Installer | `/netbranch-build/releases/<id>/rootfs`, `metadata/manifest.json`, and private `/netbranch-build/transactions/<id>/rootfs`. Successful deployment records managed paths at `/var/lib/netbranch/install/receipt.json`. |
| Management | `/etc/netbranch/central.toml`, private `secrets/mesh/wave.link` and generated `secrets/mesh/transport.pem`. Web and RPC use IPv4 loopback 33080 and 33073. |
| Signal and Relay | `/etc/netbranch/signal.toml`, `relay.toml` and service arguments generated from those profiles. Public verification key only. Loopback 33074 and 33075, metrics 33090 and 33091, readiness 33092, STUN UDP 3478. |
| Endpoint | `/etc/netbranch/agent.toml`, optional `secrets/agent/build.invite`, and `/var/lib/netbranch/agent`. |
| systemd | Source binaries under `/usr/local/libexec/netbranch`. Role units under `/usr/local/lib/systemd/system`. Central service identities are separate from the builder and privileged endpoint agent. |
| HTTPS | Managed `/etc/caddy/netbranch.Caddyfile` and `/etc/systemd/system/netbranch-caddy.service`, or `/etc/netbranch/proxy.Caddyfile` for the existing ingress owner. |
| Central IPv4 | [Rules and package ownership](../FIREWALL.md). Derived from role, HTTPS owner, DNS mode, network, count and site. Renders `/etc/netbranch/firewall.nft`, `/usr/local/libexec/netbranch/netbranch-firewall.py`, the firewall unit and per-service drop-ins under `/usr/local/lib/systemd/system/`. The unit writes `/run/netbranch-firewall/active.json`. |
| Site fallback | After enrollment, `hosts.tsv` beside `hosts.json`. Recreate using [export-hosts](../../../docs/installation/central-sites.md#export-the-fallback-inventory) against the same PostgreSQL writer. |
| DNS | `/etc/apt/sources.list.d/pdns.list`, `/etc/apt/preferences.d/auth-51`, `/etc/apt/keyrings/auth-51-pub.asc`, packaged gpgsql schema, generated zone seed, `/etc/powerdns/pdns-netbranch.conf` and `/etc/systemd/system/pdns.service.d/90-netbranch.conf`. |

See [generated examples](../../../examples/installers/generated/README.md).
The source installer does not take extra inputs for the v5 CSR helper,
withdrawal readers, separate mobile assignment server, device manager
or fleet updater. Those belong to the [existing role inventory](../mesh/roles.json)
and its versioned commissioning templates. Provisioned v5 services require
their matching v5 installer. Browser session persistence, live registration
and device enrollment remain integration work for the v6 runtime.

## Package compatibility audit

[The version 5 dispatcher](../../install) still serves older installations.
Its [package roster](../mesh/roles.json) has six packages and eight top-level
[operator recipes](../../../examples/installers/). Keep those inputs separate.
The C++ installer never selects a version 5 profile to work around a failed
version 6 startup check.

| Package and recipe | Required inputs beyond the shared package settings | Runtime consumer or result |
| --- | --- | --- |
| `netbranch-mesh`, `coordinator.toml` | `profiles`, `topology`, single or HA member. A or single needs bootstrap `installer.toml` with intent and proof. HA needs Redis URL and CA files. Mesh adds a topology key and digest. | `/etc/netbranch/mesh/coordinator/runtime.toml` and `/etc/netbranch/mesh/readers/readers.toml`. Match network and cluster IDs and use separate management DSNs. Site Manager and approval operations belong to this package. |
| `netbranch-request`, `station-csr.toml` | Local device directory, peer DNS label, CA file, CA SHA-256 and issued leaf. | Creates the local request and installs a verified certificate. This is a separate legacy enrollment flow. |
| `netbranch-mesh-agent`, `station-agent.toml` | Profile directory and private DNS parents. Select single or HA. | `/etc/netbranch/station-agent.toml`. Initialize local state and resolver before activation. |
| `netbranch-mesh-agent`, `human-client.toml` | Same endpoint settings. Legacy attended device profile. | `/etc/netbranch/human-client.toml`. Only one endpoint role per machine. |
| `netbranch-mesh-agent`, `machine-client.toml` | Same endpoint settings. Legacy machine authorization remains in force. | `/etc/netbranch/machine-client.toml`. The new source workflow uses an invitation instead. |
| `netbranch-mobile-client`, `mobile-client.toml` | Local profile with command verification key, fixed network, site, installation and device IDs. | `/etc/netbranch/roles/mobile-client.toml` through systemd credentials. |
| `netbranch-device-manager`, `device-manager.toml` | Same local identity and command verifier, across devices of one home. | `/etc/netbranch/roles/device-manager.toml`. |
| `netbranch-fleet-updater`, `fleet-updater.toml` | Same local identity and command verifier plus arm, independent release verifier, contract and schema digests. | `/etc/netbranch/roles/fleet-updater.toml`. |

Every package recipe selects role, compatible network, dependency mode,
absolute package directory and approved manifest digest. Credential
references in a runtime profile must resolve under the installed service
identity. Pin acquisition, certificate issuance, organization authorization
and database provisioning require their respective authorities. A filename
or an example UUID is insufficient. The old package helper, vendor platform
hooks in [packaging](../../packaging/) and third-party desktop distributions
are outside the new Ubuntu source path.

The [file inventory test](../../../tests/installers/file_matrix_test.py)
checks the source renderer across 36 feature combinations, detects additional
or missing files and checks coverage of all eight package recipe names.
Enabling production services requires independent operational tests.

