<!-- CONFIGURATION.md|installers/native/netbranch-install/CONFIGURATION.md|rev 6.4.0 -->
# Installer configuration and artifact inventory

This inventory covers the NetBranch C++20 installer and its shared Python
deployment helpers on Ubuntu 26.04 amd64. One role recipe supplies both
the build and deployment phases. A separate branch request is reusable
across reservation and enrollment. The authority keeps its own credentials,
sessions and deployment configuration.

The [terminal guide](README.md#guided-installation) and individual actions use the same files. Run `./setup` for the guide or `./setup build` to start the separate steps as an ordinary user. Under
sudo, keep recipes and external enrollment files in private root-owned
directories. Use mode 0600 or 0400, no symlinks or extra hard links.
`sudo ./setup prepare central /root/central.toml` validates and saves a
recipe with mode 0600, retaining any new enrollment file beside it.
Select `prepare join` for an endpoint. A complete existing recipe can go
directly to `sudo ./setup install /root/central.toml` or its endpoint
equivalent after review. See [short commands](README.md#short-commands).

## Host master inputs and publication

A [host master](../../../docs/INSTALLATION-TOML.md) is an optional preparation
layer. The [annotated templates](../../../examples/installers/README.md)
cover all three host types. The master must be a root-owned regular
single-link TOML below 64 KiB, mode 0400 or 0600, in a root-owned 0700
directory outside Git and the installed tree. For the table below,
`generated/` is a sibling of that master. New directories are 0700 for private
recipes and 0755 for public service paths. Root owns the generated inputs.

| Setting | Generated artifact and consumer | Mode |
| --- | --- | --- |
| `schema = 1`, `role`, `coordinator`, `[build]`, `[central]` | `generated/central.toml` for the native coordinator installer. Includes the approved writer settings. The coordinator origin becomes `public_url`. | 0600 |
| `[join]` or a central host's optional `[companion]` | `generated/join.toml` or `generated/companion.toml`. The companion inherits build inputs and coordinator, without central credentials. Activate it explicitly with `--companion`. | 0600 |
| `pairing` or `invitation` | Inline WAV1 becomes `generated/wave.link`. Inline NBI1 becomes `generated/build.invite`. Use an existing `pairing_file` or `invitation_file` instead to keep the original path. | 0600 |
| `[trust]` | Certificate-only PEM inputs named `writer`, `issuer`, `coordinator` become `/etc/netbranch/roots/writer.crt`, `issuer.crt`, `coordinator.crt`. System trust applies to omitted fields. These copies serve Management and PowerDNS, WAVE HTTPS verification, or the agent respectively. | 0644 |
| `[site]`, `[site.hosts]`, `[site.expected_hosts]` | `generated/site-request.toml` for a later reserve/enroll operation. A static map and requested number imply the three infrastructure IPv4 records. No site is allocated during expansion. | 0600 |
| `[entry.private]` and optional `[entry.public]` | `/etc/nb-auth/entry.toml` for the separate browser gateway. The primary installation starts only the private link. | 0600 |
| `[entry.files]` | Under `/etc/nb-auth/`, `ca.crt`, `nb-auth.crt` and optional `public.crt`, plus matching `nb-auth.key` and optional `public.key`. | Certificates 0644, keys 0600 |
| `entry.files.caddy` and `caddy_sha256` | Optional reviewed amd64 executable at `/usr/local/libexec/nb-auth-caddy`. A preinstalled executable is required when omitted. | 0755 when copied |

**Replays and changes.** Check-master inspects the inputs and existing file
conflicts without publishing. Expand performs the same checks and links complete
files without overwriting a destination. Verify-master repeats the checks and
fails if any projected file is missing. It makes no changes. Verification
covers the projected inputs, excluding the branch handoff contents and later
runtime files. Matching bytes, modes and ownership allow a retry. A stale role, unused enrollment file or unrelated file in
`generated/` stops the run. Preserve the original directory and use a new
private directory for changed plans. Keep the original credentials and receipt
for an interrupted activation. Existing trust roots and gateway credentials
need a separately reviewed rotation before replacing live copies. The
master's preparatory files are outside the binary-upgrade receipt.

**Compatibility.** This workflow requires a fresh master with its own role
selection. Existing flat recipes keep schema 1, the existing guide and the
same native commands. No v5 profile is converted in place. In v6 the central
example selects isolation explicitly. Omitting `all_to_all` retains the existing
default of true.

## Shared build inputs

| TOML setting | Default and validation | Used by |
| --- | --- | --- |
| `schema` | Integer 1. Reject duplicate or unknown keys. | Both roles |
| `role` | `central` or `join`. Required in the file for `install`. For a new file `prepare` takes the role as its first argument. | Both roles |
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

For an offline build of the **installer**, use `./setup build --offline`
with [local prerequisites](README.md#1-compile-from-the-checkout).
To build the **application** offline, select the module cache in TOML.
This setting also locates the toolchain.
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
| `pg_database`, `pg_user` | Dedicated PowerDNS database and database role. Both default to `netbranch_dns`. Provision these on the shared PostgreSQL deployment first. |
| `pg_password` | Database password in the private recipe. Required for DNS configuration and activation, optional in preview-only plans. |
| `pg_ca` | Absolute trusted CA bundle. Defaults to `/etc/ssl/certs/ca-certificates.crt`. PostgreSQL requires full hostname verification and a writable target. |
| `pg_hostaddr` | Optional Management writer IPv4 address. The TLS name remains `pg_host`. An empty value uses DNS. A fixed address must follow the actual writer after promotion. |
| `mesh_database`, `mesh_user` | Both default to `netbranch_mesh`. Supply a dedicated UTF-8 database on PostgreSQL 17.11 or newer 17.x and a restricted login with CONNECT and inherited `mesh_v6_runtime`. |
| `mesh_password` | Management service password for that login. Required when commissioning, including when DNS is disabled. |
| `mesh_owner`, `mesh_owner_password` | Optional pair for `migrate-v6`. Use the separate database owner without superuser, replication, role management or BYPASSRLS privileges. Omit both if the schema is prepared. |
| `issuer_ca_file` | Optional absolute CA bundle for Management to verify its WAVE HTTPS issuer. Empty selects system trust. |
| `ha_seed_directory` | Site B only. Absolute path to the private copy of A's `management.key`, `wrapping.key` and `transport.pem`. Preserve contents, transfer securely and use root-owned 0400 files under a 0700 directory. |

The [central example](../../../examples/installers/central.toml) provides
a complete field reference. The sample EAB and pairing values are inert.
Interactive setup asks for real replacements. Unattended runs must supply
real values for activation. The recipe is root:root 0600.

Provision the [Management roles](../../../management/server/mesh/v6/README.md#database-and-identity-boundary)
on a separate writer database before activation. The installer passes a
temporary [owner profile](../../../examples/installers/generated/owner.toml)
to `migrate-v6` when both owner settings are supplied. Only the restricted
[service profile](../../../examples/installers/generated/database.toml)
is deployed. Keep the original recipe private because it retains the
supplied credentials. The installer provisions the two independent secret
keys for site A automatically. Install B against the same writable
database, key set, approved issuer and coordinator origin. Verify writer
reachability and fencing independently of process readiness.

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
| `endpoint` | Optional local IPv4 address and reachable UDP port such as `192.0.2.50:51820`. Empty selects the outbound IPv4 address and port 51820. The address must be outside the overlay. |
| `label` | Stable name displayed during device approval. Empty uses the lowercased short hostname. |
| `ca_file` | Optional absolute CA bundle for the coordinator HTTPS origin. Empty selects system trust. |
| `gateway_site` | Integer `-1` (default) omits site publication. Values `0` through `254` require a machine invitation issued with `--site N` and the directly attached `172.16.N.254/24`. Ordinary rendered agent profiles omit the field. |
| `reserve-site RECIPE REQUEST` using `schema`, `label`, `interface`, `output` | A branch administrator chooses a stable name and dedicated LAN device. Output defaults to the request's parent plus the label. |
| `requested_site` | Optional exact branch number, 2 through 254 and below `dns_site_count`. When omitted the allocator selects the first available number. The shared writer serializes reservations. An occupied or mismatched number never falls back to another site. |
| `[expected_hosts]` | Optional reviewed static hostname to IPv4 mapping. Requires `requested_site` and the three infrastructure addresses. The handoff binds it to the request. Enrollment checks every required address and permits additional valid gateway records. |
| `[hosts]` | Optional additional host labels mapped to integer octets 2–99 or 200–251. The reservation passes these to WAVE and checks the generated addresses on return. Omit the table for unchanged legacy reservation bytes. |
| `request.json`, `lan.toml`, `tsig.key` | Central generates and preserves these together. Reuse the request for retries. The site gets its assigned number and a private update key. |
| `hosts.json` | The site's return inventory goes into the same private handoff directory before enrollment. Central verifies the request and assigned site, then loads DNS metadata. |

Supply a complete root-owned 0600 request for `reserve-site RECIPE REQUEST`.
The named `reserve-site --config RECIPE --request REQUEST` form can prompt
for missing details. Use the same request for `enroll-site RECIPE REQUEST`
after the branch returns its inventory.

The [migration inventory](../../../examples/installers/migration.toml)
is separate from these role recipes. See [migration and cutover](MIGRATION.md)
for its required collections, root-only review and fresh enrollment steps.

Join recipes use `role = "join"`. The rendered endpoint profile instead
uses `role = "human"` or `role = "machine"`. The installer generates the
installation ID. Keep `/var/lib/netbranch/agent` on its original host so
restarts can reuse the approved identity. An unused machine invitation
expires after 24 hours. A human reviews the device label and code in a
single browser tab. Once approved, the agent maintains its lease without
a browser heartbeat.

The coordinator derives the LAN, forward and reverse zones from the
assigned index. The site installer owns the gateway address, DHCP pool
and service inventory. The operator never copies a human profile or enters
a network UUID.

## Derived files and fixed paths

| Owner | Generated or checked files |
| --- | --- |
| Installer | `/netbranch-build/releases/<id>/rootfs`, `metadata/manifest.json`, and private `/netbranch-build/transactions/<id>/rootfs`. Successful deployment records managed paths at `/var/lib/netbranch/install/receipt.json`. |
| Management | `/etc/netbranch/central.toml` (0640), plus `wave.link`, `database.toml`, `management.key`, `wrapping.key` and `transport.pem` (0400) under `/etc/netbranch/secrets/mesh`. The restricted service reads the deployed files. Web and RPC use IPv4 loopback 33080 and 33073. |
| Signal and Relay | `/etc/netbranch/signal.toml`, `relay.toml` and service arguments generated from those profiles. Public verification key only. Loopback 33074 and 33075, metrics 33090 and 33091, readiness 33092, STUN UDP 3478. |
| Endpoint | Root-owned `/etc/netbranch/agent.toml` and optional `/etc/netbranch/secrets/agent/build.invite` (0600). Private persistent state in `/var/lib/netbranch/agent` (0700). |
| systemd | Source binaries under `/usr/local/libexec/netbranch`. Role units under `/usr/local/lib/systemd/system`. Central service identities are separate from the builder and privileged endpoint agent. |
| HTTPS | Managed `/etc/caddy/netbranch.Caddyfile` and `/etc/systemd/system/netbranch-caddy.service`, or `/etc/netbranch/proxy.Caddyfile` for the existing ingress owner. |
| Central IPv4 | [Rules and package ownership](../FIREWALL.md). Derived from role, HTTPS owner, DNS mode, network, count and site. Renders `/etc/netbranch/firewall.nft`, `/usr/local/libexec/netbranch/netbranch-firewall.py`, the firewall unit and per-service drop-ins under `/usr/local/lib/systemd/system/`. The unit writes `/run/netbranch-firewall/active.json`. |
| Site fallback | After enrollment, `hosts.tsv` beside `hosts.json`. Recreate using [export-hosts](../../../docs/installation/central-sites.md#export-the-fallback-inventory) against the same PostgreSQL writer. |
| DNS | `/etc/apt/sources.list.d/pdns.list`, `/etc/apt/preferences.d/auth-51`, `/etc/apt/keyrings/auth-51-pub.asc`, packaged gpgsql schema, generated zone seed, `/etc/powerdns/pdns-netbranch.conf` and `/etc/systemd/system/pdns.service.d/90-netbranch.conf`. |

The [upgrade helper](../release.py) keeps the current receipt and, during
binary replacement, a private `transition.json` under `/var/lib/netbranch/install`.
A completed upgrade preserves both receipts in `previous.json`.
Keep the previous release directory and manifest with it. A changed file
digest or ownership mismatch can prevent recovery. See the
[binary upgrade procedure](../../README.md#6-replace-or-roll-back-source-built-binaries).

See [generated examples](../../../examples/installers/generated/README.md).

## Compatibility boundary

| Product | Artifacts and scope |
| --- | --- |
| 6.x | Source installation from a reviewed checkout, dedicated PostgreSQL Management database, site handoff and Linux device enrollment. |
| 5.x | The [legacy package roster](../mesh/roles.json) preserves six package identities and eight operator recipes for existing installations. It has separate commissioning, schema and device contracts. |

Use the original version's procedure when operating a 5.x host. The
native installer does not convert those profiles or select a package
when a source deployment fails. The
[file inventory test](../../../tests/installers/file_matrix_test.py)
checks source rendering across 36 feature combinations and verifies the
eight historical recipe names separately.
