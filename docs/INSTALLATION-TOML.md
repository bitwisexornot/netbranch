<!-- INSTALLATION-TOML.md|docs/INSTALLATION-TOML.md|rev 1.0.1 -->

# NetBranch installation from one host TOML

Use one private file per Ubuntu 26.04 amd64 host and generation. Start in the root of the reviewed NetBranch 6.x checkout. A Central host can also prepare a companion agent and a branch handoff. A separate endpoint or browser gateway needs only its own inputs. Never copy Central's master to either host.

## 1. Choose the file and prepare the host

| Host | Copy from the checkout | Decisions to make first |
|---|---|---|
| Central A or B | `examples/installers/install.toml` | Registered coordinator, approved WAV1, writer, peer policy, DNS and HTTPS ownership, site 0 or 1 |
| Attended workstation, invited server or site agent | `examples/installers/install-join.toml` | Registered origin or NBI1 invitation, server address and any gateway assignment |
| Separate browser gateway | `examples/installers/install-entry.toml` | Site Manager origin, LAN address, trust chain, server certificate and reviewed Caddy executable |

Every example comments its settings. Replace reserved names, documentation IPs, empty required secrets and synthetic values. Delete unused options. All shell examples below use a fresh directory. On a repeat setup, keep the existing master and skip the copy.

```bash
./setup build
sudo install -d -o root -g root -m 0700 /root/netbranch
sudo install -o root -g root -m 0600 examples/installers/install.toml /root/netbranch/install.toml
sudoedit /root/netbranch/install.toml
sudo ./setup check-master /root/netbranch/install.toml
```

Substitute the correct template in the copy command. The standalone entry role does not need a native build. Python 3.11+ and OpenSSL handle master preparation. The native installer needs a C++20 compiler, C17, Make, libcrypto, Python, Git and its pinned toml++ header. Use `./setup build --offline` with prerequisites installed and the verified header at `installers/native/netbranch-install/.build/toml.hpp`. A native build must run as the ordinary operator. Use a clean revision for an application build.

Use absolute paths without symlinks under root-controlled ancestors. Keep a dedicated 0700 directory and a regular, single-link root-owned 0600 master outside Git, deployment directories and release storage. Keep private source files 0400 or 0600. Store approved inputs separately from `generated/`. Only public certificates belong in CA bundles. Never include CA signing keys.

## 2. Fill the master once

Set integer `schema = 1` and exactly one `role` of `"central"`, `"join"` or `"entry"`. Set `coordinator` to the registered lowercase HTTPS origin, for example `"https://connect.example.org"`, without a port, path, slash or shortcut. A machine invitation may supply the origin. Explicit values must agree with it. The installed recipes use the existing flat schema. Keep duplicate fields such as `public_url`, `network`, `pg_ca`, `issuer_ca_file` and agent `ca_file` out of the master.

### Shared build and trust

| Table | Values to supply | Result |
|---|---|---|
| `[build]` | `dependencies = "apt"` or `"offline"`, `go_bin`, `source_cache` | Central and agents share build choices. An absolute module file proxy selects offline mode. The default Go path is `/usr/local/go/bin/go`. Use an approved Go 1.26.10 or 1.26.12. |
| `[trust]` | Optional `writer`, `issuer`, `coordinator` absolute certificate-only PEM paths | Central uses writer and issuer trust. Join or a local companion can use coordinator trust. Omit a custom root to use the corresponding native trust default. Each supplied CA becomes `/etc/netbranch/roots/<name>.crt`, root:root 0644. |

For an offline application build, provide the module proxy and, if Go needs provisioning, its pinned sibling archive. For example use `/srv/seed/proxy` with `/srv/seed/toolchain/go1.26.12.linux-amd64.tar.gz`. Managed HTTPS also needs pinned Caddy source. Installer offline mode alone does not prepare an offline application build.

### Central

1. Choose `[central].site` 0 on A or 1 on B. Keep both sites on one approved writer and identity. On B set `ha_seed_directory` to a protected 0700 copy of A's `management.key`, `wrapping.key` and `transport.pem` at 0400. Omit it or leave it empty on A. Never generate replacements when joining B.
2. Supply exactly one of `pairing_file` or inline `pairing`. Use the approved WAV1 issued for this coordinator. The issuer is derived. Set `issuer` only for an explicit origin cross-check. The network is `100.64.0.0/10`. Resolve route overlaps first. The supplied master selects `all_to_all = false` for isolated enrollment. Choose true for peer-wide connectivity. Omitting this field preserves the native true default.
3. Set `pg_host` to the PostgreSQL writer's verified DNS name, `pg_port` normally 5432 and optionally `pg_hostaddr` to pin the Management connection to its fixed IPv4 address. Keep the name for TLS. PowerDNS still resolves the writer name. Revisit the address on promotion. Supply `mesh_database`, `mesh_user` and `mesh_password` for a dedicated UTF-8 database on PostgreSQL 17.11 or later 17.x. Grant CONNECT and inherited `mesh_v6_runtime` to the restricted runtime account. Set `mesh_owner` and `mesh_owner_password` together only for a reviewed owner migration. Keep both empty for a prepared schema.
4. When `dns_enabled = true`, provide separate `pg_database`, `pg_user` and `pg_password` for PowerDNS. Set `dns_site_count` from 2 through 255 including the two Central slots. Bind the assigned `172.16.N.254` on the Central LAN. With DNS disabled, skip branch reservation. Management always needs its own writer login.
5. Use `https_mode = "auto"` with a monitored `email`, the provider's `zerossl_eab_kid` and `zerossl_eab_hmac`, and optional pinned `caddy_source_zip`. Reserve ports 80 and 443. For `"existing"` omit managed ACME fields and have the ingress owner apply the generated proxy fragment. Check external routing and certificate renewal separately.

### Agents

An attended host can start with this complete shape after replacing the origin and label.

```toml
# install.toml|/root/netbranch/install.toml|rev 1.0.0
schema = 1
role = "join"
coordinator = "https://connect.example.org"

[join]
label = "ops-desk-42"
```

Omit `label` to use the short hostname. Omit `endpoint` for local address selection and UDP 51820, or assign a reachable IPv4 and port such as `"192.0.2.61:51820"`. Supply either `invitation_file` or inline `invitation` for an invited machine. Keep the NBI1 private and observe its expiry. A gateway needs an invitation scoped to its site, matching `gateway_site` from 0–254, and the attached gateway interface. The default -1 disables LAN publication. Humans approve the device in the registered browser flow. Keep agent state on its original device.

For a local companion, put the same agent fields under `[companion]` in the Central master. It inherits the shared origin and build settings. Install it separately after Central is healthy.

### Browser gateway

Set `[entry.private]` with a single-label `.lan` hostname and the local private IPv4 on its /24. Under `[entry.files]`, provide `ca`, `private_cert`, `private_key` and, if Caddy is absent, `caddy` and independently verified `caddy_sha256`. The fixed executable target is `/usr/local/libexec/nb-auth-caddy`. The supplied pair must match, chain to the provided CA and cover the configured hostname.

The optional `[entry.public]` needs its own hostname, distinct ingress IPv4, interface and TCP port from 1024 through 65535 (default 9443). Add `public_cert` and `public_key` to the files table. Installation leaves public access closed. Use `sudo ./setup entry open` for an authorized interval, verify it and run `sudo ./setup entry close` when done. The shortcut redirects to the registered Site Manager and never replaces its identity.

## 3. Review and install

```bash
sudo ./setup expand /root/netbranch/install.toml
sudo ./setup verify-master /root/netbranch/install.toml
sudo ./setup install-master /root/netbranch/install.toml
sudo ./setup status --json
```

`check-master` validates and lists planned paths without writing. `expand` writes the selected inputs, including supplied public trust or gateway assets in their final locations. It does not start services. `verify-master` compares projected bytes, ownership and modes without repair. `install-master` repeats expansion safely and invokes the native installer noninteractively or the dedicated gateway installer. For entry, use `sudo ./setup entry status` instead of native status. A reviewed Central or join release may be appended to `install-master` as `/netbranch-build/releases/<uuid>`. The native checks still apply.

For a companion only, after Central succeeds, run these commands.

```bash
sudo ./setup install /root/netbranch/generated/companion.toml --companion --non-interactive
sudo ./setup status --companion --json
```

Check Central locally with `curl --fail http://127.0.0.1:33080/readyz`. Confirm the public route, issuer, DNS answers, peer enrollment and intended policy on the actual network. File verification alone cannot establish these outcomes.

## 4. Reserve a branch

On Central with DNS enabled, supply `[site]` with a unique `label`, the branch's dedicated `interface`, optional absolute `output` and optional `requested_site`. Omission assigns the next available branch. The default output is `generated/<label>`. Planned literal `[site.expected_hosts]` IPv4 records require a specified site. The three infrastructure records are filled in automatically. To carry branch addresses into the WAVE master, supply octets in the optional hosts table. For example, this reserves a branch label on either the requested site or the site Central assigns.

```toml
[site.hosts]
archive = 204
```

For site 42, enrollment then requires `archive` at `172.16.42.204`. Keep labels unique. Use available static slots in 2–99 or 200–251. WAVE also checks its built-in service assignments. Use `expected_hosts` for extra acceptance checks that do not request allocation.

```bash
sudo ./setup reserve-site /root/netbranch/generated/central.toml /root/netbranch/generated/site-request.toml
```

Preserve the request and transfer only `lan.toml` and `tsig.key` privately to the same absolute directory on the branch. The WAVE master can reference that reservation. Return `hosts.json` to the original Central handoff directory. Verify the addresses before enrollment.

```bash
sudo ./setup enroll-site /root/netbranch/generated/central.toml /root/netbranch/generated/site-request.toml
```

Check forward and reverse DNS, including UDP and TCP, and retain `hosts.tsv` for fallback. Keep the original handoff for retries. Never share either host master with the other system.

## 5. File ownership, audit and recovery

| Output | Intended access and lifetime |
|---|---|
| `generated/` adjacent to the master | root 0700. Selected `central.toml`, `join.toml`, `companion.toml`, `site-request.toml` and any inline `wave.link` or `build.invite` are root:root 0600. |
| `/etc/netbranch` | Central, Signal and Relay profiles are root and their service group 0640. The five Management secrets under `secrets/mesh` belong to netbranch-mesh at 0400. Agent profile and any invitation are root-only 0600. Preserve `/var/lib/netbranch/agent`. |
| DNS, ingress and firewall | PowerDNS and managed Caddy read root-owned group-specific 0640 profiles. The existing proxy fragment needs the ingress owner's review. The nftables policy is root-only 0600. Units and drop-ins are 0644. |
| `/etc/nb-auth` | Gateway `entry.toml` and private keys are 0600. Public leaves and CA are 0644. Inspect the Unbound fragment, LAN unit and runtime snapshot through entry status. |
| `/var/lib/netbranch/install` | Keep the private receipt and any transition or previous record with the reviewed release. These belong to the native installer. |

The checkout lists [configuration candidates](installation/configuration-files.tsv) and [rendered paths by feature](installation/configuration-render.tsv). Run `python3 -IB tools/configuration_inventory.py --check` to detect index drift. Native paths and the additional package, release and runtime artifacts are described in the [installer reference](../installers/native/netbranch-install/CONFIGURATION.md). Development files, examples, test fixtures, migrated installations, third-party operational tools and UI resources have separate owners. Never install the entire index as a batch.

Identical expansion is safe. For a changed input, wrong permissions or an unrelated generated file, stop and compare against the approved generation. Preserve the current master, active credentials, generated directory, receipt and handoff. Prepare a new private directory for a changed generation. A fresh directory does not authorize overwriting existing trust or gateway files. Use the owning service's rotation procedure. A failed native deployment has its own recovery contract in [SETUP_RUNBOOK.md](../SETUP_RUNBOOK.md). Legacy 5.x profiles require the separate migration plan.

To propose a newly allocated UUID, run `./setup uuidv8`, `./setup uuidv8 --count 3` or `./setup uuidv8 --toml organization_id`. These commands write stdout. NetBranch 6.x derives its runtime identity from registration and installer state. Do not add arbitrary UUID fields to the master, regenerate an enrolled identity or replace an invitation with this output.


## Configuration survey and installation boundaries

The source index is a catalog of candidates checked into Git. The installer also generates host-specific files that do not exist in the checkout. Treat the two lists separately. Use `python3 -IB tools/configuration_inventory.py` to refresh the index after staging new inputs in Git. Use `--check` in review. Neither action opens the host master or scans a live configuration directory. A path entry describes its purpose. It does not mean that all optional software should be installed together.

The [render matrix](installation/configuration-render.tsv) starts from the native file-matrix test's expected path sets and annotates the intended installed access policy. It includes conditional alternatives. The seed SQL is a transaction input, never a background service. Check the active receipt and owner-specific status commands after deployment.

| Family | Additional generated files and responsibilities |
|---|---|
| Source release | `/netbranch-build/releases/<id>/rootfs` and `metadata/manifest.json` hold the reviewed release. Deployment uses `/netbranch-build/transactions/<id>/rootfs` and validates installed files before recording a receipt. A database owner profile is temporary and stays outside the service configuration. |
| Central and companion | Keep the source receipt at `/var/lib/netbranch/install/receipt.json`. A local agent uses `agent/receipt.json` beneath that directory. Preserve the commissioning, transition and previous records where applicable. Never copy a Central secret directory to a workstation. |
| DNS | In addition to the render targets, the package helper uses the verified publisher key, matching PowerDNS packages and their own database schema. Keep request.json, lan.toml, tsig.key, hosts.json and hosts.tsv together in the approved private handoff. The enrollment and DNS transactions require the actual writer. |
| Firewall and gateway | The Central firewall writes `/run/netbranch-firewall/active.json`. The separate entry gateway generates `/etc/nb-auth/Caddyfile`, `/etc/systemd/system/nb-auth.service` and `/etc/unbound/unbound.conf.d/nb-auth.conf`. Public entry uses the temporary `/run/systemd/system/nb-auth-public.service`, a separate Caddyfile and 0600 snapshot in `/run/nb-auth-entry`. Public open and close are explicit operations. |
| Other platforms | Managed client policies under `examples/client/policy` belong to the applicable desktop management system. Platform installers, AppArmor packaging, third-party ingress, independent PKI and observability examples have their own deployment owners. Review them only when selected. |
| Historical and support files | Eight legacy role templates, the migration inventory and retired installers retain separate procedures. Build and UI resources, tests, dashboard samples and synthetic invitations are classified for review and excluded from universal installation. |

See [Central sites](installation/central-sites.md), [managed ingress](installation/managed-https.md) and [generated examples](../examples/installers/generated/README.md) for the related handoffs.
