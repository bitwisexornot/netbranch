<!-- SETUP_RUNBOOK.md|SETUP_RUNBOOK.md|rev 1.2.0 -->
# NetBranch setup runbook

Use this runbook for the Ubuntu 26.04 amd64 source installer. Start in the root of the reviewed Git checkout. Run `./setup --help` at any time, including before the native installer exists.

## 1. Choose the job and gather inputs

| Job | Guide selection | Default private file | What to have ready |
|---|---|---|---|
| First coordinator | `central` | `/root/central.toml` | Approved WAVE link, two registered HTTPS origins, writable PostgreSQL, TLS and a DNS ownership decision |
| Second coordinator | `central` on a separate host | `/root/central.toml` | Site 1, the same writer and approved identity, and the protected key set from site 0 |
| Attended workstation | `join` | `/root/join.toml` | Coordinator URL, reachable IPv4 endpoint and a user who can approve the device in WAVE |
| Unattended server | `join` | `/root/join.toml` | Fresh, one-use server invitation from Site Manager |
| Gateway agent | `join` | `/root/join.toml` | A site-scoped invitation, matching site number and dedicated LAN interface |
| Agent beside a coordinator | `companion` | `/root/local-peer.toml` | Active coordinator and a separate join recipe |
| Optional browser shortcut | `./setup entry --help` | `/etc/nb-auth/entry.toml` | Separate gateway, reviewed Caddy binary, DNS, certificates and free listener addresses |

**You can start with no recipe.** Run `./setup` as an ordinary user in a terminal. The guide checks the selected installation and asks for missing inputs. Enter `?` at a guide prompt for the meaning of that choice or `q` to stop. Enter each nonblank setting or path twice, exactly as typed. A mismatch discards both entries. Press Enter once for a displayed default or an optional blank. Menu choices and the final activation word still take a single answer. Review the plan before authorizing activation.

**Use a private terminal.** Passwords, EAB keys and one-use enrollment strings are visible while you type or paste. The installer reads them directly from the terminal and keeps them out of its regular output and diagnostics. Stop screen sharing and terminal recording before using these prompts. Where session recording is mandatory, use protected input files instead.

On a host with an existing v5 deployment, start with [migration planning](#8-existing-v5-deployments). Do not feed a v5 profile into the fresh installer.

### Before entering values

- The coordinator and issuer must be **different** exact lowercase HTTPS origins, by default `https://connect.wavenet.zone` and `https://login.wavenet.zone`. Use the actual approved DNS names without a path, port, query or trailing slash. Confirm the organization and approval with the WAVE administrator. Keep `nb-auth.wave.lan` and any public shortcut out of these fields.
- Verify a writable UTF-8 PostgreSQL 17.x database at version 17.11 or later. Use the [database grants](management/server/mesh/v6/README.md#database-and-identity-boundary) for the runtime and migration accounts. Verify name resolution, certificate trust, TCP access and clock synchronization. Central A and B must see the same writer.
- Check `ip -4 route` and `ip -4 address` for conflicts with the peer pool and any numbered LAN. Do not use a management interface as the dedicated LAN interface. Ensure the coordinator can serve HTTPS with HTTP/2 and WebSocket support and UDP 3478 for STUN. Review [firewall ownership](installers/native/FIREWALL.md).
- For manual editing, keep root-owned recipes and enrollment files at mode 0600 in a root-owned 0700 directory. Use absolute paths. Never copy a populated file back into Git. Treat examples and sample identities as inert. A manually supplied complete noninteractive recipe must contain the actual approved inputs.
- Use TOML types exactly. Quote strings and paths, write `true` and `false` without quotes, and enter numbers as integers. A blank string, an omitted key and `false` have different meanings. A field marked **automatic** can be filled or inferred by setup. A field marked **optional** can be omitted in the stated mode. Conditional requirements apply whenever you select that feature.

## 2. Build or use a reviewed installer

```bash
./setup
```

If the installer is missing, choose `build` to provision prerequisites and build it. The guide can also use an offline installer build. To prepare the installer separately, choose **one** of these paths.

| Command | Effect |
|---|---|
| `./setup build` | Checks the supported OS and architecture, uses sudo for missing Ubuntu prerequisites, verifies the pinned TOML header and builds the native installer as the operator |
| `./setup build --offline` | Requires all build packages and the pinned header in the checkout. Stops before compilation if an input is missing |
| `./setup entry --help` | Explains the standalone gateway shortcut without requiring the C++ build |

After a revision change, rebuild before reusing a native installer. The application build has its own dependency settings below. For a small target, prepare a reviewed application release on the build host. The target still needs the native installer and runtime packages.

## 3. Set the coordinator fields

Use [central.toml](examples/installers/central.toml) as a field reference. Set `site`, `pairing_file`, `https_mode` and `dns_enabled` first. Then supply writer settings and the credentials needed by the chosen services. A WAVE administrator creates the private link after issuer validation and binding approval. Transfer only the link to the approved coordinator.

### Shared fields

| Field | Example or starting value | How to set it |
|---|---|---|
| `schema` | `1` | Automatic. Keep integer 1 for the current installer format. |
| `role` | `"central"` | Required in a saved recipe. Keep this role. The guide supplies it for a new file. |
| `dependencies` | `"apt"` | Optional. Use "apt" for package provisioning or "offline" with all prerequisites and a local Go proxy. |
| `go_bin` | `"/usr/local/go/bin/go"` | Automatic default. Change only to an absolute path to Go 1.26.10 or 1.26.12 executable by nb-build. |
| `source_cache` | `""` | Required for offline mode. An absolute Go file proxy root selects offline automatically. Otherwise leave blank. |

### Align DNS with WAVE

Set the bare DNS domain in WAVE under `[site]` and at the top of NetBranch central, join and gateway entry files. Omitting it selects `wavenet.zone`. The installation recipes also accept an exact registered origin for sites with independent hostnames. WAVE generates the approved WAV1 issuer, normally `https://login.wavenet.zone`. The coordinator must match WAVE's approved binding. Numbered LAN records such as `42.postgresql.wave.lan` and DHCP zones such as `dhcp42.wave.lan` are independent of the public domain.

For a new Central recipe press Enter for the displayed origin. At the workstation coordinator prompt enter `default` or the registered HTTPS origin. Leaving that prompt blank still requests a server invitation. In unattended mode omit the origin field to use the default. Keep the complete invitation path for servers. An explicit mismatched origin fails enrollment.

For upgrades retain the existing files through commissioning. An existing exact origin continues to win over the domain. To derive new origins remove the explicit fields only after the issuer and coordinator administrator approve the new binding, DNS and certificates. Rebuild the installer, review the resulting plan and confirm the pairing before activation. Keep old origins, keys and recipes together for rollback. Resume checks use the effective origins.

### Identity and peer policy

| Field | Example or starting value | How to set it |
|---|---|---|
| `site` | `0` | Optional. Choose 0 for the first central site (default) or 1 for its standby. Use a shared database and identity for both. |
| `public_domain` | `"wavenet.zone"` | Optional bare domain, without a scheme or service label. |
| `public_url` | `"https://connect.wavenet.zone"` | Optional. Omit to derive the coordinator from the public domain. |
| `issuer` | `"https://login.wavenet.zone"` | Automatic from the WAV1 link. Leave blank or enter the exact, distinct WAVE issuer for a cross-check. |
| `pairing_file` | `"/root/wave.link"` | Required for central registration. Point to the private WAV1 file or paste its one-use value at the visible terminal prompt. |
| `network` | `"100.64.0.0/10"` | Automatic. Keep 100.64.0.0/10. Check local and carrier routes for overlap before installation. |
| `all_to_all` | `true` | Optional. True permits communication between enrolled peers by default. Choose false for an isolated start. |

### HTTPS ownership

| Field | Example or starting value | How to set it |
|---|---|---|
| `https_mode` | `"auto"` | Optional. Choose "auto" for managed HTTPS or "existing" for a separately managed ingress. |
| `caddy_source_zip` | `""` | Optional in auto mode. Specify the verified Caddy 2.11.9 source ZIP or leave blank for the pinned cache and online fallback. |
| `email` | `"ops@example.org"` | Required in auto mode. Enter the monitored address for ZeroSSL ACME notices. Omit for existing ingress. |
| `zerossl_eab_kid` | `Replace sample` | Required in auto mode. Replace the sample with the ZeroSSL ACME external account binding ID. |
| `zerossl_eab_hmac` | `Replace sample` | Required in auto mode. Use the matching MAC key as issued. Prefer the visible terminal prompt and keep the recipe private. |

In managed mode, Caddy owns TCP 80 and 443. Supply the ACME account contact and the two matching EAB values. In existing mode, the proxy owner provisions and renews TLS and applies the generated proxy fragment. Omit the EAB fields for that mode. Check that HTTPS reaches the intended services before inviting peers. See [managed HTTPS](docs/installation/managed-https.md).

### Database, DNS and standby

| Field | Example or starting value | How to set it |
|---|---|---|
| `dns_enabled` | `true` | Optional. True provisions authoritative PowerDNS. Set false if another service owns DNS. |
| `dns_site_count` | `255` | Optional. Count 2–255 sites including the central pair. The default 255 permits branch numbers 2–254. |
| `pg_host` | `"pg-writer.internal"` | Required. Set the writable PostgreSQL hostname from its TLS certificate, even with DNS disabled. |
| `pg_port` | `5432` | Optional. Set the shared PostgreSQL TCP port from 1 to 65535. Default 5432. |
| `pg_database` | `"netbranch_dns"` | Required for PowerDNS. Use a dedicated database separate from mesh_database. |
| `pg_user` | `"netbranch_dns"` | Required for PowerDNS. Enter the restricted gpgsql service login for pg_database. |
| `pg_password` | `""` | Required for PowerDNS. Enter the password for pg_user privately or use the visible terminal prompt. |
| `pg_ca` | `"/etc/ssl/certs/ca-certificates.crt"` | Required. Give an absolute PEM trust bundle path for the writer. Keep the default for a system-trusted issuer. |
| `mesh_database` | `"netbranch_mesh"` | Required. Use the same coordinator database on A and B. Keep it separate from the DNS database. |
| `mesh_user` | `"netbranch_mesh"` | Required. Use the restricted PostgreSQL login with mesh_v6_runtime membership, never the migration owner. |
| `mesh_password` | `""` | Required. Enter the password for mesh_user privately or use the visible terminal prompt. |
| `mesh_owner` | `""` | Optional pair. Supply a separate schema migration login only for migration. Leave both owner fields blank otherwise. |
| `mesh_owner_password` | `""` | Required with mesh_owner. Supply that login’s password. This stays out of the deployed runtime profile. |
| `pg_hostaddr` | `""` | Optional. Enter the writer IPv4 address if DNS is unavailable. TLS still checks pg_host. |
| `issuer_ca_file` | `""` | Optional. Enter the absolute path to the issuer CA bundle or leave blank to use system trust. |
| `ha_seed_directory` | `""` | Required on B only. Use an absolute protected directory containing A’s transport.pem, wrapping.key and management.key. Leave blank on A. |

Disabling PowerDNS removes its database requirements. The coordinator still needs its own writer, runtime login and trust bundle. Leave both owner fields empty for an already prepared schema. For a new schema, supply the separate owner pair only when migration is intended. On B, install the approved keys in a protected directory before preparation. Use the same organization, origins, database and network policy. An active service alone cannot prove writer failover or correct fencing.

## 4. Set the workstation, machine or companion fields

Use [join.toml](examples/installers/join.toml) for an attended login or [server.toml](examples/installers/server.toml) for an invitation. The installed role is `join` in either case. The shared fields from section 3 apply. Do not put the central database credentials on an endpoint.

| Field | Example or starting value | How to set it |
|---|---|---|
| `invitation_file` | `"/root/build.invite"` | Required for unattended enrollment. Use an absolute path to a private one-use NBI1 file issued for this machine. |
| `endpoint` | `""` | Automatic if blank. Override with a reachable non-overlay IPv4 and UDP port such as 192.0.2.11:51820 on multihomed hosts. |
| `label` | `""` | Automatic if blank. Override the short hostname with a lowercase DNS label of up to 63 characters. |
| `ca_file` | `""` | Optional. Specify the absolute path to the coordinator CA bundle. Leave blank for system trust. |
| `gateway_site` | `-1` | Optional. Keep -1 to disable LAN publication. Use 0–254 only with a matching site invitation and the assigned .254/24 LAN. |
| `coordinator` | `"https://connect.wavenet.zone"` | Optional for human sign-in. Defaults to the coordinator under `public_domain`. |

For an unattended host, choose **Sign in with WAVE** in [Site Manager](management/server/mesh/v6/README.md#use-site-manager) and open **Invite server**. Leave **Gateway site** blank for a standard endpoint. A gateway needs the approved site number here and the same `gateway_site` in its join recipe. Select **Create server invitation**, complete any additional approval and save the one-time result privately.

An unattended machine consumes one invitation. An unused invitation expires after 24 hours. For an attended device, launch `netbranch up` as the intended desktop user after installation. Check the displayed device label and matching code before approving in the same browser tab. For a gateway, confirm the exact LAN and invitation scope before replacing -1. Enrolling ordinary peers does not publish a LAN.

## 5. Prepare, confirm and verify

The guide and the individual commands use the same recipe. Choose the guide or the scripted sequence for a given installation. The scripted sequence below is for a new coordinator.

```bash
sudo ./setup prepare central /root/central.toml
```

Review the saved file and plan. Check the role, origin, site, dependency mode, unavailable listeners and missing packages. A trial render checks settings without starting services. Preparation can save protected files. A plan can list build tools absent on a release-only host. Verify runtime packages separately. A managed Caddy source build can still require build inputs.

```bash
sudo ./setup install /root/central.toml
sudo ./setup status --json
```

| During setup | What happens next |
|---|---|
| Existing installation check | An active receipt stops a repeat installation. Investigate an inactive or inconsistent receipt. An interrupted first installation can offer `resume` with its original files |
| Preparation | The guide collects missing answers, validates enrollment origins, renders a trial and presents the plan. Review the destination and settings |
| Confirmation | Enter stops before activation. Type `install` for a source build. For a reviewed build type `release`, enter its absolute directory, verify its manifest and type `install` |
| Activation | Setup rechecks inputs, provisions allowed packages, stages or verifies the release, installs the selected services and checks their state |
| Sign-in and data | Check actual HTTPS, WAVE approval and an authorized peer connection. Record each result separately |

For a workstation substitute `sudo ./setup prepare join /root/join.toml` and `sudo ./setup install /root/join.toml`. For a companion prepare the separate join file and run `sudo ./setup install /root/local-peer.toml --companion`, then `sudo ./setup status --companion`. In automation use `--non-interactive` where supported to require complete file inputs. No passwords belong in command arguments.

To separate the build from activation, stage with `sudo ./setup stage /root/central.toml --json`. Inspect the release manifest, then supply its absolute `/netbranch-build/releases/<uuid>` directory as the second operand of `install`. Preserve the source revision, dependency locks, role and file hashes. The release directory must be root-owned.

### Acceptance checks

1. Confirm the expected units in `sudo ./setup status --json`. On the coordinator check `curl --fail http://127.0.0.1:33080/readyz` and the registered HTTPS manager from a separate client.
2. Select **View inventory only**. Complete WAVE authentication and consent. Open **Devices**, check the labels and private addresses and confirm that the **Peer policy**, **Invite server** and removal controls are absent. Select **Sign out** and verify that inventory disappears. Use **Sign in with WAVE** for a separate management session.
3. Confirm an active lease using `netbranch status --json` in the correct user context. Check that the peer route uses `netbranch6` and test a permitted service in both directions. Use the [operator guide](docs/operations/RUNBOOK.md) for withdrawal and recovery.
4. For a published site, use an independent LAN client to verify address assignment, renewal and DNS. Confirm the correct gateway and site before bringing additional clients online.

## 6. Optional browser entry

The terminal installs the software. The web interface authorizes human sessions and manages the network. A machine invitation allows CLI-only enrollment on the target. The private and public entry links are optional shortcuts to the same registered manager.

On a separate gateway, follow the [certificate and service preparation](examples/installers/private-entry/README.md) and edit [entry.toml](examples/installers/private-entry/entry.toml) at `/etc/nb-auth/entry.toml`. Verify the public certificate chain and trusted DNS address before opening access.

| Field | Example or starting value | How to set it |
|---|---|---|
| `site_manager` | `"https://connect.wavenet.zone"` | Optional. Match the registered Site Manager origin exactly. Never enter the shortcut or issuer here. |
| `private.hostname` | `"nb-auth.wave.lan"` | Optional. Use one label under `wave.lan`. Existing explicit `.lan` shortcuts remain valid. The private certificate must cover this name. |
| `private.ip` | `"172.16.2.254"` | Required. Use the assigned private gateway IPv4 on the client /24. It must have TCP 443 available. |
| `public.hostname` | `"access.wavenet.zone"` | Optional. Use a distinct DNS name on the public certificate and publish its A record separately. |
| `public.ip` | `"192.0.2.13"` | Required if [public] is present. Replace this test address with the IPv4 assigned to the receiving interface. |
| `public.interface` | `"lab0"` | Required if [public] is present. Enter the local receiving interface name as shown by ip link. |
| `public.port` | `9443` | Optional. Choose an unused TCP port from 1024 to 65535. Default 9443. Open explicitly with sudo ./setup entry open. |

```bash
sudo ./setup entry install
sudo ./setup entry status
```

The private listener binds to the specified IP on TCP 443. Clients on its /24 can open `https://nb-auth.wave.lan/`. Confirm the fixed redirect to the approved manager. To permit the separate public shortcut, run `sudo ./setup entry open`. For the example, the public address is `https://access.wavenet.zone:9443/`. Replace the example host and address with the registered deployment values. The public DNS A record, upstream access, trusted certificates and access to the coordinator and issuer from the browser must already exist.

Run `sudo ./setup entry close` to end public shortcut access. Test both the closed public port and the still-active private link. The command uses the saved address even after a configuration edit. Close before changing the public listener, upgrading or reapplying WAVE firewall policy. Opening is temporary and ends at reboot. Neither link accepts callbacks, changes WAVE approval nor restricts independent access to the registered manager.

## 7. Numbered LAN handoff

For a central installation with authoritative DNS, use a separate [site request](examples/installers/site-request.toml) for each branch.

| Field | Example or starting value | How to set it |
|---|---|---|
| `schema` | `1` | Automatic. Keep integer 1 for the current installer format. |
| `label` | `"cedar"` | Required. Choose a unique, stable branch label. Keep the original key for retries. |
| `interface` | `"enp2s0"` | Required. Enter the gateway’s dedicated LAN interface name. Keep management on another interface. |
| `output` | `"/root/cedar"` | Required. Use an absolute private handoff directory. Keep lan.toml and tsig.key together and return hosts.json here. |

Set optional `requested_site` only to pin an approved branch in the configured range. Supply `[expected_hosts]` only with a pinned site. Include the exact approved labels and dotted IPv4 addresses for `postgresql` (.252), `resolver` (.253), `gateway` (.254) and any additional pinned hosts. Otherwise omit both and let allocation choose the available site.

1. Run `sudo ./setup reserve-site /root/central.toml /root/cedar.toml`. Retain the request, allocated LAN file and key. A repeat request requires the original identity.
2. Give the gateway operator the protected handoff. Have them apply the numbered LAN and return its generated host inventory. Keep the TSIG key private.
3. Verify the returned inventory against the approved site. Run `sudo ./setup enroll-site /root/central.toml /root/cedar.toml`. Check forward and reverse records and the LAN service over UDP and TCP. On the central site's own LAN use the separate `enroll-central` procedure in the [native guide](installers/native/netbranch-install/README.md).

## 8. Existing v5 deployments

Use the separate [migration inventory](examples/installers/migration.toml). Only public identifiers, approved assignments and a protected local profile path belong here. Retain all five collections, using empty arrays above the first table when appropriate. Each row below represents one record type.

| Field | Example or starting value | How to set it |
|---|---|---|
| `schema` | `1` | Automatic. Keep integer 1 for the current installer format. |
| `profile` | `"/root/branch-migration/runtime.toml"` | Required. Point to the protected v5 profile copy from the same inventory. Omit all secrets from this file. |
| `coordinator` | `"https://connect.example.org"` | Required. Enter the approved new HTTPS coordinator origin without a port or path. |
| `sites.id` | `Use inventory` | Required. Preserve the original UUID for this record from the v5 inventory. |
| `sites.kind` | `Use inventory` | Required. Choose central for site 0 or 1, branch for 2–254. |
| `sites.number` | `Use inventory` | Required. Preserve the unique site number and corresponding LAN. |
| `sites.label` | `Use inventory` | Required. Preserve the original DNS label within its assigned scope. |
| `sites.interface` | `Use inventory` | Required. Identify the dedicated LAN interface on this site. |
| `allocations.site` | `Use inventory` | Required. Reference the UUID of a site in this inventory. |
| `allocations.label` | `Use inventory` | Required. Preserve the original DNS label within its assigned scope. |
| `allocations.address` | `Use inventory` | Required. Copy the existing IPv4 address. Exclude old overlay allocations from preservation. |
| `allocations.approved` | `Use inventory` | Required. Preserve a compatible static assignment with true. Use false to exclude it. |
| `allocations.extra` | `Use inventory` | Optional. Default false. Use true only for a custom host outside the built-in infrastructure. |
| `routes.site` | `Use inventory` | Required. Reference the UUID of a site in this inventory. |
| `routes.prefix` | `Use inventory` | Required. Supply the assigned IPv4 /24 for the routing site. |
| `routes.approved` | `Use inventory` | Optional. Defaults to true. Use false to exclude the route. Approval still requires a new site invitation. |
| `rules.id` | `Use inventory` | Required. Preserve the original UUID for this record from the v5 inventory. |
| `rules.action` | `Use inventory` | Required. Record allow or deny for manual review. The old rule is not activated. |
| `rules.source` | `Use inventory` | Optional. Reference the source site UUID if the old rule restricts sources. |
| `rules.destination` | `Use inventory` | Optional. Reference the destination site UUID if the rule restricts destinations. |
| `rules.protocol` | `Use inventory` | Optional. Choose any (default), tcp or udp. A port requires tcp or udp. |
| `rules.port` | `Use inventory` | Optional. Enter the original TCP or UDP port from 1 to 65535. |
| `principals.id` | `Use inventory` | Required. Preserve the original UUID for this record from the v5 inventory. |
| `principals.site` | `Use inventory` | Required. Reference the UUID of a site in this inventory. |
| `principals.kind` | `Use inventory` | Required. Identify the old principal as human, machine or station. |
| `principals.revoked` | `Use inventory` | Required. Preserve the original revocation flag. All principals need fresh enrollment. |

Run `sudo ./setup migrate --plan --config /root/legacy.toml --output /root/review.json`. Resolve conflicts, review ownership and fencing, and follow [the migration runbook](installers/native/netbranch-install/MIGRATION.md) before any staging or cutover. Migration staging neither transfers an active identity nor authorizes a new peer.

## 9. Failure and recovery

| Symptom | Safest next check |
|---|---|
| Missing build prerequisite | Inspect the reported package or header. Recheck the installer build mode separately from application dependency mode |
| Recipe rejected | Check absolute paths, ownership, TOML types, conditional fields and exact origin matching. Keep the previous recipe until a new plan succeeds |
| Service receipt incomplete | Inspect status and the named unit journal. Resume the original interrupted first installation only with its original recipe, enrollment files and release |
| Ready locally but WAVE sign-in fails | Verify external HTTPS, trusted issuer, organization, callback origin, time and the granted scope. Do not edit a binding identifier or move a cookie between names |
| Active agent but no traffic | Confirm the lease, local source endpoint, route, peer authorization and applicable firewall policy. Check explicit gateway scope for LAN traffic |
| Public entry failed | Inspect `sudo ./setup entry status`, `journalctl -u nb-auth-public` and the exact owned table. Close before correcting files and reopening. Preserve foreign policies |
| Upgrade interrupted | Keep receipts, previous release and protected state. Follow the [transition and rollback instructions](docs/operations/RUNBOOK.md) before repair or rollback |

Retain revision, manifest hash, role, timestamps, health and connectivity results. Exclude passwords, private keys, invitation values, user identifiers, callback query strings and session cookies from reports.
