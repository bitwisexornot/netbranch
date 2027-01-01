<!-- README.md|installers/native/netbranch-install/README.md|rev 6.4.0 -->
# NetBranch C++20 source installer

Start with the [setup runbook](../../../SETUP_RUNBOOK.md) for the guided workflow, field-by-field TOML settings, browser access and recovery.

Build this installer from the reviewed NetBranch checkout. Use Ubuntu
26.04 amd64 with systemd. The installer reads typed settings from TOML,
asks about missing inputs, creates private files and coordinates the
selected installation phases. It carries no application binaries.
The [configuration inventory](CONFIGURATION.md) maps each input, default,
required file, generated path and service to its owner.

**Select one role per installation.** A [central coordinator](../../../management/server/mesh/v6/README.md)
uses a PostgreSQL writer and a WAVE browser authority. The first
registration creates Private on `100.64.0.0/10`. All enrolled peers can
communicate by default. Check `all_to_all` and carrier network conflicts
before activation. A [Linux endpoint](../../../client/internal/meshagent/v6/README.md)
uses a local IPv4 address and a WireGuard UDP port. The coordinator
issues short-lived credentials for Signal and Relay. Allow outbound
HTTPS, HTTP/2, WebSocket, UDP and STUN on UDP 3478. Upgrade both central
members before enabling the new agent. Verify direct and relayed operation
independently.

**Existing v5 deployment?** Use the [migration and cutover guide](MIGRATION.md)
before installing. `migrate --plan` inventories the old network and reports
conflicts. `migrate --apply` stages new inputs for a clean v6 deployment.
Legacy services continue separately with their own schema and grants.

The optional [browser shortcuts](../../../examples/installers/private-entry/README.md) open the WAVE-protected Site Manager. Use `https://nb-auth.lan/` on the configured LAN. The separate public link defaults to TCP 9443 and stays off until root opens it. The terminal installer works without either shortcut.

## Guided installation

In a terminal, run `./setup` from the reviewed repository root as an ordinary user. The explicit form is `./setup guide`. Use the number or name of the task. At a guide prompt, `?` or `help` explains the choice and `q` or `quit` stops the guide. The native questionnaire handles secret input. Keep passwords and enrollment strings out of command lines.

| Task | Suggested private file | Have ready |
| --- | --- | --- |
| 1 · `central` | `/root/central.toml` | Approved WAVE link, HTTPS origin, PostgreSQL writer and database roles |
| 2 · `join` | `/root/join.toml` | Coordinator origin for a person or one-use invitation for a machine |
| 3 · `companion` | `/root/local-peer.toml` | Installed central host and an independent endpoint enrollment |
| 4 · `status` | None | Access to inspect the primary service receipt |

1. If the installer is missing, choose `build` for normal bootstrap or `offline` for preinstalled packages and the pinned header. Set the application source mirror separately in the recipe. Rebuild with `./setup build` after changing revisions.
2. The guide checks the selected receipt with sudo. On a new host, accept the proposed path with Enter or supply an absolute private TOML path. The installer collects missing answers, tries the render, saves a successful plan's inputs and displays the plan.
3. Review the destination, ports, peer policy and [required approvals](#2-answer-questions-once). Press Enter to stop or type `install` to build and activate the selected role. To use a reviewed staged release instead, type `release`, enter its absolute `/netbranch-build/releases/<uuid>` directory, review the manifest and type `install` to activate. Enter at this second confirmation also stops. The installer verifies the release against the role, source revision and dependency locks.
4. The guide checks service status again. Complete the [connection checks](#verify-the-wave-connection) before admitting traffic.

An active installation is left intact. An interrupted first install offers `resume` with the original files. Any other unresolved installation state needs inspection before recovery. The guide never selects an upgrade or rollback. Use `sudo ./setup status --companion` to inspect the separate local agent without beginning enrollment.

Without an interactive terminal, bare `./setup` prints help and `./setup guide` refuses to start. Use the [short commands](#short-commands) for automation. The individual commands below are also useful for separate build and deployment hosts.

## One private host master

The [host master workflow](../../../docs/INSTALLATION-TOML.md) uses the
[Python projector](../master.py) from the root `./setup` script. The native
executable still consumes a flat v6 recipe. Run `sudo ./setup check-master MASTER`
for local validation and `sudo ./setup expand MASTER` to publish reviewed inputs.
Use `sudo ./setup verify-master MASTER` to check all projected files, then
`sudo ./setup install-master MASTER [RELEASE]` for noninteractive installation.
Use absolute paths. Successful expansion is sufficient preparation for direct
native `plan`, `render`, `stage` or `install` on the resulting role recipe.
The entry gateway follows its dedicated Python installation path.

The build also provides the C17 UUIDv8 generator. Use `./setup uuidv8` for
one new identifier, `./setup uuidv8 --count 3` for a batch or
`./setup uuidv8 --toml organization_id` to format a new external field.
The v6 Management deployment and release IDs keep their native UUIDv4
contract. Treat invitations, approvals and existing WAVE identifiers as issued.
The CLI does not enroll an organization or replace any of those credentials.

## 1. Compile from the checkout

On a clean Ubuntu host, obtain the repository with Git. Bootstrap checks Ubuntu packages before compiling the installer.
Review the checkout and intended revision before using sudo with it.

```bash
sudo apt-get -o Acquire::ForceIPv4=true update
sudo apt-get -o Acquire::ForceIPv4=true install --no-install-recommends --no-remove git ca-certificates
git clone https://github.com/bitwisexornot/netbranch.git
cd netbranch
git rev-parse HEAD
```

After verifying the revision, stay at the repository root. Build the
installer as an ordinary user. The [setup script](../../../setup) locates
the native executable and passes subsequent commands to it.

```bash
./setup build
```

[bootstrap.sh](bootstrap.sh) installs any missing prerequisites through
Ubuntu APT, requests no package removals and builds as the invoking user.
For a prepared offline machine run `./setup build --offline`. This
requires all listed packages and the pinned header locally. The installer
runs via `sudo` after the bootstrap completes.

[Makefile](Makefile) builds with C++20 and `-O2`. On first build it
downloads [toml++ v3.4.0](https://github.com/marzer/tomlplusplus/blob/v3.4.0/toml.hpp).
The build verifies SHA-256
`6b5172ad4dd6519aec67b919181fa7a38a2234131e5b2afa232dfe444819783e`
before compilation. For an offline build, supply the exact header in
`installers/native/netbranch-install/.build/toml.hpp`.
Keep [the notices](TOMLPLUSPLUS-LICENSE.txt) with any distributed build. The binary and local header cache are excluded from
Git. Run the compiled binary in this source tree so it can locate the
deployment helpers and example templates.

### Short commands

Run `./setup --help` before building for the task list, prerequisites and
examples. After building, the same command adds the native command reference.
For the optional gateway link, `./setup entry --help` works without the build.
Use canonical absolute paths. For
privileged actions, protect recipes and enrollment inputs as single-link,
root-owned regular files with mode 0600 or 0400 under root-owned private
directories. Keep the checkout free of unreviewed changes.

| Command after `sudo ./setup` | Effect |
| --- | --- |
| `prepare central /root/central.toml` or `prepare join /root/join.toml` | Ask for missing answers, validate enrollment format and origin, trial-render, plan, save the private recipe and display the plan. Omit the role when the recipe declares it. |
| `plan RECIPE` | Read the recipe and report package, disk, tool and listener information. |
| `render RECIPE OUTPUT` | Write a private preview into a new directory for inspection. |
| `install RECIPE` | Read the declared role from the file, validate and trial-render again, plan, build and activate, then wait for role-specific health checks. |
| `stage RECIPE` then `install RECIPE RELEASE` | Optionally separate the source build from deployment and use the reviewed absolute release directory. |
| `status` | Inspect the installed receipt and unit state. Use `status --companion` for the local agent on a central host. |

Only `prepare` prompts in this short form. Append `--non-interactive` to
prepare from files alone. Append `--json` for a machine-readable plan.
Check the plan for required ports and missing tools. Verify writer and
issuer connectivity independently before authorizing installation.
A successful plan can report issues that still require operator action.

For a reviewed complete recipe the only deployment command needed after
the build is `sudo ./setup install RECIPE`. The original named commands
remain available. For example,
`sudo ./setup configure-source --role central --config /root/central.toml`
saves the recipe without the combined plan, and
`sudo ./setup central --config /root/central.toml --non-interactive`
performs the individual central deployment. Choose one form for each
operation. Keep named options for v5 migration and for guided site requests.

## 2. Answer questions once

The WAVE administrator first authorizes the issuer and coordinator pair,
for example `https://login.example.org` and `https://connect.example.org`.
Use your real DNS names and canonical origins without a trailing slash,
path or port. Obtain the private `wave.link` through the approved pairing
workflow. Keep the WAVE checkout and authority database separate.

Prepare the [database roles](../../../management/server/mesh/v6/README.md#database-and-identity-boundary)
before installing the central coordinator. Use a dedicated UTF-8 database
on a PostgreSQL 17.11 or newer 17.x writer. The service login needs CONNECT
and inherited membership in `mesh_v6_runtime`. The migration login is a
different, unprivileged database owner. The optional PowerDNS integration
uses a separate database and user on that writer.

On the WAVE side, use a staged site with pairing enabled and a running
browser authority. Confirm the organization and exact origins with the
[WAVE administrator](https://github.com/bitwisexornot/WAVE_Platform/blob/main/netbranch/tools/wave-link/README.md).
From the separate WAVE checkout, `./setup build paired` prepares the
installer and link dependencies. On that approved site,
`sudo ./setup check-pair /root/site.toml` checks issuer reachability
without issuing a link. When authorized, `sudo ./setup pair /root/site.toml`
repeats the check and issues the link. Deliver only
`/root/site.link/wave.link` to the intended coordinator through an
authenticated private channel. Preserve it for registration recovery.

On the central host, from the **NetBranch checkout**, run the following.

```bash
sudo ./setup prepare central /root/central.toml
```

Start with a missing or partial recipe. An existing settings file must be
a regular file owned by the user running the command with mode 0400 or
0600. Use an absolute path in a private root-owned directory when writing
a recipe. Enter accepts the displayed default. Passwords, the EAB MAC key
and enrollment strings are read with terminal echo disabled.

- Enter the public HTTPS origin and central site, then select automatic
  Caddy ownership or an existing proxy. For automatic HTTPS, supply the
  ACME email, ZeroSSL external account binding ID and MAC key pasted exactly
  as supplied. Optionally provide an absolute Caddy source ZIP path.
- Choose the DNS integration. For PowerDNS, supply the stable PostgreSQL
  writer name, port, database, role, CA file and password. Both central
  nodes use the same writable database. Provision `172.16.0.254` on site
  A and `172.16.1.254` on site B before starting the respective authority.
- Provide the Management database and restricted service login. Select a
  migration owner and password for a new schema. Leave both owner fields
  blank only after the schema has been installed separately. A fixed writer
  IPv4 address is optional. Certificate verification still uses the writer
  hostname. Provide an issuer CA file when the system trust store lacks it.
- For site B, copy `wrapping.key`, `management.key` and `transport.pem`
  from A's `/etc/netbranch/secrets/mesh/` into a private root-owned
  directory on B. Preserve the contents and use root-owned 0400 files.
  Enter that directory when asked. Use the same public origin, issuer,
  approved pairing and writable databases as A. Never initialize a second
  independent network for B.
- Select `apt` or `offline`, the absolute path to the pinned Go compiler
  and any local Go module proxy. When the default compiler is absent, the
  source stage provisions verified Go 1.26.12 without replacing installations.
- Paste the one-use WAV1 line from the approved issuer. The C++ installer
  derives the origin and checks it against any explicit issuer.
- The installer validates a private trial render before replacing the
  recipe. It writes root:root 0600 and keeps new enrollment files in a
  private sibling directory. Retain that directory until enrollment
  finishes. Re-running a complete recipe preserves its enrollment file.

For a Linux endpoint, run the following on that machine.

```bash
sudo ./setup prepare join /root/join.toml
```

Check the [endpoint packages](../FIREWALL.md#prerequisites-by-phase) before
an offline install. Include `dns-root-data` with `unbound`. If an earlier
installation failed to load `/var/lib/unbound/root.key`, install the missing
package and check the resolver configuration before restarting Unbound.

The IPv4 endpoint defaults to the address used for the outbound route and
UDP port 51820. Supply a stable local endpoint such as `192.0.2.50:51820`
when multiple interfaces exist. Substitute a real address outside the
overlay. The device label defaults to the short hostname. A blank CA path
uses system trust. The label appears during review.

Enter the coordinator origin for a workstation. For an unattended server,
leave the origin blank and supply the private NBI1 invitation when prompted.
The gateway site prompt defaults to `-1` for an ordinary server.
Select an existing site
from 0 through 254 only on its authorized LAN gateway.
The [example recipes](../../../examples/installers/README.md) document the
exact wire formats. Their example tokens cannot enroll a real site.

For unattended preparation, append `--non-interactive`. Missing required fields are
reported together. Setting values never need to appear in a command line
or application environment variable.

## 3. Prepare offline inputs when needed

The Ubuntu 26.04 Go dependencies archive contains Go, a local Go module
proxy and Caddy source. Prepare the C++ build tools, the checksum-pinned
toml++ header and required OS packages separately. Extract into a new
directory with read access for `nb-build`. Verify the archive and its
internal `SHA256SUMS` before using it.

When its top-level contents are installed at `/opt/ubuntu-go-4`, select
these fields in the central or endpoint recipe.

```toml
# offline.toml|installer recipe excerpt|rev 4.0.0
# Preinstalled system dependencies, with no APT fetches.
dependencies = "offline"
# One root locates the module mirror and the adjacent toolchain and sources.
source_cache = "/opt/ubuntu-go-4/proxy"
# Use this if the archive instructions already extracted the compiler.
go_bin = "/opt/ubuntu-go-4/go/bin/go"
```

If you have not extracted the inner compiler, leave `go_bin` at its
default. When absent, setup verifies and installs
`/opt/ubuntu-go-4/toolchain/go1.26.12.linux-amd64.tar.gz`. Managed HTTPS
detects `/opt/ubuntu-go-4/sources/caddy-2.11.9.zip` automatically.
An explicit `caddy_source_zip` has priority. An existing copy under
`third_party/caddy` also works when the adjacent source is absent.
The installer verifies the exact module versions against the application's
original `go.sum`. It fails on missing pins or modified lock files.

## 4. Stage or activate

Review the printed plan, [IPv4 rules](../FIREWALL.md) and package requirements.
For an optional retained preview, run
`sudo ./setup render /root/central.toml /root/central-preview`. Keep it
private and use a fresh directory for each attempt. Optional staging
builds the application under `nb-build` in `/netbranch-build`. It may
install prerequisites and create accounts. It leaves application units
inactive. No live application configuration is staged. Retain the reviewed
[release manifest](../../README.md#3-stage).

```bash
sudo ./setup stage /root/central.toml --json
```

For a new host, `install` builds and deploys in one run. To reuse a
reviewed source build, append the absolute release directory returned by
`stage` as the second path after the recipe. The revision, tree, dependency digests,
compiler, version, role and files must match the current checkout. Keep the
release root under `/netbranch-build/releases` and root-owned. Live secrets
are rendered on the destination and are absent from the source release.
On the central host, run the following once the issuer, writer, address
and proxy prerequisites are ready.

```bash
sudo ./setup install /root/central.toml
```

Confirm public HTTPS and gRPC forwarding independently. Local readiness
verifies the registered network, policy and writer. For each unattended
machine, choose **Invite server** in [Site Manager](../../../management/server/mesh/v6/README.md#use-site-manager)
or issue one invitation on the central host. In the browser, leave
**Gateway site** blank for a regular server. Enter the assigned number
only for a gateway that owns the corresponding LAN.
Transfer the private file securely. An unused invitation expires in 24 hours.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 --config /etc/netbranch/central.toml --output /root/build.invite
```

To publish one site's LAN, create a site-bound invitation in place of the
ordinary machine invitation. For site 2, run the following on the central
host after allocating the site.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 --config /etc/netbranch/central.toml --output /root/site-2.invite --site 2
```

Deliver the file to the gateway that owns `172.16.2.254/24` and set
`gateway_site = 2` during setup. The [gateway profile](../../../examples/installers/generated/gateway.toml)
shows the resulting settings. Use a separate local UDP endpoint outside
the published subnet. A second live gateway for the same site is refused.
Ordinary server invitations confer no site routing rights.

**Central address ownership matters.** Sites 0 and 1 may already have
PowerDNS on `.254`. Do not place that address on a second host. The
source installer supports one role per installation. Keep the existing
routes for centrally owned LANs when commissioning separate branch
gateways. The protocol's 0–254 range does not permit duplicate addresses.

The gateway enables forwarding on the selected devices. It translates
traffic from permitted peers to the gateway's LAN address, so services at
site 2 see `172.16.2.254` as the source. Only replies to established or
related flows may return from the LAN through this path. Peers already
on that directly connected /24 keep their local route. Other overlapping
routes or endpoints inside the distributed prefix must be resolved first.

On a different peer, inspect `ip -4 route get 172.16.2.253` and test one
permitted site service. Verify the expected source address on the LAN.
A successful peer handshake alone cannot validate forwarding.

On the endpoint, use the join recipe created in step 2. A workstation
runs `netbranch up` from its signed-in, unlocked local console. It
reports an approval URL and display code. Check the device label and code
before completing WAVE sign-in in one tab. The tab can close after
confirmation. The agent renews its authorization in the background.

```bash
sudo ./setup install /root/join.toml
```

For an attended endpoint, run both commands as the desktop user.

```bash
netbranch up
netbranch status --json
```

On a machine endpoint, check the agent and the installed network state.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh-agent -action status-v6 -config /etc/netbranch/agent.toml
ip -4 route show dev netbranch6
sudo nft list table ip netbranch_lease
```

Check the assigned address, active lease and traffic in both directions.
A running process can be awaiting approval. If activation fails, inspect
the affected unit journal and receipt. Preserve the installation identity,
credentials and staged releases. A fresh install refuses to overwrite
existing managed paths.

To add a [local agent on a central host](../../../docs/installation/central-sites.md#optional-local-agent-on-a-central-host),
prepare a separate join recipe and use `sudo ./setup install /root/join.toml --companion`.
The plan can report the primary installation. Use `--companion` when
checking or recovering this agent. Keep the coordinator's receipt separate.

### Verify the WAVE connection

1. On the coordinator, run `sudo ./setup status --json` and check the
   expected revision and active units. Run
   `curl --fail http://127.0.0.1:33080/readyz` for registration, policy
   and writer availability. Investigate any non-ready response before enrollment.
2. From the intended network, open the approved public coordinator HTTPS
   origin with certificate verification enabled. In Site Manager select
   **View inventory only**, finish WAVE sign-in in the same tab and check
   the expected organization and network. In **Devices**, verify the
   expected labels, addresses and sites. The read-only view should omit
   removal, policy editing and invitation controls. This exercises the issuer,
   callback and a fresh read grant separately from process readiness.
3. On an attended endpoint, use `netbranch up` in the unlocked local
   session. Verify the label and code before approving. Check
   `netbranch status --json` for a current address and unexpired lease.
   On a machine use the root status command above. Check the assigned
   route and test an approved service from another authorized peer.
4. Record revision, readiness, grant outcome, lease and route results
   separately. Exclude credentials, invitation contents and callback URLs.
   Use the [operations guide](../../../docs/operations/RUNBOOK.md) for
   recovery and controlled withdrawal checks.

## 5. Reserve and enroll a site

Use these operations on a provisioned central authority with its database
schema initialized. They write to the shared site inventory.

**Central sites 0 and 1.** The LAN installer generates `hosts.json` and
`tsig.key`. Keep them in a root-owned 0700 directory per site. Use a
regular root-owned key with mode 0600. Set the matching `site` in the
existing central recipe. Use this command on each authority with its own
directory. The central site never consumes a branch reservation.

```bash
sudo ./setup enroll-central /root/central.toml /root/site-0
```

A successful transaction writes `hosts.tsv` beside the inputs. Transfer
only that site's verified export for fixed host resolution. Repeat with
the same inputs for recovery. Never reuse the other authority's key.

**Branch sites 2 through 254.** Reserve the next free number using a
stable label and one dedicated branch interface. A reviewed migration request
can pin `requested_site` and `[expected_hosts]` to preserve an existing LAN.
An occupied number stops reservation. A changed static address stops enrollment.
For extra gateway-managed records, specify `[site.hosts]` in the host master
or `[hosts]` in the generated-format request. For example, `archive = 204`
reserves the site's .204 address. WAVE imports the integer octet with the
LAN reservation. See [address rules](../../../docs/installation/central-sites.md)
before selecting a label and address.

```bash
sudo ./setup reserve-site /root/central.toml /root/cedar.toml
```

Supply a complete root-owned 0600 request for the short command above.
For a missing or partial request, use the interactive alternative
`sudo ./setup reserve-site --config /root/central.toml --request /root/cedar.toml`.
The [site request](../../../examples/installers/site-request.toml) records
a stable label, dedicated destination interface and absolute private
output directory. Deliver the generated LAN TOML and update key to the
destination, preserving their paths. Return its generated `hosts.json`
to that directory before enrollment.

```bash
sudo ./setup enroll-site /root/central.toml /root/cedar.toml
```

Enrollment writes a verified per-site `hosts.tsv` beside the returned
inventory. Use [the database and fallback guide](../../../docs/installation/central-sites.md)
to prepare the dedicated PostgreSQL writer and confirm the exported names.
To recover an export, substitute the assigned site number and a new path.

```bash
sudo ./setup export-hosts /root/central.toml 42 /root/cedar/hosts.tsv
```

## 6. Upgrade or roll back binaries

Run `sudo ./setup status --json` first. A `commissioning-interrupted` result
requires `sudo ./setup resume-install /root/central.toml`
or the original endpoint recipe. Keep the original inputs. Recovery checks
the protected transaction record, destination inventory, installation ID
and staged release. Any conflicting file stops recovery. After a healthy
startup the installer removes the private configuration copy. A service
can still need human sign-in after its control socket becomes ready.

To recover a damaged or missing executable on a completed installation,
run `sudo ./setup repair`. It can replace only executables
from the matching root-owned release. It refuses changed configuration,
unrelated links, new credentials and uncompleted transitions. Preserve any
changed service profile until its owner has reconciled the difference.

Before a central upgrade, apply additive migrations once through the
dedicated owner on the current writer. Keep the previous binary release
available. Stop if the current database profile differs from the recipe.

```bash
sudo ./setup stage /root/central.toml --json
sudo ./setup migrate-coordinator /root/central.toml /netbranch-build/releases/01234567-89ab-4cde-8fab-0123456789ab
```

Use that actual release for `upgrade`. The command checks the version and
reserves enough free space for either executable set before service stop.
A lower version requires an explicit rollback. Do not roll back a central
member while a newer client still depends on its extended Sync fields.
Stop those clients first. Retain the database, pending actions, active
identities, certificates and current withdrawal state.

Stage a reviewed revision for the same role on a healthy enrolled host.
Use the exact release directory from the JSON result. The UUID below is an
example. Keep the previous release and both manifests for recovery.

```bash
sudo ./setup stage /root/join.toml --json
sudo ./setup upgrade /netbranch-build/releases/01234567-89ab-4cde-8fab-0123456789ab --json
```

Check readiness on a central host. On an endpoint, verify the same device
address and identity, a newer lease serial and reciprocal reachability.
Use `sudo ./setup rollback --json` to recover an interrupted
transition or restore the preceding release. [release.py](../release.py)
checks ownership, file modes and digests before replacement. Database
changes, units, operational settings and device credentials stay in place.
Read the [binary upgrade guide](../../README.md#6-replace-or-roll-back-source-built-binaries)
before changing a second host.

## Implementation and tests

| Component | Responsibility |
| --- | --- |
| [schema.hpp](schema.hpp), [schema.cpp](schema.cpp) | Typed field inventory, defaults, strict parsing, role isolation, documented serialization and operator notes. |
| [main.cpp](main.cpp) | Command validation, prompts, enrollment parsing, atomic publication, build and activation sequencing. |
| [source.py](../source.py) | Shared source builder, file rendering, service accounts, runtime validation and guarded deployment. |
| [edge.py](../edge.py), [dns.py](../dns.py) | Pinned Caddy source verification and managed HTTPS, site requests, database allocation and PowerDNS. |

To reproduce the native checks, place the compiled installer in the same
source-relative path in a disposable Ubuntu 26.04 QEMU guest. Run from
the repository root.

```bash
sudo /usr/bin/python3 -IB tests/installers/short_commands_test.py -v
sudo /usr/bin/python3 -IB tests/installers/configure_test.py --native -v
/usr/bin/python3 -IB tests/installers/source_test.py --native -v
sudo /usr/bin/python3 -IB tests/installers/release_test.py -v
```

The [guest checks](../../../tests/installers/README.md) separately cover
the runtime gate, actual transport units and temporary PostgreSQL tests.
