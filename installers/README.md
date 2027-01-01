<!-- README.md|installers/README.md|rev 6.2.0 -->
# NetBranch installation

Start with the [setup runbook](../SETUP_RUNBOOK.md) for the guided workflow, field-by-field TOML settings, browser access and recovery.

## Deploy from a single host master

For a new v6 host, use the [installation TOML runbook](../docs/INSTALLATION-TOML.md).
Make a root-owned 0600 copy of the [coordinator](../examples/installers/install.toml),
[endpoint](../examples/installers/install-join.toml) or
[entry gateway](../examples/installers/install-entry.toml) master in a private
0700 directory. Provide only that host's credentials. Build the native installer
as an ordinary user for central and join roles. After completing the master,
run these commands from the reviewed checkout.

```bash
sudo ./setup check-master /root/netbranch/install.toml
sudo ./setup expand /root/netbranch/install.toml
sudo ./setup verify-master /root/netbranch/install.toml
# For a coordinator, inspect the native plan before proceeding.
sudo ./setup plan /root/netbranch/generated/central.toml
sudo ./setup install-master /root/netbranch/install.toml
```

For an endpoint plan, use `generated/join.toml`. On a separate entry gateway
skip the native build and plan. The master validates and places the certificates,
keys and private entry recipe. Public access stays closed. Install-master repeats
expansion and activates only the primary role. If using a reviewed release for
central or join, append its absolute directory. Use the generated recipe with
existing stage, render and recovery commands. Keep any generated credentials
together with the master and out of Git. See [input ownership](native/netbranch-install/CONFIGURATION.md).

The interactive guide and individual recipes below remain available. Choose
one preparation method for an installation. Do not run two first installs.

## Source installer preview on Ubuntu 26.04 amd64

Work from the root of a **clean, reviewed Git checkout** on the target.
Check the [WAVE approval, writer and network prerequisites](../README.md#prepare-the-deployment).
For guided setup, run `./setup` as an ordinary user in a terminal. Pick
`central`, `join` or `companion`, then follow the [guide](native/netbranch-install/README.md#guided-installation).
Check the displayed plan before typing `install`. Enter stops at that prompt.
To reuse a reviewed release for this role and revision, type `release` there,
enter the full `/netbranch-build/releases/<uuid>` path, then confirm with `install`.
Use the individual steps below for automation.

Build the [C++20 source installer](native/netbranch-install/README.md)
as an ordinary user. [Setup](../setup) calls APT through sudo when required
and runs the native installer in place. A shared writable checkout is
unsuitable for privileged deployment.

```bash
./setup build
sudo ./setup prepare central /root/central.toml
# After reviewing the plan and confirming the intended host
sudo ./setup install /root/central.toml
```

For an endpoint, substitute `prepare join /root/join.toml` and
`install /root/join.toml`. If the approved file already declares the role
and contains every input, `install` can use it directly. It repeats input
validation, trial rendering and planning before invoking the deployment
helper. For an offline installer build, run `./setup build --offline` with
the [pinned header and required packages](native/netbranch-install/README.md#1-compile-from-the-checkout).
Select [offline application inputs](#3-stage) separately.

Use `./setup --help` for both short and named commands, and the
[configuration inventory](native/netbranch-install/CONFIGURATION.md)
to trace each setting to its consumer. The existing [Python dispatcher](install)
shares deployment helpers and named source options. The short forms in
this guide belong to `./setup` and the compiled native executable.

**Activation boundary.** The [v6 coordinator](../management/server/mesh/v6/)
registers with an HTTPS issuer and serves encrypted leases. The [Linux
agent](../client/internal/meshagent/v6/) uses a local IPv4 endpoint, kernel WireGuard, explicit
routes and nftables deadlines. Its [transport policy](../client/internal/meshagent/v6/TRANSPORT.md)
selects direct delivery, ICE or encrypted Relay forwarding. Use a `join` recipe for
a workstation or server. On an installed central host, select a
[local companion](../docs/installation/central-sites.md#optional-local-agent-on-a-central-host)
explicitly. Each role retains its own release history.
The installer validates the staged binary using `check-v6` before it copies
any application file to the host. A failed runtime check leaves no live
configuration, enabled service or receipt. Build prerequisites and service
accounts created during staging remain on the machine.
The existing packaged workflow remains available below for deployed v5 hosts.

### 1. Choose the role

Use one command form per operation. Run from the checkout root with
`sudo ./setup` followed by the command and absolute paths. The explicit
options preserve the individual steps for existing automation.

| Short command | Named equivalent or component | Result |
| --- | --- | --- |
| `prepare central FILE` | `configure-source --role central --config FILE` then `plan --config FILE` | Generate a validated private coordinator recipe and print the plan. |
| `prepare join FILE` | `configure-source --role join --config FILE` then `plan --config FILE` | Prepare an attended workstation, an unattended server or an authorized gateway. |
| `render FILE DIR` | `render --config FILE --output DIR` | Write private service profiles into a new preview directory. |
| `plan FILE --json` | `plan --config FILE --json` | Report ports, prerequisites and available space. |
| `stage FILE` | `stage --config FILE` | Install selected prerequisites, create accounts and build the revision without activating services. |
| `install FILE` | `central --config FILE` or `join --config FILE` | Deploy the declared role, check runtime compatibility, activate and wait for readiness. |
| `install FILE DIR` | Append `--release DIR` to the named deployment | Reuse a verified staged release. |
| `upgrade DIR` | `upgrade --release DIR` | Replace the active installation's binaries after verification. |
| `migrate-coordinator FILE DIR` | `migrate-coordinator --config FILE --release DIR` | Apply the staged coordinator migrations through the owner profile. |
| `resume-install FILE` | `resume-install --config FILE` | Verify the original protected transaction and continue an interrupted installation. |
| `repair` | `repair` | Restore release executables while preserving identity and reviewed configuration. |
| `rollback` | `rollback` | Recover an interrupted binary transition or restore the previous release. |
| `status` | `source-status` | Read the local receipt and check service state. |

For existing Python automation, the guided preview commands
`sudo ./installers/install render --role central --output /root/central-preview`
and `sudo ./installers/install render --role join --output /root/agent-preview`
ask for inputs on a terminal. The native `render` command takes a recipe.
Keep each preview destination new and private.

### 2. Generate and inspect

```bash
git clone https://github.com/bitwisexornot/netbranch.git
cd netbranch
git rev-parse HEAD
# Confirm the reviewed commit before invoking setup
./setup build
sudo ./setup prepare central /root/central.toml --json
# Optional retained preview
sudo ./setup render /root/central.toml /root/central-preview
```

Check the revision against the reviewed commit before running sudo. Python
3.11 or later, Git and OpenSSL are needed for central rendering. Give
`prepare` an absolute path in a trusted root-owned directory.
When you specify the role the file may be missing, empty, partial or complete. Use mode 0600
for any file you supply. On a terminal the installer prompts for missing settings, accepts defaults
with Enter and conceals passwords, the EAB MAC key and enrollment strings. No manual TOML editing or UUID entry is necessary.

Central setup asks for a public HTTPS origin, site 0 or 1, HTTPS owner,
ACME email, mandatory ZeroSSL EAB key ID and HMAC in automatic mode,
optional Caddy source archive, then the DNS writer hostname, port, database,
role, CA file and password. It asks for the system dependency source,
Go executable and optional Go file proxy before requesting the one-use
pairing. On a workstation or server use the following command.

```bash
sudo ./setup prepare join /root/join.toml
```

Enter a coordinator origin for browser login. A blank origin requests a
server invitation at the hidden prompt. Guided configuration renders
disposable outputs for validation before atomically publishing the recipe
as root:root 0600. New hidden inputs reside beside it in a private 0700
directory. The recipe references them by absolute path. Keep that directory
in place until registration succeeds. Existing root-owned enrollment files
can be referenced directly. Validation failures preserve the previous file.

The short commands read files without prompts except for `prepare`.
Use `prepare FILE --non-interactive` when a file already declares its
role and should be validated and normalized unattended. The named
`configure-source` action also updates the recipe. Named `plan`, `render`,
`central` and `join` can prompt for missing answers without saving the
recipe. Use `--non-interactive` for unattended named operations.
Preview-only configurations may omit some passwords. Live Management
and DNS activation use independent database credentials.

Management requires a dedicated PostgreSQL 17.11+ writer and database,
even when PowerDNS is disabled. Set `pg_host` to the TLS identity and
`pg_hostaddr` to an optional IPv4 bootstrap address. Supply `pg_port`,
`pg_ca`, `mesh_database`, `mesh_user` and `mesh_password`. Grant the
restricted login CONNECT and inherited membership in `mesh_v6_runtime`.
Provide a distinct database owner through `mesh_owner` and
`mesh_owner_password` to migrate during installation, or run
`netbranch-mesh migrate-v6 --config /root/mesh-owner.toml` independently.
Protect all secrets and preserve the central keys across restarts. A second
central site uses `ha_seed_directory` to retain the first site's identity.

The optional public CA paths `issuer_ca_file` (coordinator) and `ca_file`
(agent) must be readable by their designated service accounts. Configure
`endpoint` with the locally assigned IPv4 address and UDP port, for
example `10.77.0.12:51820`. If the isolated host has no default route,
supply it explicitly. Use `label` to override the short hostname displayed
during review. Permit the selected UDP port between approved peers.

The default overlay spans `100.64.0.0/10` and all enrolled
peers can communicate with each other by default. This setting does not
export a site's LAN. Central LAN addresses are `172.16.0.254` and
`172.16.1.254`. Reserve the overlay on every participant and check for
a collision with carrier address space before deployment.

An **explicit gateway enrollment** allows a remote endpoint to reach
an enrolled site. On the coordinator, issue a [numbered gateway invitation](../management/server/mesh/v6/#assign-an-enrolled-lan-to-a-gateway).
On the dedicated server, select that same number for `gateway_site`.
The generated agent profile binds the advertised /24 to its actual `.254`
address. Keep the default `-1` on other machines. See the
[Linux route checks](../client/internal/meshagent/v6/#connect-a-site-lan)
for client, forwarding, translation and withdrawal behavior.

#### Check the authority return path before enabling a branch

Choose the DNS path independently of the default All policy. A Management
service alone never advertises its LAN. If the central site is also an
approved gateway, verify the effective route and update source address.
A deployment with non-routing central servers needs a separate private
path for the two DNS endpoints. Keep that path available during initial
enrollment and a management outage.

PowerDNS authorizes signed branch updates from the branch gateway's
`172.16.N.254/32` address. Verify that the selected path preserves that
source through to the authority. A translated overlay endpoint can resolve
a name yet fail to update it. Use a routed site link that preserves the
authorized address in that case. Keep the host firewall and per-zone
update restrictions in force.

For site 42, check the following from the first authority and substitute
`172.16.1.254` on the second. Run the checks again after a restart.

```sh
ip -4 route get 172.16.42.254 from 172.16.0.254
ip -4 route get 172.16.42.101
ip -4 rule show
dig +norecurse @172.16.0.254 42.postgresql.wave.lan. A
```

On a dedicated DNS link, scope the return route to the local authority
address and the remote gateway address. Use the site's persistent network
manager. Keep branch application destinations on the advertised mesh
route and verify that withdrawal removes access. A full private LAN route
through the DNS link would defeat that check. The installer cannot infer
an external router's next hop from the site number.

For HA, verify replay of both the site inventory and DNS records before
changing writers. Stop the old writer and verify it is offline before
promoting the standby. If `pg_hostaddr` pins the old writer, a DNS change
alone leaves that address selected. Review both the PowerDNS and Management
connections, retain the certificate hostname and check the actual connected
server on both nodes before accepting a new update.

### 3. Stage

Use a verified Go 1.26.10 or 1.26.12 installation accessible to the
`nb-build` account. An absent default `/usr/local/go/bin/go` triggers
verified Go 1.26.12 provisioning. Existing compilers are preserved.
For offline provisioning, place `go1.26.12.linux-amd64.tar.gz` under
`toolchain/` beside the selected module proxy root. Set
`source_cache` to the root of a local Go file proxy for isolated builds
and preinstall the system dependencies. An ordinary module cache typically
exposes that mirror at `cache/download`. For the [Ubuntu offline bundle](native/netbranch-install/README.md),
select `/opt/ubuntu-go-4/proxy`. This also detects the adjacent
`sources/caddy-2.11.9.zip`. Alternatively, use the checkout's
`third_party/caddy/caddy-2.11.9.zip` or explicitly select an archive with
`caddy_source_zip`. Git ignores only this exact cache filename in that directory. Staging verifies its SHA-256,
ZIP integrity and commit before proceeding. No public downloads are attempted
for offline source staging. Offline DNS activation checks for compatible
preinstalled PowerDNS 5.1 packages and psql. Public ACME issuance still
needs network access.

```bash
sudo ./setup stage /root/central.toml --json
```

| Path | Owner and handling |
| --- | --- |
| `/netbranch-build/work/<temporary>/` | `nb-build`, 0700. Extract the reviewed Git tree and build with four jobs. Remove after compilation. |
| `/netbranch-build/releases/<id>/rootfs/usr/local/` | Root-owned executables and license files. No enrollment inputs. |
| `/netbranch-build/releases/<id>/metadata/manifest.json` | Revision, tree, OS, compiler, dependency digests and file inventory. |
| `/netbranch-build/transactions/<id>/rootfs/` | Private configuration and systemd units. Enclosing transaction mode 0700. Created only during deployment. The installer removes its copy after successful activation. |
| `/etc/netbranch/` | Central configuration 0640 for each service group. Agent configuration 0600 for root. Credentials are isolated below `secrets/`. |
| `/var/lib/netbranch/install/receipt.json` | Root-only file inventory and activation state. No enrollment string or private key. |

### 4. Check activation and ownership

The native installer and [the dispatcher](install) both call
[source.py](native/source.py) for deployment. Central uses dedicated `netbranch-mesh`, `netbranch-signal` and
`netbranch-relay` accounts. The agent runs as root to manage the network.
Each new unit limits socket families to local UNIX, IPv4 and Netlink.
Signal and Relay receive their listener and peer-authentication arguments
from the generated profiles. A separate Ed25519 private key remains with
Management. Only the public verifier is in the transport units.

When authoritative DNS is enabled, [dns.py](native/dns.py) selects the PowerDNS 5.1
repository, PostgreSQL backend, existing writable database and zone seeds.
Supply a dedicated database and role on the shared writer and bind the
site's `.254` address before activation. Run the following site steps
only **after** [central activation](#5-enroll-and-verify) and schema setup.
Use its actual site files instead of the [illustrations](../examples/installers/generated/README.md).

```bash
sudo ./setup reserve-site /root/central.toml /root/cedar.toml
```

The short command needs a complete [site request](../examples/installers/site-request.toml)
owned by root with mode 0600. For an empty or partial request, use
`sudo ./setup reserve-site --config /root/central.toml --request /root/cedar.toml`
to collect missing answers on a terminal. Reservation records the chosen label, destination interface, LAN number and
per-site update key. Reuse the same directory and settings to recover a
prior assignment. Deliver `lan.toml` and `tsig.key` privately to the site at
the same path. After the site provisions its static addresses, return its
`hosts.json` to the coordinator and import the records.

```bash
sudo ./setup enroll-site /root/central.toml /root/cedar.toml
```

[edge.py](native/edge.py) builds the [pinned Caddy source](../third_party/caddy/source.toml)
for automatic ZeroSSL management. Supply both ZeroSSL EAB values and an
ACME contact email. The managed Caddyfile disables the administration API.
Use a validated restart for configuration changes. In existing-proxy mode the installer emits
`/etc/netbranch/proxy.Caddyfile` and leaves external routing to the operator.
No other program should already own the managed public listener.

### 5. Enroll and verify

On a fresh central host run the installation once with the approved
recipe. If you followed the opening sequence, start with the readiness
check. Verify the Management writer, [HTTPS proxy and WAVE sign-in](native/netbranch-install/README.md#verify-the-wave-connection)
before issuing invitations.

```bash
sudo ./setup install /root/central.toml
curl --fail http://127.0.0.1:33080/readyz
```

For an approved unattended host only, create one private invitation.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 --config /etc/netbranch/central.toml --output /root/build.invite
```

An administrator can also open **Invite server** in
[Site Manager](../management/server/mesh/v6/README.md#use-site-manager).
Leave **Gateway site** blank for a regular server, or enter the approved
site number for its dedicated gateway. Select **Create server invitation**. Deliver one invitation to each unattended endpoint using a
private channel. For an attended endpoint, omit `invitation_file`. Use
the following commands on the endpoint host.

```bash
sudo ./setup install /root/join.toml
# Machine or gateway only
sudo /usr/local/libexec/netbranch/netbranch-mesh-agent -action status-v6 -config /etc/netbranch/agent.toml
ip -4 route show dev netbranch6
```

From an unlocked local console, run `netbranch up` as the desktop user. Pending human enrollment prints the review URL and display code. Match
the code and label before approving sign-in. Verify reciprocal peer
connectivity. The service can be active before user approval or tunnel
setup. Consult the [agent runbook](../client/internal/meshagent/v6/)
for disconnect, retirement and recovery.

A fresh deployment refuses existing managed paths. If a service cannot
start, run `sudo ./setup status --json` and inspect
`journalctl` for the listed units. A failed activation can leave installed
files and prerequisite services. The receipt records `activation-failed`. Preserve the receipt, enrollment state and
operator policy. Correct the reported prerequisite and use
`sudo ./setup resume-install /root/central.toml` or supply the original
endpoint recipe. Retain all associated enrollment inputs. For a damaged executable in an otherwise verified
installation, use `repair`. Review [recovery](native/netbranch-install/README.md)
before taking action. On a central host add `--companion` to manage its local agent.
Use a separate migration plan for v5 hosts.

### 6. Replace or roll back source-built binaries

Use [release.py](native/release.py) through the native installer for a
binary-only upgrade on an enrolled, healthy v6 host. Stage a reviewed
checkout for the same role first. Take the absolute release directory
from the staging result. The reusable release contains binaries and license notices. Each deployment
generates its own private runtime files.

```bash
sudo ./setup stage /root/join.toml --json
sudo ./setup upgrade /netbranch-build/releases/01234567-89ab-4cde-8fab-0123456789ab --json
# To reverse that transition after checking the operating state
sudo ./setup rollback --json
```

Replace the example UUID with the actual staging ID. Retain the previous release
and its manifest. Scope each maintenance window to one host. During a
restart, the agent removes its interface and reconnects using the same
device identity. No enrollment file, runtime secret, site policy, database,
lease authority or unit is replaced.

1. The helper serializes with the installer, verifies the existing receipt
   and both releases against their manifest path sets, ownership, modes and
   SHA-256 digests, and checks the incoming runtime against the live inputs.
   The manifests rely on root-controlled local staging and an independently
   reviewed checkout. They are not supplier signatures.
2. A root-only `transition.json` records the two receipts beside
   `/var/lib/netbranch/install/receipt.json`. The helper stops the selected
   units and replaces the program files through verified same-directory
   temporary files and atomic renames. Existing notices must match.
3. After restart, verify Management and transport HTTP readiness on a
   central host. For an attended workstation, the system service and its
   local console socket must be ready. The operator can sign in later.
   An enrolled machine must reconnect with the same private identity
   and address, an active interface and a newer server serial. During
   replacement or repair, the installer allows four minutes for this
   exchange. It checks the saved serial at intervals up to five seconds
   before starting the status client. An unchanged serial cannot pass.
   A timeout identifies which readiness check is still outstanding.
   Only a successful check promotes the new receipt and retains the
   preceding receipt in `previous.json`.
4. A failed activation attempts to restore the original binaries and
   services. If that also fails, keep both releases, the receipt and the
   transition journal. Restore reachability, then run `rollback`. A
   journaled interruption takes priority over an ordinary rollback.
   Rollback can start even when the current service has stopped. It
   still requires intact staged files, unchanged configuration and a
   successful health check with the restored version.

This workflow preserves the installed configuration byte for byte.
Database schema changes, different notices, modified units, retired keys
and manual configuration drift require separate review. A stable TLS
writer name with no explicit `pg_hostaddr` allows the name to follow a
fenced writer promotion without editing the installed profile. If a
manual exercise changes the writer IP in the profile, the binary-only
operation detects the drift and stops. Never edit a receipt to hide a
configuration change or restore an unfenced writer to force a match.

---

## Existing packaged NetBranch 5.0 deployments

Use a fresh **Ubuntu 26.04 LTS amd64** system with systemd and Python 3.11
or newer. Debian 13 Trixie amd64 remains supported. Run the builder on a
separate host, then commission each target independently. The supported
installation starts with empty stores, fresh identities, contract
`netbranch-5.0` and schema 5. Keep earlier deployments isolated.

| Path | Purpose |
| --- | --- |
| [install](install) | File-driven installer for the six native packages. Select one role per commissioning file. |
| [native/build.sh](native/build.sh) | Offline host build, module checks, packaging, installer staging and SHA-256 inventories. |
| [native/mesh](native/mesh/README.md) | Package recipes, service units, SQL role setup, certificate request helper, resolver guards, dependency notices and removal procedures. |
| [packaging](packaging/) | Separate packaging hooks for desktop and distribution maintainers. The native installer maps eight host roles to [six packages](native/mesh/roles.json). |
| [Examples](../examples/installers/) | Per-role TOML templates. Supply deployment values and keep populated files outside the checkout. |
| [Guest checks](../tests/installers/README.md) | One- and two-guest QEMU exercises with explicit package, service and enrollment limits. |

## 1. Select the host role and network

Run `installers/install profiles` for the allowed pairs. The `network` field
selects the control connection. The runtime TOML carries the actual HTTPS
origins, interface, credentials and site. Use the same role in both files.

| Commissioning template | Network | What changes on activation |
| --- | --- | --- |
| [coordinator](../examples/installers/coordinator.toml) | `single` | One HTTPS origin. No Redis settings. Starts withdrawal readers and coordinator with Site Manager. |
| [coordinator](../examples/installers/coordinator.toml) | `ha-a`, `ha-b` | A owns bootstrap, B joins the existing installation. Two distinct HTTPS hostnames in A/B order, two TLS keys, shared network identity, stores and dedicated Redis. |
| [station-agent](../examples/installers/station-agent.toml) | `single`, `ha` | Dedicated gateway for one site and arm. Requires explicit forwarding, approved UDP ingress and return routes. |
| [human-client](../examples/installers/human-client.toml) | `single`, `ha` | Attended endpoint for one local UID. A local active session and a peer-bound sign-in are required for a route. |
| [machine-client](../examples/installers/machine-client.toml) | `single`, `ha` | Unattended endpoint with a dedicated registered machine identity. |
| [station-csr](../examples/installers/station-csr.toml) | `local` | Creates a station CSR and validates a signed leaf. No service. |
| [mobile-client](../examples/installers/mobile-client.toml) | `local` | Local signed assignment service for one device. Provision an independent network client. |
| [device-manager](../examples/installers/device-manager.toml) | `local` | Local signed assignment service for one site's devices. |
| [fleet-updater](../examples/installers/fleet-updater.toml) | `local` | Signed release staging for one arm. Activation needs an external maintenance authority and health checks. |

For the coordinator, set `topology = "mesh"` to bind the topology signer at
bootstrap. The `control-only` option omits both signer fields and cannot
serve endpoint grants or plans. This choice is part of the durable
installation identity. Changing it requires a fresh installation. Select
only one endpoint role per dedicated host. Network membership, application
sign-in and local assignment handling have separate approval boundaries.
Signal and Relay are separately qualified services outside these packages.

## 2. Build on the host and prepare the target

Follow the [native build prerequisites](native/mesh/README.md). Use Go
1.26.10 or 1.26.12 with the corresponding verified cache, the distribution
C++20 toolchain (GCC 15 for Ubuntu or 14 for Debian), OpenSSL 3 headers,
Make, Git, binutils, Python and dpkg tools. Retain toolchain copyright
files. For a mixed fleet build against the older compatible ABI and review
each `.abi` file. Newer glibc and OpenSSL symbol requirements can prevent
a package built on Ubuntu from running on Debian.

```sh
set -eu
out=/srv/build/netbranch-5.0.0
installers/native/build.sh "$out"
sha256sum --check --quiet "$out/SOURCES.sha256"
(cd "$out" && sha256sum --check --quiet SHA256SUMS && sha256sum SHA256SUMS)
```

Use a new absolute output path outside the checkout. Authenticate the last
digest independently, for example with a signed release record. Transfer
the original `SHA256SUMS`, `install` and the selected `*_5.0.0_amd64.deb` into a
root-owned directory such as `/srv/netbranch/packages`. Keep the manifest
unchanged even when transferring a subset. Check the manifest pin before
executing the installer. The following target commands assume a root shell
with the verified release and the template available.

```sh
set -eu
umask 077
cd /srv/netbranch/packages
# Replace the placeholder using the independently authenticated release record.
printf '%s  SHA256SUMS\n' '<approved manifest SHA-256>' | sha256sum --check -
grep -E '^[a-f0-9]{64}  \./install$' SHA256SUMS | sha256sum --check --strict -
chmod 0755 ./install
install -d -m 0700 /root/commission
install -m 0600 /path/to/examples/installers/coordinator.toml /root/commission.toml
```

Edit `/root/commission.toml` to select the role, network and package path.
Replace `manifest_sha256` with that same authenticated digest. Keep settings,
profiles and secrets in regular, single-link files owned by root with mode
0400 or 0600. Use canonical absolute paths under root-owned directories
without group or other write access. Paths may contain letters, digits,
underscore, period, hyphen and plus. Keep credentials out of the command
line, shell history, logs and environment.

Choose a dependency policy in the commissioning file.

- `offline` uses the preprovisioned system. Install OS dependencies from
  signed distribution media or a trusted offline mirror first. All roles
  need libc6. Services also need systemd. The request utility needs libssl3t64.
  Endpoints also need Unbound 1.22+, iproute2, nftables, kernel WireGuard,
  and a working private Unbound control socket. Install wireguard-tools,
  kmod and dns-root-data for operation and inspection.
- `apt` installs the required distribution packages from configured, signed
  repositories using `apt-get` with removals disabled. Enable Ubuntu's
  Universe component for Unbound and refresh package metadata in advance.
  Review the transaction on hosts with pinned packages. Both policies
  install the selected NetBranch package directly from the pinned file.

```sh
./install plan /root/commission.toml
./install check /root/commission.toml
./install install /root/commission.toml
```

`plan` validates the commissioning file and prints the phase order.
`check` verifies the manifest pin, package digest, identity, version and
architecture. `install` repeats those checks, rejects active services,
installs the package and verifies the installed payload and binary link.
It leaves NetBranch services stopped. Later phases recheck the pinned
payload. Keep the approved manifest on the host.

## 3. Commission the selected role

### Coordinator and readers

1. Provision synchronized clocks and two new empty PostgreSQL 17.11+
   databases with **different** restricted login owners and names. Use
   verified TLS 1.3 and a fenced writable primary. As the database
   administrator run [roles.sql](native/mesh/roles.sql) once per new
   database through individually approved connection profiles. The script
   revokes public privileges on the selected database. Configure separate
   SCRAM credentials or client certificates for the resulting logins.

   ```sh
   psql -X -d 'service=mesh_management_setup' -v role_set=management -f /usr/share/doc/netbranch-mesh/roles.sql
   psql -X -d 'service=mesh_events_setup' -v role_set=events -f /usr/share/doc/netbranch-mesh/roles.sql
   ```

2. For HA, configure dedicated Redis DB 0 over verified TLS, a non-default
   ACL, AOF, `appendfsync always` and `noeviction`. Use the same stores on B.
   Follow the [coordinator protocol](../management/server/mesh/README.md)
   for connection files, issuer trust, reader streams, the topology seed
   and public key pin. Create network, cluster, authority, bootstrap site
   and operation IDs with `netbranch-mesh id`. Share the same commitments
   across A and B. Use a different TLS identity and listener for each.
3. On single or A, place the protected owner configuration at
   `/root/commission/installer.toml`. Bind the digest from
   `netbranch-mesh trust /absolute/authority.toml`, calculate the
   `netbranch-mesh fingerprint /root/commission/installer.toml` and include
   it in the bootstrap intent. Review `netbranch-mesh digest /absolute/intent.json`.
   Run the reversible DDL plan. Obtain the exact one-use administrator
   approval through the trusted issuer before applying.

   ```sh
   ./install bootstrap-plan /root/commission.toml
   # After review and receipt of the protected approval file
   ./install bootstrap /root/commission.toml
   ```

4. Retire installer credentials and approval files from the service host.
   Preserve the nonsecret commitment and operation receipt. For B, skip
   both bootstrap phases. Prepare `runtime.toml` and `readers.toml` under
   `/root/commission`. Omit owner and bootstrap file paths from runtime
   settings. Use the dedicated reader DSN. Install each referenced key,
   pin, trust file and connection file at its final path with only the
   corresponding service identity able to read it. Never give either
   process access to the other account's secrets.
5. Run the common activation commands below on A and then on B. Check
   `/v5/live`, `/v5/ready` and `/v5/sites` at the intended HTTPS origins.
   Approve separate nonoverlapping service and return prefixes, both
   resolvers in the service range and the pending site enrollment.
   A full administrator of any trusted issuer can affect the network.
   Confirm the issuer and target before every approval.

### Station or user endpoint

1. Review the [endpoint host prerequisites](native/mesh/ENDPOINTS.md)
   and [registration protocol](../client/internal/meshagent/README.md).
   Set `private_parents` to the approved lowercase DNS suffixes without
   trailing dots. Each site must be a distinct child. Generate keys on the
   destination once, then inspect the public identity.

   ```sh
   ./install init /root/commission.toml
   netbranch-mesh-agent -config /etc/netbranch/station-agent.toml -action public
   ```

2. Keep the identity and checkpoint together. Use the actual role filename
   for clients. Commission the endpoint's CA, network, cluster, authority,
   site, topology public key, interface and role-specific values. Store
   the profile under `/root/commission/<role>.toml`. For HA use
   `ha = true` and both HTTPS origins, otherwise `ha = false` and one origin.
3. Set up Unbound on 127.0.0.1 with control socket `/run/unbound.ctl`,
   approved public recursion or underlay forwarding and no conflicts on
   the loopback address. Review local AppArmor rules and the selected
   resolver. From an independent console run
   `./install resolver /root/commission.toml`. It installs static parent
   guards, the boot-time include directory and required local read rules,
   checks and restarts Unbound, then checks the live guards. Verify private
   names return negative answers before any grants. Confirm the coordinator
   and issuer still resolve through the intended public path.
4. Select the dedicated resolver under the host's network policy. Keep
   only `nameserver 127.0.0.1` in `/etc/resolv.conf`. Prevent DHCP and
   systemd-resolved from substituting another resolver. Preload WireGuard
   and nftables modules. On stations only, enable IPv4 forwarding, approve
   the exact UDP ingress and configure LAN return routes. Confirm these
   settings survive reboot. The installer checks station forwarding and
   resolver selection without overwriting host firewall or DHCP policy.
5. Run `./install configure /root/commission.toml`. For an unattended role,
   attest the commissioned registration on that endpoint. Import the
   signed intent in Site Manager and obtain the required approval before
   activation. After startup, verify the gateway and advance the site
   through installed, verified and active. For a human client, use the
   approved local UID, logind session and one-use sign-in pipe after
   activation. Check the peer and origin pins first.
6. Verify the applied lease, both private resolvers over TCP and UDP,
   tunnel counters, application response and return path. A client can
   have a working control socket while disconnected. A station's optional
   local DNS table applies only to approved hosts on its own LAN.

### Station certificate request

Create the protected parent of the new `device` directory, for example
`install -d -m 0755 /var/lib/netbranch`. Set `peer`, `ca`, `leaf` and the
independently verified **DER** certificate SHA-256 in the commissioning
file. Run `./install request /root/commission.toml`. Transfer only
`request.pem` to the isolated issuing authority after approval. Review the
request digest and peer independently. Put the returned leaf and CA at
their configured paths. Run `./install accept /root/commission.toml` and
retain the verified leaf fingerprint. A retry accepts only identical
verified material. The certificate does not authorize network forwarding.
The `status` phase checks the installed utility and version only.

### Mobile client, device manager or fleet updater

Use [the local role contract](native/mesh/ROLES.md) to create
`/root/commission/<role>.toml`. Supply approved IDs and verification keys.
Provision fleet release storage and the privileged maintenance authority
independently. Keep signing keys off the service host. Verify the socket
and a signed, scoped operation after activation. A running updater alone
does not qualify a rollout.

## 4. Activate, observe and recover

```sh
./install configure /root/commission.toml
./install activate /root/commission.toml
./install status /root/commission.toml
```

Skip these service commands for the request utility. Configuration installs
profiles at the following locations without replacing a different file.
Retrying with identical bytes is safe. If a prerequisite fails, correct it
and repeat the incomplete phase. A coordinator pair of files is staged
one at a time. Review both before activating.

| Role | Destination and owner |
| --- | --- |
| Coordinator | `/etc/netbranch/mesh/coordinator/runtime.toml` as `netbranch-mesh` |
| Readers | `/etc/netbranch/mesh/readers/readers.toml` as `netbranch-readers` |
| Endpoint | `/etc/netbranch/<role>.toml` as root |
| Local role | `/etc/netbranch/roles/<role>.toml` as root, delivered through systemd credentials |

Activation checks the installed profile and role prerequisites, starts
the selected units, waits for local readiness and enables boot startup
after success. On failure it requests a stop. Check `systemctl status`,
`systemctl is-enabled` and `journalctl -u` for each unit listed in the plan.
Confirm the actual application route separately. Preserve guest console
access while changing DNS and network policy.

On loss of one coordinator, check alternate selection and lease renewal.
If both are unavailable, expect independent 5–10 second probe intervals
and expiration of remote admission at the signed deadline. Never reset
the anti-replay checkpoint or force an unverified route. Resolve an
ambiguous write using a fresh approved operation-status request.

For maintenance, verify the standby first. Drain, revoke or withdraw the
role at the authority and confirm isolation before disabling and stopping
its units. Back up the approved profiles, trust floors and durable records.
Use the [same-contract recovery procedure](native/mesh/README.md#recovery-and-removal)
or the role-specific removal steps. Preserve the DNS guard, trust history
and tombstones. A package rollback cannot reverse a committed operation,
identity change or schema transition.
