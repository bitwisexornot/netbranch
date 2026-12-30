<!-- README.md|installers/native/netbranch-install/README.md|rev 4.0.0 -->
# NetBranch C++20 source installer

Build this installer from the reviewed NetBranch checkout. Use Ubuntu
26.04 amd64 with systemd. The installer reads typed settings from TOML,
asks about missing inputs, creates private files and coordinates the
selected installation phases. It carries no application binaries.
The [configuration inventory](CONFIGURATION.md) maps each input, default,
required file, generated path and service to its owner.

**Deployment boundary.** The [coordinator core](../../../management/server/mesh/v6/)
includes a local profile inspector. The running Management and endpoint
services still reject v6 activation. Staging and the independent site utilities can
be used for evaluation. Full activation still needs v6 services, issuer
endpoints and session storage. A failed check leaves live application
files untouched. Prerequisites and service accounts created during staging
remain on the host.

## 1. Compile from the checkout

On a clean Ubuntu host, obtain the repository with Git. Bootstrap checks Ubuntu packages before compiling the installer.
Review the checkout and intended revision before using sudo with it.

```bash
sudo apt-get -o Acquire::ForceIPv4=true update
sudo apt-get -o Acquire::ForceIPv4=true install --no-install-recommends --no-remove git ca-certificates
git clone https://github.com/bitwisexornot/netbranch.git
cd netbranch
git rev-parse HEAD
cd installers/native/netbranch-install
bash bootstrap.sh
./netbranch-install --help
```

[bootstrap.sh](bootstrap.sh) installs any missing prerequisites through
Ubuntu APT, requests no package removals and builds as the invoking user.
For a prepared offline machine run `bash bootstrap.sh --offline`. This
requires all listed packages and the pinned header locally. The installer
runs via `sudo` after the bootstrap completes.

[Makefile](Makefile) builds with C++20 and `-O2`. On first build it
downloads [toml++ v3.4.0](https://github.com/marzer/tomlplusplus/blob/v3.4.0/toml.hpp).
The build verifies SHA-256
`6b5172ad4dd6519aec67b919181fa7a38a2234131e5b2afa232dfe444819783e`
before compilation. For an offline build, supply the exact header in
`.build/toml.hpp`. Keep [the notices](TOMLPLUSPLUS-LICENSE.txt) with any
distributed build. The binary and local header cache are excluded from
Git. Run the compiled binary in this source tree so it can locate the
deployment helpers and example templates.

## 2. Answer questions once

From the build directory, run the following on a central node.

```bash
sudo ./netbranch-install configure-source --role central --config /root/central.toml
sudo ./netbranch-install plan --config /root/central.toml --non-interactive --json
sudo ./netbranch-install render --config /root/central.toml --output /root/central-preview
```

Start with a missing or partial recipe. An existing settings file must be
a regular file owned by the user running the command with mode 0400 or
0600. Use an absolute path in a private root-owned directory when writing
a recipe. Enter accepts the displayed default. Passwords, EAB material
and enrollment strings are read with terminal echo disabled.

- Enter the public HTTPS origin and central site, then select automatic
  Caddy ownership or an existing proxy. For automatic HTTPS, supply the
  ACME email, ZeroSSL external account binding ID and MAC key pasted exactly
  as supplied. Optionally provide an absolute Caddy source ZIP path.
- Choose the DNS integration. For PowerDNS, supply the stable PostgreSQL
  writer name, port, database, role, CA file and password. Both central
  nodes use the same writable database.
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
sudo ./netbranch-install configure-source --role join --config /root/join.toml
sudo ./netbranch-install plan --config /root/join.toml --json
```

Enter the coordinator origin for a workstation. For an unattended server,
leave the origin blank and supply the private NBI1 invitation when prompted.
The [example recipes](../../../examples/installers/README.md) document the
exact wire formats. Their example tokens cannot enroll a real site.

Supply `--non-interactive` for automation. Missing required fields are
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

```bash
sudo ./netbranch-install stage --config /root/central.toml --non-interactive
sudo ./netbranch-install source-status --json
```

The JSON plan lists build, runtime and PowerDNS package requirements. Review
[firewall scope and service ownership](../FIREWALL.md) before activation.
A central preview includes the IPv4 nftables policy, installer-owned
systemd unit and service dependencies. Endpoint previews leave server
ingress alone.

The staging action compiles the selected programs as `nb-build` in
`/netbranch-build`. It does not activate services. The
[installer guide](../../README.md) describes the manifest and ownership.
A future matching v6 checkout can run `central --config /root/central.toml`
or `join --config /root/join.toml`. Each live action runs a plan before
the guarded source deployment. An activation refusal is expected on this revision.

## 5. Reserve and enroll a site

Use these operations on a provisioned central authority with its database
schema initialized. They write to the shared site inventory.

**Central sites 0 and 1.** The LAN installer generates `hosts.json` and
`tsig.key`. Keep them in a root-owned 0700 directory per site. Use a
regular root-owned key with mode 0600. Set the matching `site` in the
existing central recipe. Use this command on each authority with its own
directory. The central site never consumes a branch reservation.

```bash
sudo ./netbranch-install enroll-central --config /root/central.toml --handoff /root/site-0
```

A successful transaction writes `hosts.tsv` beside the inputs. Transfer
only that site's verified export for fixed host resolution. Repeat with
the same inputs for recovery. Never reuse the other authority's key.

**Branch sites 2 through 254.** Reserve the next free number using a
stable label and one dedicated branch interface.

```bash
sudo ./netbranch-install reserve-site --config /root/central.toml --request /root/cedar.toml
```

The [site request](../../../examples/installers/site-request.toml) records
a stable label, dedicated destination interface and absolute private
output directory. Deliver the generated LAN TOML and update key to the
destination, preserving their paths. Return its generated `hosts.json`
to that directory before enrollment.

```bash
sudo ./netbranch-install enroll-site --config /root/central.toml --request /root/cedar.toml
```

Enrollment writes a verified per-site `hosts.tsv` beside the returned
inventory. Use [the database and fallback guide](../../../docs/installation/central-sites.md)
to prepare the dedicated PostgreSQL writer and confirm the exported names.
To recover an export, substitute the assigned site number and a new path.

```bash
sudo ./netbranch-install export-hosts --config /root/central.toml --site 42 --output /root/cedar/hosts.tsv
```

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
sudo /usr/bin/python3 -IB tests/installers/configure_test.py --native -v
/usr/bin/python3 -IB tests/installers/source_test.py --native -v
```

The [guest checks](../../../tests/installers/README.md) separately cover
the runtime gate, actual transport units and temporary PostgreSQL tests.
