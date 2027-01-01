<!-- README.md|examples/installers/README.md|rev 6.3.0 -->
# Source installer examples

Start with the [setup runbook](../../SETUP_RUNBOOK.md) for the guided workflow, field-by-field TOML settings, browser access and recovery.

## Start with one host file

Follow the [installation TOML runbook](../../docs/INSTALLATION-TOML.md) and
choose one template for the new host. Each field includes an example or
an explanation of the example value. Keep populated files root-only.

| Host | Template | Result |
| --- | --- | --- |
| Central A or B | [install.toml](install.toml) | Central configuration plus optional local companion and one site request. Starts with explicit peer isolation. |
| Workstation, server or site agent | [install-join.toml](install-join.toml) | One join recipe using the coordinator origin, a protected invitation or both. |
| Separate gateway | [install-entry.toml](install-entry.toml) | Credential placement and the browser entry configuration. The public shortcut stays disabled. |

Run `sudo ./setup check-master /root/netbranch/install.toml` before
`sudo ./setup expand /root/netbranch/install.toml`. Use
`sudo ./setup verify-master /root/netbranch/install.toml` to check the resulting
files and permissions. Keep the generated recipes private. Choose the individual flat inputs below only if preparing
them separately or using the existing guide.

## Individual recipes

Use this directory with [the source installer](../../installers/README.md).
These are example origins, identities and inert fixture strings. Generate actual
one-use enrollment values in the issuing service. Never commit populated files.

Use [the optional browser entry](private-entry/README.md) after commissioning to add a LAN shortcut and an opt-in public HTTPS route on a separate gateway.

| Start with | Intended operator | What determines the deployment |
| --- | --- | --- |
| [central.toml](central.toml) and [wave.link](wave.link) | Central administrator | Public DNS name, issuer, site 0 or 1, ACME and the PostgreSQL writer. |
| [join.toml](join.toml) | Workstation operator | The public coordinator origin. No per-person host file. |
| [server.toml](server.toml) and [build.invite](build.invite) | Server administrator | The invitation identifies the coordinator. Leave `gateway_site = -1` for a regular machine. |
| [server.toml](server.toml) and a site invitation | LAN gateway operator | Supply the assigned site number and its matching invitation. The gateway must own `172.16.N.254/24`. See the [rendered profile](generated/gateway.toml). |
| [site-request.toml](site-request.toml) | Central administrator | Branch label, dedicated destination interface and output directory for reservation and enrollment. |
| [migration.toml](migration.toml) | Administrator of an existing v5 network | [Review a public inventory and stage new role recipes](../../installers/native/netbranch-install/MIGRATION.md). Preserve compatible branch addresses. Fresh approvals are required. |
| [generated/](generated/) | Reviewers and maintainers | Illustrative daemon TOML, systemd unit, release manifest and receipt. All IDs and digests are examples. |

The [configuration inventory](../../installers/native/netbranch-install/CONFIGURATION.md)
describes the build cache, Go provisioning, Caddy source ZIP and PowerDNS
dependencies. Automatic HTTPS requires the ZeroSSL ACME email, EAB ID and
matching MAC key. Paste both provider values exactly as issued. The
installer handles the representation required by Caddy. Replace the
synthetic values before activation.

## Address syntax

Use lowercase HTTPS origins with DNS hostnames only. Omit default port 443,
path, trailing slash, query, fragment and credentials. The managed public
coordinator and issuer use port 443. Leave all explicit port suffixes out of
the origin. Internal names under `wave.lan` are reserved for site services.

| File | Literal decoded origin | Unpadded base64url of that origin |
| --- | --- | --- |
| `wave.link` | `https://login.example.org` | `aHR0cHM6Ly9sb2dpbi5leGFtcGxlLm9yZw` |
| `build.invite` | `https://connect.example.org` | `aHR0cHM6Ly9jb25uZWN0LmV4YW1wbGUub3Jn` |

Paste the complete supplied line. Do not encode or decode any field by
hand. The table documents how to recognize the expected host in a test
fixture. Each file contains one ASCII line, optionally ending in LF. The first field is
`WAV1` or `NBI1`. The next two fields contain the encoded origin and
32 random bytes, each encoded independently using unpadded base64url.
The fixtures use the predictable byte sequence 00 through 1f in hex.
They cannot register a real installation. A client-side parse only checks
syntax and origin consistency. The server must verify scope, expiry, prior
consumption and binding to the intended deployment.

## Generate the files

To use your own private copy of a recipe in the [terminal guide](../../installers/native/netbranch-install/README.md#guided-installation), run `./setup` as an ordinary user, choose the role and enter the file's absolute path. Use the individual commands below for scripted deployments.

On Ubuntu 26.04, run the [native installer](../../installers/native/netbranch-install/README.md)
from a reviewed checkout. Supply a missing or partial recipe in a private
root-owned directory. The coordinator also needs an existing PostgreSQL
writer and distinct credentials for Management and DNS. Protect the recipe
and the private directory created beside it.

```bash
./setup build
sudo ./setup prepare central /root/central.toml --json
# Optional private preview
sudo ./setup render /root/central.toml /root/central-preview
```

Run `./setup build` as an ordinary user in each reviewed checkout.
An offline build uses `./setup build --offline` with the
[pinned header and installed packages](../../installers/native/netbranch-install/README.md#1-compile-from-the-checkout).
Use `prepare join` on a workstation and enter the coordinator origin. For
a server leave the coordinator prompt blank and paste the invitation at the
hidden prompt. A LAN gateway requires a site-specific machine invitation.
An ordinary machine receives no LAN publication rights. Setup prompts for missing settings and keeps explicit
values. The wizard generates a commented installer TOML and stores pasted
values in a private file beside it, such as `/root/.central.inputs-XXXX/wave.link`.
Preparation never redeems enrollment material. A retained preview contains
private data and its own generated installation ID. Source staging builds
the programs. Installation creates the live settings on the destination.

Alternatively, save one example TOML outside the repository as a regular file
owned by root for sudo operations, mode `0600`. Replace example settings
and any required link or invitation with site-specific values. Preserve the
same permissions on external enrollment files. Symlinks, hard links,
multiple lines in an enrollment string and unknown TOML keys are rejected.

```bash
sudo ./setup prepare join /root/join.toml --json
# Optional private preview
sudo ./setup render /root/join.toml /root/join-preview
```

Add `--non-interactive` to `prepare` to require complete file inputs.
For an existing recipe with `role` already set, `sudo ./setup plan /root/join.toml`
performs a read-only check. After approval, run `sudo ./setup install /root/join.toml`
on the endpoint or `sudo ./setup install /root/central.toml` on the coordinator.
Read the
[deployment checks](../../installers/README.md#4-check-activation-and-ownership) before installing.
Keep all preview and staging directories private. Delete obsolete previews
when no installer still references a link or invitation inside them.

## Existing packaged deployments

`coordinator.toml`, `station-agent.toml`, `human-client.toml`,
`machine-client.toml`, `station-csr.toml`, `mobile-client.toml`,
`device-manager.toml` and `fleet-updater.toml` are the existing v5
commissioning templates. Keep these files with their existing installations.
The v6 source installer uses a separate schema and does not convert them.
