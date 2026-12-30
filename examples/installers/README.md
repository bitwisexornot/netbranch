<!-- README.md|examples/installers/README.md|rev 4.0.0 -->
# Source installer examples

Use this directory with [the source installer](../../installers/README.md).
These are example origins, identities and inert fixture strings. Generate actual
one-use enrollment values in the issuing service. Never commit populated files.

| Start with | Intended operator | What determines the deployment |
| --- | --- | --- |
| [central.toml](central.toml) and [wave.link](wave.link) | Central administrator | Public DNS name, issuer, site 0 or 1, ACME and the PostgreSQL writer. |
| [join.toml](join.toml) | Workstation operator | The public coordinator origin. No per-person host file. |
| [server.toml](server.toml) and [build.invite](build.invite) | Server administrator | The invitation identifies the coordinator. The issuer controls its expiry and group. |
| [site-request.toml](site-request.toml) | Central administrator | Branch label, dedicated destination interface and output directory for reservation and enrollment. |
| [generated/](generated/) | Reviewers and maintainers | Illustrative daemon TOML, systemd unit, release manifest and receipt. JSON file lists are excerpts. All IDs and digests are examples. |

The [configuration inventory](../../installers/native/netbranch-install/CONFIGURATION.md)
describes the build cache, Go provisioning, Caddy source ZIP and PowerDNS
dependencies. Automatic HTTPS requires the ZeroSSL ACME email, EAB ID and
matching unpadded base64url key. The example credentials are inert and
must be replaced for activation.

## Address syntax

Use lowercase HTTPS origins with DNS hostnames only. Omit default port 443,
path, trailing slash, query, fragment and credentials. The managed public
coordinator and issuer use port 443. Leave all explicit port suffixes out of
the origin. Internal names under `wave.lan` are reserved for site services.

| File | Literal decoded origin | Unpadded base64url of that origin |
| --- | --- | --- |
| `wave.link` | `https://login.example.org` | `aHR0cHM6Ly9sb2dpbi5leGFtcGxlLm9yZw` |
| `build.invite` | `https://connect.example.org` | `aHR0cHM6Ly9jb25uZWN0LmV4YW1wbGUub3Jn` |

Each file is one ASCII line, optionally ending in LF. The first field is
`WAV1` or `NBI1`. The next two fields contain the encoded origin and
32 random bytes, each encoded independently using unpadded base64url.
The fixtures use the predictable byte sequence 00 through 1f in hex.
They cannot register a real installation. A client-side parse only checks
syntax and origin consistency. The server must verify scope, expiry, prior
consumption and binding to the intended deployment.

## Generate the files

On Ubuntu 26.04 with Python 3.11 or later and OpenSSL, run guided setup
from a verified checkout. Supply a missing or partially populated file in
a private root-owned directory. Keep its contents private.

```bash
sudo ./installers/install configure-source --role central --config /root/central.toml
sudo ./installers/install plan --config /root/central.toml --non-interactive --json
sudo ./installers/install render --config /root/central.toml --output /root/central-preview
```

For a workstation use `--role join` and enter the coordinator origin. For
a server leave the coordinator prompt blank and paste the invitation at the
hidden prompt. Setup prompts for missing settings and keeps explicit
values. The wizard generates a commented installer TOML and stores pasted
values in a private file beside it, such as `/root/.central.inputs-XXXX/wave.link`.
It never redeems enrollment material. Stage and install render fresh outputs
from the normalized recipe, so generated UUIDs differ between previews.

Alternatively, save one example TOML outside the repository as a regular file
owned by root or the invoking account, mode `0600`. Replace example settings
and any required link or invitation with site-specific values. Preserve the
same permissions on external enrollment files. Symlinks, hard links,
multiple lines in an enrollment string and unknown TOML keys are rejected.

```bash
sudo ./installers/install configure-source --role join --config /root/join.toml
sudo ./installers/install render --config /root/join.toml --output /root/join-preview
sudo ./installers/install plan --config /root/join.toml --json
```

Pass `--non-interactive` to suppress prompts and list missing inputs. Read the
[activation boundary](../../installers/README.md) before installing.
Keep all preview and staging directories private. Delete obsolete previews
when no installer still references a link or invitation inside them.

## Existing packaged deployments

`coordinator.toml`, `station-agent.toml`, `human-client.toml`,
`machine-client.toml`, `station-csr.toml`, `mobile-client.toml`,
`device-manager.toml` and `fleet-updater.toml` are the existing v5
commissioning templates. Pass them only to the positional v5 commands.
The new source installer has a separate schema and never migrates an
existing installation implicitly.
