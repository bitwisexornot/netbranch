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
| [generated/](generated/) | Reviewers and maintainers | Illustrative daemon TOML, systemd unit, release manifest and receipt. JSON file lists are excerpts. All IDs and digests are examples. |

## Address syntax

Use lowercase HTTPS origins with DNS hostnames only. Omit default port 443,
path, trailing slash, query, fragment and credentials. The managed public
coordinator always uses port 443. A non-default port on the external issuer
or a joined coordinator is explicit, for example `https://login.example.org:8443`.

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

On Ubuntu 26.04 with Python 3.11 or later, run the guided renderer from a
verified checkout. Use a new absolute output path. Keep its contents private.

```bash
sudo ./installers/install render --role central --output /root/central-preview
sudo ./installers/install plan --config /root/central-preview/installer.toml --json
```

For a workstation use `--role join` and enter the coordinator origin. For
a server leave the coordinator prompt blank and paste the invitation at the
hidden prompt. The generated installer TOML can be edited for non-default
settings. The renderer creates a protected enrollment file for pasted values.
It never redeems enrollment material. Stage and install render fresh outputs
from the normalized recipe, so generated UUIDs differ between previews.

Alternatively, save one example TOML outside the repository as a regular file
owned by root or the invoking account, mode `0600`. Replace example settings
and any required link or invitation with site-specific values. Preserve the
same permissions on external enrollment files. Symlinks, hard links,
multiple lines in an enrollment string and unknown TOML keys are rejected.

```bash
sudo install -m 0600 examples/installers/join.toml /root/join.toml
sudoedit /root/join.toml
sudo ./installers/install render --config /root/join.toml --output /root/join-preview
sudo ./installers/install plan --config /root/join.toml --json
```

An unattended command with `--config` never prompts. Read the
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
