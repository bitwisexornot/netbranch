<!-- README.md|examples/installers/private-entry/README.md|rev 1.1.0 -->
# Open Site Manager from a browser

See [Site Manager controls and approval](../../../management/server/mesh/v6/README.md#use-site-manager) for the dashboard and device screens. The installer runs in a terminal. The browser handles WAVE sign-in, management, read-only inventory and human enrollment approval. A server holding an approved one-use invitation can join from the CLI. An operator can always start at the registered Site Manager address if the shortcut is absent.

| Address in this example | Browser behavior |
|---|---|
| `https://nb-auth.lan/` | Private shortcut on the gateway's LAN address, TCP 443 |
| `https://access.example.org:9443/` | Optional public shortcut, disabled until root opens it |
| `https://connect.example.org/` | Registered Site Manager. Choose **Sign in with WAVE** or **View inventory only**. Both require approval. |
| `https://login.example.org` | Registered WAVE issuer that authenticates the user and requests consent |

Each shortcut sends a fixed HTTP 303 to the registered Site Manager homepage. The browser changes address. The shortcut sets no cookie and accepts only GET and HEAD at the exact root. Requests carrying query strings, callback paths, enrollment paths or credentials through POST are rejected. The address in an enrollment link remains authoritative. Never substitute the shortcut into an invitation, callback, issuer or pairing file.

The public switch controls only the shortcut. It does not publish a private coordinator, change existing access to its registered origin, or modify upstream routing. The client must already resolve and reach **both** registered HTTPS origins. The sign-in page is visible before authentication. WAVE controls inventory and administration.

## Place gateway files automatically

Use the [entry master](../install-entry.toml) on this separate gateway.
Set the registered origin, addresses, certificate and protected private key
paths. Supply either the existing reviewed Caddy executable at its final path
or a protected amd64 executable source and its independently verified SHA-256.
The [host master workflow](../../../docs/INSTALLATION-TOML.md) checks the
server keys against the certificate chains, names and trust anchor before copying.
It leaves account approval, public DNS and listener activation separate.

```bash
sudo ./setup check-master /root/netbranch/install.toml
sudo ./setup expand /root/netbranch/install.toml
sudo ./setup verify-master /root/netbranch/install.toml
sudo ./setup entry install
```

Alternatively `sudo ./setup install-master /root/netbranch/install.toml`
combines expansion and private installation. An existing destination with
different bytes, ownership or permissions requires review. Use the prerequisites
below for either method. Skip manual file placement when using this master.

## Prepare the gateway

Use an Ubuntu 26.04 IPv4 gateway with systemd, Python 3, Unbound, nftables, OpenSSL and iproute2. Keep it separate from the NetBranch coordinator, which owns its own firewall. Use a free LAN address on TCP 443. Check for wildcard listeners. The private link is limited to the gateway's /24 LAN.

1. In a reviewed checkout, copy [entry.toml](entry.toml) to `/etc/nb-auth/entry.toml`. The root-owned directory must be traversable by the service (0755). The configuration and private keys must be root-only (0600). Set `site_manager` to the exact approved HTTPS origin without a trailing slash, approval path or port.
2. Set `private.hostname` and `private.ip` to the desired single-label LAN name under `.lan` and the assigned private IPv4 address. Install a trusted server certificate and its key as `/etc/nb-auth/nb-auth.crt` and `nb-auth.key`. Put the trusted CA certificates in `/etc/nb-auth/ca.crt`. Use 0644 for certificate files. Install only the public CA certificate on clients. Keep the signing key offline.
3. Place the reviewed Caddy executable at `/usr/local/libexec/nb-auth-caddy`, owned by root and executable (0755). Use the [pinned build](../../../third_party/caddy/) or a reviewed compatible build. The script runs the service with a dynamic user and systemd credentials. Keep configuration, keys and binaries outside the checkout.

From the NetBranch checkout, install the private listener and Unbound record together.

```bash
sudo ./setup entry install
```

The private service starts on boot. Clients using the gateway resolver should now resolve `nb-auth.lan`. For other clients configure private DNS or route just this name to the LAN resolver. Open the link and confirm that the browser arrives at the registered manager and shows no inventory before sign-in. A repeat install checks the installed settings and leaves a matching live installation unchanged.

## Enable public access only when needed

Omit `[public]` for a private-only installation. Otherwise edit the same configuration file before opening. The example IP and domain are reserved for documentation.

| Key under `[public]` | Required value |
|---|---|
| `hostname` | A separate public DNS name, with no scheme or port |
| `ip` | IPv4 address assigned to the selected ingress interface |
| `interface` | Receiving interface name on this gateway |
| `port` | Optional integer from 1024 to 65535. Defaults to 9443. Choose a free TCP port. |

Provision the public DNS A record and a matching certificate chain and root-only key at `/etc/nb-auth/public.crt` and `/etc/nb-auth/public.key`. Include the issuer's trust anchor in `ca.crt`. Arrange any required upstream access. The script does not edit DNS providers, NAT devices, cloud policies or other firewall tables.

```bash
sudo ./setup entry open
sudo ./setup entry status
```

Root opens one HTTPS route on the configured IP and TCP port. It installs a blocking rule first, starts the public listener, verifies the socket belongs to that process, then admits traffic on the named interface. Other interfaces remain blocked for that address and port. Existing firewall policy still applies. Check from an authorized external client using the configured DNS name and port. Verify the destination, WAVE sign-in and logout.

```bash
sudo ./setup entry close
```

Close blocks the port, stops the temporary listener and removes its own nftables table. The private link stays live. Close uses the saved active address even if the configuration was edited. Close before changing settings, renewing the public certificate, upgrading the helper or reapplying the WAVE firewall. Reopen to use the new settings. A reboot also ends public access. The commands never enable persistent public startup.

If activation fails, check `journalctl -u nb-auth -u nb-auth-public`, `sudo nft list table ip nb_auth_entry` and `sudo unbound-checkconf`. Fix the reported conflict before retrying. The script preserves an unrecognized firewall table for operator review. Never flush the host ruleset.
