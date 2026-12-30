<!-- FIREWALL.md|installers/native/FIREWALL.md|rev 4.0.2 -->
# Ubuntu packages and central IPv4 firewall

The [C++20 installer](netbranch-install/README.md) derives the service
policy from the same recipe used to generate the units. The operator
does not have to maintain a separate list of firewall ports. Review
`sudo ./setup plan /root/central.toml --json` from the checkout root and the rendered
[`firewall.nft`](../../examples/installers/generated/firewall.nft)
before activation. Rendering and staging do not change live firewall rules.

## Prerequisites by phase

| Phase | Packages or external inputs |
| --- | --- |
| Checkout and compiler bootstrap | `./setup build` as an ordinary user checks ca-certificates, coreutils, curl, git, g++, make, libssl-dev, openssl and python3. Supply git and ca-certificates to clone first. |
| Source build | build-essential, git, pkg-config, ca-certificates, curl, coreutils, tar, gzip, openssl, libssl-dev, passwd, python3 and systemd. See the [Go and Caddy input requirements](netbranch-install/CONFIGURATION.md). |
| Linux activation | iproute2 and nftables. An endpoint also needs wireguard-tools, kmod, dns-root-data and unbound. Workstations also need libpam-systemd, dbus and systemd. |
| Managed HTTPS | wget for obtaining Caddy source when absent. The public DNS record, ACME email and ZeroSSL EAB credentials are operator inputs. |
| Central DNS | Signed PowerDNS Auth 5.1 repository, pdns-server, matching pdns-backend-pgsql and postgresql-client. The writer, database, role, TLS CA and current HA fencing are site resources. |

The bootstrap and installer check installed Ubuntu packages and install
missing prerequisites with APT over IPv4. The dedicated DNS helper
selects and verifies matching PowerDNS versions after adding the signed
repository. APT is instructed to avoid removals and recommended packages.
For endpoints the installer explicitly requests `dns-root-data` so the
default Unbound validator can load the DNS root trust anchor. Include it
with `unbound` when provisioning offline.

A temporary runtime mask prevents a package startup under the stock DNS
configuration. The helper refuses a conflicting PowerDNS service owner.

Use `./setup build --offline` and the recipe's offline dependency
mode only with a prepared host. Confirm all phase requirements before
disconnecting. Missing runtime packages stop activation. Supply OS packages separately.
For managed HTTPS provide the pinned Caddy archive, either beside the
Go proxy in `sources/` or at the configured location. Build packages and
service accounts may remain if deployment subsequently stops.

## Central inputs and ownership

| IPv4 input | Installer behavior |
| --- | --- |
| TCP 80 and 443 | Managed Caddy only. Require free ports and no active or enabled WAVE Caddy or CLI Portal. With `https_mode = "existing"`, the existing proxy owner manages ingress. |
| UDP 3478 | Relay STUN on central hosts. |
| TCP 33073–33075, 33080, 33090–33092 | Management, Signal, Relay and metrics. Keep listeners local and drop new non-loopback traffic. |
| TCP and UDP 53 | Only when `dns_enabled`. Restrict the local destination to `172.16.N.254` on central site 0 or 1. Accept only the configured site address ranges and the private overlay. |
| Central resolver | WAVE owns recursive DNS on `.253`. NetBranch leaves that address alone. |
| PostgreSQL | NetBranch opens no inbound database port. Authorize outbound TLS to the configured private writer separately if local egress is restricted. |
| Join | No central listener or NetBranch central firewall table. The endpoint and any site gateway keep their own local policy. |

A count of 255 includes `172.16.0.0` through `172.16.254.255`. It excludes
`172.16.255.0/24`. The overlay uses `100.64.0.0/10`. The source address
rules rely on the site's ingress filtering and route ownership. DNS
updates additionally require the site's own TSIG and gateway address.
See the [authority contract](../../docs/installation/central-sites.md).

The installer owns one nftables table, `ip netbranch_site`, marked
`netbranch-installer-v4`. Only its input chain is hooked, at priority
−10 with an accept policy. It leaves unrelated ports, SSH policy, NAT,
forwarding and other tables unchanged. No rule flushes a host ruleset.
The table may coexist with the two WAVE tables `ip wave_site_lan` and
`ip wave_site_edge` bearing the exact `wave-installer-v4` comment.
The optional local agent maintains its own `ip netbranch_lease` table.
It must bear the exact `netbranch-installer-v4` comment. Central restart
and rollback preserve this table, including live lease changes.
A different hooked IPv4 owner, legacy filter, active or boot-enabled
firewall manager, occupied endpoint or existing managed unit stops the
installation. The default Ubuntu UFW boot unit is tolerated only when
its policy is disabled and no conflicting hooks remain. Preserve existing
policies and resolve ownership before retrying.

## Boot and failure handling

1. The central runtime must pass its configuration and capability checks
   before activation. Preflight checks ownership, listeners and the exact
   batch with `nft --check`.
2. Systemd runs the staged helper in
   [netbranch-firewall.service](../../examples/installers/generated/netbranch-firewall.service).
   A [dependency drop-in](../../examples/installers/generated/95-netbranch-firewall.conf)
   orders each selected managed service after the policy. The kernel
   creates the table and rules as one transaction.
3. The helper stores a [boot receipt](../../examples/installers/generated/active.json)
   in `/run/netbranch-firewall/active.json`. It records the table handle and
   digests of the live policy and root-owned rule file. Replay requires
   matching state. Stopping the helper alone leaves the policy in place.
4. Startup failure stops and disables the newly managed units before
   removing only the matching table by its handle. Changed state, failed
   service stops or missing evidence require operator review. Inspect
   `sudo nft -a list table ip netbranch_site`, the service journal and
   `sudo ./setup status` from the reviewed checkout root. The rollback does not remove
   Ubuntu packages, accounts or database state.

The [isolated guest tests](../../tests/installers/README.md) exercise
real traffic in temporary network namespaces. Full service deployment
also requires the v6 runtime and WAVE integration described in the
[installer guide](netbranch-install/README.md).
