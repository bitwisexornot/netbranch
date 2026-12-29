<!-- README.md|installers/README.md|rev 5.0.0 -->
# Install and commission NetBranch 5.0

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
| [packaging](packaging/) | Separate packaging hooks for desktop and distribution maintainers. The native 5.0 deployment uses the six roles in [roles.json](native/mesh/roles.json). |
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
