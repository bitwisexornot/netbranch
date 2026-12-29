<!-- ENDPOINTS.md|installers/native/mesh/ENDPOINTS.md|rev 5.0.1 -->

# Dedicated Ubuntu 26.04 or Debian 13 endpoint

Install the signed-off build on a new, dedicated Linux amd64 guest. Select
one role per network namespace. The services require a single matching
profile in `/etc/netbranch` and share exclusive ownership of the resolver.
Unbound, systemd, logind for attended sessions, iproute2, kernel WireGuard and nftables are required.
Preload the kernel modules through host policy before starting the service.
A machine with unrelated DNS overrides or a second endpoint agent is outside
this installation profile. Do not use it as a general-purpose workstation
installer. The service does not install a default route or alter forwarding.

1. Verify the build manifest independently. Install the distribution dependencies
   and the agent package. Check the root-owned payload before provisioning.

   ```
   dpkg -i ./netbranch-mesh-agent_5.0.0_amd64.deb
   (cd / && sha256sum -c /usr/share/doc/netbranch-mesh-agent/SHA256SUMS)
   ```

2. Configure the local Unbound daemon on 127.0.0.1 with the package's protected
   UNIX control socket at `/run/unbound.ctl`. Preserve public recursion or
   approved underlay forwarders. Run `netbranch-mesh-resolver wavenet.lan` as root, replacing
   the sample argument with the approved private parent or parents. The
   helper creates `/etc/unbound/unbound.conf.d/netbranch.conf`, checks the
   configuration, restarts Unbound and verifies the static zones. It also
   installs `/etc/tmpfiles.d/netbranch-dns.conf`. On each boot systemd
   recreates the empty root-owned include directory before Unbound starts.
   Keep this rule with the static parent zones even if all agents are
   disabled or the package is removed. On systems
   with AppArmor enabled it adds two read permissions to the local Unbound
   policy and reloads it. An existing differing file causes refusal. Run
   only before activating an endpoint. The helper leaves a failed
   installation closed for inspection and does not edit `/etc/resolv.conf`. Each private
   parent, for example `wavenet.lan.`, gets exactly one static local zone.
   Every site is a distinct child, for example `chicago.wavenet.lan.`.
   Use lowercase, fully qualified names and keep the final include. Protect
   the file and its parents from non-root writes. Verify any local mandatory
   access policy permits Unbound to read `/run/netbranch-dns/*.conf` and
   TCP and UDP to the approved resolvers. Never enable remote control on the
   public entry address.
3. Confirm `unbound-checkconf`, reload Unbound and verify that private
   children return negative responses without a grant. On this dedicated
   guest configure `/etc/resolv.conf` with only `nameserver 127.0.0.1`,
   disable DHCP resolver replacement and search domains, and use the normal
   local files and DNS host lookup order. Disable independent resolver
   bypasses under workstation policy. Keep the guard installed during outages,
   service removal and reboot. Verify public entry and both coordinator names
   still resolve independently.
4. Provision the identity using `AGENT.md` from the installed package.
   Do not copy identities from another device. Apply the approved root-only
   TOML and keys. For a station only, separately configure IPv4 forwarding,
   the LAN return routes and the exact approved WireGuard UDP ingress. Open
   ordinary SSH only through the site's independent firewall policy.
5. Start the selected service. For example, `systemctl enable --now
   netbranch-human-client.service` starts the local attended agent. The other
   units are `netbranch-machine-client.service` and `netbranch-station-agent.service`.
   A running process does not imply an enrolled peer or working route.
   Inspect the service status and expiry, then verify both DNS transports,
   tunnel counters, the real application and the return path on this build.
6. For retirement, revoke authorization and confirm receipt before stopping
   and disabling the relevant unit. Retain the kernel denial, protected
   namespaces and identity history until decommission is verified. Never
   delete the site's root DNS guard simply to restore public resolution.
   A drained member may be removed with `dpkg --remove netbranch-mesh-agent`.
   The package leaves operator-managed credentials, pins and state in place.

## Resolver and desktop contract

Unbound receives only the managed zone fragment. It never forwards a private
query to the public fallback. The fragment uses distinct pairs, no upstream
cache for private forwards and negative local zones on withdrawal. The agent
checks the live local zones and forwarders before publishing the map. The
permanent static parents cover missing children. A daemon crash can leave
the last Unbound configuration active until reload. Kernel deadlines remain
authoritative for private packet admission. Stop the service and reload
Unbound before changing the protected parent set or repairing resolver drift.

The status snapshot `/run/netbranch/human-client/network.json` describes a
single applied map. It is a root-controlled observation scoped to the
attended operator. The application must check `network_id`, assigned IPv4
`address`, `interface`, `generation`, `serial` and exclusive Unix `deadline`.
Select the desired application `site_id` in `sites` and check `private_zone`,
`service_prefix`, both `resolvers` and exclusive `until`. Neither this file
nor a DNS answer establishes application identity. Do not publish bearer
credentials in the projection or use a routing grant as an application login.

## Loss of central service

Each running agent owns recovery. No cron job or external watchdog is
needed. Configure distinct origins for HA. See the agent guide for
`[local]` and the recovery state fields. Provision only the station's
own directly connected WAVE hosts in that table. Test name resolution from
the intended LAN before relying on it. The station can continue to use its
local WAVE services through a prolonged control outage. Remote connectivity
requires valid network authority and expires independently of the retry
timer.
