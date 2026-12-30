<!-- RUNBOOK.md|docs/operations/RUNBOOK.md|rev 1.1.2 -->
# Operate NetBranch

## Protocol 6 on Ubuntu 26.04

Run `./setup` as an ordinary user and choose `status` to inspect the primary installation. For a first installation or an interrupted deployment choose the [corresponding host task](../../installers/native/netbranch-install/README.md#guided-installation). Keep the original files for any resume. Use the following commands for scripted checks.

1. Use `./setup build` as an ordinary user in a reviewed checkout and follow the [source installer](../../installers/native/netbranch-install/README.md). Check the active role with `sudo ./setup status --json`. Append `--companion` to check a central host’s local agent. Compare its revision to the release inventory. Inspect service-specific logs without copying private inputs.
2. On Central, verify the [database owner and runtime separation](../../management/server/mesh/v6/README.md). Test `curl --fail http://127.0.0.1:33080/readyz`, then verify the [public HTTPS route](../installation/managed-https.md) and sign in to Site Manager. Confirm the [WAVE sign-in and read grant](../../installers/native/netbranch-install/README.md#verify-the-wave-connection) and expected organization before changing the All policy or issuing invitations.
3. On endpoints inspect the [current agent](../../client/internal/meshagent/v6/README.md) and the assigned address. Check `ip -4 route show dev netbranch6`. Confirm actual packet delivery and test denial after withdrawal. Verify [site routes](../../tests/installers/site-lan.md) independently from DNS enrollment. A direct peer requires UDP reachability.
4. For a planned writer handoff, fence writers, confirm standby replay, stop the old writer and verify that it cannot accept writes. Promote exactly one replacement. Check writer TLS identity, DNS update acceptance and Management database access. Reconnect, confirm the same network, peers and policy and issue a fresh test enrollment before resuming traffic. A database promotion does not transfer a public listener.
5. Keep prior release files and receipts. Use `sudo ./setup upgrade DIR` with the absolute staged release directory only after checking schema compatibility. Use `rollback` to restore binaries. Restore a database solely under a separate reviewed recovery plan. Keep enrollment keys, DNS signing material and ACME state outside routine logs and source control.

### Review a Site Manager change

Open [Site Manager](../../management/server/mesh/v6/README.md#use-site-manager). Check the signed-in identity and scope, then verify the intended address in **Devices**. Inventory counts cover at most 500 entries. They do not establish availability. Use the agent checks above for live access. Before removing a gateway, check the LAN dependency and confirm its replacement plan.

After interrupted authentication, open **Pending approval** if present. Review the saved request before choosing **Resume approval** or **Discard change**. If a request may already have committed, check its receipt before repeating it. A consumed invitation is never redisplayed. End the browser session with **Sign out**.

### Recover the selected role

If `status` returns `commissioning-interrupted`, retain the original
recipe, enrollment files, release and receipt. Correct the reported
prerequisite and use `sudo ./setup resume-install /root/central.toml`,
substituting the original join file on an endpoint. For a companion
agent, append `--companion` to the agent's resume command. An already
completed deployment with damaged binaries uses `repair`. Follow the
[upgrade and recovery checks](../../installers/native/netbranch-install/README.md#6-upgrade-or-roll-back-binaries)
before switching any other host.

## Protocol 5 sites

## Commission a fresh host

Use Ubuntu 26.04 amd64 with systemd. Debian 13 Trixie amd64 remains
supported. Select a role in the [installer guide](../../installers/README.md).
Start with a fresh host, fresh databases and independent service identities.
A previous deployment's state cannot be imported into this contract.

1. Record the intended network and cluster, issue separate member TLS
   certificates, approve the issuer and service scopes, check clocks, and
   verify the host can reach its configured database, issuer and HTTPS names.
   Back up the enrollment records outside the guest.
2. On the build host create the [native packages](../../installers/native/mesh/README.md).
   Authenticate the release manifest separately and check the installer
   and selected package before moving them into root-owned directories.
3. Make a private copy of the [appropriate example](../../examples/installers/).
   Run `./install profiles`, then `./install plan /root/commission.toml`.
   Check the network, topology, role and dependency source. Run `check`
   and `install` with the same path. Preserve the manifest and package for
   later checks.
4. For control-only deployments omit signing inputs. For routed networks
   provision the topology signing key and publish its reviewed public pin.
   Use [initial trust and database provisioning](../identity/IDENTITY_TRUST.md)
   on a single coordinator or member A. Use the reviewed `bootstrap-plan`
   and one-use approval before `bootstrap`. An HA member B joins the same
   installation with its own origin and TLS key. It never bootstraps.
5. Switch to distinct runtime database principals. Remove bootstrap proof
   and owner credentials. Run `configure`, `activate` and `status` against
   the same commissioning file. Verify all required reader streams before
   approving the first site.
6. Reserve nonoverlapping service and client ranges in Site Manager. Follow
   the [site lifecycle](../identity/WAVE_LOGIN.md#commission-and-retire-sites)
   and [endpoint setup](../../installers/native/mesh/ENDPOINTS.md). Generate
   key material locally with `init`, install the private DNS guards with
   `resolver`, then commission one gateway, attended endpoint or machine per
   host. Review the enrollment request before activating the service. A
   station needs an approved UDP ingress rule, IPv4 forwarding and return
   paths. Do not give a second resolver or tunnel manager control over it.
7. For a signing request use `request` and `accept` on the destination. Keep
   the issuing key offline. Enroll each [local service](../../installers/native/mesh/ROLES.md)
   independently. A mobile assignment or fleet updater does not give a
   host network access.

## Check effective operation

Run the commands applicable to the selected role as root. Keep output
containing identifiers and endpoint details in the protected site record.

```sh
./install status /root/commission.toml
systemctl is-active netbranch-readers.service netbranch-mesh.service
runuser -u netbranch-mesh -- netbranch-mesh status /etc/netbranch/mesh/coordinator/runtime.toml
journalctl -u netbranch-readers -u netbranch-mesh --since '15 minutes ago'
```

For a station, substitute its actual service and profile when checking a client.

```sh
systemctl is-active netbranch-station-agent.service unbound.service
netbranch-mesh-agent -config /etc/netbranch/station-agent.toml -action status
unbound-control -s /run/unbound.ctl list_local_zones
ip -4 rule show
ip -4 route show
wg show all latest-handshakes
```

Check the exact configured HTTPS origin, TLS chain and both `/v5/live` and
`/v5/ready`. Compare the assignment, issuer, acknowledged reader cursors,
signed plan revision and expiry with the intended installation. Resolve a
private name, reach its approved application, verify the return path and
confirm an unauthorized path is refused. Check counters on both gateways.
The [attended client](../../client/internal/meshagent/README.md#connect-an-attended-user)
also requires an unlocked local session and a peer-bound grant.

## Recover without losing committed state

| Symptom | Action and exit condition |
| --- | --- |
| Lost administrative response | Keep the operation ID and digest. Use `operation.status` at a healthy origin with a new approval. Compare the returned digest before any retry. |
| Reader unavailable | Check issuer fingerprints, clock, TLS, trust history and stream cursors. Resume the original stream and wait for acknowledgement before restoring admission. |
| A or B is down | Check the surviving origin against the same network and stores. Preserve distinct member identities. Validate endpoint traffic and lease expiry, then repair and recheck the failed member. |
| All coordinators unreachable | Keep the agent running. It probes every 5–10 seconds with jitter. Existing permissions expire at the signed cutoff. Verify private DNS and route withdrawal, then require a fresh plan after recovery. |
| Database writer lost | Fence the former writer before promotion. Restore the same installation, receipts, trust history, issuer cursors and outbox. Confirm one writable primary, then start readers and coordinators. Reconcile ambiguous operations before resuming writes. |
| Uncertain machine enrollment | Preserve identity and checkpoint files. Use the [recovery procedure](../../client/internal/meshagent/README.md#register-unattended-roles). Never generate a second identity to bypass an unresolved registration. |
| Bad package or profile | Drain the member and stop affected units. Keep the original package, service configuration, committed store identity and checkpoints. Correct the staged input or reinstall a verified same-contract package. Verify status, admission, DNS and traffic before reopening. |

## Backup and retirement

Back up both databases together with their recovery position, authorization
history, signed enrollment records, offline recovery material, current
configuration and the authenticated build manifest. Keep service-private
keys under their assigned custodians. Rehearse a restore into an isolated
network with original writers fenced. Check identity, database timelines,
reader floors, outstanding operations and audit delivery before reconnecting.

Withdraw services, resolve assignments, drain traffic, confirm gateway
isolation and retire the site in Site Manager. Disable units and follow the
[package removal procedure](../../installers/native/mesh/README.md#recovery-and-removal).
Preserve reserved keys, DNS guards, tombstones and audit records. Plan
issuer revocation separately and retain a second authorized administrator
until the withdrawal has been confirmed.
