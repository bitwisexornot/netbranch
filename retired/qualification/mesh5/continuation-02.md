<!-- continuation-02.md|docs/mesh5/continuation-02.md|rev 5.0.0 -->

# Revision 02 qualification record

27 December 2026. Both branches remain drafts. All 24 [gates](acceptance.json)
remain open. Q04, Q21 and Q22 have no integrated run. The 100-namespace,
transition, database promotion, cache promotion and Qt runs in the
[previous record](qualification.md) were not repeated. Their measurements
do not establish current 100-site operation.

[Selected guest results and input hashes](endpoint-02.json) retain the failed
attempts. Only the last, narrower kernel run had a successful overall
exit. No single run qualified the entire package.

## Focused checks

Host builds were separated from installed checks. Debian 13.8 ran in a
disposable QEMU TCG guest with two vCPUs and 3,328 MiB. All identities,
addresses and authorities in these checks were fixtures.

| Boundary | Observation | Limit |
|---|---|---|
| Coordinator | PostgreSQL 17.12 prepared 81 coordinator and four event statements. A rollback exercise checked acknowledgement, duplicate handling, member binding and station state. | No live multi-authority failover. |
| Distribution | `TestAuthenticatedTopologyExchange` exchanged a signed plan and receipt over loopback TLS with a synthetic grant. Bad peer and pin checks passed. | No deployed public endpoint or real grant issuer. |
| Endpoint | Protected state, profile pinning, publication continuity and resolver boundary checks passed. A package installed three disabled units. Initializing twice was refused. A disconnected human service answered only the selected UID. | The role checks used an intermediate package. Station and machine enrollment remain open. |
| DNS | The final resolver check read the protected parent, both forwarder addresses and the withdrawn child, then confirmed removal. | Dedicated Unbound instance, no live site query. |
| Kernel | The guest installed and renewed an actual WireGuard interface, checked the private service route and source on both serials and confirmed interface removal in 2.72 seconds. | Synthetic plan and local TEST-NET destination. No remote handshake, application or traffic claim. |

## Reproduce the focused guest checks

Build the routed tests on the Linux host from the NetBranch checkout.
Transfer the binary with the endpoint package into a fresh isolated guest
with no real users or enrolled services. Follow the endpoint package guide.
Select the dedicated local resolver and protect `wavenet.lan` before testing.
The tests change the kernel firewall and private DNS. Discard this guest
after the run.

```sh
# Build on the host
go test -mod=readonly -c -o /tmp/mesh-routed.test ./client/internal/routemanager/routed
# Run only inside the disposable guest after copying the host build
ip address add 192.0.2.10/32 dev lo
/tmp/mesh-routed.test -test.v -test.run '^Test(ResolverGuest|ManagedLeaseGuest)$' -mesh-dns-guest -mesh-agent-guest
```

Unbound initially could not read the ephemeral include under AppArmor.
Provisioning now loads two local read permissions. The running daemon
emitted `IN forward +i` with the two addresses. Strict parsing now accounts
for the marker and still rejects an unexpected action or extra destination.
These were separate failed attempts before the positive resolver readback.

## Host package identities

Go 1.26.12, Linux amd64, packaging epoch `1767225600`. Each SHA-256
identifies a host product, not a release signature or a full installation.

```text
11f160f6a8454d8dac1f80a997b66282bfa846602632ada403845ec525d5bdfe  netbranch-mesh-agent_5.0.0_amd64.deb
7281a93469786a7902d47fab9cf576cfb0cf7782d714f838bd34f3a2cd07c547  netbranch-mesh_5.0.0_amd64.deb
c05780845061d6a573280ec654f0f1632c7a7f87906e2c5350a151d22bdfa6fe  netbranch-request_5.0.0_amd64.deb
```

The first interface installation stopped before private key assignment.
Debian created the WireGuard device without the requested alias. The
agent now checks the fresh device index, name, link type, administrative
state and absence of a prior alias. It sets the installation alias
explicitly and verifies ownership again before applying secrets or routes.

The Debian package is for one dedicated role per host. Service startup is
opt-in. Host forwarding, service LAN return routes, firewall policy and
choice of the dedicated resolver remain operator responsibilities. The
selected entry, login authority and application target can all differ.
Network admission never creates a local application account.

Remaining work includes independent authorities and actual user sessions,
credential rotation, real A/B selection, loss and recovery, negotiated
Signal and Relay paths, sustained multiport service sessions, consented
device and audio integration, signed fleet rollout and full capacity
measurements. Review the [catalog](acceptance.json) before enabling any
release process.
