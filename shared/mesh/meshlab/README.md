<!-- README.md|shared/mesh/meshlab/README.md|rev 5.0.0 -->

# Isolated routing fixture

Build the integration test on the approved build host during a build window.

```sh
go test -c -tags=integration -o /absolute/staging/mesh-matrix.test ./shared/mesh/meshlab
```

Copy the binary into the disposable QEMU guest. Run only as root inside that guest, with the existing root-owned mode 0600 lab marker at `/run/netbranch-qemu-stage01`. Load the guest's WireGuard, bridge and veth kernel support first. The test checks the VM, network and mount namespace boundaries and requires only loopback in the new parent network namespace.

```sh
unshare -mn --mount-proc /absolute/staging/mesh-matrix.test -test.v -test.run '^TestKernelMatrix$' -test.timeout=5m -mesh-sites=4
```

The test creates disposable namespace handles and kernel WireGuard devices. Each station uses a unique key and a distinct simulated public name, service network, client return network and underlay address. The first station also runs a test-only datagram relay for the selected pair. The relay sees encrypted WireGuard datagrams. It accepts only the two synthetic UDP endpoints. No public connection is required.

The fixture loads the production planner's allowed prefixes into the kernel, then exercises both directions of all station pairs. It checks nonces and original IPs over TCP and UDP, including a client-source UDP request. It switches the same WireGuard keys from the fixture relay to a direct endpoint, forces fallback and restores the direct endpoint. The fixture drains TCP shutdown at phase boundaries and uses a separate small bidirectional nonce exchange to establish the selected path before measurement. It verifies each peer’s observed endpoint and handshake. During direct measurement the relay cannot forward traffic. It continues to count arriving large datagrams, and any such datagram fails the direct check. The fixture also inspects the selected kernel routes, peer keys and traffic counters. It withdraws one station and checks all surviving ordered UDP service paths. All test resources disappear with the namespaces.

For a larger **routing-only** experiment select `-mesh-sites=100` and a suitable guest timeout and resource allocation. The matrix emits one progress line per unordered pair, then aggregate coverage and withdrawal counts. Record the actual completed count and guest resources.

The test directly supplies synthetic underlay endpoints and uses the single-central fixture profile. It does not start Management, the WAVE authority, service DNS, production ICE, Signal, Relay, a second central member, a physical LAN or the endpoint authorization service. Its static fixtures do not renew live grants. An installed C100 result requires those separate systems, concurrent Exchange work and independent packet evidence.

## Direct UDP and TCP coverage

This second test keeps 100 isolated kernel interfaces active together.
It uses a rotating round-robin schedule to give each socket one partner at
a time. It sends a fresh 1,200-byte challenge in each direction, checks the
reply, and reads back both peer endpoints, handshakes and byte counters.
The 99 rounds test 4,950 unordered pairs, or 9,900 directed paths. The
four-site test above is still required for transitions. Add the
`-mesh-tcp` flag to also exchange a client-source UDP nonce and a
TCP service nonce in each direction, verify addresses and drain both FINs.
The TCP probes run on namespace-bound OS threads, one per active pair.

Provision the disposable guest with a large enough file descriptor limit
and neighbor cache. One simulated underlay on a single Linux kernel must
retain neighbors for every virtual station. The defaults on the Debian 13
guest exhausted the shared cache in round 11. These values belong only to
this isolated lab, never to a deployed station. Set them in the guest's
initial network namespace before entering the private test namespace.

```bash
ulimit -n 32768
sysctl -w net.ipv4.neigh.default.gc_thresh3=32768
sysctl -w net.ipv4.neigh.default.gc_thresh2=24576
sysctl -w net.ipv4.neigh.default.gc_thresh1=16384
unshare -mn --mount-proc /absolute/staging/mesh-matrix.test \
    -test.run '^TestDirectCoverage$' -mesh-sites=100 -test.parallel=12 -test.timeout=30m
```

Retain stdout and the test binary SHA-256. A complete run has a DIRECT_READY
record, consecutive DIRECT_ROUND records, exactly one DIRECT_STATION per
namespace and one terminal DIRECT_PASS. The station IDs are generated per run.
Run `python3 report.py <serial-log>` on the host to validate these records and
obtain a JSON summary. The pair list is derived from the checked schedule.
Durations are round durations measured in the guest, never per-flow latency.
Neither test measures installed application authorization, production ICE,
DNS, or full C100 behavior.

## Coordinator interruption and direct connections

Both checks use the integration binary built above, a fresh root-owned
guest marker and loaded modules. Give each check a separate disposable
parent namespace. Do not reuse stale synchronization files.

```sh
unshare -mn --mount-proc /absolute/staging/mesh-matrix.test \
    -test.v -test.run '^TestCoordinatorCutover$' -test.timeout=90s
```

This fixture creates four kernel namespaces. Two represent separate
gateway members of a single HA central site. The other two represent
independent remote sites. HTTPS listeners on the central members have
distinct temporary certificates and names under `mesh.test`. Resolution
uses an isolated mount of a generated hosts file. The listeners implement
only readiness and the signed, TLS-bound peer identity. The production
coordinator selector and topology client must authenticate A, reselect B
after A closes and enter outage mode when B closes. The test checks the
five-to-ten-second recovery deadline, attempts an early selection after
restarting A, verifies no readiness probe reached A early and requires
authenticated selection of A at the scheduled probe.

Two pre-established TCP connections carry increasing, nonce-bearing
records in opposite directions, each followed by a client-source UDP
round trip on a separate socket pair. The target interval is 100 ms.
A missing reply, incorrect sequence, endpoint mismatch or timeout fails
the run. The test never redials. Each stage requires new progress in
both directions and checks the direct route, peer endpoint, handshake
and counters. Retain the `CUTOVER_STAGE`, `CUTOVER_STREAM` and
`CUTOVER_RECOVERY` records, the terminal `COORDINATOR_CUTOVER_PASS`
marker and the Go test result. Selection time measures the selector call.
The outage-to-recovery time includes the final traffic observation.

### Synchronization with installed coordinators

For a guest running two separate installed coordinator processes, the
guest driver may run the following check as a concurrent child. The
driver must wait for completion, verify the marker and inspect the test
exit status. A skipped test produces no success marker.

```sh
unshare -mn --mount-proc /absolute/staging/mesh-matrix.test \
    -test.v -test.run '^TestInstalledCutover$' -test.timeout=110s \
    -mesh-installed-cutover
```

Use a fresh guest with all four paths absent. The driver creates its
markers as ordinary root-owned files with mode 0600 in the shared guest
`/run`. The test allows 100 seconds for driver progress.

| Phase | Responsible process | Evidence |
|---|---|---|
| Initial | Test | Creates `/run/nb-lab-ready` after traffic succeeds on both paths. |
| Interruption | Driver | Stops A, verifies the stop and creates `/run/nb-lab-a-down`. |
| In progress | Test | Creates `/run/nb-lab-between` after fresh TCP and UDP progress in both directions. |
| Takeover | Driver | Waits for the preceding marker, proves B has taken over and creates `/run/nb-lab-b-done`. |
| Final | Test | Requires fresh traffic on the original sockets, prints both stream summaries and emits `INSTALLED_CUTOVER_PASS`. |

The direct paths use the production planner's synthetic, preconfigured
WireGuard peer tables. The installed-process test coordinates the
timing of a separate data-plane fixture with the application's own
failover checks. Neither test renews an agent grant, installs the endpoint
lease guard or proves continued permission after expiry. No public DNS,
real accounts or production deployment is needed for either check.

For a verbose run, check the corresponding serial log with
`python3 -IB cutover_report.py coordinator /path/to/serial.log` or
`python3 -IB cutover_report.py installed /path/to/serial.log`. Each log
must have exactly one run of the selected case. The reporter checks phase
order, per-direction progress, the final acknowledgment and datagram totals,
the success marker and the Go result. It fingerprints only the parsed
traffic records. Verify the binary, guest exit status and the application's
own readiness and promotion evidence separately.

## Negotiated transport and session continuity

Build the same integration binary as above, place it at
`/opt/devices/path.test` and copy `run-guest` beside it. Run
`bash /opt/devices/run-guest` as root in a disposable Debian guest.
The script loads the kernel modules and creates new network and mount
namespaces. Require the six ordered `TRANSPORT_STAGE` events,
`TRANSPORT_PASS`, a passing Go result and a zero exit status.

The two remote gateways share a demand table. Sixteen concurrent lease
requests for the same station pair must cause a single negotiation.
`transport.Begin` creates a one-use challenge for each station. Each
encrypted Signal offer and answer binds the operation, both station keys,
the network, pair, assignment generation, deadline, MTU and candidate.
The peer must return the challenge and repeat its own candidate. The
caller supplies the permitted remote underlay prefix. A returned host
address is eligible for probing. The path selector additionally requires
two successful periods of bilateral WireGuard traffic and checks that no
large datagrams traversed either relay during the direct measurements.
The fixture configures an interface MTU of 1380 and sends 1200-byte
datagrams. It does not measure the path MTU.

The same two TCP connections and UDP socket pairs carry the six stages.
The first relay carries encrypted traffic before negotiation. Removing the
first Signal member must leave the negotiated direct path operational.
A pair of precise underlay blackhole routes then interrupts direct UDP.
After observing the outage, the test selects the first relay. It closes
that relay and verifies loss again before selecting the second relay.
Removing the temporary routes allows the second Signal member to carry
a fresh exchange. An answer from the first exchange must be refused.
The fixture advances the inventory generation to withdraw a remote site.
It checks stale lease refusal, route removal, a failed send and traffic in
both directions between the remaining remote and central stations.
The test reports selected checkpoints on the original sockets. It does
not establish a continuous loss rate or a production outage bound.

The isolated peers use the generated Signal gRPC streams over TLS 1.3,
the existing peer boxes, Relay v2 transport message framing over dedicated
test UDP sockets and actual Linux WireGuard. The test provides the two
Signal and Relay members, controls the timing of failover and supplies
the authorized plans and peer roster. The negotiated host-candidate
payload is specific to this routed pair implementation. This experiment
does not establish compatibility with an ICE client, NAT traversal,
production Signal registration or Relay admission, QUIC, WebSocket
transport, automatic installed-agent switching or distributed persistence.
