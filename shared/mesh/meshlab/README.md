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
