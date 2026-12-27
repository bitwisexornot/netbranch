<!-- qualification.md|docs/mesh5/qualification.md|rev 5.0.0 -->

# Qualification checkpoint for WAVE 14.0.0 and NetBranch 5.0.0

**Current scope** is defined in [revision 03](continuation-03.md) and
the [engineering catalog](acceptance.json). Older field objectives are
historical context. They do not block engineering acceptance.

## Historical qualification record

**Draft only.** The agreed contract is `netbranch-5.0`, protocol and schema 5.
No integrated acceptance gate is closed. Each result below describes its own
executable and fixtures. The [catalog](acceptance.json) lists the missing
conditions for each Q01–Q24 decision. Rebuild and rerun affected checks after
any change to code, packaging, input profiles, trust, schema or test logic.

See [revision 02](continuation-02.md) for the current packages and focused
guest checks. The measurements below apply to their original inputs.

## What the runs established

| Scope | Observation | Limit |
|---|---|---|
| Q01, Q20 | Two clean NetBranch source copies produced byte-identical Debian archives with the same build timestamp. Both executables also matched the previously installed package binaries. | A second independent full WAVE build, additional roles and all notices remain open. |
| Q02 | The managed Wavenet build produced the controller and recovery helper. Both standalone staging passes agreed on the manifest. Occupied destination and unsafe permissions were rejected. | Local lab hashes were used for validation. No production approvals or independent rack login. |
| Q03–Q06, Q16 | A fresh coordinator bootstrapped twice with the same operation. One issuer, two feeds, test JWKS and synthetic WAVE session rows exercised native decisions, Site Manager assets, list, reserve, rename, lookup, stale revision, spent approval (409) and demotion (403). | One live origin in the first trial. No browser login or independent site stores. |
| Q07–Q08 | Native Exchange and the production Go transport handled a current snapshot, repeated acknowledgments, an invalid contract and restart. Two polls overlapped on distinct workers. Four ACK requests produced two receipts across two runs. | This is a two-request concurrency check. Completion times of 750 and 756 ms on TCG give no fleet throughput guarantee. |
| Q09–Q10 | In a four-namespace guest all 12 ordered paths carried TCP and UDP through fixture relay, direct, fallback and restored direct. All six surviving service UDP paths passed after one station was removed. | Test relay over synthetic endpoints. No production ICE, Signal, DNS or WAN measurement. |
| Q11–Q13 | Five operations matched five outbox deliveries and five independent audit rows after a cold PostgreSQL restart. Isolated kernel deadline and machine binding tests passed. | A database restart does not prove promotion safety or a complete client lifecycle. |
| Q14–Q15 | Five destination inventory cases and a subscriber role check passed. | No claim of an installed guest session reaching the complete remote application suite. |
| Q17–Q19 | Synthetic timing, handoff, separate consent, metadata, signed update, interrupted activation and canary tests passed. | Device and deployment libraries still need actual agents. No real position, microphone, collector or fleet deployment was used. |
| Q21–Q23 | 100 concurrent Linux network namespaces, one kernel WireGuard interface per namespace. UDP-only trial took 26.613 s. A separate TCP, service UDP and client-source UDP trial took 83.005 s. Both completed 99 rounds and checked 9,900 directed paths. | Timings span ready through peer verification and exclude setup. No 100-issuer measurement, automatic negotiation or central failover at this scale. The 101st site was tested in the planner only. |

The routing fixture used one Debian 13.8 amd64 QEMU guest with four virtual CPUs,
3,328 MiB of memory and software emulation. Fifty disjoint station pairs were
scheduled per round, at most 12 pair tests in parallel. Each station had 99
peer entries. Every direction required the actual echo payload and original
endpoints. The final peer check required authenticated handshakes, direct
endpoints and receive and transmit counters. The JSON paths describe the
validated schedule. They are not individual packet captures or latency samples.

The initial kernel trial saw in-flight relay traffic after endpoint switching.
The corrected harness drains both TCP directions and waits for the path to
settle before measuring. The first 100-namespace attempt exhausted the shared
guest neighbor cache after 1,000 directed checks. Only the disposable guest
had its neighbor thresholds raised. A prior audit fixture still expected a
retired producer. Its replacement checks rejection. A combined trial with
the successful TCP matrix failed a separate Wavenet version assertion because
the fixture supplied the upstream Makefile instead of the managed one. The
combined result stays failed even when component reruns succeed.

The next guest using the managed inputs passed the Wavenet entrypoint,
maintenance restrictions, file permissions and installed checksum tests.
Both the C++ server conformance executable and the Go response parser ran
against the same pinned vectors. The Go checks verified all 15 responses,
four refusal codes and rejection of trailing or request-mismatched bytes.
The fixture SHA-256 is recorded in both catalogs. It covers those examples
only and does not replace schema fingerprints for other APIs.

## Follow-up trials

- **Q05, Q11 and Q16.** Two installed HTTPS coordinators and two reader services
  ran on one 1,280 MiB, two-vCPU Debian guest with separate TLS names, test
  host mappings and one issuer. Both origins became ready. After stopping A
  and waiting 17 seconds beyond its last operation, B made progress on both
  streams, committed the rename and returned A's original receipt. The test
  used a new synthetic session for B. Both origins consumed three decisions
  each. It did not measure automatic discovery or live public DNS.
- **Q12.** The original TLS Redis binding survived a server restart. Five
  operations and five independent audit records matched again after the
  PostgreSQL restart. A separate host test created a synchronous physical
  standby from an isolated copy of that store, confirmed 100 test rows,
  stopped and fenced the first writer and promoted the standby. A new write
  and readback succeeded 261 ms after shutdown began. Both sets of five
  original records remained identical. This is one local promotion without
  active application clients or a network partition.
- **Q14.** The first Qt VM stalled during boot. The next one failed the Qt
  processor check because its emulated CPU lacked BMI2. The same four
  executables passed on two virtual CPUs with QEMU's max model and 3,328
  MiB. The unprivileged, offscreen tests exercised profile and CRL checks,
  four mTLS Audio endpoints, an explicit administrative link, sign-in,
  scoped workbench navigation, shared Notes, private draft recovery, renewal
  and confirmed logout. The test services ran on loopback. The administrative
  test intercepted the launch action. There was no real browser, microphone,
  transcript database, playback session or remote business write. The guest
  reported missing PipeWire support and some test HTTP peers reported closed
  connections. Retain those observations for the live media and transport trials.

The Redis replica trial first failed its one-shot readiness check after promotion. In a fresh run the coordinator returned HTTP 503 while Redis was unavailable. After the original Redis writer was stopped and masked, the promoted TLS replica kept the cluster binding. B completed the rename and lookup, and the promoted process recorded new publications and retained the binding across restart. Only health checks were polled. Service remapping and promotion were manual in one guest.

## Implementation order and remaining work

| Phase | Work in the draft | Next executable boundary |
|---|---|---|
| P01 | Baselines, ownership, optional staging, linked drafts | Build the entire standalone product from a clean independent source and provision an isolated host. |
| P02 | Fresh schema, typed records, TOML, UUIDs, network reservations, stream receipts | Reconcile all schema entry points. Remove obsolete readers and verify current-only package inventories. |
| P03 | Native C++20 listener, dedicated roles and workers, paired session SQL, Go feed and decision transport | Connect actual portal approvals and two live Authority stores. Run rotation, withdrawal, outage and sanitizer suites. |
| P04 | PostgreSQL transactions, Redis coordination and distinct control origins | Verify promotion and fencing with separate fault domains, independent public DNS and data-plane components. |
| P05 | Station signing request, grant and service registration contracts | Install the station agent, bind credentials and require signed application and withdrawal receipts. |
| P06 | Route planner, endpoint validation and Linux installation logic | Join the daemon, private resolver, gateways and direct connection negotiation to the authoritative planner. |
| P07 | Peer and machine binding, timers and lease enforcement | Ship client and gateway packages. Prove real termination following logout, expiration and disconnection. |
| P08 | Subscriber registration path and reviewed multiport inventory | Run the Chicago and Dallas profiles via Denver and independent Wavenet. Include transcript, Audio, Notes, Audit and tunnel loss. |
| P09 | Focused Site Manager, CLI and typed operations | Complete browser authorization, interrupted provisioning, retirement and host firewall enforcement. |
| P10 | Authorized sampling, assignment and ownership rules | Persist and fence serving assignments. Exercise the installed opt-in sensor path. |
| P11 | Correlation and PCM packet checks | Connect private RTSPS and SRTP to the home WAVE collector and measure delivery and cutoff. |
| P12 | Signed manifest and local activation logic | Integrate durable dispatch, role health and recovery with real installed workers. |
| P13 | QEMU fixtures, packaging, isolated PostgreSQL and routing results | Repeat the full paired suite at final revisions, including C100-A through E, plus installed 101st site expansion. |

## Operating consequences

Start with new network records only. No conversion, historical replay or
mixed-version operation is supported. WAVE accounts remain local to their
issuing site. Published sites are intended to be routable from any admitted
entry. Each application must still check its own credentials. A network grant
never grants shell, SQL, transcript, microphone or location privileges.

Each trusted WAVE Platform administrator can affect the entire mesh. A failed
issuer can interrupt its own authorizations despite a healthy coordinator.
No local emergency password or central user directory is provisioned.
Expired grants must close during partitions. Direct connections depend on the
underlay. A relay adds delay and central bandwidth. IP transit exposes the
inner IP packet to the forwarding gateway while opaque relay forwards encrypted
datagrams. Neither coordinator can replace another site's application database.

Keep Dashboard, browser VPN, VNC, embedded SSH, generic proxies, external identity
providers and arbitrary remote commands outside the installable target. Use
explicit firewall policy and ordinary host SSH. Mail and groupware are outside
Exchange. Remaining old source files are a cleanup obligation, never a fallback.
Do not activate a site whose required role, recovery path or acceptance gate is missing.

## Reproduce the NetBranch subset

The routing and clean build source snapshot was
`593afed7876f598062fab9dc4bcf059c661dccee`. The earlier live decision trial used the product binaries identified in the
[guest record](evidence/guest.json). Supplemental tests and reporting can
postdate those revisions. The original package timestamps differed from the
controlled rebuild. For each of two independent, clean build trees use a
new absolute output path and the same packaging epoch. The epoch is a
build input only and does not configure a service.

```sh
SOURCE_DATE_EPOCH=1767225600 infrastructure_files/native/build.sh /srv/build/nb-clean-01
(cd /srv/build/nb-clean-01 && sha256sum --check SHA256SUMS)
python3 -B docs/mesh5/check.py
```

Use the [Debian role guide](../../infrastructure_files/native/mesh/README.md),
[operator workflow](../../management/server/mesh/README.md) and
[trust rules](../IDENTITY_TRUST.md). The manifest explicitly identifies
which installation roles are absent. Installation alone enables no site.

The [routing procedure](../../shared/mesh/meshlab/README.md) explains the
[UDP subset](evidence/direct-udp.txt) and [TCP and UDP run](evidence/direct-tcp-udp.txt).
Recompute each JSON report from the corresponding redacted text. The serial
digest in the guest record covers the original boot log. The digest inside
each JSON report covers its public text excerpt. Compare all rows and require
the final station count, each independently generated UUID and exactly 99
authenticated remote peers per station. The four-site test and the 100-site
test measure different behaviors. The [paired response test](../../management/server/mesh/exchange/testdata/trial/README.md)
uses the approved private integration fixture only inside the test lab.
