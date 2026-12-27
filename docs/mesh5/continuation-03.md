<!-- continuation-03.md|docs/mesh5/continuation-03.md|rev 5.0.0 -->

# Continuity and engineering checks, revision 03

The [catalog](acceptance.json) is the current acceptance scope for this
draft. Every criterion uses host sources, private database fixtures,
isolated guests or offline synthetic schedules. Historical field, hardware,
public network and wall-clock soak criteria are retired. A synthetic pass
describes the supplied model. It cannot certify deployed throughput.
Neither draft is authorized for merge.

## Station behavior

The [existing agent](../../client/internal/meshagent/README.md) owns the
recovery timer. An eligible alternate can be tried immediately. When
the configured transports are unavailable the station schedules one
new probe in 5–10 seconds. The next failed cycle samples again. A status
read does not move the deadline. A live B stays selected when A returns.
An identity mismatch or rejected credential is not a transport outage.

Unchanged fresh policies can retain their verified WireGuard interface.
A changed endpoint takes the guarded replacement path. After expiry, only
local operation remains. A station can serve a commissioned set of private
A records for directly attached service addresses through its dedicated
Unbound instance. No remote record is copied. Local WAVE authorization,
service availability and firewall policy remain site responsibilities.
Expiry can precede the next probe. A fresh authorized map is required to
resume remote traffic. No command is replayed to another origin.

See [endpoint checks](evidence/endpoint-03.json) for the test binaries and
selected durations. The guest applied three policies to test link reuse and
a changed gateway. The local zone check covered insertion and withdrawal.
The management admission change waits for an acknowledged issuance for at
most 600 ms, outside the network write lock. The fresh-schema SQL check
prepared the query. A complete attended login into a running site remains
open.

## Cutover evidence

The signed two-origin fixture ran in Debian 13.8 on QEMU TCG with two
vCPUs and 1,024 MiB. It exercised the production selector with distinct
local TLS names. A stopped, B was selected in 98.043 ms, then B stopped.
An early selection attempt was suppressed. The next probe was scheduled
7.617515 seconds after starting the failed check. A and subsequent traffic
were verified at 8.104320 seconds. Both directions retained the same
TCP connections. All 168 TCP exchanges and 168 UDP round trips completed
over direct kernel WireGuard links.

In the installed trial the first guest refused to execute a helper in
`/run`. The new driver installs its test executables under `/opt`.
One selector verified A before shutdown and B in 376.996 ms after the stop
signal. B refreshed the two audiences, committed a rename and fetched A's
receipt. All 760 TCP exchanges and 760 UDP round trips completed.
After the restart, five operation rows matched five audit rows. The Redis
binding survived its restart. The selection interval covers only the call
to select a member. Failure detection and full recovery take additional time.

The forwarding fixtures use preconfigured direct paths independent of the
control-plane leases. They demonstrate network continuity through these
specific interruptions. They do not demonstrate indefinite access with
expired credentials, a full station grant renewal or independent hardware
fault domains. The isolated DNS names did not alter public DNS.

## Short checks and synthetic schedules

A larger guest process ended during boot. The smaller endpoint guest
passed the selected component cases and staged three review profiles.
It then exited with status 1 because the workload simulator expected
a barrier field on ordinary call rows. The corrected offline analysis
passed separately. The original guest result is retained.

For 100 and 101 simulated sites the measurement windows contained
180,000 and 181,800 polls. Each direct, forced fallback and post-failover
round covered 9,900 and 10,100 ordered pairs respectively for each
protocol. The model rejected missing reverse paths, duplicates, wrong DNS,
invalid bounds, overlapping work and unfenced promotion. The synthetic
32-second outage used 5.001–9.987 second intervals and a peak of 26
probe schedules per second at 100 sites. These are modeled schedules.
The earlier kernel matrix has its own independent evidence.

Reconcile the [signed fixture](evidence/cutover-coordinator.json),
[installed switch](evidence/switch-03.json) and [synthetic summary](evidence/model-03.json)
with `python3 -IB docs/mesh5/check.py`. The reduced text records contain
only fixed test fields. The [selection test](../../tests/meshcontrol/selection_linux_test.go)
is a guest-only companion to the installed driver. Keep the two test
names loopback-only and run it separately from the network namespaces.

Remaining work includes installed issuer and client journeys, multiport
desktop recovery, lifecycle automation, negotiated path changes, integrated
store and transport failover, device and media workflows, update execution
and final package inventories. See each open case for its isolated method.
