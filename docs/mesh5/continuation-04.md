<!-- continuation-04.md|docs/mesh5/continuation-04.md|rev 5.0.0 -->

# Revision 04 engineering record

The [catalog](acceptance.json) defines 24 isolated engineering criteria.
[Reduced observations](results-04.json) contain the measurements used by
the [source checks](check.py). An open criterion keeps the pair in draft.
Neither independent deployments nor field exercises are required. The
[earlier switchover](continuation-03.md) used its own application builds.

## Authority and endpoint behavior

Each signature check now binds the publication to its own issuer, trust
epoch, digest floor and live term. A publication fetched 300 seconds
ago expires at that boundary. Login rejects malformed optional claims,
duplicate group memberships and missing rotation metadata. A three-second
issuance wait covers the 1.9–2.1 second reader cadence plus some response
time. It releases the connection between samples and takes no network
lock. The transaction repeats the checks. No code resubmits a bearer.
A shorter operator-configured timeout can still interrupt admission.

The local agent returns the SHA-256 digest of the current human grant ID.
A conditional renewal or withdrawal must match both the commissioned
selection and the exact predecessor at execution. An old session cannot
retire a replacement with the same endpoint and expiration time. Human
clients default to a five-second attempt budget. Machines retain two
seconds. This leaves the independent 5–10 second recovery schedule and
all signed deadlines intact.

The station persists the attempted credential revision and identity
before sending a proof. It rejects a rollback or a changed enrollment
while an operation is unresolved. A successor with an unusable policy
must not preserve a superseded route. Provision fresh state only.
Never delete an uncertain operation to force another enrollment.

## Home station and media

A Linux home manager serializes mirrored assignment transitions, locks a
private journal, persists consent and capture floors and requires fresh
authorization after restart. The journal contains control metadata only.
Authenticated decisions come from the service adapter. A trusted device
or WAVEAudio integration still needs to supply consent, authenticated
transport and the actual media capture lifecycle.

Two simultaneous streams ran for 600 virtual seconds. The loop checked
57,599,520 generated mono L16 samples in 119,999 packets across the direct
and fallback selections. One deliberate loss and six reordered packets
were accounted for. Of 12,000 scheduled position reports, 11,999 arrived,
including 2,460 explicit unavailable fixes. Two additional duplicate
reports were rejected. Withdrawal stopped one audio stream while preserving
its position permission and the other device's media. These observations
cover generated samples and simulated path evidence. They do not measure
network capacity, live transport encryption or microphone timing.

## Maintenance

An isolated PostgreSQL repository serializes fixture job writes. A site
reservation covers both arms across jobs, cancellation, worker timeout and
controller reconnect. The operation and receipt are reconciled before a
new owner may reserve the site. The release verifier, authenticated WAVE
approval integration, worker identity and privileged unit mapping have
separate responsibilities. The repository is not exposed as an online
management API.

## Installed observations

The station's installed agent completed four applied receipts in five
signed attempts. With two synthetic HTTPS origins and a 15-second test
policy, the same socket exchanged six UDP round trips across selection,
loss of A, renewal on B, loss of both origins inside the lease, recovery
and rotation. The kernel blocked traffic at expiry even while the agent
was paused. The final explicit denial removed the link. The production
machine authorization horizon remains two seconds. The check did not
measure a production renewal margin.

The native portal and an unprivileged terminal session exercised the
attended helper and installed endpoint. The first grant received three
applied receipts and its successor one. Logout withdrew the link and
the test issuer confirmed revocation. The authority backend and grant
persistence were stand-ins. A complete issuer, reader and coordinator
transaction remains open. A separate PostgreSQL fixture delayed the
matching acknowledgment by 2.1 seconds. The pre-admission query found
it after 2.289 seconds.

A synchronous PostgreSQL standby rejected a write. After stopping A and
fencing the original writer, the active coordinator on B returned 503
on its readiness endpoint. The standby took over on timeline 2 at the
original endpoint. The surviving coordinator and feed reader retained
their service invocation IDs. The original reservation was recoverable.
The application reconnected over TLS 1.3 and all five operations matched
their audit records after the subsequent database restart. Five outbox
entries were delivered. Reuse and demotion returned 409 and 403.
This was a planned local switch. The Signal and Relay interruption
criterion remains open.

The first two maintenance jobs produced eight audit rows. In a separate
run, a third job installed signed synthetic files on the two arms in
successive waves. Each worker checked the active reservation three
times and recovered its receipt from the journal. Replays did not advance
either wave twice. A database restart preserved 19 audit records and
four receipts. Independent worker tests covered interruption during
activation. Service health, approval and restart were simulated. No
supplied file was executed as a service.

## Desktop recovery

The selected site's four application ports carried registration,
subscriber operations and two independent readiness checks. The installed
Qt desktop registered over the direct private path. Separate Qt drivers
under the same operator exercised Notes and readiness. A DNS substitution
without a new map closed the desktop. Terminal hangup and supervised
restart also ended the corresponding sessions.

In the interruption test, the subscriber withheld a committed private
draft result. Removing the WireGuard interface closed the desktop.
Four private names and routes became unavailable while an independent
default route remained present. The test installed a new interface and
map, then launched a fresh session. An unrelated account could not
access the prior result. One lookup matched one write and its one receipt.
The current revision remained deleted. The interrupted process could
not confirm retirement at the unreachable registrar.

A previous run failed a combined receipt and editor assertion. The
updated test checks each operation within a separate five-second window,
then requires the exact confirmation and empty editor together. The
service profile has a 3.5-second test timeout. The subscriber store
was in memory. Fallback, transcript, playback and audit remain open.

## Remaining priorities

First connect the real site issuer, feed and coordinator to a fixture
operator. Test a pre-enrolled station across a full reboot. Exercise
withdrawal, paginated recovery, private return routing, MTU boundaries
and failure of Signal and Relay. Complete the desktop services over
both transports, site administration and package coverage. The current
checks require no field deployment. Keep both changes in draft.


## Offline inventory

The [module and executable inventory](inventory-04.json) identifies
the exact binaries, direct ELF dependencies and archive-backed hashes
of module-root license files. Offline checks compared the Debian data
and control archives with their staging trees. These checks leave
transitive native and per-file licensing review open.

See [inventory.py](inventory.py) for the offline command. All 25
external Go modules were accounted for. File content, mode and module
pin mismatches in disposable test copies were rejected.
