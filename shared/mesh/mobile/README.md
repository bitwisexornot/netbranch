<!-- README.md|shared/mesh/mobile/README.md|rev 5.0.0 -->

# Mobile endpoint contracts

Keep the coordinator's per-device assignment state separate from WAVE authorization and sensor data. Serialize every transition under the device row lock, compare the durable revision and journal the operation before sending its effects. The serving station must authenticate the new binding before preparation. Both stations verify the current path, the old owner must confirm cutoff or reach expiry with a safety margin, and the home receiver persists its generation floor before confirming admission. A committed successor cannot return to a prior epoch.

The device and home adapters must derive consent from a separately authenticated WAVE application decision. Never deserialize consent flags, verification flags or path observations from a user request. Check visible activity and stop availability continuously. On revocation, stop the applicable adapter, clear the live queue, withdraw the session at both ends and keep unrelated devices independent. No ordinary network grant permits location disclosure or recording.

Each station schedules one sampler per authorized session using the monotonic component of the start time. It emits one slot per 100 ms, with explicit invalid fixes and missed intervals. The latest-only queue reports overflow, carries no history and drops stale records. The home station separately checks timing, assignment and authorization. WGS-84 coordinates use degrees and distances use meters. The station suggestion combines latency, distance, loss and load after availability, freshness and manual choice checks. It never changes ownership.

WAVEAudio retains the mTLS control session, SRTP keys, replay enforcement and native processing. Supply only locally verified evidence of the admitted collector and tuple. The capture gate checks RTSP event ordering, fixed packet metadata, assignment and cutoff. The separate correlation record maps each scheduled position slot to 4,800 PCM samples, with clock uncertainty. A changed capture requires a new committed WAVEAudio journal entry. A supervisor can stop one session without disturbing another.

The deterministic tests exercise synthetic position and packet metadata, interrupted moves, bounded delivery, stale generation rejection and timing arithmetic. They do not open microphones, obtain physical fixes, establish a real RTSPS session or store raw media.

## Linux home station

The `Manager` API enforces home admission within one station process. The
coordinator remains the assignment writer. The service adapter must verify
the coordinator's decisions, the enrolled peer and its WAVE binding, and
all consent, disclosure, path and media proofs before calling this package.
The package has no public listener. Never forward an untrusted request body
to it as proof of consent or authentication.

1. Provision a dedicated, empty, service-owned directory with mode 0700 on
   a local filesystem that supports directory locks, atomic rename and
   durable sync. Call `CreateHome` once with its canonical absolute path, the
   network and home UUIDs, and the maximum acceptable fix age (100 ms to one
   minute). On later starts call `OpenHome` using the same identities. An
   absent journal, unfamiliar contract or occupied lock requires intervention.
   A second process on this filesystem cannot take ownership while the
   first is active. Multi-host election and fencing remain external.
2. Mirror a new verified assignment through `Enroll`. Neither sensor starts.
   Pass an independently verified decision to `Authorize` using a strictly
   increasing per-device serial from the trusted adapter. Each decision
   consumes its serial before enabling any delivery. A new serving session,
   permission loss, process restart or explicit `Stop` requires a fresh
   decision. Loss of visibility or the stop control cuts off both sensors.
   A decision granting location alone stops an existing audio admission.
3. Pass authenticated reports to `Observe` and supply the viewer's own
   scoped application grant to `Follow`. Stop the serving sampler and clear
   the latest-only queue when permission ends. Call `Sweep` on an idle
   timer as well. Only the newest fix is held in memory. None survives a
   withdrawal or restart.
4. After WAVEAudio commits a fresh capture enrollment, call `StartCapture`,
   pass verified control events to `Control` and use `Receive` on authenticated
   packet metadata. WAVEAudio retains responsibility for all media keys,
   complete journal history, replay checking, decryption and processing.
   Check `Media` and `Positions` for current session counts.
5. Apply `Prepare` and authenticated `Advance` receipts in coordinator
   order. An unsuccessful move may use `Abort` before withdrawal. Only use
   `ExpireOld` after the old authorization and its safety margin have elapsed.
   At withdrawal, the serving generation loses both sensor admissions.
   Consult `Lookup` after a lost reply or restart to recover the exact
   operation, phase and floors. Reconcile with the current coordinator
   before resuming. Use `Revoke` for a terminal device withdrawal.

The 0600 journal holds only assignment state, the last consent serial,
capture ID, epoch and protected journal digest. Writes use sync, rename
and directory sync. An uncertain write closes all admissions and requires
a verified reopen. Keep the directory protected against rollback. Enrollment
is bounded at 4,096 entries including tombstones. The station serializes
control updates and writes one snapshot per update. No per-packet write is
required. Sustained control update latency at capacity is unmeasured.

## Synthetic checks

Build on the host from the repository root with the reviewed Go toolchain.

```sh
go test -mod=readonly -p 2 -c -o ../mobile.test ./shared/mesh/mobile
```

Install that binary on an executable filesystem in the isolated Linux
guest, then run `./mobile.test -test.v`. The tests create private temporary
directories. No host service, device or enrollment file is required.

The travel fixture moves from home through two other stations and back,
reopens the journal at both withdrawal and commit, refuses stale media and
position reports and checks a terminal restart. Separate cases cover a
lost acknowledgment, an unproven path, a conflicting owner and a damaged
journal. The media loop schedules two simultaneous synthetic streams for
600 virtual seconds. It checks all generated L16 samples, RTP sequence and
timestamp wrap, clock alignment, a slow sensor, dropped and repeated
reports, unavailable fixes, direct and fallback selections, jitter,
reordering and independent withdrawal. Collector recovery requires new
decision and capture epochs. These fixtures simulate the transport and
authenticated adapter results. They exercise no real RTSPS/SRTP exchange,
device hardware, deployed station process or WAN.
