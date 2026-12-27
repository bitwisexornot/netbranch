<!-- README.md|shared/mesh/mobile/README.md|rev 5.0.0 -->

# Mobile endpoint contracts

Keep the coordinator's per-device assignment state separate from WAVE authorization and sensor data. Serialize every transition under the device row lock, compare the durable revision and journal the operation before sending its effects. The serving station must authenticate the new binding before preparation. Both stations verify the current path, the old owner must confirm cutoff or reach expiry with a safety margin, and the home receiver persists its generation floor before confirming admission. A committed successor cannot return to a prior epoch.

The device and home adapters must derive consent from a separately authenticated WAVE application decision. Never deserialize consent flags, verification flags or path observations from a user request. Check visible activity and stop availability continuously. On revocation, stop the applicable adapter, clear the live queue, withdraw the session at both ends and keep unrelated devices independent. No ordinary network grant permits location disclosure or recording.

Each station schedules one sampler per authorized session using the monotonic component of the start time. It emits one slot per 100 ms, with explicit invalid fixes and missed intervals. The latest-only queue reports overflow, carries no history and drops stale records. The home station separately checks timing, assignment and authorization. WGS-84 coordinates use degrees and distances use meters. The station suggestion combines latency, distance, loss and load after availability, freshness and manual choice checks. It never changes ownership.

WAVEAudio retains the mTLS control session, SRTP keys, replay enforcement and native processing. Supply only locally verified evidence of the admitted collector and tuple. The capture gate checks RTSP event ordering, fixed packet metadata, assignment and cutoff. The separate correlation record maps each scheduled position slot to 4,800 PCM samples, with clock uncertainty. A changed capture requires a new committed WAVEAudio journal entry. A supervisor can stop one session without disturbing another.

The deterministic tests exercise synthetic position and packet metadata, interrupted moves, bounded delivery, stale generation rejection and timing arithmetic. They do not open microphones, obtain physical fixes, establish a real RTSPS session or store raw media.
