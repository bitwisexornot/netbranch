<!-- WAVE_LOGIN.md|docs/WAVE_LOGIN.md|rev 4.3.0 -->
# Keep a WAVE login active for up to eight hours

Use NetBranch 4.3.0 with WAVE Platform 13.1.0. This workflow applies to a human using the local terminal. Desktop and mobile sign-in, Dashboard host access, SSH, resource grants and machine tunnels keep their own authorization paths.

## Commission the site

1. Enroll separate Dashboard and CLI placements with the same approved organization and issuer. Check the user's current service assignment, directory groups and TOTP enrollment. Publish the ES256 keys at both approved placements before enabling the signer. Keep clocks synchronized.
2. Enroll the [version 2 issuer feed](ISSUER_STATE.md), principal and group mappings and [protected identity profile](IDENTITY_TRUST.md) on each Management node. Check both checkpoints advance. Use the same trust anchors, issuer, tenant and policy across racks.
3. Route the CLI origin through a matching CLI gateway. Permit public `GET /.well-known/jwks.json` plus same-origin `POST /session`, `POST /session/token` and `POST /session/logout`. Keep cookies, forwarding headers and retries off this path.
4. Set `peerLeaseSeconds` consistently on the site and [native client](../client/PORTAL.md). Use `28800` for eight hours. The range is 15 through 28800. An omitted JSON field defaults to 28800. YAML requires an explicit value and zero is invalid everywhere. An existing 900 remains a 15-minute limit. Refresh any protected deployment digests after a policy change.
5. Keep WAVE's JWT lifetime short. For example, choose `ttl_seconds = 900` under `[jwt]` in the Authority profile. Each WAVE JWT is limited to one hour. Allow time for TLS, key publication, issuer checkpoints and admission. A very short token can expire before the site confirms its successor.

## Start and stop

On Linux with an active, unlocked local session and a protected daemon socket, bring up the enrolled peer. Substitute the actual Management origin.

```sh
netbranch up --management-url https://console.example
```

With the tunnel active, start a new interactive approval and leave this command in the foreground. Use an unused current TOTP. If sign-in used this time step, wait for the next code.

```sh
netbranch login --extend --maintain
```

The terminal reports each confirmed deadline. Check `netbranch status` and actual connectivity too. Press Ctrl+C to stop future renewals. A lock, suspend, changed trust file or loss of foreground authorization can also stop them. The last confirmed lease can remain active through its existing cutoff. Use `netbranch logout` to withdraw the peer. A one-time `netbranch login --extend` discards its bearer after submission.

## How renewal works

The daemon never receives the password or factor. The CLI keeps only the current short bearer in memory. It schedules one exchange before the earlier of the confirmed deadline and the locally verified token deadline, normally with one minute of headroom. It rechecks the protected origin and account, fetches the enrolled JWKS over verified TLS and enforces the issuer's epoch and digest floor. It asks the daemon for a fresh one-use operation bound to the same peer.

The CLI sends an empty `POST /session/token` with the current bearer. WAVE verifies the live session, account, MFA enrollment, service grant and assignment. A single successful consumption creates a signed generation with the same subject, audience and `peer_sha256`, a fresh `jti`, the original sign-in time in `auth_time` and the prior generation in `previous_jti`. Neither field is valid alone. The previous issuer grant remains valid through its existing deadline or earlier withdrawal while the site learns about the successor.

Management verifies the signature and issuer state independently, checks the predecessor against the live lease under the peer lock and commits only a matching extension. A successor cannot register a new peer. Each deadline is bounded by token expiry, the site and account limits measured from interactive approval, and eight hours. A new token alone cannot change an installed deadline. Shorter network policy deadlines still need authenticated Sync. An expired lease requires fresh sign-in.

## Verify and recover

- In an isolated site, observe at least two rotations with a test user. Confirm the peer and original login time stay fixed, each generation advances once, Sync continues and the cutoff advances only after the extension commits. Repeat with a shorter account limit.
- Publish a new key before use. Check both mirrors and every verifier. A stale issuer checkpoint, withdrawal, unavailable key publication or changed trust profile must prevent further extension. Verify packet denial at the relevant cutoff.
- Confirm reuse of a predecessor and a successor for another peer both fail. Verify logout against the active grant, withdrawal reader and packet path. Keep tokens, passwords, factors and authorization headers out of logs.
- After a lost response, reconcile the issuer and [peer mutation journal](../client/PORTAL.md) before another approval. No credential write is automatically replayed. For rollback, stop maintainers, expire or withdraw outstanding grants and restore compatible portals, clients, gateways and Management together. Keep epoch and receipt state.

## Repeat the paired client check

Use only a disposable Debian 13 QEMU fixture. Compile the integration test on the build host with the repository toolchain and record its digest before transfer.

```sh
go test -c -tags=integration -mod=readonly -p 3 -o paired.test ./client/internal/portal
sha256sum paired.test
```

The fixture needs the current WAVE Authority, separate enrolled portals, a single approved issuer key, the native client's [protected files](../client/PORTAL.md) and one throwaway user. Use these exact test origins in the guest.

| Field | Test value |
| --- | --- |
| Management | `https://management.lab` |
| Issuer | `https://authority.lab` |
| CLI | `https://cli.lab:18443` |
| Dashboard | `https://dashboard.lab:18444` |
| JWKS | `https://dashboard.lab:18444/.well-known/jwks.json` |

Verify the test binary digest. Immediately before execution, have the fixture provide a root-owned mode 0600 file `/run/netbranch-wave-guest.json` on tmpfs with only `username`, `password` and an unused current `totp` string. Disable core dumps. Run the following in the guest and destroy the fixture afterward.

```sh
ulimit -c 0
./paired.test -test.run '^TestPairedWAVEGuest$' -test.v -test.timeout 120s -paired-wave-guest
```

The test consumes the form, generates a disposable peer key, signs in at the CLI origin and checks the Dashboard JWKS during two signed rotations before logout. Its local callback checks the peer and signed deadlines. Test actual Management admission separately with `TestRenewalRequiresLivePredecessor` and the disposable PostgreSQL fixture. The interactive workstation, kernel and packet path also need their own live checks.
