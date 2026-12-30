<!-- README.md|client/android/app-integration/v6/README.md|rev 6.1.1 -->
# NetBranch v6 for Android

This Android application uses the [Go binding](../../mobilejoin/) and the
[Management v6 service](../../../../management/server/mesh/v6/).
It uses the system browser for WAVE approval. No per-user network file,
pairing link, machine invitation, password or factor belongs in the app.

## Join and reconnect

1. Enter the exact coordinator origin, such as `https://connect.example.org`,
   and choose **Connect**. The public DNS record must resolve to a reachable
   IPv4 HTTPS service on port 443 with a trusted certificate.
2. Approve the system VPN dialog. The service selects its IPv4 endpoint,
   generates an installation ID and WireGuard key and requests admission.
3. Choose **Review in browser**. Compare the displayed code and device
   label on **Join Private**. If both match, select **Codes match · Sign in
   with WAVE** and approve this device.
   Returning to the app or rotating the display leaves the request intact.
4. **Active** means the service applied and acknowledged a fresh network
   map. An open browser, a redirect or a completed WAVE sign-in alone
   grants no local routes. Close the browser whenever approval finishes.
5. After a service interruption choose **Resume**. A system restart may
   resume a saved request automatically. A new origin requires retirement
   of the previous device first. Use **Cancel or retire** to abandon a
   pending request, sign out or replace the registered endpoint.
6. Removing Android VPN permission closes the local tunnel immediately.
   The service requests remote retirement. When offline, retry retirement
   online before reconnecting. Keep the original application data until
   retirement succeeds. For lost keys open [Site Manager](../../../../management/server/mesh/v6/README.md#use-site-manager)
   with management access. In **Devices**, verify the address before using
   **Remove device** and **Confirm removal**.

## Responsibilities and interfaces

| Component | Contract |
| --- | --- |
| [JoinActivity](src/main/java/io/netbranch/mobile/JoinActivity.java) | Initiates VPN consent, displays state and opens only the review URL checked by the binding. It accepts no browser callback. |
| [JoinService](src/main/java/io/netbranch/mobile/JoinService.java) | Owns the foreground service, receives Android revocation, protects sockets and creates a TUN descriptor. Activity pause stops UI polling only. |
| [Vault](src/main/java/io/netbranch/mobile/Vault.java) | Writes one authenticated, encrypted admission record under the no-backup directory with an Android Keystore wrapping key. Partial writes recover through AtomicFile. |
| [Session](../../mobilejoin/session.go) | Saves the operation before BeginJoin, checks the exact origin and code, polls FinishJoin every three seconds and retains the registered key and network pin. |
| [RPC](../../mobilejoin/rpc.go) | Performs certificate-verified TCP4 gRPC, one-use challenges, encrypted requests and replies, full Sync maps, Acknowledge and Logout. |
| [Map](../../mobilejoin/lease.go) and [data plane](../../mobilejoin/tunnel_linux.go) | Reject stale or duplicate peers and map versions. Bind a protected UDP4 socket, assign only the local /32 and route the private /10 plus each approved numbered /24. |

The Android Keystore must support hardware wrapping unless a site explicitly
approves software wrapping. The existing exception is a regular private
`allow-software-wrap` file in the no-backup directory containing exactly
`approved` followed by LF. This optional policy exception contains no key or
network settings. The key custody marker describes the wrapping key. The
VPN process necessarily handles the WireGuard key while it is running.

This client uses direct, reachable peer endpoints. It does not request
Signal or Relay tickets, advertise site LANs, run a DNS proxy, or install a
default route. Use a reachable network for direct traffic. If the local
endpoint changes, retire the previous admission and reconnect. A failed
map stream closes the tunnel and requires **Resume**. Mobile connectivity
through restrictive NAT and continuous roaming remain unqualified.

## Source build

Use JDK 17, Android SDK 36, Android NDK, Gradle 8.14.3 and the pinned
Go toolchain and mobile modules from the NetBranch checkout. Set the SDK
location in the local Gradle configuration. From the repository root,
with the Go installation directory on the executable search path, run

```bash
go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
gomobile init
app=client/android/app-integration/v6
mkdir -p "$app/libs"
gomobile bind -target=android/arm64 -androidapi 26 -javapkg=io.netbranch.gomobile \
  -o "$app/libs/mobilejoin.aar" ./client/android/mobilejoin
gradle -p "$app" assembleDebug
```

The Gradle project uses `io.netbranch.mobile`, separate from the
[legacy application patch](../README.md). Build the AAR from the same
source revision. Keep the Android application under its
[separate license](../LICENSE) and retain the library notices.

## Qualification boundary

Build a Linux test binary from the repository root and run it in a
disposable Ubuntu 26.04 guest. No active coordinator or VPN is required.

```bash
go test -c -o /tmp/mobilejoin.test ./client/android/mobilejoin
# Copy the executable to the guest's private local disk, then run there.
/tmp/mobilejoin.test -test.v
```

The fixture exercises encrypted RPC envelopes, lost replies, same-operation
retry, service recreation, consent loss, remote retirement, endpoint and
map validation, direct UDP4 and removal of a withdrawn LAN. It substitutes
the service and TUN boundary. It does not establish an Android build,
Keystore or packet-flow result.

Before device distribution, verify Android SDK builds, initial consent
and refusal, application rotation, browser pause, process death at each
write, VPN revocation while pending and connected, lock, reconnect, both
Keystore policies, real peer and branch traffic, expiry, handover, backups
and profile recovery. Check all visible logs and notifications for
credentials. Never reuse a legacy profile or bootstrap a new identity to
replace an unreadable pending record.
