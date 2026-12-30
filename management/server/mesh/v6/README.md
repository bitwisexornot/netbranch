<!-- README.md|management/server/mesh/v6/README.md|rev 6.0.2 -->
# Protocol v6 coordinator and Linux agents

This package implements PostgreSQL-backed enrollment, interactive approval,
authenticated machine registration and encrypted map streams. It uses the [confidential browser client](../browser/)
for WAVE registration and OAuth. The v5 coordinator, agents, authority
database and administrative policies keep their existing contracts.

**Deployment scope.** Linux endpoints use IPv4 WireGuard. A lease permits
the agent to select a direct path, perform IPv4 ICE negotiation or forward
encrypted datagrams through Relay. See the [transport guide](../../../../client/internal/meshagent/v6/TRANSPORT.md).
Keep v5 profiles and databases isolated. Publish a numbered LAN only from
a machine explicitly authorized for that site. Mobile activation is outside
this Linux release.

## Source map

| File | Responsibility |
| --- | --- |
| [profile.go](profile.go) | Validate the staged TOML, canonical HTTPS origins, loopback listeners, pairing input and Ed25519 transport identity. |
| [001_private.sql](001_private.sql) | Dedicated network, registration, policy, challenges, admissions, peer addresses and serial counters. |
| [002_runtime.sql](002_runtime.sql) | Restricted grants to an existing service role. Schema changes stay with the migration owner. |
| [003_devices.sql](003_devices.sql) | Invitation digests, machine entitlement checkpoints, endpoint metadata and latest delivery state. |
| [004_web.sql](004_web.sql) | Browser sessions and administrator policy audit trail. |
| [005_sites.sql](005_sites.sql) | Bind each optional numbered LAN grant to a gateway-specific invitation. Enforce one gateway per site. |
| [database.go](database.go) | PostgreSQL role and TLS checks, schema installation and migration replay. |
| [006_operations.sql](006_operations.sql), [007_delivery.sql](007_delivery.sql), [008_resume.sql](008_resume.sql) | Session scopes, time-limited continuations, action receipts, delivery, revocation queue and retry permissions. |
| [session.go](session.go), [web.go](web.go), [continuation.go](continuation.go), [recovery.go](recovery.go) | Validate login, display Site Manager, resume pending approval and rotate the browser session. |
| [api.go](api.go), [operation.go](operation.go), [openapi.json](openapi.json) | Typed requests, ordered mutations and subject-scoped operation results. |
| [revocation.go](revocation.go) | Retire sessions locally and retry remote withdrawal through a shared PostgreSQL queue. |
| [runtime.go](runtime.go) | Protected inputs, service startup, RPC limits and health endpoints. |
| [machine.go](machine.go) | Single-use invitations, transactional admission, operation receipts, application ACK and retirement. |
| [site.html](site.html), [site.css](site.css) and [web_test.go](web_test.go) | Embedded Site Manager views, responsive layout and rendering tests. |
| [registration.go](registration.go) | Durable credentials before registration, recovery through authenticated connection lookup and transactional creation of Private. |
| [join.go](join.go) | One-use challenge, authenticated device envelope, same-tab callback, grant storage and revocation. |
| [lease.go](lease.go) | Transactional peer allocation and encrypted map checkout with bounded lifetime. |
| [rpc.go](rpc.go) | Bind eight generated gRPC methods to the coordinator with scoped deadlines and bounded errors. |
| [rpc_test.go](rpc_test.go) | IPv4 loopback device client, authenticated replies, method mismatch, replay and stream completion. |
| [integration_test.go](integration_test.go) | Real PostgreSQL and gRPC with a test-only authorization service. |
| [profile_test.go](profile_test.go) | Local file modes, listener scope, origins and schema checks. |

## Inspection

Run `netbranch-mesh inspect-v6 --config /etc/netbranch/central.toml` against
a profile with access to its actual private files. The [source installer](../../../../installers/native/netbranch-install/)
uses absolute deployment paths. Inspecting a staged copy requires corresponding
private file paths in that copy. The inspector prints the site, address pool
and policy. It does not contact another service or accept a grant.
`check-v6` also parses the TLS roots, runtime database profile, wrapping
key and Management key. Only `serve-v6` registers and opens listeners.
A successful local check says nothing about writer or issuer availability.

For a new central host, use `./setup build` as an ordinary user in the
reviewed checkout. Run `sudo ./setup prepare central /root/central.toml`
with approved issuer and writer inputs. Review the plan before
`sudo ./setup install /root/central.toml`. The installer checks the
staged runtime, runs the configured owner migration when requested,
starts services and waits for readiness. Follow the
[WAVE connection checks](../../../../installers/native/netbranch-install/README.md#verify-the-wave-connection).

The following individual commands explain the underlying operations.
Skip steps already completed by the installer. An invitation remains
a separate action for an authorized machine. Use the installed
binary directory, absolute file names and the service identities from the
generated units. Keep database owner inputs outside the service account.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh migrate-v6 --config /root/mesh-owner.toml
sudo -u netbranch-mesh /usr/local/libexec/netbranch/netbranch-mesh check-v6 --config /etc/netbranch/central.toml
sudo systemctl start netbranch-mesh
curl --fail http://127.0.0.1:33080/readyz
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 --config /etc/netbranch/central.toml --output /root/build.invite
```

Serve gRPC on `127.0.0.1:33073` and HTTP on `127.0.0.1:33080`. Caddy
terminates public HTTPS and forwards `/netbranch.v6.Management/*` via h2c.
`/healthz` indicates process liveness and `/readyz` verifies that the
registered network, policy and writable PostgreSQL connection remain
available. Issuer decisions run separately at registration, mutation and
lease refresh. Apply the public proxy's connection limits as well.

## Database and identity boundary

1. Provision a separate UTF-8 PostgreSQL 17.11 or newer 17.x Management
   writer. Keep existing v5, PowerDNS and issuer databases separate.
   Create an unprivileged `mesh_v6_runtime` role. It must have no CREATE
   rights on the database or application schemas.
2. Grant the unprivileged login membership in `mesh_v6_runtime` with
   INHERIT and CONNECT on this database. Use a separate database owner
   with no superuser, replication, role management or BYPASSRLS powers.
   Both TOML files specify `schema=1`, `host` (verified TLS name),
   optional `hostaddr` (fixed IPv4), `port`, `database`, `user`, `password`
   and absolute `ca_file`. Keep them mode 0600. The migration command
   locks the writer and applies [pending](../browser/001_pending.sql),
   then SQL files 001 through 008 in one transaction. Replays verify
   service grants. The runtime never creates a schema. Preserve the new
   database and keys on rollback.
3. Supply a verified TLS database pool under the restricted service role
   and two independent, protected random keys to `Bootstrap`. The 32-byte
   wrapping key protects OAuth secrets using Go's AES-GCM implementation
   with random nonces and record-specific associated data. The Management
   WireGuard key protects peer requests with the existing NetBranch
   encryption library. Neither key is the Signal/Relay Ed25519 signing key.
   Both HA members must have the same keys, public origin and issuer and
   connect to the same fenced writer. Back up the keys independently.
4. Call `Connect` with the exact approved WAV1 line. It stores the generated
   client and operation IDs, pairing digest and protected client secret
   before registration. On a lost reply it checks the connection using
   the same client. A confirmed network can reconnect with an empty
   pairing input. A changed organization or binding revision requires
   reconciliation. The first successful connection initializes one
   Private network, peer suffix and bidirectional All group policy.
   Pass the recipe's explicit `all_to_all` value. Restart preserves policy.

The central profile names `database_file`, `wrapping_key_file` and
`management_key_file`, plus `issuer_ca_file` if the issuer uses a private
trust anchor. Each key file contains the standard padded Base64 encoding
of a distinct 32-byte random key followed by an optional LF. Preserve the
original protected pairing file across restarts. Registration recovery
consults the saved binding before attempting any one-time pairing.

## Use Site Manager

Open the registered coordinator HTTPS origin, for example `https://connect.example.org/`.
The [optional shortcuts](../../../../examples/installers/private-entry/README.md)
redirect to this page. Use a device's own enrollment link to approve it.
On **Join Private**, check the device label and code. If both match the
device in front of you, select **Codes match · Sign in with WAVE**. Close
the tab on a mismatch.

At the home page choose **View inventory only** for observation or **Sign in
with WAVE** for an authorized management session. Finish approval in the same
tab. Confirm the displayed account and scope. The menu moves above the
content on small screens. **Sign out** ends this Site Manager session.
Switching from inventory to management requires a new WAVE approval.

| Menu item | Operator action |
| --- | --- |
| Overview | Check the displayed device and gateway counts and current peer policy. A gateway has a numbered site, including site 0. Counts cover the first 500 enrolled devices by address. They do not measure live connectivity. |
| Devices | Match the device label, private IPv4 address and gateway site. **Refresh** loads a new snapshot and clears unsaved form edits. To retire a device with management access, expand **Remove device**, verify the address and select **Confirm removal**. Withdrawing a gateway also withdraws its site route. |
| Peer policy | For a management session, review **Allow all peers to reach one another** and select **Save policy**. Clearing the option isolates peers and removes shared LAN routes. It does not grant or remove management access. |
| Invite server | With machine enrollment authorized, leave **Gateway site** blank for an ordinary server or enter the assigned number for a dedicated gateway. Select **Create server invitation** and complete any fresh approval. Save the one-use value in the intended host's protected `build.invite` file. |
| Pending approval | Review the saved request and resume or discard it. This section appears only for a current management draft. |

Site Manager ships in the coordinator binary. Rebuild and deploy the
coordinator to update it. The [AdminLTE 4.10.6 subset](../../../../third_party/adminlte/README.md)
and local styles are embedded. The server renders HTML with escaped values
and inline SVG. No scripts, web fonts, external styles or separate asset
server are required. Keep the coordinator's no-store and Content Security
Policy headers intact. The policy blocks scripts and framing, permits the
embedded styles and restricts form targets to this origin and the registered
issuer. The [schema 5 console](../README.md#one-use-approvals-and-site-manager)
has a separate endpoint and approval contract.

## Approve a change in one tab

Sign in at the public coordinator origin. **View inventory only** requests
`network.read`. The normal administration flow requests `network.manage`.
The server limits a session to 12 hours with a two-hour idle interval.
A grant that expires earlier ends access. Closing the tab leaves an enrolled
device independent of the Site Manager browser session.

1. Load the [inventory](openapi.json) with `GET /api/v6/sites`, `peers`,
   `policies`, `routes`, `groups` or `invitations` under the same prefix.
   Keep the returned revision while reviewing a change.
2. Save once. The same-origin form or `POST /api/v6/operations` supplies
   an operation UUID, resource, expected revision and typed payload.
   Writes require a current management grant. A read session cannot save.
   A policy that permits all peers, an invitation, a route grant or an HA
   promotion request requires MFA within the preceding hour.
3. If the API returns 202, open its local `authorize` path in this tab.
   The HTML form follows it automatically. The coordinator keeps the draft
   for at most 30 minutes. WAVE must confirm the same person. Approval
   rotates the session, commits one receipt and redirects away from the
   callback. Cancellation discards the draft.
4. After an interruption, open Site Manager again. A still-current draft
   offers **Resume approval** and **Discard change**. Resuming replaces the
   browser challenge and obtains a fresh authorization code. A dropped
   acknowledgement can be reconciled with `GET /api/v6/operations/{id}`.
   A 409 requires reviewing the current state. A receipt never returns a
   secret. Collect an invitation once within two minutes of the redirect.
   Cancel and replace it if delivery was lost.

Group assignments label peers. The All policy governs connectivity. Only a
machine originally authorized for a site can have its route restored.
A promotion request records `awaiting_fence`. The database owner must fence
the former writer and independently verify the successor before switching
the stable writer address. Web identities have no right to promote a database.

When the issuer suspends a binding, stop new approvals and check both
coordinators. Re-enabling an issuer does not revive the previous network
authorization. Keep the retired database and its audit history. For a
different issuer, commission a new approval and dedicated Management
database with a new one-time link. Re-enroll peers explicitly. A routine
A/B failover uses the existing writer state, registration and network.

## Device RPC

The [wire contract](../../../../shared/management/proto/netbranch_v6.proto)
defines `netbranch.v6.Management`. Calling `Coordinator.RPC()` returns a
typed Go implementation. The server enforces a global discovery budget
of 128 requests per second, an 8 KiB incoming message limit and a 4 KiB
ciphertext limit. The device authenticates the public TLS origin and pins
the network UUID and Management key before sending enrollment data.

| RPC | Input | Success |
| --- | --- | --- |
| `GetServerKey` | Existing `management.Empty` | Public origin, version 6, network UUID, Management public key, challenge and exact PostgreSQL expiry timestamp. |
| `BeginJoin` | Sealed operation, installation and device label | Pending join ID, review URL and display code for a human. A valid machine invitation commits an immediate registration and lease. |
| `FinishJoin` | Sealed join ID for the original device | Initial encrypted lease after approval. |
| `Login` | Existing join and original device key | Reconnect to the same assignment with a fresh lease. |
| `ReceiptStatus` | Original operation, installation and key | Recover a committed join after a lost response. |
| `Sync` | Sealed join ID for an active device | Encrypted full snapshots on policy or membership changes and before expiry. |
| `Acknowledge` | Join, generation, serial and result | Accept the latest delivery and identical retries. Contradictory and superseded results fail. |
| `Logout` | Original installation, join and key | Retire this admission and withdraw it from other maps. |

All private RPCs reuse `management.EncryptedMessage` in both directions.
Set `version=6`, `wgPubKey` to the canonical sender public key and `body`
to a sealed JSON [Request or Reply](../../../../shared/mesh/v6/wire.go) using the existing NetBranch
encryption library. Each handler selects the expected method. The core
matches it against the authenticated method and consumes the challenge
only after envelope verification. Clients must verify the response sender,
challenge and operation. Each database exchange has a 30-second upper
bound and honors a shorter caller deadline. Pending approval returns
`FailedPrecondition`, denial `PermissionDenied`, conflict `Aborted` and
unavailability `Unavailable`. Internal errors and tokens stay private.

To reproduce the [generated Go client and server](../../../../shared/management/proto/v6/)
on Linux amd64, use the offline bindings kit with protoc 33.1,
protoc-gen-go 1.36.6 and protoc-gen-go-grpc 1.6.1 built with Go 1.26.12.
The script checks exact binary and imported Google schema digests. It
maps the original Management import without regenerating v5 files.

```bash
shared/management/proto/generate-v6.sh /absolute/offline-bindings --check
# Only after modifying the contract
shared/management/proto/generate-v6.sh /absolute/offline-bindings --write
shared/management/proto/generate-v6.sh /absolute/offline-bindings --check
```

## Device flow

1. `Discover` returns the public coordinator identity and a 30-second
   single-use challenge. The caller must authenticate discovery by HTTPS
   and pin the received network ID for this installation.
2. The agent seals each request to the Management key. `Exchange` verifies
   the encrypted method, operation, network, installation and challenge.
   `BeginJoin` binds the pending admission to the device public key for
   30 minutes. Retries use the same operation and a new challenge.
3. After the user confirms the device, call `StartLogin` with the join
   ID and a fresh host-only browser binding. Redirect in the same tab.
   `CompleteLogin` consumes the pending browser state through the OAuth
   client and accepts only the issued `network.join` grant. The issuer
   token remains encrypted server-side. Closing the browser after this
   commit cannot erase a pending device claim.
4. `FinishJoin` checks live authority before first issuance. A row lock
   serializes the first peer and any simultaneous retry. Address, peer ID,
   name, generation and serial commit together. An interrupted reply can
   be recovered by the same device with a fresh challenge. Assignments
   range from `100.64.0.1` through `100.127.255.253`. A duplicate label
   receives a stable installation suffix.
5. `Sync` returns a replacement peer-only map encrypted for the requesting
   key. The default bidirectional rule includes other eligible peers.
   Opt-out returns only the requesting peer. No site LAN or default
   route is implicitly exported. The issuer decision is refreshed on
   demand after 60 seconds. A map expires at the earliest included grant
   deadline, last positive check plus 600 seconds or issuance plus 600
   seconds. Refresh normally takes 120 seconds, shortened for earlier
   deadlines. Authority failure never extends the last successful check.
   A denial records withdrawal and removes the affected peer from the
   next map. Disabled site state survives restart.

## Server enrollment, refresh and recovery

An administrator creates one invitation in Site Manager or by running
`invite-v6` locally with access to the protected service files. Deliver it
to exactly one machine. Its NBI1 origin is the public coordinator, never
the issuer. The database stores a SHA-256 digest. An unused invitation
expires after 24 hours. Device admission, machine receipt, invitation
consumption and address assignment commit together. A different key
cannot recover a lost receipt. Subsequent renewals check the site's
machine entitlement without an operator, second browser tab or daily
approval. A disabled binding requires administrative reconciliation.

The coordinator checks generation, withdrawal, latest delivery and cached
authority status every two seconds while a stream is active. Each map
requires an acknowledgement within 30 seconds. A short deadline wins over
a longer refresh interval. The controller uses 60-second authority checks,
120-second normal map refresh and a maximum lease of 600 seconds. A stream
terminates on a superseding delivery, rejected application or authority
failure. Existing maps cannot survive the cryptographic and local time
bounds. See the [Linux endpoint guide](../../../../client/internal/meshagent/v6/)
for outage behavior, reconnection and local withdrawal.

## Assign an enrolled LAN to a gateway

First verify the site's enrolled inventory and the physical gateway. For
site 42 the inventory must map `42.gateway.wave.lan` to `172.16.42.254`.
Management and PowerDNS have separate databases. The administrator selects
the enrolled number. The coordinator never derives a grant from the device
label, DHCP identity or an untrusted network prefix.

Run this on a central host with the current schema and service keys.

```bash
sudo /usr/local/libexec/netbranch/netbranch-mesh invite-v6 \
  --config /etc/netbranch/central.toml --output /root/site42.invite --site 42
```

Deliver the one-use file privately to this site's dedicated Linux gateway.
Set `gateway_site = 42` in its join recipe. In Site Manager the same gateway invitation requires **Gateway site**
set to `42` before you create it. Leaving the field blank creates a regular
endpoint invitation with no LAN grant.
The request carries the expected number inside the encrypted BeginJoin
payload. A mismatch rolls back the whole transaction. Site ownership
is unique. A matching lease carries `GatewaySite` on the gateway peer,
so consumers can derive exactly `172.16.42.0/24`. The ordinary opt-out
policy removes these peer routes too.

Use `logout-v6` on the retiring gateway before issuing a replacement.
Stopping a service alone preserves its private identity and assignment.
After logout the next generation removes the peer and releases the slot.
Keep old gateways out of service until other machines receive withdrawal
or their leases expire. See the [route and forwarding checks](../../../../client/internal/meshagent/v6/#connect-a-site-lan).

## Qualification

Build on the approved source host with the repository toolchain.

```bash
go test -c -p 2 -mod=readonly -o /tmp/coordinator.test ./management/server/mesh/v6
go build -p 2 -mod=readonly -o /tmp/netbranch-mesh ./management/tools/mesh
go test -c -p 2 -mod=readonly -o /tmp/agent-v6.test ./client/internal/meshagent/v6
go build -p 2 -mod=readonly -o /tmp/netbranch-mesh-agent ./client/cmd/mesh-agent
```

Transfer to guest-local storage. Run only inside a disposable Ubuntu 26.04
QEMU guest from the repository root as an unprivileged user.

```bash
python3 -IB tests/installers/browser_postgresql_test.py \
  --bindir /usr/lib/postgresql/17/bin --binary /tmp/coordinator.test
python3 -IB tests/installers/coordinator_profile_test.py --binary /tmp/netbranch-mesh
```

The fixture creates temporary roles, databases and synthetic identities.
The PostgreSQL check is skipped without the harness-supplied DSN. The
separate [browser tests](../browser/) exercise the actual HTTPS client
against a disposable test authority.


For isolated kernel qualification use the guest's privilege boundary.
The privileged test refuses to run in the guest's initial network namespace.

```bash
sudo unshare --net /tmp/agent-v6.test -test.v -v6-kernel
```

To check a deployment, launch the HTTPS coordinator with the dedicated
writer and issuer, enroll two machines with separate invitations and
confirm matching generation numbers and reciprocal /32 routes. Probe both
peer addresses via `ping -I netbranch6`. Stop one agent, verify interface
removal and start it again. Its address must remain stable and its serial
must increase. On disposable devices only, stop and log out one enrollment.
Verify the other host drops the withdrawn route and the retired key cannot
reconnect. Capture journal status, generation, serial and interface names.
Exclude pairing input, invitations, device state and database credentials.

For subnet delivery, follow the [isolated site LAN exercise](../../../../tests/installers/site-lan.md).
It checks a dedicated .254 gateway, scoped forwarding, client route
selection, return translation and withdrawal without a default route.
