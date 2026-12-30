<!-- README.md|management/server/mesh/v6/README.md|rev 4.0.0 -->
# Protocol v6 coordinator core

This package implements a PostgreSQL-backed human-device enrollment and
map checkout boundary. It uses the [confidential browser client](../browser/)
for WAVE registration and OAuth. The v5 coordinator, agents, authority
database and administrative policies keep their existing contracts.

**Deployment status.** This is a library plus a local configuration inspector.
No live public listener, agent or WAVE service is enabled by these changes.
Do not deploy this preview to a production network. The existing activation
safeguard explicitly stops before installing application files.

## Source map

| File | Responsibility |
| --- | --- |
| [profile.go](profile.go) | Validate the staged TOML, canonical HTTPS origins, loopback listeners, pairing input and Ed25519 transport identity. |
| [001_private.sql](001_private.sql) | Dedicated network, registration, policy, challenges, admissions, peer addresses and serial counters. |
| [002_runtime.sql](002_runtime.sql) | Restricted grants to an existing service role. Schema changes stay with the migration owner. |
| [registration.go](registration.go) | Durable credentials before registration, recovery through authenticated connection lookup and transactional creation of Private. |
| [join.go](join.go) | One-use challenge, authenticated device envelope, same-tab callback, grant storage and revocation. |
| [lease.go](lease.go) | Transactional peer allocation and encrypted map checkout with bounded lifetime. |
| [integration_test.go](integration_test.go) | Real PostgreSQL and authenticated device envelopes with a test-only authorization service. |
| [profile_test.go](profile_test.go) | Local file modes, listener scope, origins and schema checks. |

## Inspection

Run `netbranch-mesh inspect-v6 --config /etc/netbranch/central.toml` against
a profile with access to its actual private files. The [source installer](../../../../installers/native/netbranch-install/)
uses absolute deployment paths. Inspecting a staged copy requires corresponding
private file paths in that copy. The inspector prints the site, address pool
and policy. It does not contact another service or accept a grant.
`check-v6` and `serve-v6` additionally report the unavailable runtime and
exit unsuccessfully. Keep this behavior until all release dependencies work.

## Database and identity boundary

1. Provision a separate UTF-8 PostgreSQL 17.11 or newer 17.x Management
   writer. Keep existing v5, PowerDNS and issuer databases separate.
   Create an unprivileged `mesh_v6_runtime` role. It must have no CREATE
   rights on the database or application schemas.
2. As migration owner apply [001_pending.sql](../browser/001_pending.sql),
   [001_private.sql](001_private.sql) and [002_runtime.sql](002_runtime.sql)
   once, in that order. The runtime never creates a schema. A rollback
   retains this database and does not modify a v5 database.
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

The request structs are internal to this library. Before enabling service,
wire the existing browser and device continuations to the public issuer,
generate the stable v6 gRPC contract, enforce rate limits and replay
handling at ingress and implement installation of the database and key
inputs. Add route conflict preflight, peer reauthentication, machine
invitations, background refresh, administrative policy mutation, stream
delivery, acknowledgments, agent application and local deadline withdrawal.
Validate live HA failover and key recovery. A successful encrypted checkout
in the test process does not demonstrate packet forwarding or these services.

## Qualification

Build on the approved source host with the repository toolchain.

```bash
go test -c -p 2 -mod=readonly -o /tmp/coordinator.test ./management/server/mesh/v6
go build -p 2 -mod=readonly -o /tmp/netbranch-mesh ./management/tools/mesh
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
