<!-- README.md|management/server/mesh/README.md|rev 5.0.0 -->
# NetBranch 5.0 coordinator and Site Manager

This is a fresh installation profile. Keep existing installations, databases,
keys and Redis bindings separate. These commands never import or reset them.
The coordinator owns site inventory and operation receipts. WAVE owns human
identity, administrator roles, sessions and machine decisions. A full WAVE
administrator from **any** trusted issuing site can change the whole network.
Select the issuing authority and target site separately at approval.

## Install a coordinator

From the repository root build the binary with
`go build -o netbranch-mesh ./management/tools/mesh`. Run it under a dedicated
service identity. Store TOML, intent files, approval files, DSNs and private
keys in protected absolute paths owned by root or that identity. Use modes
0400 or 0600, no links and no group or world writable ancestors. Never put
credentials into an argument, URL query, log, shell history or environment.
The DB driver rejects ambient PostgreSQL settings.

1. Prepare two dedicated, empty PostgreSQL 17.11+ databases with different
   names, UTF-8, SCRAM, verified TLS 1.3 and a fenced writable primary. Each
   installer login owns its database. Use non-superuser logins with no
   cluster-management permissions. Precreate restricted runtime login roles
   `mesh_runtime` and `mesh_feed` for Management and `mesh_events` for the
   events database. Revoke public schema creation. Grant each login CONNECT
   only where needed. Do not grant role memberships, schema ownership, DDL,
   replication, bypass-RLS or role management to runtime users.
2. Store each connection URI on one line in a separate protected file.
   PostgreSQL uses
   `postgresql://user:password@host:5432/database?sslmode=verify-full&sslrootcert=/absolute/ca.pem`.
   Percent-encode URI components. Add `sslcert` and `sslkey` together for
   client certificate authentication. Use fresh, dedicated Redis DB 0 in HA
   mode with `rediss://user:password@host:6379/0`, non-default ACL, AOF,
   appendfsync always and noeviction. The coordinator checks CONFIG GET for
   those settings, INFO replication, the cluster marker and its lifetime.
   It uses GET, PTTL, DBSIZE, a compare-and-bind Lua script with SET NX,
   and PUBLISH on the cluster changes channel. Deny general Redis access to
   users. PostgreSQL retains the operation and its outbox until delivery.
3. Use `netbranch-mesh id` once per NetBranch network, cluster, authority,
   bootstrap site and bootstrap operation. Keep these generated UUIDv4 values
   identical on A and B. Use independent endpoint leaves with explicit DNS
   SANs and independent addresses. For each authority install a protected
   `<authority_id>.toml` in the trust directory after authenticating its public
   pins out of band. Never derive an endpoint from a token.
4. Run `netbranch-mesh trust /absolute/<authority_id>.toml` and bind that
   digest in the coordinator TOML. Run `netbranch-mesh fingerprint /absolute/installer.toml`.
   Put the resulting installation commitment into the bootstrap intent.
   Build the first intent as described below and run
   `netbranch-mesh plan /absolute/installer.toml`. This stages and rolls back
   DDL, checks the public signing-key publication and validates ownership.
5. Obtain the first administrator's one-use approval at WAVE. Run
   `netbranch-mesh apply /absolute/installer.toml` once. The bootstrap intent
   and installation identity fence retries. An events transaction may have
   committed before Management. Retry only the original intent, using a fresh
   WAVE approval if Management has no receipt. Never reset a marker to bypass
   a conflict. Remove the installer credentials and approval from the service
   host. Preserve the nonsecret intent and identity commitments for recovery.
6. On both members switch the DSN paths to the online roles and omit both
   bootstrap file paths. Run `netbranch-mesh verify /absolute/runtime.toml`.
   Start `netbranch-mesh readers /absolute/readers.toml` under the independent
   feed identity, then `netbranch-mesh serve /absolute/runtime.toml`.
   Use `netbranch-mesh status /absolute/runtime.toml` for control readiness.
   A second member joins the same durable installation. It never initializes
   a separate writer or uses an authority from the HTTP request as a trust root.

The coordinator TOML uses the following shape. Replace every angle-bracket
value with generated or independently verified installation data.

```toml
contract = "netbranch-5.0"
schema_version = 5
network_id = "<network>"
cluster_id = "<cluster>"
overlay = "100.90.0.0/16"
origins = ["https://central-a.example.org", "https://central-b.example.org"]
ha = true
bootstrap_id = "<first operation>"
bootstrap_site_id = "<first site>"
bootstrap_authority_id = "<first authority>"
bootstrap_trust_sha256 = "<trust digest>"
member_origin = "https://central-a.example.org"
listen = "192.0.2.10:443"
certificate_file = "/etc/netbranch/member.pem"
key_file = "/etc/netbranch/member.key"
trust_directory = "/etc/netbranch/authorities"
management_dsn_file = "/etc/netbranch/management.uri"
events_dsn_file = "/etc/netbranch/events.uri"
redis_url_file = "/etc/netbranch/redis.uri"
redis_ca_file = "/etc/netbranch/redis-ca.pem"
# Only the offline installer has these two settings
bootstrap_intent_file = "/etc/netbranch/bootstrap.json"
bootstrap_proof_file = "/etc/netbranch/approval.json"
```

For a single-member lab use `ha = false`, one origin, and omit both Redis
paths. Change the example network only after checking existing reservations.
The two members share the ordered origins and commitments, with separate
member names, listener addresses, file paths and TLS private keys.

## WAVE trust and readers

The authority TOML contains the following fields. Use the WAVE-issued values
for organization, deployment, stream and signing information. Pin the public
JWKS origin independently from the exact issuer. The admin and CLI login
origins are distinct. A disabled or expired authority cannot supply a decision.

```toml
contract = "netbranch-5.0"
schema_version = 5
authority_id = "<authority>"
site_id = "<site>"
deployment_id = "<deployment>"
org_id = "<organization>"
issuer = "https://auth.example.org"
login_origin = "https://login.example.org"
admin_origin = "https://admin.example.org"
jwks_url = "https://keys.example.org/.well-known/jwks.json"
ca_file = "/etc/netbranch/jwks-ca.pem"
ca_sha256 = "<exact CA file digest>"
jwks_epoch = 1
jwks_sha256 = "<publication digest including LF>"
admin_stream_id = "<admin stream>"
admin_epoch = 1
cli_stream_id = "<CLI stream>"
cli_epoch = 1
valid_until_ms = 0 # replace with the agreed UTC expiration in milliseconds
# Required with [machine], omit both otherwise
management_key_file = "/etc/netbranch/management.seed"
management_key_sha256 = "<SHA-256 of raw Ed25519 public key>"

[decision]
address = "192.0.2.20:8443"
source_ip = "192.0.2.10"
host = "decision.example.org:8443"
ca_file = "/etc/netbranch/decision-ca.pem"
crl_file = "/etc/netbranch/decision.crl"
cert_file = "/etc/netbranch/decision-client.pem"
key_file = "/etc/netbranch/decision-client.key"
client_sha256 = "<client DER digest>"
server_sha256 = "<server DER digest>"
signing_key = "<32 byte raw Ed25519 public key as lowercase hex>"
signing_sha256 = "<digest of raw signing key>"
crl_floor = 1
```

For gateway enrollment add a separate `[machine]` channel with the same fields
as `[decision]` and its own listener, TLS identities and signing key. The
Management seed file contains a base64url-encoded 32-byte Ed25519 seed without
padding and an optional final LF. Never distribute it to a station.

The reader TOML requires `contract`, `schema_version`, `network_id`,
`cluster_id`, and `management_dsn_file` for the feed-only login. Add a
`[[stream]]` for each authority and audience, with `authority_id`, `audience`
(`netbranch-cli` or `netbranch-admin`) and `trust_sha256`. Each nested
`[stream.channel]` uses the channel fields above with its own transport and
response keys. Each stream starts blocked. Readers acknowledge only committed
history. Freshness and issuer health gate eligibility independently.

## One-use approvals and Site Manager

Open `/v5/sites` at either configured member. The public page contains no
site inventory or operator session. Choose the issuing WAVE authority, then
**Load sites**. Review the exact action, target, revision and operation. Save
the approval request and obtain one approval at the issuing WAVE authority.
A joining site also approves the same intent with its own authority and
`join_nonce`. The browser accepts an approval file for each required issuer,
submits once and clears its file inputs. Never select a WAVE password, MFA
value, session cookie, client key or ordinary JWT. Clear the view when done.
Manage downloaded approvals as temporary secrets and remove them after use.

The request contains an `intent`, `origin`, `request_sha256`, `nonce` and,
only on enrollment, `join_nonce`. The hash covers compact lexicographically
sorted JSON of the intent, recursively, without HTML escaping, including its
final LF. The administrator must approve this exact hash and member origin.
The token is 32 random bytes encoded as 64 lowercase hexadecimal characters.
The proof commitment is SHA-256 over the **ASCII token**, without LF.
The current issuer session, generation, nonce and intent must all match the
private WAVE decision. The approval file has exactly this shape.

```json
{
  "proof": {
    "generation": "<WAVE generation UUID>",
    "nonce": "<64 hex characters from the request>",
    "session_uuid": "<WAVE session UUID>",
    "subject": "<WAVE subject UUID>"
  },
  "token": "<64 hex characters>"
}
```

For bootstrap create a protected JSON intent with the following shape.
The installation, issuer and site IDs must match the installer TOML. Generate
a new nonce at the issuer for this offline operation.

```json
{
  "contract": "netbranch-5.0",
  "schema_version": 5,
  "network_id": "<network>",
  "authority_id": "<first authority>",
  "operation_id": "<first operation>",
  "action": "network.bootstrap",
  "resource": "<first site>",
  "revision": 0,
  "payload": {
    "authority_id": "<first authority>",
    "trust_sha256": "<trust digest>",
    "installation_sha256": "<installation fingerprint>",
    "slug": "central",
    "label": "Central",
    "location_label": "North",
    "entry_origin": "https://station.example.org",
    "private_zone": "central.example.internal",
    "resolver_a": "10.0.0.2",
    "resolver_b": "10.0.0.3"
  }
}
```

Use `netbranch-mesh digest /absolute/intent.json` for the issuer commitment.
For subsequent operations a workstation can run
`netbranch-mesh submit /absolute/command.toml`. This TOML requires
`contract`, `schema_version`, `origin`, `ca_file`, `ca_sha256`,
`intent_file`, `approval_file` and, for joining, `join_approval_file`.
It calls the same HTTPS service as the web forms without database access.
The request body is `{"intent":{...},"proof":{...}}` plus optional
`join_proof` sent to `POST /v5/admin/operations`. Require the exact member
Origin, JSON content type, a single Authorization Bearer token, and the
second token in `X-WAVE-Join-Proof` only for enrollment.
`POST /v5/admin/preview` validates a proposed intent without reading inventory.
It checks syntax and internal prefix collisions. Global reservation conflicts
are checked atomically on apply.

On timeout or response loss submit an independently approved
`operation.status` at a healthy member, with the original operation UUID
as resource, a **new** operation UUID, revision zero, and empty payload.
Compare the returned hash before proceeding. Do not resend a consumed
approval, transfer a proof from A to B, or assume a timeout means rollback.

## Station lifecycle and limits

The initial site starts planned. Reserve disjoint service and return subnets
and declared LAN or exclusion ranges. The two resolvers must belong to the
service subnet. For the bootstrap site only, explicitly transition to
`enrollment_pending`. Other sites enter this state via `site.enroll` after
dual approval. Stage a signed gateway while pending. Bind it independently
to a current WAVE machine grant, then progress through installed, verified
and active. Each operation must use the current site revision. Service
publication records an approved private rule. Ordinary OpenSSH uses ingress
TCP 22 with an empty certificate ID and retains its OS authentication.

A signed gateway file has the exact Gateway fields in station.go. The
Ed25519 signature covers canonical JSON of the array
`["station/netbranch-5.0",network_id,site_id,operation_id,revision,action,gateway]`
with an empty signature field. Use lowercase hex for the distinct public keys
and unpadded base64url for signatures. The gateway submits the signed
Credential object in machine.go to `POST /v5/station/credentials`. Sign its
canonical bytes with the signature field empty. The scope commitment is
`exchange.Hash(contract,"machine",network,authority,site,peer,machine,installation,wireguard_key,signal_key)`.
The proof digest covers the raw attestation public key. WAVE precommissions
both digests and the subject, credential and revision. The coordinator
journals the request before contacting WAVE, uses status for ambiguous
attempts and requires a fresh current check before a grant. Such grants
expire at the shortest verified cutoff, including the two-second current
check. A running station must renew before expiry.

Drain first, withdraw published services and resolve live device assignments.
Move to pending isolation, obtain positive signed isolation from every
gateway, then retire. History, keys and prefixes remain reserved. A last
active recovery authority cannot be withdrawn. Use an independent approved
administrator to revoke an issuer. Restore offline only after fencing the
old writer and checking signed backup identity, key and withdrawal floors.
There is no local operator override.

`GET /v5/live` reports process liveness. `GET /v5/ready` checks the control
store and a usable administrator stream. It cannot establish PostgreSQL
promotion safety, Signal or Relay availability, DNS publication or actual
packet delivery. The server records signed gateway evidence but does not
perform remote host installation or packet probes. The approval exchange
uses files pending an integrated WAVE browser handoff. `AdmitCLI` requires
a trusted authenticated Management transport to supply peer possession.
Do not expose it as an HTTP endpoint accepting a caller's public key.
Station agents, certificate delivery, firewall and DNS actuation, device
handoff, fleet upgrades and installed end-to-end HA qualification require
separate integration. Keep unverified placements disabled.

## Checks

Run `go test ./management/server/mesh/... ./management/tools/mesh`.
For PostgreSQL use a disposable empty Management database and run
`psql -X -v ON_ERROR_STOP=1 -f management/server/mesh/testdata/invariants.sql`
as the installer login. The script stages the current schema and rolls back.
It checks privilege boundaries, key and address ownership, overlap rejection,
revision and publication fences, outbox creation and expired decision refusal.
