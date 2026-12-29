<!-- IDENTITY_TRUST.md|docs/identity/IDENTITY_TRUST.md|rev 5.0.0 -->
# Enroll WAVE trust for NetBranch 5.0.0

Start with an empty network using `contract = "netbranch-5.0"` and
`schema_version = 5`. WAVE owns sign-in, keys, sessions, administrator
roles and machine decisions. NetBranch owns site inventory, reservations,
peer bindings and operational receipts. WAVE works without NetBranch.
Pairing requires the WAVE services for this contract. An issuer URL and a
public signing key alone cannot authorize a site.

## Prepare the stores and identities

1. Install the [Ubuntu or Debian coordinator package](../../installers/native/mesh/README.md).
   Synchronize clocks. Create two empty, differently named UTF-8 databases on
   PostgreSQL 17.11 or a later 17.x build. Use separate restricted database
   owners, verified TLS 1.3, durable commits and a fenced writable primary.
   Run the packaged [role script](../../installers/native/mesh/roles.sql)
   once per database as the cluster administrator. It revokes public access
   in the selected database. Never point it at an existing installation.
2. Configure `mesh_runtime` and `mesh_feed` for Management and `mesh_events`
   for Events. Use separate client certificates or SCRAM credentials. Keep
   each connection URI in its own protected file with `sslmode=verify-full`
   and an explicit CA. The installer uses owner credentials only for planning
   and applying the schema. Runtime roles must have no owner rights.
3. Choose one HTTPS origin with `ha = false` and omit both Redis paths, or
   two distinct HTTPS hostnames with `ha = true`. Both members must agree
   on the ordered origins, network, cluster, overlay and bootstrap commitments.
   Give each member its own listener, DNS certificate and private key. HA
   requires a fresh dedicated Redis DB 0 over TLS with a non-default ACL,
   AOF, `appendfsync always` and `noeviction`. PostgreSQL remains authoritative.
4. Run `netbranch-mesh id` separately for the network, cluster, first site,
   first authority and bootstrap operation. Keep those UUIDv4 values stable
   across retries and members. Preserve WAVE-assigned organization, deployment
   and stream IDs exactly. Never derive identity from a location label.

## Bind each issuing site

Use the [coordinator TOML and approval examples](../../management/server/mesh/README.md)
or the installed `/usr/share/doc/netbranch-mesh/README.md`. Protect all
profiles, DSNs, proofs and private keys with mode 0400 or 0600. Use absolute
paths without symlinks or writable ancestors. Give each service access only
to its own files. Keep credentials out of arguments and environment variables.

| Input | Verify before enrolling |
| --- | --- |
| `<authority_id>.toml` in `trust_directory` | Bind the authority to its NetBranch site ID, WAVE organization and deployment, exact issuer, separate login and admin origins, and a future `valid_until_ms` in UTC. Use canonical HTTPS origins with lowercase DNS names and no trailing slash. |
| Public JWKS | Pin `jwks_url` independently at the approved origin with path `/.well-known/jwks.json`. Record the exact CA file hash, positive epoch and publication digest. Authenticate pins outside the connection being enrolled. |
| Private `[decision]` | Enroll the administrator decision listener, fixed source and destination, DNS name, CA, CRL and floor, mTLS leaf pins and Ed25519 response key. WAVE must approve the exact coordinator origins and network. |
| Readers | Configure one `[[stream]]` for each authority and audience, `netbranch-admin` and `netbranch-cli`. Bind both to the authority digest. Use distinct channel identities and signing keys. Each feed starts blocked until committed history is acknowledged. |
| Gateway authority | If required, include the independent `[machine]` channel and Management signing seed reference and public-key digest before computing trust. Keep the seed off station hosts. |

Each site has one authority. Use distinct issuer names, JWKS endpoints and
signing keys across issuers. NetBranch scopes a principal by authority,
organization and WAVE subject. Matching display names or UUIDs from different
authorities never merge user identities. Enrolling an issuer delegates
network-wide administration to its current WAVE administrators. The trust
registry contains issuers, without a second user directory.

## Bootstrap once

The paths below are examples under a protected installer directory. Set
`trust_directory` to the directory holding the UUID-named authority profile.
Use the actual generated UUID in place of the filename placeholder.

```sh
netbranch-mesh trust /etc/netbranch/authorities/AUTHORITY_UUID.toml
```

Copy that digest to `bootstrap_trust_sha256` and into both reader entries.
Complete the installer profile with the owner DSN and bootstrap file paths.

```sh
netbranch-mesh fingerprint /etc/netbranch/install/installer.toml
```

Use the printed fingerprint as `installation_sha256` in the
`network.bootstrap` intent. Include `label`, `location_label`, a stable slug,
the station origin, private zone and two distinct resolver addresses. The
first operation uses revision zero.

```sh
netbranch-mesh digest /etc/netbranch/install/bootstrap.json
netbranch-mesh plan /etc/netbranch/install/installer.toml
```

Planning stages fresh schema changes in transactions and rolls them back.
After the plan succeeds, obtain a [one-use WAVE approval](WAVE_LOGIN.md)
for that exact intent and member origin. Place it at `bootstrap_proof_file`.
Stop here if the WAVE approval workflow is unavailable.

```sh
netbranch-mesh apply /etc/netbranch/install/installer.toml
```

Events may commit before Management. After an interruption retain the original
IDs, digests and intent. Resume only that installation, obtaining a new
approval if Management has no receipt. Never erase installation markers or
bootstrap an independent second writer.

## Activate and verify

Remove installer credentials and temporary proofs from the service host.
Switch to the runtime DSN files and omit `bootstrap_intent_file` and
`bootstrap_proof_file`. Install `coordinator/runtime.toml` for `netbranch-mesh`
and `readers/readers.toml` for `netbranch-readers` under `/etc/netbranch/mesh/`.
Repeat online verification on each member against the same installation.

```sh
runuser -u netbranch-mesh -- netbranch-mesh verify /etc/netbranch/mesh/coordinator/runtime.toml
systemctl enable --now netbranch-readers.service netbranch-mesh.service
runuser -u netbranch-mesh -- netbranch-mesh status /etc/netbranch/mesh/coordinator/runtime.toml
```

Allow the readers to synchronize. `/v5/live` checks process liveness.
`/v5/ready` checks store identity and at least one usable administrator
stream. Check every issuer and audience separately. A green readiness probe
cannot establish CLI admission, gateway health, DNS, routing or safe failover.

## Preserve signing history

The [verifier](../../management/server/mesh/authority.go) requires TLS 1.3,
an uncompressed JSON body of at most 128 KiB ending in LF, and ordered,
distinct ES256 P-256 signing keys. Preserve exactly one of each header
`X-WAVE-JWKS-Issuer`, `X-WAVE-JWKS-Purpose` (`sig`), `X-WAVE-JWKS-Version`
(`1`), `X-WAVE-JWKS-Epoch` and `X-WAVE-JWKS-SHA256`. Hash the complete bytes,
including the final LF. Redirects, cookies and nonzero cache age are refused.

Publish a replacement key before signing with it. An older epoch, altered
bytes at the same epoch or a signing key previously bound to another issuer
prevents acceptance. Preserve the PostgreSQL key history, stream cursors and
receipts through recovery. Editing a TOML file cannot replace a committed
trust digest. Plan expiry and key changes before enabling a site. The current
Site Manager has no general trust-renewal workflow.
