<!-- README.md|management/server/mesh/browser/README.md|rev 4.1.0 -->
# Browser authorization client

This package implements the **NetBranch server side** of the v1
authorization protocol. It includes an HTTPS client and PostgreSQL storage
for pending callbacks. The [v6 coordinator library](../v6/) uses this
client for registration, callback redemption, protected grant storage
and device map checkout. The [coordinator HTTP handlers](../v6/web.go)
implement browser approval, administrative sessions and the callback.
A separate WAVE issuer must expose the matching endpoints. The
[Linux agent](../../../../client/internal/meshagent/v6/) receives only a
device receipt and encrypted map. The existing v5 protocol and its
listener are unchanged. Never point the v5 listener
at this package's URLs.

| File | Responsibility |
| --- | --- |
| [client.go](client.go) | Generate client credentials, bind HTTPS origins, register, recover, introspect and revoke. |
| [login.go](login.go) | Create the browser binding, construct the authorization redirect, validate the callback and exchange a single-use code. |
| [001_pending.sql](001_pending.sql) | Initial private schema for pending authorizations in the coordinator database. |
| [migration.go](migration.go) | Embed the pending authorization migration for use by the database owner and integration fixtures. |
| [store.go](store.go) | Save, consume, cancel and expire pending attempts using a supplied PostgreSQL connection pool. |
| [client_test.go](client_test.go) | Isolated TLS authority and memory store limited to the test binary. |
| [store_postgres_test.go](store_postgres_test.go) | Tagged tests against a disposable PostgreSQL 17 instance, including concurrent consumption. |

The [Site Manager guide](../v6/README.md#use-site-manager) covers the two
sign-in options, read-only inventory, management tasks and recovery.
The dark manager and device review screens belong to the coordinator.
WAVE owns the authentication and consent page. Keep the enrollment URL
and callback on their original registered host.

## Registration

1. Obtain a trusted issuer origin and a public coordinator origin, for
   example `https://login.example.org` and `https://connect.example.org`.
   Both use public DNS names on HTTPS port 443. Omit the port, path and
   trailing slash. The coordinator callback is always
   `https://connect.example.org/auth/wave/callback`.
2. Call `NewCredentials` once. Persist the distinct lowercase UUIDv8 client and
   operation identifiers and the random secret in service-only storage **before**
   contacting the issuer. The secret is excluded from JSON serialization.
   Never send the credentials to an agent or browser.
3. Construct `New(issuer, origin, credentials, roots)`. Nil roots use system
   trust. The client uses IPv4 for connections, bounds each request to 30
   seconds, verifies HTTPS and rejects redirects. Use protected server
   configuration to select trusted origins.
4. Pass the complete `WAV1` line without its optional final newline to
   `Register`. It posts the pairing token, client identity, secret, operation
   ID, origin and exact callback as JSON to `/netbranch/v1/register`.
5. If registration succeeds or the reply is lost, query `Connection` with
   the original credentials. Verify the organization against the saved
   registration and require an enabled connection. A disabled site may
   not authorize new logins. An uncertain registration must never cause
   generation of a second client. Consume the local pairing input only
   after confirming the binding.

The registration endpoint returns HTTP 201. Connection, token and introspection
return HTTP 200 with JSON. Revocation returns HTTP 204. Authorization codes
and access tokens each encode 32 bytes in canonical unpadded base64url.
The issuer rejects other encodings, including padding and embedded newlines.

This change requires coordinated enrollment on both sides. Existing UUIDv4
registrations cannot be reopened by this client. Keep their original records
intact and arrange a fresh approved registration before switching both HA
members. Never edit an identifier in place or retry an uncertain registration
with a new credential pair.

## Same-tab sign-in

The coordinator owns the local routes. The issuer owns all
`/netbranch/v1/*` endpoints. Only the authorization redirect is sent to the
browser. HTTP Basic authentication and token exchanges stay between servers.

1. On `GET /auth/wave/start`, create or resume a server-owned continuation.
   Persist its random UUID with the intended device join, administrative
   page or confirmed mutation. Restrict return destinations to approved
   internal paths. Select exactly one scope, `network.join`, `network.read`
   or `network.manage`. A join must not produce an administrator session.
2. Set the cookie returned by `NewCookie`. It is host-only, Secure, HttpOnly,
   SameSite=Lax and scoped to `/`. Send its value to `StartLogin` together
   with the latest enabled connection, pending store and continuation.
   Redirect the current tab to the returned URL. A step-up also binds
   the previously authenticated subject and requires MFA within one hour.
3. On `GET /auth/wave/callback`, invoke `CompleteLogin` after validating the
   incoming proxy and preserving the configured Host. Exclude query strings,
   cookies, grants, secrets and HTTP Authorization from logs. Suppress
   caching and referrers. The client checks the exact host, callback path,
   issuer, state, browser binding, single-valued parameters and expiration.
4. `Take` atomically consumes the attempt before the single token exchange.
   A failed token reply requires a new login. The client introspects the
   resulting grant and verifies its active flag, client, issuer, organization,
   scope, subject and time bounds. It attempts revocation on mismatches.
   Use the earlier of the token and introspection expiry times.
5. Commit the grant to protected server-side session or device storage
   under its continuation. If that commit fails, revoke the grant. Rotate
   the cookie and respond with HTTP 303 to a clean local destination.
   A closed tab after successful device enrollment must not invalidate
   the result. Bind device pickup to the original device key.
6. For a subsequent write, validate the browser origin and CSRF token and
   repeat `Introspect` with the original organization, subject and required
   scope. A read decision may be reused for up to 60 seconds, bounded by
   the grant lifetime. Administrative sessions also need a two-hour idle
   limit and twelve-hour absolute limit enforced by the session service.
7. On `POST /auth/logout`, invalidate local session state, expire the cookie,
   call `Cancel` with the SHA-256 digest of its prior value, and attempt
   `Revoke`. Logout must succeed locally even if the issuer is unreachable.

## PostgreSQL ownership

Run [001_pending.sql](001_pending.sql) once as the NetBranch migration owner
in its own database. Supply a writable pool to `PostgresPending`. Give the
runtime role only schema usage and SELECT, INSERT and DELETE on
`netbranch_browser.pending`. The schema stores the PKCE verifier privately
for up to 30 minutes. It stores digests of state and the browser binding,
and no access tokens, passwords or reusable cookies. Each coordinator must
use the same current writer. Schedule `Sweep` to remove expired records in
batches of 500. The caller owns database availability and retry policy.
An uncertain consumption must start a new flow.

## Qualification

Build on the approved host using the repository toolchain. The standalone
binary needs only the Go standard library. The PostgreSQL build uses the
existing pgx dependency behind the `postgres` build tag.

```bash
go test -c -p 2 -mod=readonly -o /tmp/browser.test ./management/server/mesh/browser
go test -c -p 2 -mod=readonly -tags postgres -o /tmp/browser-pg.test ./management/server/mesh/browser
```

Transfer the test binaries onto guest-local storage in the disposable
Ubuntu 26.04 QEMU guest. Run as an unprivileged user from the repository
root. Adjust the PostgreSQL binary directory to the actual guest path.

```bash
/tmp/browser.test -test.v
/usr/bin/python3 -IB tests/installers/browser_postgresql_test.py \
  --bindir /usr/lib/postgresql/17/bin --binary /tmp/browser-pg.test
```

The test harness creates and stops a temporary PostgreSQL cluster using
verified TLS and IPv4 loopback. The tagged suite exercises callback
concurrency, expiration and cancellation. Live issuer login, browser
navigation and a multi-site database failover require separate tests.

Protocol references include [OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700),
[PKCE](https://www.rfc-editor.org/rfc/rfc7636),
[authorization response issuer](https://www.rfc-editor.org/rfc/rfc9207),
[introspection](https://www.rfc-editor.org/rfc/rfc7662) and
[revocation](https://www.rfc-editor.org/rfc/rfc7009).
