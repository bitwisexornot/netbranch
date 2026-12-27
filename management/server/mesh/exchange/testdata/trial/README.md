<!-- README.md|management/server/mesh/exchange/testdata/trial/README.md|rev 5.0.0 -->
# Native Exchange interoperability trial

This is a disposable guest client for the production Go Exchange transport.
It sends two concurrent first polls, verifies a one-page snapshot and retries
an identical ACK. A malformed contract must be rejected. The driver checks
the typed envelope and chain head. Independent coordinator database, fencing
and production reader cycle tests remain necessary.

Build on the host from the NetBranch module root.

```sh
go build -mod=readonly -o /absolute/test-stage/driver ./management/server/mesh/exchange/testdata/trial
```

Use a fresh isolated WAVE issuer with the native `worker` and `feed-cli`
roles. Enroll one stream containing only its commissioning event. Start
the worker and confirm the first checkpoint before contacting the listener.
Use a separate test CA and private addresses. Keep the network isolated from
production and run the client only in the assigned disposable guest.

Place a machine-generated JSON fixture at `/etc/wave/test/client.json` in
that guest. Its two members are `Endpoint`, containing the exact client
configuration below, and `Scope`, containing the eight enrolled feed fields.
The client certificate must have the listener's approved DNS SAN and leaf
pin. The client private key needs mode 0600. Protect all ancestors against
untrusted writes. Do not put any private key bytes into the JSON fixture.

| Member | Fields |
|---|---|
| `Endpoint` | `Address` as private IP and port, `SourceIP`, `Host` as DNS and port, `CAFile`, `CRLFile`, `CertFile`, `KeyFile`, `ClientSHA256`, `ServerSHA256`, `SigningKey` as hex Ed25519 public bytes, `SigningSHA256` and positive integer `CRLFloor` |
| `Scope` | `contract` equal to `netbranch-5.0`, `protocol` equal to 5, `stream_id`, `deployment_id`, `org_id`, `issuer`, `audience` equal to `netbranch-cli` and `epoch` |

Run `driver` without arguments, stop the feed, perform the native read-only
check under its service UID, restart it with the same verified floor, and
run the driver again. Confirm a durable cursor of one and two distinct
acknowledgment receipts at the owner. Each run sends the same operation ID
twice. Inspect lane IDs and overlap on successful server requests separately.
