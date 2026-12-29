<!-- README.md|management/server/mesh/maintenancepg/README.md|rev 5.0.0 -->

# PostgreSQL rollout fixture

This package stores the [maintenance aggregate](../../../../shared/mesh/maintenance/README.md) in a separate, disposable PostgreSQL database. It defines no Management routes, production roles, migrations or configuration options. The fixture owner installs the schema once. A production integration must separate DDL and runtime privileges, authenticate worker receipts and derive each approval from a verified WAVE decision. The fixture uses synthetic approvals, release keys and health evidence.

A transaction locks the singleton writer row, then the job, then any affected site. The first reservation inserts a row keyed by the whole site. A unique constraint excludes the other arm even when another job owns it. This deliberately serializes all fixture writes. The database clock determines action eligibility after job lock acquisition. Activation checks the exact persisted lease and live decision against the current revision. Each successful check appends audit evidence without consuming the revision, allowing the worker to check again during recovery.

Job state, action bytes, request and state digests, and any occupancy change commit together. A reused mutation ID rolls back the transaction. After an unknown commit, reconnect to the writer and call `Load` before dispatch. Never treat a transport failure as permission to repeat an activation. Expiry or cancellation cannot release a site. Only `Record` with the matching lease and a valid outcome may do so. An exact receipt replay checks the original audit bytes without changing a newer reservation.

## Guest check

Build with the repository's pinned Go toolchain and run the test binary only inside a disposable Ubuntu 26.04 or Debian 13 QEMU guest. Provision a fresh UTF-8 database named `mesh_jobs` owned by an unprivileged login of the same name. Serve it at `db.local:5432` using PostgreSQL certificate authentication. Install the test CA, client certificate with subject `CN=mesh_jobs`, and protected key as `/opt/maintenance-pg/{ca.crt,client.crt,client.key}`. Use separate credentials from all Management and application principals.

```sh
go test -tags integration -c -o jobs.test ./management/server/mesh/maintenancepg
```

In the guest, run `./jobs.test -test.v -test.run '^TestPostgresJobs$' -mesh-jobs-guest`. Use a new disposable database for the next run. The check verifies TLS 1.3, racing reservations, a rejected stale revision, rollback on operation reuse, cancellation and timeout, reconnection, receipt reconciliation and append-only audit behavior. It does not execute a rollout on an installed fleet.

The first two jobs account for eight audit records. A third job exercises a signed synthetic coordinator release on a separate site's two arms, one per wave. The test user needs write access to the private `/opt/maintenance-pg` directory for two temporary worker roots. Keep the guest and database clocks synchronized. The worker stages and verifies each file, rejects a stale approval before changing the application link, then checks the live database lease before durable intent, before the link switch and after the service health check. The fixed-role adapter reads the selected bytes and simulates service restart and health. It never executes the synthetic file.

The test closes and reopens each worker and reconnects the database client before reading the receipt from the local journal. The reservation must survive until reconciliation. A mismatched fence is rejected, and delivering the recovered receipt twice advances only one wave. The third job adds eleven audit records across creation, two reservations, six live activation checks and two receipts. The final assertion requires nineteen total records and no outstanding site occupancy.
