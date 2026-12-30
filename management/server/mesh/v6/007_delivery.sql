-- 007_delivery.sql|management/server/mesh/v6/007_delivery.sql|rev 6.0.0
-- Redirect after an invitation without putting its value in browser history.
-- Only the initiating browser can claim the sealed value, once.
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE TABLE netbranch_v6.invite_delivery (
    operation_id uuid PRIMARY KEY REFERENCES netbranch_v6.operation(id),
    digest bytea NOT NULL REFERENCES netbranch_v6.web_session(digest) ON DELETE CASCADE,
    ciphertext bytea NOT NULL, expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '2 minutes'
);
CREATE INDEX invite_delivery_expiry ON netbranch_v6.invite_delivery(expires_at);
REVOKE ALL ON netbranch_v6.invite_delivery FROM PUBLIC;
GRANT SELECT,INSERT,DELETE ON netbranch_v6.invite_delivery TO mesh_v6_runtime;
-- A manual promotion remains the database owner's job. A browser can only
-- request it. No replication, process or PG promotion rights are delegated.
CREATE TABLE netbranch_v6.promotion (
    operation_id uuid PRIMARY KEY REFERENCES netbranch_v6.operation(id),
    network uuid NOT NULL REFERENCES netbranch_v6.network(id),
    site smallint NOT NULL CHECK(site IN (0,1)),
    resolved_at timestamptz,
    disposition text CHECK(disposition IN ('confirmed','cancelled')),
    CHECK ((resolved_at IS NULL)=(disposition IS NULL))
);
CREATE UNIQUE INDEX one_pending_promotion ON netbranch_v6.promotion(network) WHERE resolved_at IS NULL;
REVOKE ALL ON netbranch_v6.promotion FROM PUBLIC;
GRANT SELECT,INSERT(operation_id,network,site) ON netbranch_v6.promotion TO mesh_v6_runtime;
COMMIT;
