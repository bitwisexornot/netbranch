-- 003_devices.sql|management/server/mesh/v6/003_devices.sql|rev 4.0.0
-- Migration owner only. Unused invitation material is never recorded in plaintext.
BEGIN;
SET LOCAL search_path = pg_catalog;
ALTER TABLE netbranch_v6.admission ADD COLUMN endpoint text NOT NULL DEFAULT '';
CREATE TABLE netbranch_v6.invitation (
 digest bytea PRIMARY KEY CHECK(octet_length(digest)=32),
 network uuid NOT NULL REFERENCES netbranch_v6.network(id),
 expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '24 hours',
 consumed_by uuid UNIQUE REFERENCES netbranch_v6.admission(id),
 cancelled boolean NOT NULL DEFAULT false
);
-- A machine has no fictitious WAVE human subject or bearer token.
CREATE TABLE netbranch_v6.machine (
 admission uuid PRIMARY KEY REFERENCES netbranch_v6.admission(id),
 checked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE netbranch_v6.delivery (
 admission uuid PRIMARY KEY REFERENCES netbranch_v6.peer(admission),
 generation bigint NOT NULL CHECK(generation>0),
 serial bigint NOT NULL CHECK(serial>0),
 applied boolean,
 reported_at timestamptz,
 CHECK((applied IS NULL)=(reported_at IS NULL))
);
REVOKE ALL ON netbranch_v6.invitation,netbranch_v6.machine,netbranch_v6.delivery FROM PUBLIC;
GRANT SELECT,INSERT ON netbranch_v6.invitation,netbranch_v6.machine,netbranch_v6.delivery TO mesh_v6_runtime;
GRANT UPDATE (consumed_by,cancelled) ON netbranch_v6.invitation TO mesh_v6_runtime;
GRANT UPDATE (checked_at) ON netbranch_v6.machine TO mesh_v6_runtime;
GRANT UPDATE (generation,serial,applied,reported_at) ON netbranch_v6.delivery TO mesh_v6_runtime;
COMMIT;
