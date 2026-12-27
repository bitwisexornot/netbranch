-- fixture.sql|management/server/mesh/maintenancepg/fixture.sql|rev 5.0.0
CREATE SCHEMA mesh_jobs;
REVOKE ALL ON SCHEMA mesh_jobs FROM PUBLIC;
CREATE TABLE mesh_jobs.writer (
 singleton boolean PRIMARY KEY CHECK(singleton)
);
INSERT INTO mesh_jobs.writer VALUES (true);
CREATE TABLE mesh_jobs.job (
 id uuid PRIMARY KEY,
 revision bigint NOT NULL CHECK(revision>0),
 state bytea NOT NULL
);
-- Site IDs are installation-wide. A reservation covers both arms.
CREATE TABLE mesh_jobs.occupancy (
 site uuid PRIMARY KEY,
 job_id uuid NOT NULL REFERENCES mesh_jobs.job,
 operation uuid UNIQUE NOT NULL,
 fence bigint NOT NULL CHECK(fence>0),
 lease bytea NOT NULL
);
CREATE TABLE mesh_jobs.audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 operation uuid NOT NULL,
 action text NOT NULL CHECK(action IN ('create','reserve','activate','pause','resume','cancel','receipt')),
 job_id uuid NOT NULL REFERENCES mesh_jobs.job,
 revision bigint NOT NULL CHECK(revision>0),
 request bytea NOT NULL,
 digest bytea GENERATED ALWAYS AS (sha256(request)) STORED,
 state_digest bytea NOT NULL CHECK(octet_length(state_digest)=32),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- The only follow-ups allowed under a reservation operation are fresh
-- activation checks and one reconciled receipt.
CREATE UNIQUE INDEX owner_action ON mesh_jobs.audit(operation) WHERE action NOT IN ('activate','receipt');
CREATE UNIQUE INDEX one_receipt ON mesh_jobs.audit(operation) WHERE action='receipt';
CREATE UNIQUE INDEX one_mutation ON mesh_jobs.audit(job_id,revision) WHERE action<>'activate';
CREATE FUNCTION mesh_jobs.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'append-only maintenance history';
END
$$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON mesh_jobs.audit
 FOR EACH STATEMENT EXECUTE FUNCTION mesh_jobs.immutable();
