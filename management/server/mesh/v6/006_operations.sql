-- 006_operations.sql|management/server/mesh/v6/006_operations.sql|rev 6.0.0
-- Additive. A session from the previous release must pass live inspection
-- before it can read inventory. No grant is ever recovered from an operation.
BEGIN;
SET LOCAL search_path = pg_catalog;
ALTER TABLE netbranch_v6.web_session ADD COLUMN checked_at timestamptz;
ALTER TABLE netbranch_v6.web_session ADD COLUMN last_mfa bigint NOT NULL DEFAULT 0;
ALTER TABLE netbranch_v6.web_session ADD COLUMN grant_scope text NOT NULL DEFAULT 'network.manage'
    CHECK (grant_scope IN ('network.read','network.manage'));
ALTER TABLE netbranch_v6.invitation ADD COLUMN operation_id uuid UNIQUE;

-- Continuations outlive a coordinator but cannot outlive the old session.
-- The attempt binding is distinct from the active session digest.
CREATE TABLE netbranch_v6.continuation (
    id uuid PRIMARY KEY,
    session_digest bytea NOT NULL REFERENCES netbranch_v6.web_session(digest) ON DELETE CASCADE,
    binding_digest bytea NOT NULL UNIQUE CHECK (octet_length(binding_digest)=32),
    subject text NOT NULL,
    draft jsonb NOT NULL CHECK (jsonb_typeof(draft)='object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '30 minutes'
);
CREATE INDEX continuation_expiry ON netbranch_v6.continuation(expires_at);
CREATE INDEX continuation_session ON netbranch_v6.continuation(session_digest);

-- A receipt and the generation event share the same commit as the mutation.
-- Neither contains the bearer grant, cookie or server invitation.
CREATE TABLE netbranch_v6.operation (
    id uuid PRIMARY KEY, network uuid NOT NULL REFERENCES netbranch_v6.network(id),
    subject text NOT NULL, draft jsonb NOT NULL CHECK (jsonb_typeof(draft)='object'),
    generation bigint NOT NULL CHECK (generation>0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(network,generation)
);
CREATE TABLE netbranch_v6.revocation (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    network uuid NOT NULL REFERENCES netbranch_v6.network(id),
    ciphertext bytea NOT NULL, associated_data bytea NOT NULL,
    expires_at timestamptz NOT NULL, retry_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX revocation_due ON netbranch_v6.revocation(network,retry_at);
REVOKE ALL ON netbranch_v6.continuation,netbranch_v6.operation,netbranch_v6.revocation FROM PUBLIC;
GRANT SELECT,INSERT ON netbranch_v6.operation TO mesh_v6_runtime;
GRANT SELECT,INSERT,DELETE ON netbranch_v6.continuation,netbranch_v6.revocation TO mesh_v6_runtime;
GRANT UPDATE (retry_at) ON netbranch_v6.revocation TO mesh_v6_runtime;
GRANT UPDATE (checked_at,last_mfa) ON netbranch_v6.web_session TO mesh_v6_runtime;
COMMIT;
