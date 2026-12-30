-- 001_pending.sql|management/server/mesh/browser/001_pending.sql|rev 4.0.0
-- Apply once in the coordinator's own database as the migration owner.
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE SCHEMA netbranch_browser;
REVOKE ALL ON SCHEMA netbranch_browser FROM PUBLIC;
CREATE TABLE netbranch_browser.pending (
    state_digest bytea PRIMARY KEY CHECK (octet_length(state_digest) = 32),
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    client_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    continuation_id uuid NOT NULL,
    issuer text NOT NULL,
    redirect_uri text NOT NULL,
    scope text NOT NULL CHECK (scope IN ('network.join','network.read','network.manage')),
    verifier text NOT NULL CHECK (verifier ~ '^[A-Za-z0-9_-]{43}$'),
    step_up boolean NOT NULL,
    expected_subject text NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (NOT step_up OR (scope = 'network.manage' AND expected_subject <> '')),
    UNIQUE(client_id,continuation_id)
);
REVOKE ALL ON netbranch_browser.pending FROM PUBLIC;
CREATE INDEX pending_expiry ON netbranch_browser.pending (expires_at);
COMMIT;
