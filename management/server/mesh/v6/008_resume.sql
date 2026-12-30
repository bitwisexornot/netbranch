-- 008_resume.sql|management/server/mesh/v6/008_resume.sql|rev 6.0.0
-- A confirmed retry may replace a nonce. Never edit the subject, draft or deadline.
BEGIN;
SET LOCAL search_path=pg_catalog;
GRANT UPDATE (binding_digest) ON netbranch_v6.continuation TO mesh_v6_runtime;
CREATE INDEX IF NOT EXISTS recent_continuation ON netbranch_v6.continuation(session_digest,created_at DESC);
COMMIT;
