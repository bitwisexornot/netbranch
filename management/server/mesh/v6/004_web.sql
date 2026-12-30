-- 004_web.sql|management/server/mesh/v6/004_web.sql|rev 4.1.0
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE TABLE netbranch_v6.web_session (
 digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
 network uuid NOT NULL REFERENCES netbranch_v6.network(id),
 subject text NOT NULL, encrypted_grant bytea NOT NULL,
 expires_at timestamptz NOT NULL, active_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX web_session_expiry ON netbranch_v6.web_session(expires_at);
REVOKE ALL ON netbranch_v6.web_session FROM PUBLIC;
CREATE TABLE netbranch_v6.policy_action (
 network uuid NOT NULL REFERENCES netbranch_v6.network(id),
 generation bigint NOT NULL, subject text NOT NULL, allow_all boolean NOT NULL,
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(network,generation)
);
REVOKE ALL ON netbranch_v6.policy_action FROM PUBLIC;
GRANT SELECT,INSERT,DELETE,UPDATE(active_at) ON netbranch_v6.web_session TO mesh_v6_runtime;
GRANT UPDATE(bidirectional_allow_all) ON netbranch_v6.policy TO mesh_v6_runtime;
GRANT INSERT ON netbranch_v6.policy_action TO mesh_v6_runtime;
COMMIT;
