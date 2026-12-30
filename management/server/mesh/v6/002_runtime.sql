-- 002_runtime.sql|management/server/mesh/v6/002_runtime.sql|rev 4.0.0
-- The migration owner grants only to a designated unprivileged role.
BEGIN;
SET LOCAL search_path=pg_catalog;
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='mesh_v6_runtime' AND NOT rolsuper
   AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls)
    OR has_database_privilege('mesh_v6_runtime',current_database(),'CREATE')
    OR has_schema_privilege('mesh_v6_runtime','netbranch_v6','CREATE')
    OR has_schema_privilege('mesh_v6_runtime','netbranch_browser','CREATE')
 THEN RAISE EXCEPTION 'expected a dedicated non-owner mesh_v6_runtime'; END IF;
END $$;
GRANT USAGE ON SCHEMA netbranch_v6,netbranch_browser TO mesh_v6_runtime;
GRANT SELECT,INSERT,DELETE ON netbranch_browser.pending,netbranch_v6.challenge TO mesh_v6_runtime;
GRANT SELECT,INSERT ON netbranch_v6.link,netbranch_v6.policy,netbranch_v6.network,
    netbranch_v6.admission,netbranch_v6.peer TO mesh_v6_runtime;
GRANT UPDATE (enabled,generation,next_address) ON netbranch_v6.network TO mesh_v6_runtime;
GRANT UPDATE (label,subject,encrypted_grant,grant_expires,checked_at,revoked)
    ON netbranch_v6.admission TO mesh_v6_runtime;
GRANT UPDATE (serial) ON netbranch_v6.peer TO mesh_v6_runtime;
COMMIT;
