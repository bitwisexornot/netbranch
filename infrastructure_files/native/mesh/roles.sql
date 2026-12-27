-- roles.sql|infrastructure_files/native/mesh/roles.sql|rev 5.0.0
-- Run as the cluster administrator before a fresh install. The two database
-- owners must already exist. Set the psql variable role_set to management or
-- events and connect separately to each intended database.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path=pg_catalog;
SELECT set_config('netbranch.role_set', :'role_set',true);
DO $roles$
DECLARE target text:=current_setting('netbranch.role_set'); desired text[]; login text;
 d pg_database%ROWTYPE; principal pg_roles%ROWTYPE;
BEGIN
 SELECT * INTO STRICT d FROM pg_database WHERE datname=current_database();
 IF pg_is_in_recovery() OR current_database() IN ('postgres','template0','template1')
  OR EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN('public','information_schema') AND left(nspname,3)<>'pg_')
  OR EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
  OR NOT EXISTS(SELECT FROM pg_roles WHERE oid=d.datdba AND rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
    AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls)
 THEN RAISE EXCEPTION 'prepare only empty dedicated databases with restricted owners'; END IF;
 IF target='management' THEN desired:=ARRAY['mesh_runtime','mesh_feed'];
 ELSIF target='events' THEN desired:=ARRAY['mesh_events'];
 ELSE RAISE EXCEPTION 'select a valid role set'; END IF;
 EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC',d.datname);
 REVOKE CREATE ON SCHEMA public FROM PUBLIC;
 FOREACH login IN ARRAY desired LOOP
  IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname=login) THEN
   EXECUTE format('CREATE ROLE %I LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',login);
  END IF;
  SELECT * INTO STRICT principal FROM pg_roles WHERE rolname=login;
  IF NOT principal.rolcanlogin OR principal.rolsuper OR principal.rolcreatedb OR principal.rolcreaterole
   OR principal.rolreplication OR principal.rolbypassrls OR principal.oid=d.datdba
   OR EXISTS(SELECT FROM pg_auth_members WHERE member=principal.oid OR roleid=principal.oid)
   OR has_database_privilege(principal.oid,d.oid,'CREATE')
  THEN RAISE EXCEPTION 'unexpected privileges for %',login; END IF;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I',d.datname,login);
 END LOOP;
END
$roles$;
COMMIT;
