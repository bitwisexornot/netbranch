-- 005_sites.sql|management/server/mesh/v6/005_sites.sql|rev 4.0.0
-- A site code authorizes exactly one fixed IPv4 /24. The original
-- invitation retains the audit record when a gateway logs out.
BEGIN;
SET LOCAL search_path = pg_catalog;
ALTER TABLE netbranch_v6.invitation ADD COLUMN gateway_site smallint
    CHECK (gateway_site BETWEEN 0 AND 254);
ALTER TABLE netbranch_v6.machine ADD COLUMN gateway_site smallint
    CHECK (gateway_site BETWEEN 0 AND 254);
CREATE UNIQUE INDEX gateway_by_site ON netbranch_v6.machine(gateway_site)
    WHERE gateway_site IS NOT NULL;
GRANT UPDATE (gateway_site) ON netbranch_v6.machine TO mesh_v6_runtime;
COMMIT;
