-- events.sql|management/server/mesh/events.sql|rev 5.0.0
-- Dedicated events database. The coordinator delivers outbox rows at least once.
SET LOCAL search_path = pg_catalog;
CREATE SCHEMA mesh_events;
REVOKE ALL ON SCHEMA mesh_events FROM PUBLIC;
CREATE TABLE mesh_events.installation (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 network_id uuid UNIQUE NOT NULL, installation_sha256 text NOT NULL, bootstrap_digest text NOT NULL,
 contract text NOT NULL CHECK(contract='netbranch-5.0'), schema_version integer NOT NULL CHECK(schema_version=5)
);
CREATE TABLE mesh_events.audit (
 operation_id uuid PRIMARY KEY, network_id uuid NOT NULL REFERENCES mesh_events.installation(network_id),
 authority_id uuid NOT NULL, actor_ref text NOT NULL CHECK(actor_ref ~ '^[0-9a-f]{64}$'),
 action text NOT NULL, resource uuid NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 request_sha256 text NOT NULL, decision_sha256 text NOT NULL,
 committed_at timestamptz NOT NULL, received_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON ALL TABLES IN SCHEMA mesh_events FROM PUBLIC;
GRANT USAGE ON SCHEMA mesh_events TO mesh_events;
GRANT SELECT ON mesh_events.installation,mesh_events.audit TO mesh_events;
GRANT INSERT ON mesh_events.audit TO mesh_events;
