-- schema.sql|management/server/mesh/feed/schema.sql|rev 5.0.0
-- A durable receipt intention precedes each call to /private/ack.
CREATE TABLE mesh.feed_receipt(
 authority_id mesh.id NOT NULL,audience text NOT NULL,cursor bigint NOT NULL CHECK(cursor>0),
 digest mesh.sha NOT NULL,operation_id mesh.id NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 recorded_ms bigint CHECK(recorded_ms>0), PRIMARY KEY(authority_id,audience,cursor),
 FOREIGN KEY(authority_id,audience) REFERENCES mesh.stream
);
CREATE TABLE mesh.grant_event(
 authority_id mesh.id NOT NULL,audience text NOT NULL,cursor bigint NOT NULL CHECK(cursor>0),
 digest mesh.sha NOT NULL,event_id mesh.wave_id NOT NULL,reason text NOT NULL,
 scope text NOT NULL, target text NOT NULL,actor_ref mesh.sha,horizon_ms bigint NOT NULL,
 PRIMARY KEY(authority_id,audience,cursor), UNIQUE(authority_id,audience,event_id),
 FOREIGN KEY(authority_id,audience) REFERENCES mesh.stream
);
CREATE INDEX grant_lookup ON mesh.grant_event(authority_id,audience,target,cursor DESC);
CREATE INDEX actor_lookup ON mesh.grant_event(authority_id,audience,actor_ref,cursor DESC);
CREATE FUNCTION mesh.enforce_withdrawal() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.audience='netbranch-cli' AND NEW.reason NOT IN ('commissioned','issued') THEN
   UPDATE mesh.network_grant g SET terminal=true WHERE g.authority_id=NEW.authority_id AND NOT g.terminal
   AND (NEW.scope='application' OR (NEW.scope='subject' AND g.actor_ref=NEW.actor_ref)
      OR (NEW.scope='generation' AND g.generation::text=NEW.target)
      OR (NEW.scope='peer' AND encode(sha256(convert_to('netbranch/resource-peer','UTF8')||decode('00','hex')||decode(g.wireguard_key,'hex')),'hex')=NEW.target));
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER feed_fence AFTER INSERT ON mesh.grant_event FOR EACH ROW EXECUTE FUNCTION mesh.enforce_withdrawal();
REVOKE ALL ON FUNCTION mesh.enforce_withdrawal() FROM PUBLIC;
REVOKE ALL ON mesh.feed_receipt,mesh.grant_event FROM PUBLIC;
GRANT SELECT,INSERT ON mesh.grant_event,mesh.feed_receipt TO mesh_feed;
GRANT UPDATE(recorded_ms) ON mesh.feed_receipt TO mesh_feed;
GRANT SELECT ON mesh.grant_event TO mesh_runtime;
