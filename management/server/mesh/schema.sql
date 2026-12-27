-- schema.sql|management/server/mesh/schema.sql|rev 5.0.0
-- Run exactly once in a dedicated, empty Management DB as its owner.
-- The installer owns the encompassing transaction and records the input digest.
SET LOCAL search_path = pg_catalog;
CREATE SCHEMA mesh;
REVOKE ALL ON SCHEMA mesh FROM PUBLIC;
CREATE DOMAIN mesh.id AS uuid CHECK (VALUE::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$');
CREATE DOMAIN mesh.wave_id AS uuid CHECK (VALUE <> '00000000-0000-0000-0000-000000000000');
CREATE DOMAIN mesh.sha AS text CHECK (VALUE ~ '^[0-9a-f]{64}$');
CREATE DOMAIN mesh.label AS text CHECK (length(VALUE) BETWEEN 1 AND 128 AND btrim(VALUE)=VALUE AND VALUE !~ '[[:cntrl:]]');
CREATE TABLE mesh.network (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 network_id mesh.id NOT NULL UNIQUE, cluster_id mesh.id NOT NULL UNIQUE,
 contract text NOT NULL CHECK(contract='netbranch-5.0'),
 schema_version int NOT NULL CHECK(schema_version=5),
 schema_sha256 mesh.sha NOT NULL, installation_sha256 mesh.sha NOT NULL,
 bootstrap_id mesh.id NOT NULL, bootstrap_digest mesh.sha NOT NULL,
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0),
 overlay cidr NOT NULL CHECK(family(overlay)=4 AND masklen(overlay) BETWEEN 8 AND 28)
);
CREATE TABLE mesh.site (
 site_id mesh.id PRIMARY KEY, network_id mesh.id NOT NULL REFERENCES mesh.network(network_id),
 slug text UNIQUE NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
 label mesh.label NOT NULL, location_label mesh.label NOT NULL, entry_origin text UNIQUE NOT NULL,
 private_zone text UNIQUE NOT NULL, resolver_a inet NOT NULL, resolver_b inet NOT NULL,
 status text NOT NULL CHECK(status IN ('planned','reserved','enrollment_pending','installed','verified',
 'active','degraded','suspended','draining','pending_isolation','retired')),
 revision bigint NOT NULL CHECK(revision>0), last_operation mesh.id NOT NULL,
 retired_at timestamptz, CHECK ((status='retired')=(retired_at IS NOT NULL)),
 CHECK(resolver_a<>resolver_b AND family(resolver_a)=4 AND family(resolver_b)=4
       AND masklen(resolver_a)=32 AND masklen(resolver_b)=32)
);
CREATE TABLE mesh.authority (
 authority_id mesh.id PRIMARY KEY, site_id mesh.id UNIQUE NOT NULL REFERENCES mesh.site,
 deployment_id mesh.wave_id NOT NULL, org_id mesh.wave_id NOT NULL,
 issuer text UNIQUE NOT NULL, login_origin text UNIQUE NOT NULL, admin_origin text UNIQUE NOT NULL,
 jwks_url text UNIQUE NOT NULL, trust_sha256 mesh.sha UNIQUE NOT NULL, signer_sha256 mesh.sha UNIQUE NOT NULL,
 jwks_epoch bigint NOT NULL CHECK(jwks_epoch>0), jwks_sha256 mesh.sha NOT NULL,
 active boolean NOT NULL DEFAULT true, revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until)),
 CHECK(login_origin<>admin_origin), UNIQUE(authority_id,org_id)
);
CREATE TABLE mesh.stream (
 authority_id mesh.id NOT NULL REFERENCES mesh.authority, audience text NOT NULL CHECK(audience IN ('netbranch-cli','netbranch-admin')),
 stream_id mesh.wave_id NOT NULL, epoch bigint NOT NULL CHECK(epoch>0),
 cursor bigint NOT NULL DEFAULT 0, digest mesh.sha NOT NULL DEFAULT repeat('0',64),
 issued_ms bigint NOT NULL DEFAULT 0, expires_ms bigint NOT NULL DEFAULT 0,
 acknowledged bigint NOT NULL DEFAULT 0, blocked boolean NOT NULL DEFAULT true, terminal boolean NOT NULL DEFAULT false,
 PRIMARY KEY(authority_id,audience), UNIQUE(authority_id,stream_id),
 CHECK(cursor>=acknowledged AND acknowledged>=0 AND issued_ms>=0
   AND expires_ms>=issued_ms AND expires_ms-issued_ms<=15000),
 CHECK(blocked OR (NOT terminal AND cursor=acknowledged AND cursor>0 AND issued_ms>0 AND expires_ms>issued_ms))
);
CREATE TABLE mesh.key_history (
 authority_id mesh.id NOT NULL REFERENCES mesh.authority, epoch bigint NOT NULL CHECK(epoch>0),
 digest mesh.sha NOT NULL, observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(authority_id,epoch)
);
CREATE TABLE mesh.signing_key (
 fingerprint mesh.sha PRIMARY KEY, authority_id mesh.id NOT NULL REFERENCES mesh.authority
);
CREATE TABLE mesh.prefix (
 route_id mesh.id NOT NULL UNIQUE DEFAULT gen_random_uuid(), site_id mesh.id NOT NULL REFERENCES mesh.site,
 purpose text NOT NULL CHECK(purpose IN ('service','return','lan','reserved')),
 network cidr PRIMARY KEY, retired boolean NOT NULL DEFAULT false,
 CHECK(network <<= '10.0.0.0/8'::cidr OR network <<= '172.16.0.0/12'::cidr OR
       network <<= '192.168.0.0/16'::cidr OR network <<= '100.64.0.0/10'::cidr OR
       (purpose='reserved' AND network <<= 'fc00::/7'::cidr)),
 EXCLUDE USING gist (network inet_ops WITH &&)
);
CREATE UNIQUE INDEX one_service_pool ON mesh.prefix(site_id,purpose) WHERE purpose IN ('service','return');
CREATE TABLE mesh.peer (
 peer_id mesh.id PRIMARY KEY, site_id mesh.id NOT NULL REFERENCES mesh.site,
 installation_id mesh.id UNIQUE NOT NULL, kind text NOT NULL CHECK(kind IN ('human','machine','gateway','device')),
 overlay_address inet NOT NULL UNIQUE CHECK(family(overlay_address)=4 AND masklen(overlay_address)=32),
 wireguard_key mesh.sha UNIQUE NOT NULL, signal_key mesh.sha UNIQUE NOT NULL,
 revoked boolean NOT NULL DEFAULT false, CHECK(wireguard_key<>signal_key),
 UNIQUE(peer_id,site_id), UNIQUE(peer_id,wireguard_key)
);
-- Public keys can never be reused for a different endpoint or purpose.
CREATE TABLE mesh.key_reservation (
 public_key mesh.sha PRIMARY KEY, peer_id mesh.id NOT NULL REFERENCES mesh.peer
);
CREATE FUNCTION mesh.reserve_peer() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT FROM (
   SELECT overlay FROM mesh.network WHERE NEW.kind='gateway'
   UNION ALL SELECT network FROM mesh.prefix WHERE NEW.kind<>'gateway' AND purpose='return' AND site_id=NEW.site_id AND NOT retired
   ) n WHERE NEW.overlay_address << n.overlay
   AND NEW.overlay_address<>host(network(n.overlay))::inet
   AND host(NEW.overlay_address)<>host(broadcast(n.overlay))) THEN
   RAISE EXCEPTION 'invalid overlay assignment' USING ERRCODE='22023';
 END IF;
 INSERT INTO mesh.key_reservation VALUES(NEW.wireguard_key,NEW.peer_id),(NEW.signal_key,NEW.peer_id);
 RETURN NEW;
END $$;
CREATE TRIGGER reserve_peer AFTER INSERT ON mesh.peer FOR EACH ROW EXECUTE FUNCTION mesh.reserve_peer();
CREATE TABLE mesh.gateway_member (
 gateway_id mesh.id PRIMARY KEY, site_id mesh.id NOT NULL, peer_id mesh.id UNIQUE NOT NULL,
 arm text NOT NULL CHECK(arm IN ('A','B')), fault_domain mesh.label NOT NULL, public_address inet NOT NULL,
 attestation_key mesh.sha UNIQUE NOT NULL, health_until timestamptz, observed_revision bigint NOT NULL DEFAULT 0 CHECK(observed_revision>=0),
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0), enabled boolean NOT NULL DEFAULT false,
 verified_machine_generation bigint CHECK (verified_machine_generation>0),
 isolated_at timestamptz, FOREIGN KEY(peer_id,site_id) REFERENCES mesh.peer(peer_id,site_id),
 CHECK (NOT enabled OR (isolated_at IS NULL AND health_until IS NOT NULL AND isfinite(health_until)
   AND observed_revision>0 AND verified_machine_generation IS NOT NULL)),
 UNIQUE(site_id,arm), UNIQUE(site_id,fault_domain), CHECK(masklen(public_address)=32 AND family(public_address)=4)
);
CREATE VIEW mesh.gateway AS SELECT g.*,p.installation_id,p.overlay_address,p.wireguard_key,p.signal_key
 FROM mesh.gateway_member g JOIN mesh.peer p USING(peer_id,site_id);
CREATE TABLE mesh.service (
 instance_id mesh.id PRIMARY KEY, site_id mesh.id NOT NULL REFERENCES mesh.site,
 service_type mesh.label NOT NULL, destination inet NOT NULL, dns_name text NOT NULL,
 port int NOT NULL CHECK(port BETWEEN 1 AND 65535), protocol text NOT NULL CHECK(protocol IN ('tcp','udp')),
 direction text NOT NULL CHECK(direction IN ('ingress','egress')),
 certificate_id mesh.wave_id, health_until timestamptz, exposed boolean NOT NULL DEFAULT false,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 UNIQUE(site_id,destination,port,protocol,direction),
 CHECK (masklen(destination)=32 AND family(destination)=4),
 CHECK (port<>22 OR (service_type='openssh' AND protocol='tcp' AND certificate_id IS NULL))
);
CREATE TABLE mesh.network_grant (
 authority_id mesh.id NOT NULL, org_id mesh.wave_id NOT NULL, actor_ref mesh.sha NOT NULL,
 generation mesh.wave_id NOT NULL, peer_id mesh.id NOT NULL, wireguard_key mesh.sha NOT NULL,
 issued_at timestamptz NOT NULL, authenticated_at timestamptz, cutoff timestamptz NOT NULL,
 terminal boolean NOT NULL DEFAULT false, operation_id mesh.id NOT NULL UNIQUE, predecessor mesh.wave_id,
 PRIMARY KEY(authority_id,generation), UNIQUE(authority_id,predecessor),
 FOREIGN KEY(authority_id,org_id) REFERENCES mesh.authority(authority_id,org_id),
 FOREIGN KEY(peer_id,wireguard_key) REFERENCES mesh.peer(peer_id,wireguard_key),
 FOREIGN KEY(authority_id,predecessor) REFERENCES mesh.network_grant(authority_id,generation),
 CHECK(isfinite(cutoff) AND cutoff>issued_at AND cutoff<=issued_at+interval '8 hours'),
 CHECK(authenticated_at IS NULL OR (isfinite(authenticated_at) AND issued_at>=authenticated_at AND cutoff<=authenticated_at+interval '8 hours'))
);
CREATE UNIQUE INDEX one_grant ON mesh.network_grant(peer_id) WHERE NOT terminal;
-- Only the selected writer allocates serials. Aborted allocations leave
-- gaps. An older transaction cannot replace a newer outstanding challenge.
CREATE SEQUENCE mesh.plan_serial AS bigint CACHE 1 NO CYCLE;
CREATE TABLE mesh.plan_delivery (
 peer_id mesh.id PRIMARY KEY REFERENCES mesh.peer, authority_id mesh.id NOT NULL,
 grant_generation mesh.wave_id NOT NULL, network_generation bigint NOT NULL CHECK(network_generation>0),
 serial bigint UNIQUE NOT NULL CHECK(serial>0), epoch bigint NOT NULL CHECK(epoch>0), cursor bigint NOT NULL CHECK(cursor>0),
 origin text NOT NULL, boot_id mesh.id NOT NULL, session_id mesh.id NOT NULL,
 digest mesh.sha NOT NULL, challenge mesh.sha NOT NULL, deadline timestamptz NOT NULL CHECK(isfinite(deadline)),
 applied_serial bigint NOT NULL DEFAULT 0, applied_at timestamptz, applied_digest mesh.sha,
 applied_boot mesh.id, applied_session mesh.id,
 FOREIGN KEY(authority_id,grant_generation) REFERENCES mesh.network_grant(authority_id,generation),
 CHECK (boot_id<>session_id AND applied_serial BETWEEN 0 AND serial),
 CHECK ((applied_serial=0 AND applied_at IS NULL AND applied_digest IS NULL AND applied_boot IS NULL AND applied_session IS NULL)
     OR (applied_serial>0 AND applied_at IS NOT NULL AND applied_digest IS NOT NULL AND applied_boot IS NOT NULL AND applied_session IS NOT NULL))
);
CREATE TABLE mesh.machine_registration (
 peer_id mesh.id PRIMARY KEY REFERENCES mesh.peer, machine_id mesh.id UNIQUE NOT NULL,
 attestation_key mesh.sha UNIQUE NOT NULL
);
CREATE FUNCTION mesh.reserve_attestation() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO mesh.key_reservation VALUES(NEW.attestation_key,NEW.peer_id);
 RETURN NEW;
END $$;
CREATE TRIGGER gateway_attestation AFTER INSERT ON mesh.gateway_member FOR EACH ROW EXECUTE FUNCTION mesh.reserve_attestation();
CREATE TRIGGER machine_attestation AFTER INSERT ON mesh.machine_registration FOR EACH ROW EXECUTE FUNCTION mesh.reserve_attestation();
CREATE TABLE mesh.machine (
 machine_id mesh.id PRIMARY KEY, authority_id mesh.id NOT NULL REFERENCES mesh.authority,
 site_id mesh.id NOT NULL, peer_id mesh.id UNIQUE NOT NULL,
 credential_sha256 mesh.sha UNIQUE NOT NULL, approval_sha256 mesh.sha NOT NULL, sequence bigint NOT NULL CHECK(sequence>0), cutoff timestamptz NOT NULL,
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0), revocation_floor bigint NOT NULL DEFAULT 0,
 enabled boolean NOT NULL DEFAULT false, FOREIGN KEY(peer_id,site_id) REFERENCES mesh.peer(peer_id,site_id),
 CHECK(isfinite(cutoff) AND generation>revocation_floor AND revocation_floor>=0)
);
-- An apply receipt proves possession of a delivered plan, not availability of
-- the remote service. Only a continuously live, verified arm may renew its
-- liveness hint. No grant, configuration revision or enrollment is changed.
CREATE FUNCTION mesh.apply_plan(
 who uuid, issuer_id uuid, grant_id uuid, wg text, member_origin text,
 boot uuid, session_id_arg uuid, delivered bigint, body_hash text, nonce text
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE owner_site uuid; active_revision bigint; peer_kind text; current_generation bigint;
 machine_generation bigint; deadline_at timestamptz;
BEGIN
 SELECT generation INTO STRICT current_generation FROM mesh.network WHERE singleton FOR SHARE;
 SELECT p.site_id,s.revision,p.kind,LEAST(d.deadline,g.cutoff,a.valid_until,to_timestamp(st.expires_ms/1000.0))
 INTO owner_site,active_revision,peer_kind,deadline_at
 FROM mesh.plan_delivery d JOIN mesh.peer p USING(peer_id)
 JOIN mesh.network_grant g ON g.peer_id=p.peer_id AND g.wireguard_key=p.wireguard_key
 JOIN mesh.authority a ON a.authority_id=g.authority_id AND a.org_id=g.org_id
 JOIN mesh.stream st ON st.authority_id=a.authority_id JOIN mesh.site s ON s.site_id=p.site_id
 WHERE d.authority_id=g.authority_id AND d.grant_generation=g.generation
 AND p.peer_id=who AND g.authority_id=issuer_id AND g.generation=grant_id AND g.wireguard_key=wg
 AND d.origin=member_origin AND d.boot_id=boot AND d.session_id=session_id_arg AND d.serial=delivered
 AND d.digest=body_hash AND d.challenge=nonce AND d.serial>d.applied_serial AND d.network_generation=current_generation
 AND p.kind IN ('human','machine','gateway') AND NOT p.revoked AND NOT g.terminal AND g.issued_at<=clock_timestamp()
 AND s.status='active' AND a.active AND st.audience='netbranch-cli' AND st.epoch=d.epoch AND st.cursor>=d.cursor
 AND st.cursor=st.acknowledged AND NOT st.blocked AND NOT st.terminal
 AND floor(extract(epoch FROM clock_timestamp())*1000) BETWEEN st.issued_ms AND st.expires_ms-1
 FOR UPDATE OF d FOR SHARE OF p,g,a,st,s;
 IF NOT FOUND OR deadline_at<=clock_timestamp() THEN RETURN false; END IF;
 IF peer_kind<>'human' THEN
   SELECT m.generation,LEAST(deadline_at,m.cutoff) INTO machine_generation,deadline_at
   FROM mesh.machine m WHERE m.peer_id=who AND m.authority_id=issuer_id AND m.site_id=owner_site
   AND m.enabled AND m.generation>m.revocation_floor FOR SHARE;
   IF NOT FOUND OR deadline_at<=clock_timestamp() THEN RETURN false; END IF;
 END IF;
 IF peer_kind='gateway' THEN
   UPDATE mesh.gateway_member SET health_until=GREATEST(health_until,clock_timestamp()+interval '30 seconds')
   WHERE peer_id=who AND site_id=owner_site AND verified_machine_generation=machine_generation
   AND enabled AND isolated_at IS NULL AND observed_revision BETWEEN 1 AND active_revision
   AND health_until>clock_timestamp() AND deadline_at>clock_timestamp();
   IF NOT FOUND THEN RETURN false; END IF;
 END IF;
 UPDATE mesh.plan_delivery SET applied_serial=serial,applied_at=clock_timestamp(),
   applied_digest=digest,applied_boot=boot_id,applied_session=session_id
 WHERE peer_id=who AND deadline_at>clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION 'expired receipt' USING ERRCODE='42501'; END IF;
 RETURN true;
END $$;
CREATE TABLE mesh.machine_attempt (
 operation_id mesh.id PRIMARY KEY, authority_id mesh.id NOT NULL REFERENCES mesh.authority,
 peer_id mesh.id NOT NULL REFERENCES mesh.peer, intent_sha256 mesh.sha NOT NULL UNIQUE,
 request_sha256 mesh.sha NOT NULL UNIQUE, created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mesh.credential_history (
 credential_sha256 mesh.sha PRIMARY KEY, machine_id mesh.id NOT NULL REFERENCES mesh.machine,
 generation bigint NOT NULL CHECK(generation>0), UNIQUE(machine_id,generation)
);
CREATE TABLE mesh.device (
 device_id mesh.id PRIMARY KEY, authority_id mesh.id NOT NULL REFERENCES mesh.authority,
 wave_device_id mesh.wave_id NOT NULL, credential_sha256 mesh.sha UNIQUE NOT NULL,
 home_site_id mesh.id NOT NULL REFERENCES mesh.site, serving_site_id mesh.id REFERENCES mesh.site,
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0), revocation_floor bigint NOT NULL DEFAULT 0,
 pending_site_id mesh.id REFERENCES mesh.site, pending_operation mesh.id UNIQUE, cutoff timestamptz NOT NULL,
 revoked boolean NOT NULL DEFAULT false, CHECK(isfinite(cutoff) AND generation>revocation_floor AND revocation_floor>=0),
 CHECK((pending_site_id IS NULL)=(pending_operation IS NULL)), UNIQUE(authority_id,wave_device_id)
);
CREATE TABLE mesh.route_plan (
 plan_id mesh.id PRIMARY KEY DEFAULT gen_random_uuid(), generation bigint NOT NULL CHECK(generation>0),
 source_site mesh.id NOT NULL REFERENCES mesh.site, route_id mesh.id NOT NULL REFERENCES mesh.prefix(route_id),
 gateway_id mesh.id NOT NULL REFERENCES mesh.gateway_member,
 path text NOT NULL CHECK(path IN ('direct','relay','central')), digest mesh.sha NOT NULL,
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until)), applied_receipt mesh.sha,
 UNIQUE(generation,source_site,route_id)
);
CREATE TABLE mesh.operation (
 operation_id mesh.id PRIMARY KEY, authority_id mesh.id NOT NULL REFERENCES mesh.authority,
 actor_ref mesh.sha NOT NULL, action text NOT NULL, resource mesh.id NOT NULL, expected_revision bigint NOT NULL,
 request_sha256 mesh.sha NOT NULL, decision_id mesh.wave_id NOT NULL, proof_sha256 mesh.sha NOT NULL,
 decision_sha256 mesh.sha NOT NULL, joining_decision_sha256 mesh.sha, issued_ms bigint NOT NULL, expires_ms bigint NOT NULL,
 result jsonb NOT NULL, generation bigint NOT NULL, committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(authority_id,decision_id), UNIQUE(authority_id,proof_sha256),
 CHECK(expected_revision>=0 AND expires_ms>issued_ms AND expires_ms-issued_ms<=4000)
);
ALTER TABLE mesh.network_grant ADD FOREIGN KEY(operation_id) REFERENCES mesh.operation DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE mesh.site ADD FOREIGN KEY(last_operation) REFERENCES mesh.operation DEFERRABLE INITIALLY DEFERRED;
CREATE TABLE mesh.outbox (
 operation_id mesh.id PRIMARY KEY REFERENCES mesh.operation, next_attempt timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_id mesh.id, lease_until timestamptz, delivered_at timestamptz, attempts bigint NOT NULL DEFAULT 0,
 CHECK((lease_id IS NULL)=(lease_until IS NULL))
);
CREATE INDEX outstanding ON mesh.outbox(next_attempt) WHERE delivered_at IS NULL;
CREATE FUNCTION mesh.audit_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO mesh.outbox(operation_id) VALUES(NEW.operation_id);
 RETURN NEW;
END $$;
CREATE TRIGGER audit_change AFTER INSERT ON mesh.operation FOR EACH ROW EXECUTE FUNCTION mesh.audit_change();
CREATE FUNCTION mesh.check_deadline() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE t bigint := floor(extract(epoch FROM clock_timestamp())*1000);
BEGIN
 IF NEW.issued_ms>t OR NEW.expires_ms<=t THEN
   RAISE EXCEPTION 'decision no longer current' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER check_deadline AFTER INSERT ON mesh.operation DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION mesh.check_deadline();
CREATE FUNCTION mesh.fence() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_TABLE_NAME='stream' THEN
   IF OLD.terminal AND NOT NEW.terminal OR NEW.cursor<OLD.cursor OR NEW.acknowledged<OLD.acknowledged
    OR NEW.issued_ms<OLD.issued_ms OR NEW.issued_ms=OLD.issued_ms AND NEW.expires_ms>OLD.expires_ms
    OR NEW.cursor=OLD.cursor AND NEW.digest<>OLD.digest
    OR (NEW.authority_id,NEW.stream_id,NEW.audience,NEW.epoch)<>(OLD.authority_id,OLD.stream_id,OLD.audience,OLD.epoch)
    THEN RAISE EXCEPTION 'invalid stream transition' USING ERRCODE='23514'; END IF;
 ELSIF TG_TABLE_NAME='site' THEN
   IF OLD.status='retired' OR NEW.revision<>OLD.revision+1
    OR (NEW.site_id,NEW.network_id,NEW.slug)<>(OLD.site_id,OLD.network_id,OLD.slug)
    THEN RAISE EXCEPTION 'immutable site or stale revision' USING ERRCODE='23514'; END IF;
 ELSIF TG_TABLE_NAME='authority' THEN
   IF OLD.jwks_epoch>NEW.jwks_epoch OR OLD.jwks_epoch=NEW.jwks_epoch AND OLD.jwks_sha256<>NEW.jwks_sha256
    OR NOT OLD.active AND NEW.active OR NEW.revision<OLD.revision
    THEN RAISE EXCEPTION 'invalid authority transition' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER stream_fence BEFORE UPDATE ON mesh.stream FOR EACH ROW EXECUTE FUNCTION mesh.fence();
CREATE TRIGGER site_fence BEFORE UPDATE ON mesh.site FOR EACH ROW EXECUTE FUNCTION mesh.fence();
CREATE TRIGGER issuer_fence BEFORE UPDATE ON mesh.authority FOR EACH ROW EXECUTE FUNCTION mesh.fence();
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mesh FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA mesh FROM PUBLIC;
GRANT USAGE ON SCHEMA mesh TO mesh_runtime,mesh_feed;
GRANT SELECT ON mesh.network,mesh.authority,mesh.stream TO mesh_runtime,mesh_feed;
GRANT UPDATE(cursor,digest,issued_ms,expires_ms,acknowledged,blocked,terminal) ON mesh.stream TO mesh_feed;
GRANT SELECT ON ALL TABLES IN SCHEMA mesh TO mesh_runtime;
GRANT UPDATE(generation) ON mesh.network TO mesh_runtime;
GRANT USAGE ON SEQUENCE mesh.plan_serial TO mesh_runtime;
GRANT EXECUTE ON FUNCTION mesh.apply_plan(uuid,uuid,uuid,text,text,uuid,uuid,bigint,text,text) TO mesh_runtime;
GRANT INSERT,UPDATE ON mesh.plan_delivery TO mesh_runtime;
GRANT INSERT ON mesh.machine_registration TO mesh_runtime;
GRANT INSERT ON mesh.authority,mesh.stream,mesh.site,mesh.prefix,mesh.peer,mesh.gateway_member,
 mesh.service,mesh.machine,mesh.machine_attempt,mesh.network_grant,mesh.credential_history,mesh.operation,mesh.key_history,mesh.signing_key TO mesh_runtime;
GRANT UPDATE(label,location_label,status,revision,last_operation,retired_at) ON mesh.site TO mesh_runtime;
GRANT UPDATE(active,revision,jwks_epoch,jwks_sha256) ON mesh.authority TO mesh_runtime;
GRANT UPDATE(blocked,terminal) ON mesh.stream TO mesh_runtime;
GRANT UPDATE(retired) ON mesh.prefix TO mesh_runtime;
GRANT UPDATE(enabled,generation,isolated_at,health_until,observed_revision,verified_machine_generation) ON mesh.gateway_member TO mesh_runtime;
GRANT UPDATE(enabled,generation,revocation_floor,credential_sha256,approval_sha256,sequence,cutoff) ON mesh.machine TO mesh_runtime;
GRANT UPDATE(revoked) ON mesh.peer TO mesh_runtime;
GRANT UPDATE(terminal) ON mesh.network_grant TO mesh_runtime;
GRANT UPDATE(exposed,revision) ON mesh.service TO mesh_runtime;
GRANT UPDATE(next_attempt,lease_id,lease_until,delivered_at,attempts) ON mesh.outbox TO mesh_runtime;
