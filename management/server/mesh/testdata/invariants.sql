-- invariants.sql|management/server/mesh/testdata/invariants.sql|rev 5.0.0
-- psql -X -v ON_ERROR_STOP=1 -f testdata/invariants.sql in a disposable empty
-- database with the installer and three pre-existing least-privilege roles.
BEGIN;
\ir ../schema.sql
\ir ../feed/schema.sql
DO $test$
DECLARE network uuid:=gen_random_uuid(); home uuid:=gen_random_uuid(); issuer_id uuid:=gen_random_uuid();
 op uuid:=gen_random_uuid(); peer uuid:=gen_random_uuid(); ts bigint;
BEGIN
 IF has_table_privilege('mesh_runtime','mesh.operation','DELETE')
  OR has_table_privilege('mesh_runtime','mesh.stream','DELETE')
  OR has_table_privilege('mesh_feed','mesh.operation','INSERT')
  OR has_table_privilege('mesh_feed','mesh.site','INSERT')
  OR has_schema_privilege('mesh_runtime','mesh','CREATE')
  OR has_column_privilege('mesh_runtime','mesh.stream','cursor','UPDATE')
 THEN RAISE EXCEPTION 'runtime privileges are too broad'; END IF;
 INSERT INTO mesh.network(network_id,cluster_id,contract,schema_version,schema_sha256,installation_sha256,bootstrap_id,bootstrap_digest,overlay)
 VALUES(network,gen_random_uuid(),'netbranch-5.0',5,repeat('a',64),repeat('b',64),op,repeat('c',64),'100.90.0.0/16');
 INSERT INTO mesh.site(site_id,network_id,slug,label,location_label,entry_origin,private_zone,resolver_a,resolver_b,status,revision,last_operation)
 VALUES(home,network,'central','Central','North','https://central.example.org','central.example.internal','10.0.0.2','10.0.0.3','planned',1,op);
 INSERT INTO mesh.authority(authority_id,site_id,deployment_id,org_id,issuer,login_origin,admin_origin,jwks_url,trust_sha256,signer_sha256,jwks_epoch,jwks_sha256,valid_until)
 VALUES(issuer_id,home,gen_random_uuid(),gen_random_uuid(),'https://issuer.example.org','https://login.example.org','https://admin.example.org',
 'https://keys.example.org/.well-known/jwks.json',repeat('a',64),repeat('b',64),1,repeat('c',64),clock_timestamp()+interval '1 day');
 INSERT INTO mesh.stream(authority_id,audience,stream_id,epoch) VALUES(issuer_id,'netbranch-cli',gen_random_uuid(),1);
 INSERT INTO mesh.prefix(site_id,purpose,network) VALUES(home,'service','10.0.0.0/24'),(home,'return','100.91.0.0/24');
 BEGIN
  INSERT INTO mesh.prefix(site_id,purpose,network) VALUES(home,'lan','10.0.0.0/25');
  RAISE EXCEPTION 'overlap allowed';
 EXCEPTION WHEN exclusion_violation THEN NULL; END;
 BEGIN
  UPDATE mesh.authority SET jwks_sha256=repeat('d',64) WHERE authority_id=issuer_id;
  RAISE EXCEPTION 'JWKS changed at fixed epoch';
 EXCEPTION WHEN check_violation THEN NULL; END;
 BEGIN
  UPDATE mesh.site SET revision=revision+2 WHERE site_id=home;
  RAISE EXCEPTION 'site revision skipped';
 EXCEPTION WHEN check_violation THEN NULL; END;
 INSERT INTO mesh.peer VALUES(peer,home,gen_random_uuid(),'human','100.91.0.1',repeat('a',64),repeat('b',64),false);
 BEGIN
  INSERT INTO mesh.peer VALUES(gen_random_uuid(),home,gen_random_uuid(),'gateway','100.90.0.2',repeat('b',64),repeat('c',64),false);
  RAISE EXCEPTION 'cross-purpose public key collision allowed';
 EXCEPTION WHEN unique_violation THEN NULL; END;
 BEGIN
  INSERT INTO mesh.peer VALUES(gen_random_uuid(),home,gen_random_uuid(),'human','100.90.0.3',repeat('c',64),repeat('d',64),false);
  RAISE EXCEPTION 'client escaped return reservation';
 EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 ts:=floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
 INSERT INTO mesh.operation(operation_id,authority_id,actor_ref,action,resource,expected_revision,request_sha256,decision_id,proof_sha256,decision_sha256,issued_ms,expires_ms,result,generation)
 VALUES(op,issuer_id,repeat('1',64),'network.bootstrap',home,0,repeat('c',64),gen_random_uuid(),repeat('3',64),repeat('4',64),ts,ts+4000,'{}',1);
 IF NOT EXISTS(SELECT FROM mesh.outbox WHERE operation_id=op) THEN RAISE EXCEPTION 'missing receipt'; END IF;
 SET CONSTRAINTS ALL IMMEDIATE;
 BEGIN
  INSERT INTO mesh.operation(operation_id,authority_id,actor_ref,action,resource,expected_revision,request_sha256,decision_id,proof_sha256,decision_sha256,issued_ms,expires_ms,result,generation)
  VALUES(gen_random_uuid(),issuer_id,repeat('e',64),'site.rename',home,1,repeat('d',64),gen_random_uuid(),repeat('6',64),repeat('8',64),ts-4000,ts,'{}',2);
  RAISE EXCEPTION 'expired operation survived';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END
$test$;
ROLLBACK;
