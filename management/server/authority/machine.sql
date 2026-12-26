-- machine.sql|management/server/authority/machine.sql|rev 4.3.0
-- Apply once, after host.sql, with the authority schema owner on the writer.
-- Machines do not create authority_leases or acquire host-admin membership.
BEGIN;
SET LOCAL search_path=pg_catalog, public;
CREATE TABLE public.authority_machines (
 peer_id text PRIMARY KEY REFERENCES public.peers(id), account_id text NOT NULL REFERENCES public.accounts(id),
 peer_key text UNIQUE NOT NULL, auth_pub_key text UNIQUE NOT NULL, ssh_key text NOT NULL,
 site text NOT NULL CHECK (site ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
 common_name text NOT NULL CHECK (common_name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
 ca_pem text NOT NULL CHECK (octet_length(ca_pem) BETWEEN 128 AND 8192),
 leaf_sha256 text UNIQUE NOT NULL CHECK (leaf_sha256 ~ '^[a-f0-9]{64}$'),
 enabled boolean NOT NULL DEFAULT false,
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0),
 login_ns bigint NOT NULL DEFAULT 0 CHECK(login_ns>=0),
 sync_ns bigint NOT NULL DEFAULT 0 CHECK(sync_ns=0 OR sync_ns>=login_ns AND login_ns>0),
 meta_ns bigint NOT NULL DEFAULT 0 CHECK(meta_ns=0 OR sync_ns>0 AND meta_ns>sync_ns),
 -- A disable / re-enable must not make a previous Login replayable.
 proof_floor bigint NOT NULL DEFAULT 0,
 UNIQUE (site, common_name)
);
REVOKE ALL ON public.authority_machines FROM PUBLIC;

CREATE FUNCTION public.authority_machine_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (NEW.peer_id,NEW.account_id,NEW.peer_key,NEW.auth_pub_key,NEW.ssh_key,NEW.site,NEW.common_name,NEW.ca_pem,NEW.proof_floor)
   IS DISTINCT FROM (OLD.peer_id,OLD.account_id,OLD.peer_key,OLD.auth_pub_key,OLD.ssh_key,OLD.site,OLD.common_name,OLD.ca_pem,OLD.proof_floor)
   THEN RAISE EXCEPTION 'immutable machine fields'; END IF;
  IF NEW.generation=OLD.generation THEN
   -- Management can only accept a newer login or advance a proved Sync stream.
   IF NOT OLD.enabled OR NOT NEW.enabled OR NEW.leaf_sha256<>OLD.leaf_sha256
    OR NOT ((NEW.login_ns>greatest(OLD.login_ns,OLD.proof_floor) AND NEW.sync_ns=0 AND NEW.meta_ns=0)
       OR (NEW.login_ns=OLD.login_ns AND OLD.login_ns>0 AND OLD.sync_ns=0 AND NEW.sync_ns>=OLD.login_ns AND NEW.meta_ns=0)
       OR (NEW.login_ns=OLD.login_ns AND OLD.sync_ns>0 AND NEW.sync_ns=OLD.sync_ns
           AND NEW.meta_ns>greatest(OLD.sync_ns,OLD.meta_ns)))
    THEN RAISE EXCEPTION 'invalid machine session'; END IF;
   IF (OLD.sync_ns=0)=(NEW.sync_ns=0) THEN RETURN NEW; END IF;
  ELSE
   IF NEW.generation<>OLD.generation+1
    OR (NEW.enabled,NEW.leaf_sha256) IS NOT DISTINCT FROM (OLD.enabled,OLD.leaf_sha256)
    OR (NEW.enabled OR OLD.enabled) AND NEW.leaf_sha256<>OLD.leaf_sha256
    THEN RAISE EXCEPTION 'invalid machine transition'; END IF;
   -- The operator cannot write session clocks. A new generation invalidates all session proofs.
   NEW.login_ns:=0;
   NEW.sync_ns:=0;
   NEW.meta_ns:=0;
   NEW.proof_floor:=greatest(OLD.login_ns,OLD.proof_floor,(extract(epoch FROM clock_timestamp())*1000000000)::bigint);
  END IF;
 ELSE
  IF NEW.enabled OR NEW.login_ns<>0 OR NEW.sync_ns<>0 OR NEW.meta_ns<>0 OR NEW.generation<>1 THEN RAISE EXCEPTION 'machine must start disabled'; END IF;
 END IF;
 -- Use the same durable map refresh queue as the human visibility sweep.
 WITH revision AS (
    UPDATE public.accounts SET network_serial=network_serial+1 WHERE id=NEW.account_id
    RETURNING id,network_serial
 ) INSERT INTO public.authority_notifications(account_id,revision)
   SELECT id,network_serial FROM revision
   ON CONFLICT(account_id) DO UPDATE SET revision=excluded.revision;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.authority_machine_change() FROM PUBLIC;
CREATE TRIGGER authority_machine_change BEFORE INSERT OR UPDATE ON public.authority_machines
 FOR EACH ROW EXECUTE FUNCTION public.authority_machine_change();

CREATE FUNCTION public.authority_register_machine(p_peer_id text,p_account_id text,
 p_peer_key text,p_auth_pub_key text,p_ssh_key text,p_site text,p_common_name text,
 p_ca_pem text,p_leaf_sha256 text,p_ip inet) RETURNS public.authority_machines
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE address inet; net jsonb; mask bytea; bits int; subnet cidr; result public.authority_machines;
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended(p_peer_key,4317));
 SELECT network_net::jsonb INTO STRICT net FROM public.accounts WHERE id=p_account_id FOR UPDATE;
 IF p_peer_id !~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$'
 OR octet_length(decode(p_peer_key,'base64'))<>32 OR octet_length(decode(p_auth_pub_key,'base64'))<>32
 OR p_peer_key<>encode(decode(p_peer_key,'base64'),'base64') OR p_auth_pub_key<>encode(decode(p_auth_pub_key,'base64'),'base64')
 OR p_auth_pub_key=p_peer_key OR p_ssh_key !~ '^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$'
 OR p_leaf_sha256=repeat('0',64)
 OR EXISTS(SELECT FROM public.peers WHERE id<>p_peer_id AND (key=p_peer_key OR auth_pub_key=p_auth_pub_key OR ssh_key=p_ssh_key))
 OR EXISTS(SELECT FROM public.authority_leases WHERE peer_key=p_peer_key OR peer_id=p_peer_id)
 OR EXISTS(SELECT FROM public.authority_browser_peers WHERE peer_key=p_peer_key OR peer_id=p_peer_id)
 THEN RAISE EXCEPTION 'invalid or reserved machine identity'; END IF;
 IF p_ip IS NULL THEN
  SELECT (ip::jsonb #>> '{}')::inet INTO STRICT address FROM public.peers
   WHERE id=p_peer_id AND account_id=p_account_id FOR UPDATE;
 ELSE
  address:=p_ip;
 END IF;
 mask:=decode(net->>'Mask','base64');
 bits:=bit_count(mask);
 subnet:=network(set_masklen((net->>'IP')::inet,bits));
 -- Match types.IsReservedPeerIP, including the userspace DNS resolver.
 IF subnet IS NULL OR family(subnet)<>4 OR octet_length(mask)<>4 OR substring(inet_send(netmask(subnet)) FROM 5)<>mask
    OR address IS NULL OR family(address)<>4 OR masklen(address)<>32 OR bits NOT BETWEEN 1 AND 30
    OR NOT (address << subnet) OR host(address) IN (host(subnet),host(broadcast(subnet)),host(broadcast(subnet)-1))
    OR EXISTS(SELECT FROM public.peers WHERE account_id=p_account_id AND id<>p_peer_id
        AND (dns_label=p_common_name OR (ip::jsonb #>> '{}')=host(address)
             OR extra_dns_labels::jsonb ? p_common_name))
 THEN RAISE EXCEPTION 'invalid or allocated overlay address'; END IF;
 IF p_ip IS NOT NULL THEN
  INSERT INTO public.peers(id,account_id,key,auth_pub_key,ssh_key,user_id,name,dns_label,ip,ipv6,
     peer_status_requires_approval,peer_status_login_expired,login_expiration_enabled,
     inactivity_expiration_enabled,ephemeral,ssh_enabled,proxy_meta_embedded,proxy_meta_cluster,
     meta_go_os,meta_wt_version,meta_os_version,meta_kernel_version,meta_sync_message_version,
     allow_extra_dns_labels,created_at,last_login)
  VALUES(p_peer_id,p_account_id,p_peer_key,p_auth_pub_key,p_ssh_key,'',p_common_name,p_common_name,to_json(host(p_ip))::text,'""',
    false,false,false,false,false,false,false,'','','','','',0,false,clock_timestamp(),clock_timestamp());
 END IF;
 PERFORM 1 FROM public.peers WHERE id=p_peer_id AND account_id=p_account_id AND key=p_peer_key AND user_id=''
   AND auth_pub_key=p_auth_pub_key AND ssh_key=p_ssh_key AND dns_label=p_common_name AND NOT ssh_enabled
   AND NOT proxy_meta_embedded AND coalesce(proxy_meta_cluster,'')='' AND NOT ephemeral
   AND NOT allow_extra_dns_labels AND coalesce(extra_dns_labels,'null') IN ('null','[]') AND NOT peer_status_requires_approval AND NOT peer_status_login_expired
   AND NOT login_expiration_enabled AND NOT inactivity_expiration_enabled FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'dedicated machine peer required'; END IF;
 INSERT INTO public.authority_machines(peer_id,account_id,peer_key,auth_pub_key,ssh_key,site,common_name,ca_pem,leaf_sha256)
 VALUES(p_peer_id,p_account_id,p_peer_key,p_auth_pub_key,p_ssh_key,p_site,p_common_name,p_ca_pem,p_leaf_sha256)
 RETURNING * INTO result;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION public.authority_register_machine(text,text,text,text,text,text,text,text,text,inet) FROM PUBLIC;

CREATE VIEW public.authority_machine_grants WITH (security_barrier=true) AS
 SELECT g.* FROM public.authority_machines g JOIN public.peers p ON p.id=g.peer_id
 AND p.account_id=g.account_id AND p.key=g.peer_key AND p.user_id='' AND p.auth_pub_key=g.auth_pub_key AND p.ssh_key=g.ssh_key
 WHERE g.enabled AND NOT p.peer_status_requires_approval AND NOT p.peer_status_login_expired
 AND NOT p.ssh_enabled AND NOT p.proxy_meta_embedded AND NOT p.ephemeral AND NOT p.login_expiration_enabled
 AND NOT p.inactivity_expiration_enabled AND p.dns_label=g.common_name
 AND coalesce(p.proxy_meta_cluster,'')='' AND NOT p.allow_extra_dns_labels AND coalesce(p.extra_dns_labels,'null') IN ('null','[]')
 AND NOT EXISTS (SELECT FROM public.authority_leases l WHERE l.peer_key=g.peer_key)
 AND NOT EXISTS (SELECT FROM public.authority_browser_peers b WHERE b.peer_key=g.peer_key);

-- Preserve the established CLI and temporary browser branches. These finite
-- timestamps only bound how long a human may cache a remote machine grant.
-- They are never returned as the machine's own session.
CREATE OR REPLACE VIEW public.authority_live_peers AS
 SELECT * FROM public.authority_live_cli
 UNION ALL SELECT peer_id,peer_key,account_id,deadline,policy_deadline FROM public.authority_current_browser WHERE activated
 UNION ALL SELECT peer_id,peer_key,account_id,statement_timestamp()+interval '30 seconds',statement_timestamp()+interval '30 seconds'
 FROM public.authority_machine_grants WHERE login_ns>0 AND sync_ns>0;
COMMIT;
