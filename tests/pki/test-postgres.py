#!/usr/bin/python3 -I
# test-postgres.py|tests/pki/test-postgres.py|rev 1.0.0
"""Disposable PostgreSQL 17 writer with a minimal post-host.sql schema."""
from pathlib import Path
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PG = Path(sys.argv[1]).resolve()
MIGRATION = Path(sys.argv[2]).resolve() if len(sys.argv)>2 else ROOT/'management/server/authority/machine.sql'
if os.geteuid()==0 or not __debug__:
    raise SystemExit("Use an unprivileged test account and keep checks enabled")
os.umask(0o077)

def run(*cmd, stdin="", deny=False):
    p=sp.run(cmd,input=stdin,text=True,capture_output=True,timeout=40,env={})
    if bool(p.returncode)!=deny:
        raise RuntimeError((Path(cmd[0]).name,p.returncode,p.stderr[:500]))
    return p.stdout.strip()

def cert(name, ca=None, usage=None):
    args=["/usr/bin/openssl","req","-x509","-newkey","ed25519","-noenc","-days","1",
          "-subj","/CN="+name,"-keyout",name+".key","-out",name+".pem"]
    if ca:
        args+=["-CA",ca+".pem","-CAkey",ca+".key","-addext","extendedKeyUsage="+usage,
               "-addext","basicConstraints=critical,CA:FALSE"]
        if usage=="serverAuth":
            args+=["-addext","subjectAltName=IP:127.0.0.1"]
    else:
        args+=["-addext","basicConstraints=critical,CA:TRUE,pathlen:0","-addext","keyUsage=critical,keyCertSign"]
    run(*args)

SCHEMA="""
CREATE ROLE migration_owner NOLOGIN;
CREATE ROLE machine_operator LOGIN;
CREATE ROLE management_writer LOGIN;
GRANT CREATE ON SCHEMA public TO migration_owner;
SET ROLE migration_owner;
CREATE TABLE accounts(id text PRIMARY KEY, network_net text, network_serial bigint DEFAULT 0);
INSERT INTO accounts(id,network_net) VALUES ('test-account','{"IP":"100.95.0.0","Mask":"////AA=="}');
CREATE TABLE peers(id text PRIMARY KEY,account_id text REFERENCES accounts(id),key text UNIQUE,
 auth_pub_key text,ssh_key text,user_id text,name text,dns_label text,ip text,ipv6 text,
 peer_status_requires_approval boolean DEFAULT false,peer_status_login_expired boolean DEFAULT false,
 login_expiration_enabled boolean DEFAULT false,inactivity_expiration_enabled boolean DEFAULT false,
 ephemeral boolean DEFAULT false,ssh_enabled boolean DEFAULT false,proxy_meta_embedded boolean DEFAULT false,
 proxy_meta_cluster text DEFAULT '',meta_go_os text,meta_wt_version text,meta_os_version text,
 meta_kernel_version text,meta_sync_message_version bigint,allow_extra_dns_labels boolean DEFAULT false,
 extra_dns_labels text,created_at timestamptz,last_login timestamptz,
 UNIQUE(account_id,dns_label), UNIQUE(account_id,ip));
CREATE TABLE authority_notifications(account_id text PRIMARY KEY REFERENCES accounts(id),revision bigint NOT NULL);
CREATE TABLE authority_leases(peer_id text UNIQUE,peer_key text PRIMARY KEY);
CREATE TABLE authority_browser_peers(peer_id text PRIMARY KEY,peer_key text UNIQUE);
CREATE VIEW authority_live_cli AS SELECT ''::text AS peer_id,''::text AS peer_key,''::text AS account_id,
 now() AS deadline, now() AS policy_deadline WHERE false;
CREATE VIEW authority_current_browser AS SELECT *,false AS activated FROM authority_live_cli;
CREATE VIEW authority_live_peers AS SELECT * FROM authority_live_cli
 UNION ALL SELECT peer_id,peer_key,account_id,deadline,policy_deadline FROM authority_current_browser WHERE activated;
"""
GRANTS="""
GRANT SELECT ON public.authority_machines TO machine_operator,management_writer;
GRANT UPDATE(enabled,generation,leaf_sha256) ON public.authority_machines TO machine_operator;
GRANT EXECUTE ON FUNCTION public.authority_register_machine(text,text,text,text,text,text,text,text,text,inet) TO machine_operator;
GRANT SELECT ON public.authority_machine_grants TO management_writer;
GRANT UPDATE(login_ns,sync_ns,meta_ns) ON public.authority_machines TO management_writer;
"""

def trial(root):
    data=root/'data'
    roles=('installer','machine_operator','management_writer')
    cert("ca")
    cert("oak")
    cert("server","ca","serverAuth")
    for role in roles:
        cert(role,"ca","clientAuth")
    run(PG/'initdb','-D',data,'-U','installer','-A','reject','-E','UTF8','--no-locale')
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
    (data/'pg_hba.conf').write_text("hostssl postgres "+','.join(roles)+" 127.0.0.1/32 cert\n")
    with (data/'postgresql.conf').open('a') as f:
        f.write(f"""
port={port}
listen_addresses='127.0.0.1'
unix_socket_directories=''
ssl=on
ssl_ca_file='{root}/ca.pem'
ssl_cert_file='{root}/server.pem'
ssl_key_file='{root}/server.key'
fsync=on
full_page_writes=on
synchronous_commit=on
""")
    ctl=[PG/'pg_ctl','-D',data,'-l',root/'pg.log','-w']
    def dsn(role):
        return (f'host=127.0.0.1 port={port} user={role} dbname=postgres sslmode=verify-full '
                f'sslrootcert={root}/ca.pem sslcert={root}/{role}.pem sslkey={root}/{role}.key')
    def sql(text,role='installer',deny=False):
        return run(PG/'psql','-XqAtw','-v','ON_ERROR_STOP=1',dsn(role),stdin=text,deny=deny)
    service=root/'service.conf'
    service.write_text('[nb-tunnel]\n'+dsn('machine_operator').replace(' ','\n')+'\n')
    def cli(*args,deny=False):
        out=run(ROOT/'tools/pki/nb-cert/nb-tunnel','--service-file',service,'--psql',PG/'psql',*args,deny=deny)
        if not deny:
            return json.loads(out)
    def profile(d):
        path=root/'machine.toml'
        path.write_text(''.join(f"{k}={json.dumps(v)}\n" for k,v in d.items()))
        return path
    def b64(header=b''):
        return base64.b64encode(header+secrets.token_bytes(32)).decode()
    def peer(name):
        ssh=b64(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20')
        der=base64.b64decode(''.join(Path("oak.pem").read_text().splitlines()[1:-1]))
        return dict(peer_id=name, account_id='test-account',site='oak',common_name=name,
                    ca_file=str(root/'oak.pem'),ca_sha256=hashlib.sha256(der).hexdigest(),
                    leaf_sha256=secrets.token_hex(32),peer_key=b64(),auth_pub_key=b64(),ssh_key="ssh-ed25519 "+ssh)
    run(*ctl,'start')
    try:
        sql(SCHEMA+MIGRATION.read_text()+'\n'+GRANTS)
        for role in roles:
            assert sql(f"""SELECT ssl AND client_dn='/CN={role}' AND session_user='{role}'
              AND inet_server_addr()='127.0.0.1'
              FROM pg_stat_ssl WHERE pid=pg_backend_pid()""",role)=='t'
        assert sql(f"""SELECT current_setting('unix_socket_directories')=''
              AND current_setting('data_directory')='{data}' AND current_setting('fsync')='on'
              AND current_setting('full_page_writes')='on' AND current_setting('synchronous_commit')='on'""")=='t'
        print('PASS disposable PostgreSQL TLS writer, three client certificates, migration and scoped roles')
        a=peer('edge-a')
        b=peer('edge-b')
        a['ip']='100.95.0.20'
        for ip in ['100.95.0.0','100.95.0.254','100.95.0.255','100.95.1.2']:
            cli('create',profile(dict(a,ip=ip)),deny=True)
        assert sql("SELECT count(*) FROM peers")=='0'
        row=cli('create',profile(a))
        assert row['enabled']==False and row['generation']==1
        assert sql("SELECT ip,ipv6,dns_label FROM peers")=='"100.95.0.20"|""|edge-a'
        cli('create',profile(dict(b,ip=a['ip'])),deny=True)
        cli('create',profile(dict(b,ip='100.95.0.21',leaf_sha256=a['leaf_sha256'])),deny=True)
        assert sql("SELECT count(*) FROM peers")=='1'
        print("PASS IPv4 allocation, DNS reservation, duplicate refusal and rollback")
        sql(f"""INSERT INTO peers(id,account_id,key,user_id,auth_pub_key,ssh_key,ip,dns_label)
          VALUES('edge-b','test-account','{b['peer_key']}','human','{b['auth_pub_key']}','{b['ssh_key']}','"100.95.0.21"','edge-b')""")
        cli('enrol',profile(b),deny=True)
        sql("UPDATE peers SET user_id='',proxy_meta_embedded=true WHERE id='edge-b'")
        cli('enrol',profile(b),deny=True)
        sql("UPDATE peers SET proxy_meta_embedded=false WHERE id='edge-b'")
        sql(f"INSERT INTO authority_leases VALUES('edge-b','{b['peer_key']}')")
        cli('enrol',profile(b),deny=True)
        sql("DELETE FROM authority_leases")
        assert not cli('enrol',profile(b))['enabled']
        for q in ['UPDATE peers SET user_id=\'bad\'', 'UPDATE authority_machines SET proof_floor=0',
                  'UPDATE authority_machines SET login_ns=1','DELETE FROM authority_machines',
                  'UPDATE authority_machines SET enabled=true', 'UPDATE accounts SET network_serial=99']:
            sql(q,'machine_operator',deny=True)
        sql('UPDATE authority_machines SET enabled=true,generation=2','management_writer',deny=True)
        print("PASS dedicated enrollment and privilege boundaries")
        assert cli('enable','edge-a','1')['enabled']
        cli('disable','edge-a','1',deny=True)
        assert sql('SELECT count(*) FROM authority_live_peers')=='0'
        assert sql('SELECT peer_id FROM authority_machine_grants','management_writer')=='edge-a'
        writer='management_writer'
        sql("UPDATE authority_machines SET login_ns=proof_floor+1 WHERE peer_id='edge-b'",writer,deny=True)
        sql("UPDATE authority_machines SET login_ns=proof_floor WHERE peer_id='edge-a'",writer,deny=True)
        sql("UPDATE authority_machines SET login_ns=proof_floor+1,sync_ns=0 WHERE peer_id='edge-a'",writer)
        sql("UPDATE authority_machines SET login_ns=proof_floor+1 WHERE peer_id='edge-a'",writer,deny=True)
        sql("UPDATE authority_machines SET sync_ns=proof_floor+2 WHERE peer_id='edge-a'",writer)
        sql("UPDATE authority_machines SET sync_ns=proof_floor+3 WHERE peer_id='edge-a'",writer,deny=True)
        sql("UPDATE authority_machines SET meta_ns=proof_floor+3 WHERE peer_id='edge-a'",writer)
        sql("UPDATE authority_machines SET meta_ns=proof_floor+3 WHERE peer_id='edge-a'",writer,deny=True)
        sql("UPDATE authority_machines SET meta_ns=proof_floor+2 WHERE peer_id='edge-a'",writer,deny=True)
        assert sql("SELECT peer_id FROM authority_live_peers")=='edge-a'
        sql("UPDATE peers SET peer_status_requires_approval=true WHERE id='edge-a'")
        assert sql("SELECT count(*) FROM authority_live_peers")=='0'
        sql("UPDATE peers SET peer_status_requires_approval=false WHERE id='edge-a'")
        new_pin=secrets.token_hex(32)
        sql(f"UPDATE authority_machines SET leaf_sha256='{new_pin}',generation=3 WHERE peer_id='edge-a'",
            'machine_operator',deny=True)
        a['leaf_sha256']=new_pin
        cli('rotate',profile(a),'2',deny=True)
        row=cli('disable','edge-a','2')
        assert not row['enabled'] and row['login_ns']==row['sync_ns']==0
        assert sql('SELECT count(*) FROM authority_live_peers')=='0'
        assert cli('rotate',profile(a),'3')['leaf_sha256']==new_pin
        assert cli('enable','edge-a','4')['generation']==5
        assert sql('SELECT count(*) FROM authority_live_peers')=='0'
        assert sql('SELECT network_serial FROM accounts')=='7'
        assert sql('SELECT revision FROM authority_notifications')=='7'
        run(*ctl,'restart','-m','fast')
        assert cli('status','edge-a')['leaf_sha256']==new_pin and not cli('status','edge-b')['enabled']
        assert sql("SELECT proof_floor>0 FROM authority_machines WHERE peer_id='edge-a'")=='t'
        print("PASS generation fence, live map membership, withdrawal, pin rotation, replay floor and cold status")
    finally:
        run(*ctl,'stop','-m','fast')

with tempfile.TemporaryDirectory(prefix='nb-db-',dir='/tmp') as d:
    os.chdir(d)
    trial(Path(d))
