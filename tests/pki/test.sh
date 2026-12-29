#!/bin/bash
# test.sh|tests/pki/test.sh|rev 1.0.0
# Run as root only in a fresh, isolated Debian 13 QEMU guest.
set -euo pipefail
python3 -IB - "${1:-$(dirname "$0")/../../tools/pki/nb-cert/build}" "$(dirname "$0")/../../tools/pki/nb-cert/nb-tunnel" <<'PY'
from pathlib import Path
import subprocess as sp, os, tempfile, re, shutil, sys, hashlib, base64
binary=Path(sys.argv[1]).resolve()
tool=Path(sys.argv[2]).resolve()
portal=binary/'nb-cert-portal'
site=Path('/var/lib/netbranch/nb-cert-portal')
os.umask(0o077)
if os.geteuid()!=0 or site.exists() or site.is_symlink():
    raise SystemExit("Requires an unused disposable QEMU guest and root")
site.parent.mkdir(exist_ok=True)

def cli(*args,deny=False):
    p=sp.run([binary/'nb-cert',*args],text=True,capture_output=True)
    if (p.returncode==0)==deny or p.returncode not in [0,1]:
        raise RuntimeError((args,p.returncode,p.stderr))
    return p.stdout.strip()

def fp(p):
    raw=base64.b64decode(''.join(p.read_text().splitlines()[1:-1]),validate=True)
    return hashlib.sha256(raw).hexdigest()

with tempfile.TemporaryDirectory() as td:
    os.chdir(td)
    a,b,operator_ca,op=map(Path,["arm-a","arm-b","operators","operator"])
    cli('init',operator_ca,'administrators')
    opid=cli('request',op,'alice')
    cli('sign',operator_ca,'alice',op/'request.pem')
    opcert=operator_ca/(opid+'.pem')
    ca=cli('init',site,'oak')
    try:
        assert fp(site/'ca.pem')==ca
        cli('init',site,'oak',deny=True)
        cli('request','bad','a/../../bad',deny=True)
        aid=cli('request',a,'peer-a')
        bid=cli('request',b,'peer-b')
        assert aid==fp(a/'request.pem') and aid!=bid
        cli('sign',site,'peer-b',a/'request.pem',deny=True)
        (b/'duplicate.pem').write_bytes((a/'request.pem').read_bytes()*2)
        cli('stage',site,'peer-a',b/'duplicate.pem',deny=True)
        assert cli('sign',site,'peer-a',a/'request.pem')==aid
        cli('sign',site,'peer-a',a/'request.pem',deny=True)
        leaf=site/(aid+'.pem')
        pin=cli('pin',site,aid)
        assert fp(leaf)==pin
        cli('install',a,site/'ca.pem',pin,leaf,deny=True)
        cli('install',a,operator_ca/'ca.pem',fp(operator_ca/'ca.pem'),leaf,deny=True)
        cli('install',b,site/'ca.pem',ca,leaf,deny=True)
        assert not (a/'machine.pem').exists() and not (b/'machine.pem').exists()
        assert cli('install',a,site/'ca.pem',ca,leaf)==pin
        cli('install',a,site/'ca.pem',ca,leaf,deny=True)
        for d in [a,site]:
            assert d.stat().st_mode & 0o777 == 0o700
            assert all(f.stat().st_mode & 0o777 == 0o600 for f in d.iterdir())
        sp.run(['openssl','verify','-purpose','sslclient','-CAfile',site/'ca.pem',leaf],check=True)
        assert sp.run(['openssl','verify','-purpose','sslserver','-CAfile',site/'ca.pem',leaf],
                      capture_output=True).returncode != 0
        assert b'urn:netbranch:machine:oak:peer-a' in sp.check_output(
              ['openssl','x509','-in',leaf,'-noout','-ext','subjectAltName'])
        print("PASS nb-cert site isolation, CSR identity, key match, CA and leaf pins, client EKU, no overwrite")
        # Exercise the exact public CLI, including its serialized SQL boundary.
        # PostgreSQL is tested separately against the host TLS writer.
        tmp=Path(td)
        wire=base64.b64encode(os.urandom(32)).decode()
        auth=base64.b64encode(os.urandom(32)).decode()
        ssh=base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0 '+os.urandom(32)).decode()
        cfg=tmp/'machine.toml'
        cfg.write_text(f'''peer_id="peer1"
account_id="account"
peer_key="{wire}"
auth_pub_key="{auth}"
ssh_key="ssh-ed25519 {ssh}"
site="oak"
common_name="peer-a"
ca_file="{site}/ca.pem"
ca_sha256="{ca}"
leaf_sha256="{pin}"
ip="100.95.0.14"
''')
        service=tmp/'service.conf'
        service.write_text(f'''[nb-tunnel]
host=db.example.test
port=5432
user=nb_test
dbname=nb
sslrootcert={site}/ca.pem
sslmode=verify-full
''')
        caller=tmp/'capture'
        caller.write_text('''#!/usr/bin/python3 -I
import sys, pathlib, json
assert "-X" in sys.argv and "-w" in sys.argv and "ON_ERROR_STOP=1" in sys.argv
assert "sslmode=verify-full" in sys.argv[-1] and "gssencmode=disable" in sys.argv[-1]
pathlib.Path("commands").write_text(sys.stdin.read())
print(json.dumps({"peer_id":"peer1"}))
''')
        caller.chmod(0o700)
        def tunnel(*args,deny=False):
            run=sp.run(['/usr/bin/python3','-I',tool,'--service-file',service,'--psql',caller,*args],
                       text=True,capture_output=True)
            assert run.returncode==int(deny),(args,run.returncode,run.stderr)
            return run.stdout.strip()
        assert tunnel('device-path',wire).endswith(hashlib.sha256(base64.b64decode(wire)).hexdigest())
        tunnel('check',cfg)
        tunnel('enrol',cfg,deny=True)
        for op,args in [('create',[cfg]),('status',['peer1']),('enable',['peer1','1']),
                        ('disable',['peer1','2']),('rotate',[cfg,'3'])]:
            tunnel(op,*args)
            sql=(tmp/'commands').read_text()
            assert 'SERIALIZABLE' in sql and 'COMMIT;' in sql and wire not in sql
            if op=='create':
                assert 'public.authority_register_machine(' in sql
            elif op!='status':
                assert 'm.generation=' in sql and 'generation=m.generation+1' in sql
        cfg.write_text(cfg.read_text().split('ip=')[0])
        tunnel('enrol',cfg)
        tunnel('enable','peer1','0',deny=True)
        tunnel('status',"x';DROP",deny=True)
        cfg.write_text(cfg.read_text().replace(ca,'0'*64))
        tunnel('check',cfg,deny=True)
        service.write_text(service.read_text().replace('verify-full','require'))
        tunnel('status','peer1',deny=True)
        print("PASS nb-tunnel profile and pin validation, transport policy and SQL generation with capture adapter")
        assert cli('stage',site,'peer-b',b/'request.pem')==bid
        (site/'operator.sha256').write_text(fp(opcert)+'\n')
        host="issuer.example.test"
        (site/'portal.host').write_text(host+'\n')
        env=dict(HTTPS='on',SSL_CLIENT_VERIFY='SUCCESS',SSL_CLIENT_CERT=opcert.read_text(),
                 SCRIPT_NAME='/nb-cert-portal', HTTP_HOST=host,HTTP_ORIGIN='https://'+host)
        def cgi(status,body='',**overrides):
            args=dict(env,REQUEST_METHOD='POST' if body else 'GET', CONTENT_LENGTH=str(len(body)),
                      CONTENT_TYPE='application/x-www-form-urlencoded')
            p=sp.run([portal],env={**args,**overrides},input=body,text=True,capture_output=True,check=True)
            assert p.stdout.startswith('Status: '+str(status)),(status,p.stdout[:180],p.stderr)
            assert 'PRIVATE KEY' not in p.stdout
            return p.stdout
        cgi(403,SSL_CLIENT_VERIFY='NONE')
        cgi(403,HTTP_HOST='other.example.test')
        cgi(403,SSL_CLIENT_CERT=leaf.read_text())
        page=cgi(200)
        assert 'peer-b · pending' in page and pin in page
        def form(page,cmd,id):
            token=re.search('name='+cmd+' value='+id+'><input type=hidden name=confirm value=([0-9a-f]{64})>',page)[1]
            return cmd+'='+id+'&confirm='+token
        issue=form(page,'sign',bid)
        cgi(403,issue,HTTP_ORIGIN='https://elsewhere.invalid')
        cgi(403,issue[:-1]+('0' if issue[-1]!='0' else '1'))
        assert not (site/(bid+'.pem')).exists()
        cgi(303,issue)
        cgi(403,issue)
        assert cli('pin',site,bid)==fp(site/(bid+'.pem'))
        cgi(303,form(cgi(200),'retire',bid))
        assert 'peer-b · retired' in cgi(200)
        cli('pin',site,bid,deny=True)
        cli('retire',site,aid)
        assert cli('list',site).count('retired')==2
        (site/'ca.pem').chmod(0o644)
        cli('list',site,deny=True)
        cgi(403)
        print("PASS nb-cert-portal CGI issuer scope, operator pin, origin, CSRF, signing, replay refusal and retirement")
    finally:
        shutil.rmtree(site)
PY
