#!/usr/bin/python3 -I
# test-https.py|tests/pki/test-https.py|rev 1.0.0
"""Exercise a real Apache mTLS listener in a disposable loopback-only Debian guest."""
from pathlib import Path
from contextlib import contextmanager
import base64
import hashlib
import http.client
import os
import pwd
import re
import shutil
import socket
import ssl
import subprocess as sp
import tempfile
import time
import sys

SITE=Path("/var/lib/netbranch/nb-cert-portal")
TLS=Path("/etc/nb-cert-portal")
WEB=Path("/usr/local/libexec/nb-cert-portal")
FRAGMENT=Path(__file__).resolve().parents[2] / "examples/pki/portal-apache.conf.example"
HOST="issuer.example.test"
ORIGIN=f"https://{HOST}:9443"
SYSTEMD=sys.argv[1:]==["--systemd"]
if sys.argv[1:] and not SYSTEMD:
    raise SystemExit("Expected no arguments or --systemd")
USER=pwd.getpwnam("nbissuer" if SYSTEMD else "nobody")
ISSUER=dict(user=USER.pw_uid,group=USER.pw_gid,extra_groups=())
if not __debug__ or os.geteuid() or {p.name for p in Path('/sys/class/net').iterdir()}!={"lo"}:
    raise SystemExit("Requires root in a disposable loopback-only guest with assertions enabled")
if not WEB.is_file() or any(p.exists() or p.is_symlink() for p in (SITE,TLS)):
    raise SystemExit("Install nb-cert and its portal on an unused guest")
os.umask(0o077)

def run(*args,**kwargs):
    p=sp.run(args,text=True,capture_output=True,timeout=30,**kwargs)
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed {p.stderr[:400]}")
    return p.stdout.strip()

def certificate(stem,issuer=None,purpose=None):
    args=["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
          "-noenc","-days","2","-subj",f"/CN={stem}","-keyout",stem+".key","-out",stem+".pem"]
    if issuer:
        args+=["-CA",issuer+".pem","-CAkey",issuer+".key","-addext","basicConstraints=critical,CA:FALSE",
               "-addext","extendedKeyUsage="+purpose]
        if purpose=="serverAuth":
            args+=["-addext","subjectAltName=DNS:"+HOST]
    else:
        args+=["-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign"]
    run(*args)

def pki():
    certificate("web-ca")
    certificate("issuer-web","web-ca","serverAuth")
    certificate("operator-ca")
    for n in ("operator","other"):
        certificate(n,"operator-ca","clientAuth")
    Path("index").touch()
    Path("ca.conf").write_text("""[ca]
default_ca=fixture
[fixture]
database=index
default_md=sha256
default_crl_days=1
private_key=operator-ca.key
certificate=operator-ca.pem
""")
    run("openssl","ca","-gencrl","-config","ca.conf","-out","operator-crl.pem")

def wait_ready(server=None):
    for _ in range(200):
        if server is not None and server.poll() is not None:
            raise RuntimeError("Apache exited")
        try:
            with socket.create_connection(("127.0.0.1",9443),timeout=1):
                return
        except OSError:
            time.sleep(.1)
    raise RuntimeError("listener did not start")

@contextmanager
def apache():
    if SYSTEMD:
        # The optional service test uses the shipped unit and Apache config
        # unchanged. Only the server-facing TLS materials go to the worker.
        shutil.copyfile(FRAGMENT,TLS/"portal-apache.conf")
        shutil.copyfile(FRAGMENT.with_name("apache.conf"),TLS/"apache.conf")
        for name in ("issuer-web.pem","issuer-web.key","operator-ca.pem","operator-crl.pem",
                     "portal-apache.conf","apache.conf"):
            os.chown(TLS/name,0,USER.pw_gid)
            (TLS/name).chmod(0o640)
        (TLS/"empty").mkdir()
        (TLS/"empty").chmod(0o755)
        os.chown(TLS,0,USER.pw_gid)
        TLS.chmod(0o750)
        run("systemctl","daemon-reload")
        try:
            run("systemctl","start","nb-cert-portal.service")
            wait_ready()
            run("systemctl","is-active","nb-cert-portal.service")
            yield
        except BaseException:
            print(run("journalctl","--no-pager","-n","20","-u","nb-cert-portal.service"))
            log=Path("/var/log/nb-cert-portal/error.log")
            if log.exists():
                print(log.read_text()[-1500:])
            raise
        finally:
            run("systemctl","stop","nb-cert-portal.service")
        return
    modules=["mpm_prefork","authz_core","alias","ssl","cgi"]
    config=TLS/"httpd.conf"
    config.write_text("".join(f"LoadModule {m}_module /usr/lib/apache2/modules/mod_{m}.so\n" for m in modules)+f"""
ServerRoot {TLS}
DefaultRuntimeDir /run
PidFile /run/nb-cert-test.pid
Listen 127.0.0.1:9443
ServerName {HOST}
User nobody
Group nogroup
StartServers 1
MinSpareServers 1
MaxSpareServers 2
ErrorLog {TLS}/error.log
DocumentRoot /var/empty
<Directory />
  AllowOverride None
  Require all denied
</Directory>
Include {FRAGMENT}
""")
    args=["/usr/sbin/apache2","-f",str(config)]
    run(*args,"-t")
    server=sp.Popen([*args,"-DFOREGROUND"],stdout=sp.DEVNULL,start_new_session=True)
    try:
        wait_ready(server)
        yield
    except BaseException:
        if Path("error.log").exists():
            print(Path("error.log").read_text()[-1500:])
        raise
    finally:
        server.terminate()
        server.wait(timeout=15)

class LocalHTTPS(http.client.HTTPSConnection):
    def connect(self):
        raw=socket.create_connection(("127.0.0.1",9443),timeout=15)
        self.sock=self._context.wrap_socket(raw,server_hostname=HOST)
        assert self.sock.version()=="TLSv1.3"

def fetch(operator="operator",body=None,origin=ORIGIN):
    ctx=ssl.create_default_context(cafile="web-ca.pem")
    if operator:
        ctx.load_cert_chain(operator+".pem",operator+".key")
    conn=LocalHTTPS(HOST,port=9443,context=ctx)
    try:
        headers={"Origin":origin,"Content-Type":"application/x-www-form-urlencoded"}
        conn.request("POST" if body else "GET","/nb-cert-portal",body,headers)
        reply=conn.getresponse()
        data=reply.read().decode()
        assert "PRIVATE KEY" not in data
        if reply.status==200:
            assert reply.getheader("Cache-Control")=="no-store"
        return reply.status,data
    finally:
        conn.close()

def exercise():
    run("nb-cert","init",SITE,"oak")
    for file in [SITE,*SITE.iterdir()]:
        os.chown(file,USER.pw_uid,USER.pw_gid)
    csr=run("nb-cert","request",TLS/"device","oak-a")
    shutil.copyfile(TLS/"device/request.pem",SITE/"incoming.pem")
    der=base64.b64decode("".join(Path("operator.pem").read_text().splitlines()[1:-1]))
    (SITE/"portal.host").write_text(HOST+":9443\n")
    (SITE/"operator.sha256").write_text(hashlib.sha256(der).hexdigest()+"\n")
    for f in ("portal.host","operator.sha256","incoming.pem"):
        os.chown(SITE/f,USER.pw_uid,USER.pw_gid)
    assert run("nb-cert","stage",SITE,"oak-a",SITE/"incoming.pem",**ISSUER)==csr
    with apache():
        try:
            fetch(operator=None)
        except ssl.SSLError:
            pass
        else:
            raise AssertionError("anonymous TLS client was accepted")
        assert fetch(operator="other")[0]==403
        status,page=fetch()
        assert status==200 and "oak-a · pending" in page
        print("PASS Apache TLS 1.3 issuer hostname, client certificate requirement, wrong operator refusal and pending inventory")
        def form(page,action):
            token=re.search(f"name={action} value={csr}><input type=hidden name=confirm value=([0-9a-f]{{64}})>",page)[1]
            return f"{action}={csr}&confirm={token}"
        sign=form(page,"sign")
        assert fetch(body=sign,origin="https://other.example.test")[0]==403
        assert fetch(body=sign)[0]==303
        assert fetch(body=sign)[0]==403
        status,page=fetch()
        assert status==200 and "oak-a · issued" in page
        pin=run("nb-cert","pin",SITE,csr,**ISSUER)
        assert pin in page and (SITE/(csr+".pem")).read_text() in page
        assert fetch(body=form(page,"retire"))[0]==303
        assert "oak-a · retired" in fetch()[1]
        print("PASS nb-cert-portal HTTPS origin, signing, replay denial, public certificate inspection and local retirement")

with tempfile.TemporaryDirectory() as scratch:
    if not SITE.parent.exists():
        SITE.parent.mkdir()
        SITE.parent.chmod(0o755)
    TLS.mkdir()
    os.chdir(TLS)
    try:
        pki()
        exercise()
    finally:
        os.chdir(scratch)
        if SITE.exists():
            shutil.rmtree(SITE)
        shutil.rmtree(TLS)
