# dns_postgresql_test.py|tests/installers/dns_postgresql_test.py|rev 4.0.0
"""Exercise NetBranch DNS SQL in a fresh, private PostgreSQL 17 cluster as a non-root guest user.

Requires OpenSSL, PostgreSQL server tools in --bindir, and /usr/bin/psql. The
reduced schema checks the SQL contract only. A real PowerDNS package, signed
updates, and HA failover require separate qualification.
"""
import argparse
import base64
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "installers/native"))
import dns

SCHEMA = """
DO $$ BEGIN
ASSERT current_setting('server_version_num')::int / 10000 = 17;
ASSERT (SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid());
ASSERT inet_client_addr() = '127.0.0.1'::inet;
END $$;
SELECT current_setting('server_version') AS postgres, version AS protocol
FROM pg_stat_ssl WHERE pid=pg_backend_pid();
CREATE TABLE domains(id serial PRIMARY KEY, name varchar(255) NOT NULL UNIQUE, type varchar(8) NOT NULL);
CREATE TABLE records(id bigserial PRIMARY KEY, domain_id int REFERENCES domains(id), name varchar(255),
                     type varchar(10), content varchar(65535), ttl int, auth boolean);
CREATE INDEX records_zone ON records(domain_id);
CREATE INDEX records_owner ON records(name,type);
CREATE TABLE domainmetadata(id serial PRIMARY KEY, domain_id int REFERENCES domains(id), kind varchar(32), content text);
CREATE TABLE tsigkeys(id serial PRIMARY KEY, name varchar(255), algorithm varchar(50), secret varchar(255),
                      UNIQUE(name,algorithm));
"""

CHECK_ROWS = """
DO $$ BEGIN
ASSERT (SELECT count(*) FROM tsigkeys)=1;
ASSERT (SELECT count(*) FROM domainmetadata)=6;
ASSERT (SELECT count(*) FROM records)=2564;
ASSERT (SELECT count(*) FROM records WHERE name='23.42.16.172.in-addr.arpa' AND type='PTR'
        AND content='waveaudio.42.wave.lan')=1;
ASSERT (SELECT count(*) FROM records WHERE name='waveaudio.42.wave.lan' AND type='A'
        AND content='172.16.42.23')=1;
ASSERT NOT EXISTS(SELECT FROM records WHERE type='AAAA' OR name LIKE '%.ip6.arpa');
END $$;
"""


def exercise(tmp, port, password):
    cfg = dns.config(dict(pg_host="127.0.0.1", pg_port=port, pg_database="postgres", pg_user="nbqa",
                          pg_ca=str(tmp / "db.crt"), pg_password=password))

    def execute(sql):
        dns.psql(cfg, sql, tmp)

    execute(SCHEMA)
    assert (tmp / "pgpass").stat().st_mode & 0o777 == 0o600
    seed = dns.seed(255)
    execute(seed)
    execute("UPDATE records SET content='ns0.wave.lan hostmaster.wave.lan 11 3600 600 604800 60' "
            "WHERE name='42.wave.lan' AND type='SOA';")
    execute(seed)
    execute("""
    DO $$ BEGIN
    ASSERT (SELECT count(*) FROM domains)=512;
    ASSERT (SELECT count(*) FROM records)=2558;
    ASSERT (SELECT count(*) FROM records WHERE name='42.wave.lan' AND type='SOA' AND content LIKE '% 11 %')=1;
    END $$;
    """)
    print("PASS 512 zones, 2558 seed records, repeat seed preserves SOA serial", flush=True)
    key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    site = dict(site=42, hosts={"gateway": "172.16.42.254", "postgresql": "172.16.42.1", "waveaudio": "172.16.42.23"})
    update = dns.site_sql(site, key, 255)
    execute(update)
    execute(update)
    execute(CHECK_ROWS)
    print("PASS repeat enrollment, one TSIG identity, six metadata rows, three A and PTR pairs", flush=True)
    other = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    bad_site = dict(site=42, hosts={"waveaudio": "172.16.42.24"})
    for label, sql in (("TSIG replacement", dns.site_sql(site, other, 255)),
                       ("conflicting A", dns.site_sql(bad_site, key, 255))):
        print(f"Expect a PostgreSQL rejection for {label}", flush=True)
        try:
            execute(sql)
        except subprocess.CalledProcessError as exc:
            if exc.returncode != 3:  # psql ON_ERROR_STOP script failure
                raise
            execute(CHECK_ROWS)
            execute(update)  # The original TSIG and records still match.
            print(f"PASS transaction rollback on {label}", flush=True)
        else:
            raise AssertionError(f"unexpected SQL acceptance for {label}")


def run_cluster(bindir, tmp):
    data = tmp / "data"
    password = secrets.token_hex(24)
    (tmp / "pw").write_text(password + "\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-noenc", "-days", "2", "-keyout", tmp / "db.key", "-out", tmp / "db.crt",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True)
    subprocess.run([bindir / "initdb", "--no-sync", "--locale=C", "-E", "UTF8", "-U", "nbqa",
                    "--auth-local=peer", "--auth-host=scram-sha-256", "--pwfile", tmp / "pw", "-D", data],
                   check=True, stdout=subprocess.DEVNULL)
    (tmp / "pw").unlink()
    with socket.socket(socket.AF_INET) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    (data / "postgresql.conf").write_text(f"""listen_addresses = '127.0.0.1'
port = {port}
unix_socket_directories = ''
max_connections = 8
ssl = on
ssl_cert_file = '{tmp}/db.crt'
ssl_key_file = '{tmp}/db.key'
""")
    (data / "pg_hba.conf").write_text("hostssl all nbqa 127.0.0.1/32 scram-sha-256\n")
    ctl = [bindir / "pg_ctl", "-D", data, "-w"]
    try:
        subprocess.run([*ctl, "-l", tmp / "postgres.log", "start"], check=True)
        exercise(tmp, port, password)
    finally:
        if (data / "postmaster.pid").exists():
            subprocess.run([*ctl, "-m", "fast", "stop"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, default=Path("/usr/lib/postgresql/17/bin"))
    args = parser.parse_args()
    if not os.geteuid() or not args.bindir.is_absolute() or not __debug__:
        parser.error("use a non-root user, an absolute --bindir and enabled Python assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="nb-dns-", dir="/tmp") as tmp:
        run_cluster(args.bindir, Path(tmp))


if __name__ == "__main__":
    main()
