# dns_postgresql_test.py|tests/installers/dns_postgresql_test.py|rev 4.1.0
"""Exercise NetBranch DNS SQL in a fresh, private PostgreSQL 17 cluster as a non-root guest user.

Requires OpenSSL, PostgreSQL server tools in --bindir, and /usr/bin/psql. The
default reduced schema checks the SQL contract only. Pass --schema to load a
reviewed vendor DDL instead. A running authoritative server, signed
updates, and HA failover require separate qualification.
"""
import argparse
import functools
import json
import base64
from concurrent.futures import ThreadPoolExecutor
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
"""

REDUCED_SCHEMA = """
CREATE TABLE domains(id serial PRIMARY KEY, name varchar(255) NOT NULL UNIQUE, type varchar(8) NOT NULL);
CREATE TABLE records(id bigserial PRIMARY KEY, domain_id int REFERENCES domains(id), name varchar(255),
                     type varchar(10), content varchar(65535), ttl int, auth boolean,
                     disabled boolean DEFAULT false);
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
ASSERT NOT EXISTS(SELECT FROM domainmetadata m JOIN domains d ON m.domain_id=d.id
 WHERE d.name NOT IN ('dhcp42.wave.lan','42.16.172.in-addr.arpa'));
ASSERT (SELECT count(*) FROM domainmetadata WHERE kind='TSIG-ALLOW-DNSUPDATE'
        AND content='site-42.wave.lan')=2;
ASSERT (SELECT count(*) FROM records r JOIN domains d ON r.domain_id=d.id
 WHERE r.name='42.waveaudio.wave.lan' AND r.type='A' AND d.name='wave.lan')=1;
ASSERT (SELECT count(*) FROM records)=2567;
ASSERT (SELECT count(*) FROM records WHERE name='42.unbound.wave.lan' AND type='CNAME'
        AND content='42.resolver.wave.lan')=1;
ASSERT NOT EXISTS(SELECT FROM records WHERE name='42.powerdns.wave.lan');
ASSERT (SELECT count(*) FROM records WHERE name='254.42.16.172.in-addr.arpa' AND type='PTR')=1;
ASSERT (SELECT count(*) FROM records WHERE name='23.42.16.172.in-addr.arpa' AND type='PTR'
        AND content='42.waveaudio.wave.lan')=1;
ASSERT (SELECT count(*) FROM records WHERE name='42.waveaudio.wave.lan' AND type='A'
        AND content='172.16.42.23')=1;
ASSERT NOT EXISTS(SELECT FROM records WHERE type='AAAA' OR name LIKE '%.ip6.arpa');
END $$;
"""


def migration_claims(execute, first_free):
    """Use the real writer and its reservation lock, including two racing owners."""
    def key():
        return base64.b64encode(secrets.token_bytes(32)).decode("ascii")

    def claim(sql):
        try:
            return execute(sql)
        except subprocess.CalledProcessError as exc:
            if exc.returncode != 3:
                raise
            return "denied"

    prior = key()
    pinned = dns.reserve_sql("retained", prior, 255, requested_site=204)
    assert claim(pinned) == "204" and claim(pinned) == "204"
    assert claim(dns.reserve_sql("retained", prior, 255)) == "204"
    assert claim(dns.reserve_sql("retained", prior, 255, requested_site=205)) == "denied"
    assert claim(dns.reserve_sql("retained", key(), 255, requested_site=204)) == "denied"
    assert claim(dns.reserve_sql("different", key(), 255, requested_site=204)) == "denied"
    assert claim(dns.reserve_sql("ordinary", key(), 255)) == str(first_free)

    inventory = dict(site=204, hosts={name: f"172.16.204.{octet}" for name, octet in
                     (("waveauthserver", 4), ("postgresql", 252), ("resolver", 253), ("gateway", 254))})
    execute(dns.site_sql(inventory, prior, 255))
    export = dns.verified_hosts(execute(dns.export_sql(204, 255)), 204, 255)
    assert "172.16.204.4\t204.waveauthserver.wave.lan\twaveauthserver" in export.splitlines()
    assert claim(pinned) == "204"
    print("PASS retained site, original key, requested number, service A/PTR and independent first-free allocation", flush=True)

    execute("UPDATE records SET disabled=true WHERE name='dhcp203.wave.lan' AND type='SOA';")
    assert claim(dns.reserve_sql("missing-zone", key(), 255, requested_site=203)) == "denied"
    assert execute("SELECT count(*) FROM netbranch_lan WHERE label IN ('different','missing-zone')") == "0"
    execute("UPDATE records SET disabled=false WHERE name='dhcp203.wave.lan' AND type='SOA';")
    for number in (0, 1, 255, -1, True, "3", 2.5):
        try:
            dns.reserve_sql("invalid", key(), 255, requested_site=number)
        except ValueError:
            continue
        raise AssertionError(f"invalid preferred site accepted: {number!r}")

    names = ("fir", "spruce")
    requests = [dns.reserve_sql(name, key(), 255, requested_site=254) for name in names]
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(claim, requests))
        assert sorted(results) == ["254", "denied"]
        assert list(workers.map(claim, requests)) == results
    winner = names[results.index("254")]
    assert execute("SELECT label FROM netbranch_lan WHERE site=254") == winner
    assert execute("SELECT count(*) FROM netbranch_lan WHERE label IN ('fir','spruce')") == "1"
    print("PASS competing site 254 claims, exact replay, no fallback or partial claims, 0/1 and invalid sites rejected", flush=True)


def exercise(tmp, port, password, *, schema=REDUCED_SCHEMA, migration_only=False):
    cfg = dns.config(dict(pg_host="127.0.0.1", pg_port=port, pg_database="postgres", pg_user="nbqa",
                          pg_ca=str(tmp / "db.crt"), pg_password=password))

    def execute(sql):
        return dns.psql(cfg, sql, tmp)

    connection = execute(SCHEMA)
    assert connection.startswith("17.") and "|TLSv1." in connection
    print("PASS PostgreSQL and TLS over IPv4", connection, flush=True)
    assert (tmp / "pgpass").stat().st_mode & 0o777 == 0o600
    seed = dns.seed(255)
    execute(schema)
    execute(seed)
    if migration_only:
        migration_claims(execute, first_free=2)
        return
    execute("UPDATE records SET content='0.ns.wave.lan hostmaster.wave.lan 11 3600 600 604800 60' "
            "WHERE name='dhcp42.wave.lan' AND type='SOA';")
    execute(seed)
    execute("""
    DO $$ BEGIN
    ASSERT (SELECT count(*) FROM domains)=512;
    ASSERT (SELECT count(*) FROM records)=2558;
    ASSERT (SELECT count(*) FROM records WHERE name IN ('0.ns.wave.lan','1.ns.wave.lan') AND type='A')=2;
    ASSERT NOT EXISTS(SELECT FROM domains WHERE name ~ '^[0-9]+[.]wave[.]lan$');
    ASSERT (SELECT count(*) FROM records WHERE name='dhcp42.wave.lan' AND type='SOA' AND content LIKE '% 11 %')=1;
    END $$;
    """)
    print("PASS 512 zones, 2558 seed records, repeat seed preserves SOA serial", flush=True)
    key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    def inventory(n):
        return dict(site=n, hosts={"gateway": f"172.16.{n}.254", "resolver": f"172.16.{n}.253",
                                   "postgresql": f"172.16.{n}.252"})
    site = inventory(42)
    site["hosts"]["waveaudio"] = "172.16.42.23"
    update = dns.site_sql(site, key, 255)
    execute(update)
    execute(update)
    execute(CHECK_ROWS)
    def export(n):
        return dns.verified_hosts(execute(dns.export_sql(n, 255)), n, 255)
    text = export(42)
    assert text.splitlines() == [dns.HOSTS_HEADER,
        "172.16.42.23\t42.waveaudio.wave.lan\twaveaudio",
        "172.16.42.252\t42.postgresql.wave.lan\tpostgresql",
        "172.16.42.253\t42.resolver.wave.lan\tresolver\t42.unbound.wave.lan\tunbound",
        "172.16.42.254\t42.gateway.wave.lan\tgateway"]
    execute("DO $$ BEGIN ASSERT (SELECT count(*) FROM netbranch_site_host WHERE site=42)=4; END $$;")
    assert not execute(dns.export_sql(43,255))
    print("PASS inventory, site fallback export, replay, TSIG, six grants, four A and PTR pairs", flush=True)

    def reject(label, sql):
        print(f"Expect a PostgreSQL rejection for {label}", flush=True)
        try:
            execute(sql)
        except subprocess.CalledProcessError as exc:
            if exc.returncode != 3:  # psql ON_ERROR_STOP script failure
                raise
        else:
            raise AssertionError(f"unexpected SQL acceptance for {label}")

    for name, rr in (("42.waveaudio.wave.lan", "A"),
                     ("23.42.16.172.in-addr.arpa", "PTR"),
                     ("42.unbound.wave.lan", "CNAME"),
                     ("wave.lan", "SOA"), ("16.172.in-addr.arpa", "SOA"),
                     ("dhcp42.wave.lan", "SOA"), ("42.16.172.in-addr.arpa", "SOA")):
        match = f"WHERE name='{name}' AND type='{rr}'"
        execute(f"UPDATE records SET disabled=true {match};")
        assert not execute(dns.export_sql(42, 255))
        reject(f"disabled {rr} {name}", update)
        if name == "wave.lan":
            reject("disabled parent at seed", seed)
        execute(f"UPDATE records SET disabled=false {match};")
    execute("UPDATE records SET auth=false WHERE name='42.waveaudio.wave.lan';")
    assert not execute(dns.export_sql(42, 255))
    reject("non-authoritative A", update)
    execute("UPDATE records SET auth=true WHERE name='42.waveaudio.wave.lan';")
    assert export(42) == text
    print("PASS disabled A, PTR, CNAME and four SOAs, non-authoritative A and identical recovery", flush=True)

    other = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    bad_site = inventory(42)
    bad_site["hosts"]["waveaudio"] = "172.16.42.24"
    for label, sql in (("TSIG replacement", dns.site_sql(site, other, 255)),
                       ("conflicting A", dns.site_sql(bad_site, key, 255))):
        reject(label, sql)
        execute(CHECK_ROWS)
        execute(update)  # The original TSIG and records still match.
        print(f"PASS transaction rollback on {label}", flush=True)

    reject("reused TSIG key", dns.site_sql(inventory(43), key, 255))
    for label in ("ns", "dhcp42", "dhcp43", "unbound", "powerdns", "resolver", "gateway", "0test", "a", "localhost"):
        try:
            bad = inventory(42)
            bad["hosts"][label] = "172.16.42.33"
            dns.site_sql(bad, key, 255)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted reserved DNS infrastructure label")
    execute("INSERT INTO domainmetadata(domain_id,kind,content) SELECT id,'TSIG-ALLOW-DNSUPDATE','bad' FROM domains WHERE name='wave.lan';")
    reject("unsafe parent authority", update)
    execute("DELETE FROM domainmetadata WHERE content='bad';")
    execute(CHECK_ROWS)
    for zone, foreign_key in (("dhcp43.wave.lan", "SITE-42.wave.lan."), ("dhcp42.wave.lan", "site-43.wave.lan")):
        execute(f"INSERT INTO domainmetadata(domain_id,kind,content) SELECT id,'TSIG-ALLOW-DNSUPDATE','{foreign_key}' FROM domains WHERE name='{zone}';")
        reject("cross-site TSIG grant", update)
        execute(f"DELETE FROM domainmetadata WHERE content='{foreign_key}';")
        execute(CHECK_ROWS)
    print("PASS site-first static records, dedicated dynamic grants, reservation labels and isolation", flush=True)
    reject("incomplete replay", dns.site_sql(inventory(42), key, 255))
    for bad in (dict(site=42,hosts={"gateway":"172.16.42.254"}),
                dict(site=42,hosts={**site["hosts"],"postgresql":"172.16.42.1"}),
                dict(site=42,hosts={**site["hosts"],"outside":"172.16.42.1"}),
                dict(site=42,hosts={**site["hosts"],"resolver":"172.16.42.251"})):
        try:
            dns.site_sql(bad,key,255)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted invalid fixed infrastructure assignment")
    try:
        json.loads('{"site":42,"site":3}', object_pairs_hook=dns.unique_object)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted duplicate site")
    execute("UPDATE netbranch_site_inventory SET hosts_sha256=repeat('0',64) WHERE site=42;")
    try:
        export(42)
    except ValueError:
        pass
    else:
        raise AssertionError("published inventory despite a corrupt manifest")
    execute("UPDATE netbranch_site_inventory SET hosts_sha256=encode(sha256(convert_to('"+text+"','UTF8')),'hex') WHERE site=42;")
    assert export(42)==text
    print("PASS immutable snapshot, missing names, fixed addresses, duplicate input and digest refusal", flush=True)
    central = inventory(0)
    central_update = dns.site_sql(central, other, 255)
    execute(central_update)
    execute(central_update)
    execute("""
    DO $$ BEGIN
    ASSERT (SELECT count(*) FROM records WHERE name='0.unbound.wave.lan' AND type='CNAME' AND content='0.resolver.wave.lan')=1;
    ASSERT (SELECT count(*) FROM records WHERE name='0.powerdns.wave.lan' AND type='CNAME' AND content='0.gateway.wave.lan')=1;
    ASSERT (SELECT count(*) FROM records WHERE name='254.0.16.172.in-addr.arpa' AND type='PTR')=1;
    ASSERT (SELECT count(*) FROM records WHERE name='253.0.16.172.in-addr.arpa' AND type='PTR')=1;
    END $$;
    """)
    assert "172.16.0.254\t0.gateway.wave.lan\tgateway\t0.powerdns.wave.lan\tpowerdns" in export(0)
    execute("UPDATE records SET content='0.gateway.wave.lan' WHERE name='0.unbound.wave.lan';")
    assert not execute(dns.export_sql(0,255))
    reject("conflicting service alias", central_update)
    execute("UPDATE records SET content='0.resolver.wave.lan' WHERE name='0.unbound.wave.lan';")
    print("PASS central and branch Unbound aliases, central PowerDNS, one canonical PTR and replay", flush=True)
    keys = [base64.b64encode(secrets.token_bytes(32)).decode("ascii") for _ in range(3)]
    first = dns.reserve_sql("oak", keys[0], 255)
    second = dns.reserve_sql("pine", keys[1], 255)
    execute("UPDATE records SET disabled=true WHERE name='dhcp2.wave.lan' AND type='SOA';")
    reject("disabled branch authority", first)
    execute("DO $$ BEGIN ASSERT NOT EXISTS(SELECT FROM netbranch_lan WHERE label='oak'); END $$;")
    execute("UPDATE records SET disabled=false WHERE name='dhcp2.wave.lan' AND type='SOA';")
    assert execute(first) == "2"
    assert execute(first) == "2"
    assert execute(second) == "3"
    reject("changed reservation key", dns.reserve_sql("oak", keys[2], 255))
    reject("exhausted site pool", dns.reserve_sql("maple", keys[2], 4))
    reserved = inventory(2)
    reject("wrong enrollment key", dns.site_sql(reserved, keys[2], 255))
    assert execute(first) == "2" and execute(second) == "3"
    execute(dns.site_sql(reserved, keys[0], 255))
    print("PASS sites 2 and 3, stable retries, key binding, pool exhaustion, matching enrollment", flush=True)

    # Independent psql connections target the same writer as both central nodes would.
    requests = [dns.reserve_sql(name, base64.b64encode(secrets.token_bytes(32)).decode("ascii"), 255)
                for name in ("cedar", "ash")]
    with ThreadPoolExecutor(max_workers=2) as workers:
        replies = list(workers.map(execute, requests))
        assert sorted(replies) == ["4", "5"]
        assert list(workers.map(execute, requests)) == replies
    print("PASS independent concurrent reservations and replay on one PostgreSQL writer", flush=True)
    migration_claims(execute, first_free=6)


def run_cluster(bindir, tmp, exercise=exercise):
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
    parser.add_argument("--schema", type=Path, help="reviewed PowerDNS gpgsql SQL schema file")
    parser.add_argument("--migration-only", action="store_true",
                        help="run just explicit v5 site retention, contention and default allocation")
    args = parser.parse_args()
    if not os.geteuid() or not args.bindir.is_absolute() or not __debug__:
        parser.error("use a non-root user, an absolute --bindir and enabled Python assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="nb-dns-", dir="/tmp") as tmp:
        schema = args.schema.read_text() if args.schema else REDUCED_SCHEMA
        run_cluster(args.bindir, Path(tmp), functools.partial(exercise, schema=schema,
                                                            migration_only=args.migration_only))


if __name__ == "__main__":
    main()
