# dns.py|installers/native/dns.py|rev 4.3.0
"""Ubuntu 26.04 authoritative DNS, shared writer initialization and site enrollment."""
import argparse
import base64
import hashlib
import ipaddress
import secrets
import shutil
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import tomllib

REPO = 'deb [signed-by=/etc/apt/keyrings/auth-51-pub.asc] https://repo.powerdns.com/ubuntu resolute-auth-51 main\n'
PIN = 'Package: pdns-*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n'
KEY = 'https://repo.powerdns.com/FD380FBB-pub.asc'
CONF = 'etc/powerdns/pdns-netbranch.conf'
DROP = 'etc/systemd/system/pdns.service.d/90-netbranch.conf'
DROP_DATA = """# 90-netbranch.conf|/etc/systemd/system/pdns.service.d/90-netbranch.conf|rev 4.0.0
[Unit]
After=network-online.target
Wants=network-online.target

[Service]
RestrictAddressFamilies=
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
ExecStart=
ExecStart=/usr/sbin/pdns_server --config-name=netbranch --guardian=no --daemon=no --disable-syslog --write-pid=no
"""
DEFAULT = dict(site=0, dns_site_count=255, pg_host='pg-writer.internal', pg_port=5432,
               pg_database='netbranch_dns', pg_user='netbranch_dns', pg_password='',
               pg_ca='/etc/ssl/certs/ca-certificates.crt')


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def config(raw):
    c = {**DEFAULT, **raw}
    check(type(c['site']) is int and c['site'] in (0, 1), 'PowerDNS runs only on central sites 0 and 1')
    check(type(c['dns_site_count']) is int and 2 <= c['dns_site_count'] <= 255, 'choose 2 to 255 sites')
    for k in ('pg_database', 'pg_user'):
        check(re.fullmatch('[a-z_][a-z0-9_]{0,62}', c[k]), 'invalid PostgreSQL identifier')
    check(re.fullmatch('[A-Za-z0-9][A-Za-z0-9.-]{0,252}', c['pg_host']), 'invalid writer name')
    check(type(c['pg_port']) is int and 1 <= c['pg_port'] <= 65535, 'invalid PostgreSQL port')
    check(re.fullmatch('/[A-Za-z0-9_./-]+', c['pg_ca']), 'invalid CA path')
    password = c['pg_password']
    check(isinstance(password, str) and (not password or
          (password.isprintable() and password == password.strip()
           and '#' not in password and not password.endswith('\\'))),
          'use the actual database password without line breaks, #, edge spaces or a final backslash')
    return c


def profile(c):
    return f"""# pdns-netbranch.conf|/etc/powerdns/pdns-netbranch.conf|rev 4.0.0
# Both authorities use the same writable PostgreSQL endpoint. No secondary replication here.
local-address=172.16.{c['site']}.254
local-port=53
setuid=pdns
setgid=pdns
launch=gpgsql
gpgsql-host={c['pg_host']}
gpgsql-port={c['pg_port']}
gpgsql-dbname={c['pg_database']}
gpgsql-user={c['pg_user']}
gpgsql-password={c['pg_password']}
gpgsql-extra-connection-parameters=sslmode=verify-full sslrootcert={c['pg_ca']} target_session_attrs=read-write connect_timeout=5
# Allow updates only via per-zone metadata and require a matching signed request.
dnsupdate=yes
dnsupdate-require-tsig=yes
allow-dnsupdate-from=
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
api=no
webserver=no
"""


def zones(number):
    return (f'dhcp{number}.wave.lan', f'{number}.16.172.in-addr.arpa')


def records(count):
    """Generate idempotent seed data. Never reset an updated SOA serial."""
    parent = 'wave.lan'
    rev = '16.172.in-addr.arpa'
    names = [parent, rev]
    for n in range(count):
        names.extend(zones(n))
    rows = []
    for name in names:
        rows.append((name, name, 'SOA', '0.ns.wave.lan hostmaster.wave.lan 1 3600 600 604800 60'))
        for ns in ('0.ns.wave.lan', '1.ns.wave.lan'):
            rows.append((name, name, 'NS', ns))
            if name not in (parent, rev):
                rows.append((parent if name.endswith('.wave.lan') else rev, name, 'NS', ns))
    for n in (0, 1):
        rows.append((parent, f'{n}.ns.wave.lan', 'A', f'172.16.{n}.254'))
    return names, rows


def batch(rows):
    # Values have already been restricted to names, addresses or base64.
    return ',\n'.join('(' + ','.join("'" + x.replace("'", "''") + "'" for x in row) + ')' for row in rows)


BEGIN = """BEGIN;
SELECT pg_advisory_xact_lock(41962371);
DO $$ BEGIN IF pg_is_in_recovery() THEN RAISE EXCEPTION 'writable primary required'; END IF; END $$;
"""


def seed(count):
    names, rows = records(count)
    return BEGIN + """
DO $$ BEGIN
IF EXISTS(SELECT FROM domains WHERE name ~ '^[0-9]+[.]wave[.]lan$')
THEN RAISE EXCEPTION 'legacy numbered DNS zones need an explicit cutover'; END IF;
IF EXISTS(SELECT FROM domainmetadata m JOIN domains d ON d.id=m.domain_id
 WHERE d.name='wave.lan' AND m.kind IN ('TSIG-ALLOW-DNSUPDATE','ALLOW-DNSUPDATE-FROM'))
THEN RAISE EXCEPTION 'the shared static parent must have no update grant'; END IF;
END $$;
CREATE TABLE IF NOT EXISTS netbranch_lan (
    site smallint PRIMARY KEY CHECK (site BETWEEN 2 AND 254),
    label text UNIQUE NOT NULL,
    key_digest text UNIQUE NOT NULL,
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS netbranch_site_inventory (
    site smallint PRIMARY KEY CHECK (site BETWEEN 0 AND 254),
    key_digest text NOT NULL UNIQUE CHECK(key_digest ~ '^[a-f0-9]{64}$'),
    hosts_sha256 text NOT NULL CHECK(hosts_sha256 ~ '^[a-f0-9]{64}$'),
    enrolled_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS netbranch_site_host (
    site smallint NOT NULL REFERENCES netbranch_site_inventory(site),
    label text NOT NULL,
    ipv4 inet NOT NULL UNIQUE,
    fqdn text NOT NULL UNIQUE,
    alias text NOT NULL,
    alias_fqdn text NOT NULL,
    PRIMARY KEY (site,label),
    CHECK (family(ipv4)=4 AND masklen(ipv4)=32
        AND ipv4 << ('172.16.'||site||'.0/24')::cidr
        AND split_part(host(ipv4),'.',4)::int BETWEEN 2 AND 254
        AND split_part(host(ipv4),'.',4)::int NOT BETWEEN 100 AND 199),
    CHECK ((label='postgresql')=(ipv4=('172.16.'||site||'.252')::inet)
       AND (label='resolver')=(ipv4=('172.16.'||site||'.253')::inet)
       AND (label='gateway')=(ipv4=('172.16.'||site||'.254')::inet)),
    CHECK (fqdn=site||'.'||label||'.wave.lan'),
    CHECK (alias=CASE WHEN label='resolver' THEN 'unbound'
        WHEN label='gateway' AND site<2 THEN 'powerdns' ELSE '' END),
    CHECK (alias_fqdn=CASE WHEN alias='' THEN '' ELSE site||'.'||alias||'.wave.lan' END)
);
REVOKE ALL ON netbranch_site_host,netbranch_site_inventory FROM PUBLIC;
INSERT INTO domains(name,type) VALUES """ + batch([(s, 'NATIVE') for s in names]) + """
ON CONFLICT (name) DO NOTHING;
CREATE TEMP TABLE desired(zone text, owner text, rr text, answer text) ON COMMIT DROP;
INSERT INTO desired VALUES """ + batch(rows) + """;
DO $$ BEGIN
IF EXISTS(SELECT 1 FROM domains d JOIN desired x ON x.zone=d.name WHERE d.type<>'NATIVE')
THEN RAISE EXCEPTION 'unexpected zone kind'; END IF;
IF EXISTS(SELECT FROM desired x JOIN domains d ON d.name=x.zone
 JOIN records r ON r.domain_id=d.id AND r.name=x.owner AND r.type=x.rr
 WHERE r.disabled IS NOT FALSE OR (x.rr IN ('SOA','A') AND r.auth IS NOT TRUE))
THEN RAISE EXCEPTION 'disabled or non-authoritative seed record, reconcile before initialization'; END IF;
END $$;
INSERT INTO records(domain_id,name,type,content,ttl,auth)
SELECT d.id,x.owner,x.rr,x.answer,60,true FROM desired x JOIN domains d ON d.name=x.zone
WHERE NOT EXISTS(SELECT 1 FROM records r WHERE r.domain_id=d.id AND r.name=x.owner AND r.type=x.rr
AND (x.rr='SOA' OR r.content=x.answer));
COMMIT;
"""


def key_digest(key):
    raw = base64.b64decode(key, validate=True)
    check(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == key, 'invalid site key')
    return hashlib.sha256(raw).hexdigest()


def active_authority(site):
    """A disabled SOA takes its entire zone out of PowerDNS service."""
    check(type(site) is int or site == 'chosen', 'invalid zone selector')
    return f"""(SELECT count(*)=4 FROM domains z
 WHERE z.type='NATIVE' AND z.name IN ('wave.lan','16.172.in-addr.arpa',
   'dhcp'||{site}||'.wave.lan',{site}||'.16.172.in-addr.arpa')
 AND (SELECT count(*)=1 AND bool_and(r.disabled IS FALSE AND r.auth IS TRUE)
      FROM records r WHERE r.domain_id=z.id AND r.name=z.name AND r.type='SOA'))"""


def check_requested_site(number, count=255):
    check(number is None or (type(number) is int and 2 <= number < count),
          'requested_site must be a branch number within the configured site range')


def reserve_sql(label, key, count, requested_site=None):
    """Reserve a branch once. Both HA members must execute on the same fenced writer."""
    check(isinstance(label, str) and re.fullmatch('[a-z][a-z0-9-]{0,61}[a-z0-9]', label), 'invalid site label')
    check(type(count) is int and 2 <= count <= 255, 'invalid site count')
    check_requested_site(requested_site, count)
    # Pin both the replay and creation branches under the same transaction
    # lock. A conflicting request must never silently select a different LAN.
    existing = '' if requested_site is None else f' AND site={requested_site}'
    requested = '' if requested_site is None else f' AND n={requested_site}'
    digest = key_digest(key)
    return BEGIN + f"""
DO $$ DECLARE chosen smallint;
BEGIN
 IF EXISTS(SELECT FROM netbranch_lan WHERE label='{label}') THEN
    SELECT site INTO chosen FROM netbranch_lan WHERE label='{label}' AND key_digest='{digest}' AND site<{count}{existing};
    IF chosen IS NULL THEN RAISE EXCEPTION 'existing label belongs to another key or range or site'; END IF;
 ELSE
    SELECT n INTO chosen FROM generate_series(2,{count-1}) n
    WHERE NOT EXISTS(SELECT FROM netbranch_lan WHERE site=n){requested}
      AND NOT EXISTS(SELECT FROM tsigkeys WHERE name='site-'||n||'.wave.lan')
      AND EXISTS(SELECT FROM domains WHERE name='dhcp'||n||'.wave.lan' AND type='NATIVE')
      AND EXISTS(SELECT FROM domains WHERE name=n||'.16.172.in-addr.arpa' AND type='NATIVE')
    ORDER BY n LIMIT 1;
    IF chosen IS NULL THEN RAISE EXCEPTION 'no unreserved branch LAN available'; END IF;
    INSERT INTO netbranch_lan(site,label,key_digest) VALUES(chosen,'{label}','{digest}');
 END IF;
 IF NOT {active_authority('chosen')}
 THEN RAISE EXCEPTION 'missing, duplicate or disabled site authority, reconcile before reservation'; END IF;
END $$;
SELECT site FROM netbranch_lan WHERE label='{label}' AND key_digest='{digest}';
COMMIT;
"""


def static_addresses(site, hosts):
    """Project the integer octets understood by a WAVE reservation into enrollment addresses."""
    check(type(hosts) is dict and all(type(n) is int and (2 <= n <= 99 or 200 <= n <= 251)
                                      for n in hosts.values()), 'use static integer octets 2–99 or 200–251')
    return {name: f'172.16.{site}.{n}' for name, n in hosts.items()}


def request_identity(label, interface, requested_site, expected_hosts=None, extra_hosts=None):
    identity = dict(label=label, interface=interface)
    if requested_site is not None:
        identity['requested_site'] = requested_site
    if expected_hosts is not None:
        check(requested_site is not None, 'expected_hosts requires requested_site')
        host_rows(dict(site=requested_site, hosts=expected_hosts), 255)
        identity['expected_hosts'] = expected_hosts
    if extra_hosts is not None:
        # A free allocation has no site number yet. Static slot and label rules
        # are identical on all branch LANs. The allocator supplies the actual number.
        number = requested_site if requested_site is not None else 2
        extra = static_addresses(number, extra_hosts)
        fixed = expected_hosts or {name: f'172.16.{number}.{end}' for name, end in INFRA.items()}
        check(not extra.keys() & fixed.keys(), 'duplicate static host label')
        host_rows(dict(site=number, hosts={**fixed, **extra}), 255)
        identity['hosts'] = extra_hosts
    return identity


def check_expected_hosts(doc, expected):
    if expected is not None:
        check(isinstance(doc.get('hosts'), dict) and
              all(doc['hosts'].get(name) == address for name, address in expected.items()),
              'required static addresses missing or changed, review the branch inventory')


def reserve(c, tmp, output, label, interface, requested_site=None, expected_hosts=None, extra_hosts=None):
    check_requested_site(requested_site, c['dns_site_count'])
    check(isinstance(interface, str) and re.fullmatch('[A-Za-z][A-Za-z0-9_.-]{0,14}', interface)
          and interface not in ('lo', 'all', 'default'), 'supply a dedicated IPv4 site interface')
    check(output and output.is_absolute() and output.resolve() == output and
          re.fullmatch('/[a-zA-Z0-9_./-]+', str(output)), 'choose a private absolute directory')
    output.mkdir(mode=0o700, exist_ok=True)
    check(output.stat().st_uid == 0 and output.stat().st_mode & 0o777 == 0o700, 'use root:root mode 0700')
    request = output / 'request.json'
    bound = request_identity(label, interface, requested_site, expected_hosts, extra_hosts)
    identity = json.dumps(bound, sort_keys=True) + '\n'
    if not request.exists():
        check(not list(output.iterdir()), 'choose a new reservation directory')
        with request.open('x') as f:
            f.write(identity)
    check(request.read_text() == identity, 'use the original label and interface to resume')
    path = output / 'tsig.key'
    if not path.exists():
        with path.open('x') as f:
            f.write(base64.b64encode(secrets.token_bytes(32)).decode() + '\n')
    check(path.stat().st_mode & 0o777 == 0o600 and path.stat().st_uid == 0 and not path.is_symlink(),
          'expected a root-owned private key file')
    key = path.read_text().strip()
    n = int(psql(c, reserve_sql(label, key, c['dns_site_count'], requested_site), tmp))
    check(2 <= n < c['dns_site_count'] and requested_site in (None, n), 'unexpected reservation response')
    text = f"""# lan.toml|lan.toml|rev 4.0.0
# Branch reservation. Preserve this file and its companion key at the same absolute path.
schema = 1
# Central assigned this number. The IPv4 LAN is 172.16.{n}.0/24.
site = {n}
# Central sites use 0 and 1. Branches use 2 through 254.
role = "branch"
# Dedicated LAN device at the destination. Keep management on a different link.
interface = "{interface}"
# HMAC-SHA256 key for this site's forward and reverse DNS updates.
tsig_file = "{path}"

# Extra static labels can be added in a local copy for the gateway.
[hosts]
"""
    if extra_hosts:
        text += ''.join(f'{name} = {octet}\n' for name, octet in sorted(extra_hosts.items()))
    lan = output / 'lan.toml'
    if not lan.exists():
        with lan.open('x') as f:
            f.write(text)
    check(lan.read_text() == text, 'reservation changed, review files before continuing')
    print(f'Reserved site {n}, 172.16.{n}.0/24 and dhcp{n}.wave.lan in {lan}')


HOSTS_HEADER = '# hosts.tsv|hosts.tsv|rev 4.0.0'
INFRA = {'postgresql': 252, 'resolver': 253, 'gateway': 254}


def unique_object(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), 'duplicate host inventory field')
    return result


def host_rows(doc, count):
    """Return canonical rows sorted by numerical IPv4 address, shared by SQL and the fallback."""
    check(isinstance(doc, dict) and set(doc) == {'site', 'hosts'}, 'expected site and hosts inventory')
    n = doc['site']
    check(type(n) is int and 0 <= n < count, 'site is outside the configured range')
    check(isinstance(doc['hosts'], dict) and INFRA.keys() <= doc['hosts'].keys(),
          'include postgresql .252, resolver .253 and gateway .254')
    aliases = {'resolver': 'unbound'}
    if n < 2:
        aliases['gateway'] = 'powerdns'
    records = {}
    for label, addr in doc['hosts'].items():
        check(isinstance(label, str) and re.fullmatch('[a-z][a-z0-9-]{0,61}[a-z0-9]', label),
              'invalid host label')
        check(label not in ('ns', 'unbound', 'powerdns', 'localhost', 'localhost4', 'localhost6')
              and not re.fullmatch('dhcp[0-9]+', label) and not label.startswith('lease-'),
              'reserved DNS infrastructure label')
        check(type(addr) is str, 'host address must be a dotted IPv4 string')
        ip = ipaddress.IPv4Address(addr)
        end = int(ip) & 255
        check(str(ip).startswith(f'172.16.{n}.') and 2 <= end <= 254 and not (100 <= end <= 199),
              'host outside static allocation')
        check(INFRA.get(label, end) == end, 'postgresql must own .252, resolver .253 and gateway .254')
        check(ip not in records, 'duplicate host address')
        alias = aliases.get(label, '')
        records[ip] = (str(ip), f'{n}.{label}.wave.lan', label,
                       f'{n}.{alias}.wave.lan' if alias else '', alias)
    return [records[ip] for ip in sorted(records)]


def hosts_tsv(entries):
    lines = [HOSTS_HEADER]
    for addr, fqdn, short, alias_fqdn, alias in entries:
        fields = [addr, fqdn, short]
        if alias:
            fields.extend((alias_fqdn, alias))
        lines.append(chr(9).join(fields))
    return chr(10).join(lines) + chr(10)


def site_sql(doc, key, count):
    entries = host_rows(doc, count)
    n = doc['site']
    digest = key_digest(key)
    inventory_digest = hashlib.sha256(hosts_tsv(entries).encode()).hexdigest()
    forward, reverse = zones(n)
    keyname = 'site-' + str(n) + '.wave.lan'
    rows = []
    for addr, fqdn, label, alias_fqdn, alias in entries:
        rows.extend([('wave.lan', fqdn, 'A', addr),
                     (reverse, ipaddress.IPv4Address(addr).reverse_pointer, 'PTR', fqdn)])
        if alias:
            rows.append(('wave.lan', alias_fqdn, 'CNAME', fqdn))
    metadata = []
    for name in (forward, reverse):
        metadata += [(name, 'TSIG-ALLOW-DNSUPDATE', keyname),
                     (name, 'ALLOW-DNSUPDATE-FROM', f'172.16.{n}.254/32'),
                     (name, 'SOA-EDIT-DNSUPDATE', 'INCREASE')]
    return BEGIN + f"""
DO $$ BEGIN
IF EXISTS(SELECT FROM netbranch_lan WHERE (site={n})<>(key_digest='{digest}'))
THEN RAISE EXCEPTION 'site reservation and key disagree'; END IF;
IF EXISTS(SELECT FROM domainmetadata m JOIN domains d ON d.id=m.domain_id
 WHERE d.name='wave.lan' AND m.kind IN ('TSIG-ALLOW-DNSUPDATE','ALLOW-DNSUPDATE-FROM'))
THEN RAISE EXCEPTION 'refusing a dynamic grant on the shared static parent'; END IF;
IF EXISTS(SELECT FROM domainmetadata m JOIN domains d ON d.id=m.domain_id
 WHERE m.kind='TSIG-ALLOW-DNSUPDATE'
 AND ((lower(rtrim(m.content,'.'))='{keyname}') IS DISTINCT FROM (d.name IN ('{forward}','{reverse}'))))
THEN RAISE EXCEPTION 'existing dynamic grant crosses site boundaries'; END IF;
IF EXISTS(SELECT FROM tsigkeys WHERE name<>'{keyname}' AND secret='{key}')
THEN RAISE EXCEPTION 'TSIG material is already in use'; END IF;
IF NOT {active_authority(n)}
THEN RAISE EXCEPTION 'missing, duplicate or disabled site authority, reconcile before enrollment'; END IF;
IF EXISTS(SELECT 1 FROM tsigkeys WHERE name='{keyname}' AND
 (algorithm<>'hmac-sha256' OR secret<>'{key}'))
THEN RAISE EXCEPTION 'refusing implicit TSIG rotation'; END IF;
END $$;
CREATE TEMP TABLE inventory(address inet,fqdn text,label text,alias_fqdn text,alias text) ON COMMIT DROP;
INSERT INTO inventory VALUES {batch(entries)};
DO $$ BEGIN
IF EXISTS(SELECT FROM netbranch_site_inventory WHERE site={n}) THEN
    IF NOT EXISTS(SELECT FROM netbranch_site_inventory WHERE site={n} AND key_digest='{digest}'
          AND hosts_sha256='{inventory_digest}')
       OR EXISTS(SELECT FROM inventory i FULL JOIN
           (SELECT * FROM netbranch_site_host WHERE site={n}) h ON h.label=i.label
           WHERE ROW(i.address,i.fqdn,i.label,i.alias_fqdn,i.alias)
              IS DISTINCT FROM ROW(h.ipv4,h.fqdn,h.label,h.alias_fqdn,h.alias))
    THEN RAISE EXCEPTION 'inventory differs from committed site, reconcile before retry'; END IF;
ELSE
    INSERT INTO netbranch_site_inventory(site,key_digest,hosts_sha256)
        VALUES({n},'{digest}','{inventory_digest}');
    INSERT INTO netbranch_site_host(site,ipv4,fqdn,label,alias_fqdn,alias)
        SELECT {n},address,fqdn,label,alias_fqdn,alias FROM inventory;
END IF;
END $$;
INSERT INTO tsigkeys(name,algorithm,secret) SELECT '{keyname}','hmac-sha256','{key}'
WHERE NOT EXISTS(SELECT FROM tsigkeys WHERE name='{keyname}');
DELETE FROM domainmetadata WHERE domain_id IN (SELECT id FROM domains WHERE name IN ('{forward}','{reverse}'))
AND kind IN ('TSIG-ALLOW-DNSUPDATE','ALLOW-DNSUPDATE-FROM','SOA-EDIT-DNSUPDATE');
INSERT INTO domainmetadata(domain_id,kind,content)
SELECT d.id,x.kind,x.content FROM (VALUES {batch(metadata)}) AS x(zone,kind,content) JOIN domains d ON d.name=x.zone;
CREATE TEMP TABLE hosts(zone text, owner text, rr text, answer text) ON COMMIT DROP;
INSERT INTO hosts VALUES {batch(rows)};
DO $$ BEGIN
IF EXISTS(SELECT 1 FROM hosts h JOIN domains d ON d.name=h.zone JOIN records r ON r.domain_id=d.id AND r.name=h.owner
WHERE ((r.type='CNAME' OR h.rr='CNAME') AND r.type<>h.rr)
   OR (r.type=h.rr AND (r.content IS DISTINCT FROM h.answer OR r.disabled IS NOT FALSE OR r.auth IS NOT TRUE)))
THEN RAISE EXCEPTION 'conflicting, disabled or non-authoritative record, reconcile before enrollment'; END IF;
END $$;
INSERT INTO records(domain_id,name,type,content,ttl,auth)
SELECT d.id,h.owner,h.rr,h.answer,60,true FROM hosts h JOIN domains d ON d.name=h.zone
WHERE NOT EXISTS(SELECT FROM records r WHERE r.domain_id=d.id AND r.name=h.owner AND r.type=h.rr);
COMMIT;
"""


def export_sql(site, count):
    check(type(site) is int and 0 <= site < count, 'choose a configured site number')
    # One snapshot of the inventory and PowerDNS. A missing, duplicated or
    # conflicting record cannot produce a trusted fallback file.
    return BEGIN + f"""
WITH inventory AS (SELECT * FROM netbranch_site_host WHERE site={site}),
desired(zone,name,rr,answer) AS (
 SELECT 'wave.lan',fqdn,'A',host(ipv4) FROM inventory
 UNION ALL SELECT '{site}.16.172.in-addr.arpa',
   split_part(host(ipv4),'.',4)||'.{site}.16.172.in-addr.arpa','PTR',fqdn FROM inventory
 UNION ALL SELECT 'wave.lan',alias_fqdn,'CNAME',fqdn FROM inventory WHERE alias<>''
), inconsistent AS (
 SELECT d.name FROM desired d LEFT JOIN domains z ON z.name=d.zone
 LEFT JOIN records r ON r.domain_id=z.id AND r.name=d.name
 AND (r.type=d.rr OR r.type='CNAME' OR d.rr='CNAME')
 GROUP BY d.zone,d.name,d.rr,d.answer
 HAVING count(r.id)<>1 OR count(r.id) FILTER (WHERE r.type=d.rr AND r.content=d.answer
   AND r.disabled IS FALSE AND r.auth IS TRUE)<>1
)
SELECT json_build_object('digest',s.hosts_sha256,'entries',json_agg(
  json_build_array(host(i.ipv4),i.fqdn,i.label,i.alias_fqdn,i.alias) ORDER BY i.ipv4))
FROM inventory i JOIN netbranch_site_inventory s ON i.site=s.site
WHERE {active_authority(site)} AND NOT EXISTS(SELECT FROM inconsistent) GROUP BY s.hosts_sha256;
COMMIT;
"""


def verified_hosts(text, site, count):
    check(text, 'site is not enrolled or authoritative DNS differs from its inventory')
    record = json.loads(text, object_pairs_hook=unique_object)
    entries = [tuple(row) for row in record['entries']]
    doc = dict(site=site, hosts={row[2]: row[0] for row in entries})
    check(entries == host_rows(doc, count), 'invalid database hostname inventory')
    body = hosts_tsv(entries)
    check(hashlib.sha256(body.encode()).hexdigest() == record['digest'], 'hostname inventory digest mismatch')
    return body


def publish_hosts(output, body):
    check(output and output.is_absolute() and output.suffix == '.tsv' and output.resolve() == output,
          'use a canonical absolute .tsv output path')
    directory = output.parent.stat()
    check(directory.st_uid == 0 and not directory.st_mode & 0o022, 'use a protected root-owned output directory')
    if os.path.lexists(output):
        info = output.lstat()
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
              and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == len(body.encode())
              and output.read_bytes() == body.encode(), 'existing export differs, choose a fresh output path')
        return
    with tempfile.NamedTemporaryFile(dir=output.parent) as temp:
        os.fchmod(temp.fileno(), 0o600)
        temp.write(body.encode())
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, output)
    fd = os.open(output.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def export_hosts(c, tmp, site, output):
    reply = psql(c, export_sql(site, c['dns_site_count']), tmp)
    body = verified_hosts(reply, site, c['dns_site_count'])
    publish_hosts(output, body)
    print(f"Site {site} host inventory: {output}, SHA256 {hashlib.sha256(body.encode()).hexdigest()}")


def read_hosts(path):
    check(path.is_absolute() and path.resolve(strict=True) == path, 'use a canonical hosts.json path')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
              not info.st_mode & 0o022 and info.st_size <= 65536, 'unsafe returned inventory file')
        return json.load(stream, object_pairs_hook=unique_object)


def stage(root, c):
    for name, data in [('etc/apt/sources.list.d/pdns.list', REPO), ('etc/apt/preferences.d/auth-51', PIN),
                       (CONF, profile(c)), (DROP, DROP_DATA),
                       ('usr/local/share/netbranch/dns/zones.sql', seed(c['dns_site_count']))]:
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open('x') as out:
            os.fchmod(out.fileno(), 0o640 if name == CONF else 0o644)
            out.write(data)


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def psql(c, text, tmp):
    auth = tmp / 'pgpass'
    if not auth.exists():
        escaped = c['pg_password'].replace('\\', '\\\\').replace(':', '\\:')
        auth.write_text('{pg_host}:{pg_port}:{pg_database}:{pg_user}:'.format(**c) + escaped + '\n')
        auth.chmod(0o600)
    dsn = ('host={pg_host} port={pg_port} dbname={pg_database} user={pg_user} sslmode=verify-full '
           'sslrootcert={pg_ca} connect_timeout=5 target_session_attrs=read-write').format(**c)
    return subprocess.check_output(
        ['psql', '-X', '-A', '-t', '-q', '-w', '-v', 'ON_ERROR_STOP=1', dsn + ' passfile=' + str(auth)],
        input=text, text=True, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}).strip()


def verify_packages():
    """Require the same 5.1 release for both components before using the bundled schema."""
    versions = []
    for package in ('pdns-server', 'pdns-backend-pgsql'):
        status = subprocess.check_output(['dpkg-query', '-W', '-f=${db:Status-Status} ${Version}',
                                          package], text=True).strip()
        check(re.fullmatch(r'installed (?:[0-9]+:)?5\.1\.[0-9][^ ]*', status),
              'install PowerDNS Authoritative 5.1 and its matching PostgreSQL backend')
        versions.append(status)
    check(versions[0] == versions[1], 'PowerDNS server and backend versions differ')
    check(shutil.which('psql') is not None, 'install the PostgreSQL client')
    run('psql', '--version', stdout=subprocess.DEVNULL)


def acquire_packages(tmp):
    apt = ('apt-get', '-o', 'Acquire::ForceIPv4=true')
    if not (shutil.which('wget') or shutil.which('curl')) or not Path('/etc/ssl/certs/ca-certificates.crt').is_file():
        run(*apt, 'update')
        run(*apt, 'install', '--no-remove', '--no-install-recommends', '-y', 'wget', 'ca-certificates')
    key = tmp / 'key.asc'
    if shutil.which('wget'):
        run('wget', '-4', '--https-only', '-O', key, KEY)
    else:
        run('curl', '-4', '--proto', '=https', '--proto-redir', '=https', '-fsSL', KEY, '-o', key)
    check(hashlib.sha256(key.read_bytes()).hexdigest() ==
          'efeb5b1451c76de1dac8eefaddba5af5549e8fd93484728744ea7b4923decae8',
          'PowerDNS key changed, review the official FD380FBB signing key before proceeding')
    run('install', '-d', '-m', '0755', '/etc/apt/keyrings')
    run('install', '-m', '0644', key, '/etc/apt/keyrings/auth-51-pub.asc')
    for f in ('etc/apt/sources.list.d/pdns.list', 'etc/apt/preferences.d/auth-51'):
        run('install', '-D', '-m', '0644', tmp / f, '/' + f)
    run(*apt, 'update')
    # Prevent package postinst from binding stock wildcard DNS before the
    # site-specific profile has been verified. Preserve any previous mask.
    state = subprocess.run(['systemctl', 'is-enabled', 'pdns.service'], text=True,
                           capture_output=True, timeout=20)
    check(state.returncode != 0 and state.stdout.strip() in ('disabled', 'not-found', ''),
          'preserve the existing PowerDNS unit, inspect its owner')
    check(subprocess.run(['systemctl', 'is-active', '--quiet', 'pdns.service']).returncode in (3, 4),
          'preserve the running PowerDNS service')
    mask = Path('/run/systemd/system/pdns.service')
    check(not os.path.lexists(mask), 'preserve the current PowerDNS runtime override')
    run('systemctl', 'mask', '--runtime', 'pdns.service')
    try:
        run(*apt, 'install', '--no-remove', '--no-install-recommends', '-y',
            'pdns-server', 'pdns-backend-pgsql', 'postgresql-client')
    finally:
        if mask.is_symlink() and os.readlink(mask) == '/dev/null':
            run('systemctl', 'unmask', '--runtime', 'pdns.service')


def install(c, tmp):
    check('VERSION_ID="26.04"' in Path('/etc/os-release').read_text() and
          'ID=ubuntu' in Path('/etc/os-release').read_text(), 'requires Ubuntu 26.04')
    check(c.get('dependencies', 'apt') in ('apt', 'offline'), 'invalid dependency mode')
    check(Path(c['pg_ca']).is_file(), 'configure a readable CA for the PostgreSQL writer')
    stage(tmp, c)
    if c.get('dependencies', 'apt') == 'apt':
        acquire_packages(tmp)
    verify_packages()
    # Install the version-matched distribution schema only in an empty, dedicated database.
    paths = subprocess.check_output(['dpkg-query', '-L', 'pdns-backend-pgsql'], text=True).splitlines()
    schema = next((Path(p) for p in paths if p.endswith(('/schema.pgsql.sql', '/schema.pgsql.sql.gz'))), None)
    check(schema is not None, 'missing packaged gpgsql schema')
    import gzip
    sql = gzip.decompress(schema.read_bytes()).decode() if schema.suffix == '.gz' else schema.read_text()
    psql(c, BEGIN + "\nSELECT to_regclass('domains') IS NULL AS initialize \\gset\n"
         "\\if :initialize\n" + sql + "\n\\endif\nCOMMIT;\n" + seed(c['dns_site_count']), tmp)
    run('install', '-g', 'pdns', '-m', '0640', tmp / CONF, '/' + CONF)
    run('install', '-D', '-m', '0644', tmp / DROP, '/' + DROP)
    run('pdns_server', '--config-name=netbranch', '--config=check')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', 'pdns.service')
    run('systemctl', 'restart', 'pdns.service')
    run('systemctl', 'is-active', '--quiet', 'pdns.service')


def request_body(path, data, requested, expected_hosts, extra_hosts=None):
    """Validate and serialize identically for reservation, enrollment and host expansion."""
    check_requested_site(requested)
    check(all(isinstance(data[k], str) for k in data if k != 'schema'), 'expected text settings')
    label, interface = data['label'], data['interface']
    identity = request_identity(label, interface, requested, expected_hosts, extra_hosts)
    check(re.fullmatch('[a-z][a-z0-9-]{0,61}[a-z0-9]', label), 'invalid site label')
    check(re.fullmatch('[A-Za-z][A-Za-z0-9_.-]{0,14}', interface) and interface not in ('lo','all','default'),
          'invalid site interface')
    folder = Path(data.get('output') or path.parent / label)
    check(folder.is_absolute() and folder.resolve() == folder and re.fullmatch('/[A-Za-z0-9_./-]+', str(folder))
          and folder not in (path.parent, path, Path('/')), 'use a new absolute handoff directory')
    body = f"""# site-request.toml|site-request.toml|rev 4.0.0
# Format version. Keep 1 for the current branch allocator.
schema = 1
# Stable label. The same label and its original key resume the same allocation.
label = "{label}"
# Destination LAN port. Keep the public and management interfaces separate.
interface = "{interface}"
# Root-owned handoff directory. Deliver lan.toml and tsig.key privately at this path.
# Return the gateway-generated hosts.json here before enrolling the site.
output = "{folder}"
"""
    if requested is not None:
        body += ('# Preserve this reviewed branch number. Refuse conflicts instead of renumbering.\n'
                 f'requested_site = {requested}\n')
    if expected_hosts is not None:
        body += '\n# Reviewed static addresses required in the gateway response.\n[expected_hosts]\n'
        body += ''.join(f'{name} = "{addr}"\n' for name, addr in sorted(expected_hosts.items()))
    if extra_hosts is not None:
        body += '\n# Additional WAVE LAN hosts, propagated to lan.toml and checked on return.\n[hosts]\n'
        body += ''.join(f'{name} = {octet}\n' for name, octet in sorted(extra_hosts.items()))
    return body, folder, identity


def request_options(args):
    """Complete a branch recipe once. The returned inventory belongs beside its reserved key."""
    path = args.request
    check(args.action in ('reserve', 'enroll') and not any((args.label, args.interface, args.output,
                                                           args.hosts, args.tsig)),
          'use --request alone with --config for site reservation or enrollment')
    check(path.is_absolute() and path.resolve() == path and path.suffix == '.toml'
          and path != args.config.resolve(), 'choose a separate absolute request TOML path')
    parent = path.parent.stat()
    check(parent.st_uid == 0 and parent.st_mode & 0o022 == 0, 'use a private root-owned parent')
    data = {}
    if os.path.lexists(path):
        info = path.lstat()
        check(info.st_uid == 0 and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
              stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 65536, 'expected a private root-owned recipe')
        data = tomllib.loads(path.read_text())
    check(set(data) <= {'schema', 'label', 'interface', 'output', 'requested_site', 'expected_hosts', 'hosts'} and
          type(data.get('schema', 1)) == int and data.get('schema', 1) == 1, 'unknown field or schema')
    requested = data.pop('requested_site', None)
    check_requested_site(requested)
    args.requested_site = requested
    args.expected_hosts = data.pop('expected_hosts', None)
    args.extra_hosts = data.pop('hosts', None)
    missing = [field for field in ('label', 'interface') if not data.get(field)]
    if missing and (args.non_interactive or not sys.stdin.isatty()):
        raise ValueError('missing settings: ' + ', '.join(missing))
    for field in missing:
        question = 'Unique branch label' if field == 'label' else 'Dedicated IPv4 Ethernet port on the destination'
        data[field] = input(question + ': ').strip()
    label, interface = data['label'], data['interface']
    body, folder, identity = request_body(path, data, requested, args.expected_hosts, args.extra_hosts)
    if args.action == 'reserve':
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as tmp:
            tmp.write(body)
            tmp.flush()
            os.fsync(tmp.fileno())
        try:
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        args.label, args.interface, args.output = label, interface, folder
    else:
        check(folder.stat().st_uid == 0 and stat.S_IMODE(folder.stat().st_mode) == 0o700, 'private handoff required')
        check(json.loads((folder / 'request.json').read_text(), object_pairs_hook=unique_object) == identity,
              'handoff does not match this request')
        args.hosts, args.tsig = folder / 'hosts.json', folder / 'tsig.key'
        lan = tomllib.loads((folder / 'lan.toml').read_text())
        expected = lan['site']
        check(type(expected) is int and requested in (None, expected), 'reserved site differs from request')
        if args.extra_hosts is not None:
            check(lan.get('hosts') == args.extra_hosts, 'reserved static inventory changed')
            args.expected_hosts = {**(args.expected_hosts or {}), **static_addresses(expected, args.extra_hosts)}
        args.expected = expected


def read_site_key(path):
    check(path.is_absolute() and path.resolve(strict=True) == path, 'use a canonical private TSIG path')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
              and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_size <= 128,
              'use a private, root-owned TSIG transfer')
        return stream.read().decode('ascii').strip()


def central_inputs(args, raw):
    check('site' in raw, 'set the central site number in the recipe')
    check(not any((args.request, args.hosts, args.tsig, args.output, args.root, args.label, args.interface)),
          'enroll-central only needs --config and --handoff')
    folder = args.handoff
    check(folder.is_absolute() and folder.resolve(strict=True) == folder, 'use a canonical handoff directory')
    info = folder.stat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
          'use a root-owned 0700 central handoff directory')
    args.hosts, args.tsig = folder / 'hosts.json', folder / 'tsig.key'


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['render', 'install', 'reserve', 'enroll', 'enroll-central', 'export'])
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--root', type=Path)
    parser.add_argument('--request', type=Path)
    parser.add_argument('--handoff', type=Path)
    parser.add_argument('--site', type=int)
    parser.add_argument('--non-interactive', action='store_true')
    parser.add_argument('--label')
    parser.add_argument('--interface')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--hosts', type=Path)
    parser.add_argument('--tsig', type=Path)
    args = parser.parse_args()
    check(args.config.is_absolute() and args.config.resolve(strict=True) == args.config,
          'use a canonical absolute path for the central recipe')
    with os.fdopen(os.open(args.config, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) in (0o400, 0o600) and info.st_size <= 65536,
              'expected private owner-only installer TOML')
        raw = tomllib.load(stream)
        c = config(raw)
    check((args.action == 'enroll-central') == (args.handoff is not None), 'only enroll-central requires --handoff')
    check(c.get('role', 'central') == 'central' and c.get('dns_enabled', True) is True,
          'enable authoritative DNS in the central recipe')
    if args.action == 'render':
        check(args.root and args.root.is_absolute() and args.root != Path('/'), 'require an absolute staging root')
        stage(args.root, c)
        return
    check(os.geteuid() == 0, 'use sudo for activation')
    check((args.action == 'export') == (args.site is not None), 'only export requires --site')
    if args.handoff:
        central_inputs(args, raw)
    if args.request:
        request_options(args)
    check(c['pg_password'], 'supply credentials for the existing shared database writer')
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        if args.action == 'install':
            install(c, tmp)
        elif args.action == 'export':
            check(not any((args.hosts, args.tsig, args.label, args.interface, args.root, args.request)),
                  'export only needs --site, --config and --output')
            export_hosts(c, tmp, args.site, args.output)
        elif args.action == 'reserve':
            reserve(c, tmp, args.output, args.label, args.interface, getattr(args, 'requested_site', None),
                    getattr(args, 'expected_hosts', None), getattr(args, 'extra_hosts', None))
        else:
            check(args.hosts and args.tsig, 'provide --hosts and --tsig')
            doc = read_hosts(args.hosts)
            check(not args.request or doc['site'] == args.expected, 'returned site number changed')
            if args.request:
                check_expected_hosts(doc, args.expected_hosts)
            if args.handoff:
                check(isinstance(doc, dict) and type(doc.get('site')) is int and doc['site'] == c['site'],
                      'handoff does not match the configured central site')
            sql = site_sql(doc, read_site_key(args.tsig), c['dns_site_count'])
            psql(c, sql, tmp)
            export_hosts(c, tmp, doc['site'], args.hosts.parent / 'hosts.tsv')


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        if isinstance(error, (UnicodeError, tomllib.TOMLDecodeError, json.JSONDecodeError)):
            raise SystemExit('invalid configuration encoding or format') from None
        if isinstance(error, subprocess.CalledProcessError):
            raise SystemExit('DNS operation failed, inspect the service status') from None
        raise SystemExit(str(error)) from None
