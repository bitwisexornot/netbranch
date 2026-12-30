# migration.py|installers/native/migration.py|rev 6.1.0
"""Review a v5 public inventory and stage fresh, disconnected v6 commissioning inputs."""
import argparse
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib


# The native installer invokes Python in isolated mode. Only load the two
# reviewed siblings from this checkout, never an operator's module path.
spec = importlib.util.spec_from_file_location('source', Path(__file__).resolve().with_name('source.py'))
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)
dns = source.integration('dns')
check = source.check
COLLECTIONS = ('sites', 'allocations', 'routes', 'rules', 'principals')
UUID = re.compile('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}')
LABEL = re.compile('[a-z][a-z0-9-]{0,61}[a-z0-9]')
LIMIT = 16 * 1024 * 1024


def protected(path, *, publishing=False):
    source.absolute(str(path))
    for folder in path.parents:
        mode = folder.lstat()
        check(stat.S_ISDIR(mode.st_mode) and mode.st_uid == 0 and
              (not mode.st_mode & 0o022 or mode.st_mode & stat.S_ISVTX),
              'use a real root-controlled directory')
    if publishing:
        check(not path.parent.stat().st_mode & 0o022, 'use a private output parent')
        check(not any(path == root or root in path.parents for root in
                      (source.ETC, source.BUILD, Path('/var/lib/netbranch'), Path('/run/netbranch'))),
              'stage outside the live deployment and build areas')


def read(path, limit=LIMIT):
    protected(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0 and
              stat.S_IMODE(info.st_mode) in (0o400, 0o600) and 0 < info.st_size <= limit,
              'use one root-owned, single-link private input, mode 0400 or 0600')
        body = stream.read(limit + 1)
        check(len(body) == info.st_size, 'input changed while reading')
        return body.decode('utf-8')


def identifier(value):
    check(type(value) is str and UUID.fullmatch(value), 'expected a canonical v5 UUIDv4')
    return value


def profile(path):
    # Project before producing diagnostics or the review. Do not open a DSN,
    # credential, proof, identity, checkpoint or other file named in a profile.
    snapshot = read(path, 1024 * 1024)
    data = tomllib.loads(snapshot)
    check(data.get('contract') == 'netbranch-5.0' and type(data.get('schema_version')) is int
          and data['schema_version'] == 5, 'select an existing NetBranch v5 runtime profile')
    role = data.get('role', 'coordinator' if 'bootstrap_site_id' in data else '')
    check(type(role) is str and role in source.LEGACY_PROFILES and role != 'reader',
          'supply a coordinator or a site-bound v5 role profile')
    site = 'bootstrap_site_id' if role == 'coordinator' else 'site_id'
    return dict(contract=data['contract'], schema_version=5, role=role,
                sha256=hashlib.sha256(snapshot.encode()).hexdigest(),
                network_id=identifier(data.get('network_id')), site_id=identifier(data.get(site)))


def records(raw, key, required, optional=()):
    for index, item in enumerate(raw[key]):
        check(type(item) is dict and required <= item.keys() <= required.union(optional),
              f'check the fields in {key}[{index}]')
        for field in ('id', 'site'):
            if field in item:
                identifier(item[field])
        if 'label' in item:
            check(type(item['label']) is str and LABEL.fullmatch(item['label']),
                  f'expected a DNS label in {key}[{index}]')
        yield f'{key}[{index}]', item.copy()


def hosts(number):
    return {label: f'172.16.{number}.{octet}' for label, octet in dns.INFRA.items()}


def plan(config):
    inventory = read(config, 4 * 1024 * 1024)
    raw = tomllib.loads(inventory)
    check(set(raw) == {'schema', 'profile', 'coordinator', *COLLECTIONS} and
          type(raw['schema']) is int and raw['schema'] == 1, 'use the migration inventory schema 1')
    check(all(type(raw[key]) is list for key in COLLECTIONS) and raw['sites'],
          'provide the five inventory lists including at least one site')
    legacy = profile(source.absolute(raw['profile']))
    mapping = {key: [] for key in COLLECTIONS}
    conflicts = []
    # Never open access wider than a reviewed legacy policy. A clean install
    # without restrictions continues to use the normal Private network default.
    result = dict(schema=1, approved=False, profile=legacy,
                  inventory_sha256=hashlib.sha256(inventory.encode()).hexdigest(),
                  target=dict(coordinator=source.origin(raw['coordinator']), network='100.64.0.0/10',
                              all_to_all=not raw['rules'], pairing='new-wave-link'),
                  mapping=mapping, conflicts=conflicts)

    sites, labels, numbers = {}, set(), set()
    for ref, item in records(raw, 'sites', {'id', 'number', 'label', 'interface'}, {'kind'}):
        n, label, port = item['number'], item['label'], item['interface']
        kind = item.setdefault('kind', 'branch')
        check(type(n) is int and kind in ('central', 'branch'), 'invalid site number or kind')
        check(type(port) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_.-]{0,14}', port)
              and port not in ('all', 'default', 'lo'), 'expected a dedicated LAN interface')
        if not (0 <= n <= 254 and (n < 2) == (kind == 'central')):
            conflicts.append(f'{ref} requires central 0 or 1, or branch 2 through 254')
        if item['id'] in sites or n in numbers or label in labels:
            conflicts.append(f'{ref} duplicates a site ID, number or label')
        sites[item['id']] = n
        numbers.add(n)
        labels.add(label)
        mapping['sites'].append(item)
    if legacy['site_id'] not in sites:
        conflicts.append('the profile site is absent from this inventory')

    seen_labels, seen_addresses = set(), set()
    for ref, item in records(raw, 'allocations', {'site', 'label', 'address', 'approved'}, {'extra'}):
        n, label, address = sites.get(item['site']), item['label'], item['address']
        check(type(item['approved']) is bool and type(item.get('extra', False)) is bool
              and type(address) is str, 'invalid allocation fields')
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            raise ValueError(f'{ref} requires an IPv4 address') from None
        item['action'] = 'preserve' if item['approved'] else 'exclude'
        mapping['allocations'].append(item)
        if n is None:
            conflicts.append(f'{ref} references an unknown site')
        elif item['approved']:
            if (n, label) in seen_labels or address in seen_addresses:
                conflicts.append(f'{ref} repeats a static label or address')
            seen_labels.add((n, label))
            seen_addresses.add(address)
            if item.get('extra') and label in dns.INFRA:
                conflicts.append(f'{ref} cannot replace an infrastructure host')
            try:
                dns.host_rows(dict(site=n, hosts={**hosts(n), label: address}), 255)
            except ValueError:
                conflicts.append(f'{ref} cannot be preserved in this static LAN. Review the site, '
                                 'infrastructure, DHCP and overlay assignments')

    routes = set()
    for ref, item in records(raw, 'routes', {'site', 'prefix'}, {'approved'}):
        n, prefix = sites.get(item['site']), item['prefix']
        try:
            check(type(prefix) is str and str(ipaddress.IPv4Network(prefix)) == prefix, 'invalid prefix')
        except ValueError:
            raise ValueError(f'{ref} requires a canonical IPv4 network prefix') from None
        approved = item.setdefault('approved', True)
        check(type(approved) is bool, 'route approval must be a boolean')
        if n is None or (approved and (prefix != f'172.16.{n}.0/24' or n in routes)):
            conflicts.append(f'{ref} requires exactly one assigned LAN per routing site')
        if approved:
            routes.add(n)
        mapping['routes'].append(dict(item, action='new-site-invitation' if approved else 'exclude'))

    seen = set()
    for ref, item in records(raw, 'rules', {'id', 'action'}, {'source', 'destination', 'protocol', 'port'}):
        check(item['action'] in ('allow', 'deny'), 'expected allow or deny')
        check(item.get('protocol', 'any') in ('any', 'tcp', 'udp'), 'unsupported rule protocol')
        if 'port' in item:
            check(item.get('protocol') in ('tcp', 'udp') and type(item['port']) is int
                  and 1 <= item['port'] <= 65535, 'specify the TCP or UDP port')
        for side in ('source', 'destination'):
            if side in item and identifier(item[side]) not in sites:
                conflicts.append(f'{ref} references an unknown {side} site')
        if item['id'] in seen:
            conflicts.append(f'{ref} duplicates a rule')
        seen.add(item['id'])
        mapping['rules'].append(dict(item, disposition='manual-policy-review'))

    seen.clear()
    for ref, item in records(raw, 'principals', {'id', 'site', 'kind', 'revoked'}):
        check(item['kind'] in ('human', 'machine', 'station') and type(item['revoked']) is bool,
              'unrecognized principal or revocation state')
        if item['site'] not in sites or item['id'] in seen:
            conflicts.append(f'{ref} duplicates a principal or references an unknown site')
        seen.add(item['id'])
        mapping['principals'].append(dict(item, action='retired' if item['revoked'] else 'reenroll'))
    return result


def encode(data):
    body = json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n'
    check(len(body) <= LIMIT, 'inventory too large for one review')
    return body


def write(path, body):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'w') as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())


def recipe(path, fields):
    text = f'# {path.name}|migration/{path.name}|rev 6.1.0\n'
    for key, value, help_text in fields:
        text += f'# {help_text}\n' + source.toml({key: value})
    return text


def stage(root, output, review):
    target, mapping = review['target'], review['mapping']
    central = root / 'central.toml'
    schema = ('schema', 1, 'Installer recipe version. Run configure-source to collect the missing inputs.')
    write(central, recipe(central, [
        schema, ('role', 'central', 'Use a new deployment, database, keys and WAVE link.'),
        ('public_url', target['coordinator'], 'Stable public HTTPS origin for both members.'),
        ('network', target['network'], 'Private IPv4 pool. The coordinator assigns fresh overlay addresses.'),
        ('all_to_all', target['all_to_all'], 'Leave disabled when old rules require policy review.'),
        ('dns_enabled', True, 'Host the new authoritative site zones.'),
    ]))
    join = [schema, ('role', 'join', 'Fresh enrollment. Never copy a v5 identity or grant.'),
            ('coordinator', target['coordinator'], 'Must match the approved coordinator.')]
    write(root / 'workstation.toml', recipe(root / 'workstation.toml', join))
    invite = ('invitation_file', '/root/build.invite', 'Obtain a new one-use machine invitation on this host.')
    write(root / 'server.toml', recipe(root / 'server.toml', [*join, invite]))
    routes = {r['site'] for r in mapping['routes'] if r['approved']}
    allocations = {}
    for row in mapping['allocations']:
        if row['approved']:
            allocations.setdefault(row['site'], []).append(row)
    (root / 'sites').mkdir(mode=0o700)
    for site in mapping['sites']:
        n = site['number']
        relative = Path('sites') / str(n)
        folder = root / relative
        folder.mkdir(mode=0o700)
        expected, extra = hosts(n), {}
        for row in allocations.get(site['id'], ()):
            expected[row['label']] = row['address']
            if row.get('extra'):
                extra[row['label']] = int(row['address'].split('.')[-1])
        write(folder / 'hosts.json', encode(dict(site=n, hosts=expected)))
        if extra:
            write(folder / 'extra-hosts.toml', '# extra-hosts.toml|migration|rev 6.1.0\n'
                  '# Append only to the empty [hosts] table on the WAVE destination copy.\n' + source.toml(extra))
        if n >= 2:
            request = folder / 'request.toml'
            body = recipe(request, [
                schema, ('label', site['label'], 'Stable branch name for the new allocation.'),
                ('interface', site['interface'], 'Dedicated LAN port on the destination.'),
                ('requested_site', n, 'Require this exact site number or stop.'),
                ('output', str(output / relative / 'handoff'), 'Fresh reservation and returned gateway inventory.'),
            ])
            write(request, body + '\n# Refuse changes to reviewed addresses at enrollment.\n'
                  '[expected_hosts]\n' + source.toml(expected))
        if site['id'] in routes:
            gateway = folder / 'gateway.toml'
            write(gateway, recipe(gateway, [*join, invite,
                  ('gateway_site', n, 'Requires an invitation for this site and the assigned .254/24 interface.')]))
    write(root / 'migration.json', encode(review))


def migrate(config, output, review=None):
    check(os.geteuid() == 0, 'use sudo for migration')
    check(config.suffix == '.toml', 'select the migration inventory TOML')
    protected(output, publishing=True)
    check(re.fullmatch('/[a-zA-Z0-9_./-]+', str(output)), 'use a canonical output path without spaces')
    expected = plan(config)
    state = 'conflicts' if expected['conflicts'] else 'planned'
    if review is not None:
        check(not expected['conflicts'], 'resolve inventory conflicts and regenerate the plan')
        accepted = json.loads(read(review), object_pairs_hook=dns.unique_object)
        expected['approved'] = True
        # Compare typed JSON, not Python values (where true and 1 compare equal).
        check(encode(accepted) == encode(expected), 'review missing approval, stale or altered. Replan first')
        state = 'staged'
    # Keep the staging tree on the destination filesystem. Serialize competing
    # publishers, then atomically expose a complete file or directory.
    fd = os.open(output.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check(not os.path.lexists(output), 'choose an unused review or staging path')
        with tempfile.TemporaryDirectory(prefix='.nb-migrate-', dir=output.parent) as tmp:
            ready = Path(tmp) / 'ready'
            if review is None:
                write(ready, encode(expected))
            else:
                ready.mkdir(mode=0o700)
                stage(ready, output, expected)
                for _, _, _, dirfd in os.fwalk(ready, topdown=False):
                    os.fsync(dirfd)
                check(encode(json.loads(read(review), object_pairs_hook=dns.unique_object)) == encode(expected),
                      'approval changed during staging')
            check(encode(plan(config)) == encode(dict(expected, approved=False)),
                  'inputs changed during migration')
            check(not os.path.lexists(output), 'destination changed during migration')
            ready.rename(output)
            os.fsync(fd)
    finally:
        os.close(fd)
    return dict(state=state, conflicts=len(expected['conflicts']), output=str(output))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan', action='store_true')
    mode.add_argument('--apply', action='store_true')
    parser.add_argument('--config', required=True, type=source.absolute)
    parser.add_argument('--output', required=True, type=source.absolute)
    parser.add_argument('--review', type=source.absolute)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--non-interactive', action='store_true')
    args = parser.parse_args()
    check(args.apply == bool(args.review), 'only --apply requires --review')
    os.umask(0o077)
    result = migrate(args.config, args.output, args.review)
    print(json.dumps(result) if args.json else
          f"Migration {result['state']}, {result['conflicts']} conflicts. See {result['output']}.")


if __name__ == '__main__':
    try:
        main()
    except (UnicodeError, tomllib.TOMLDecodeError, json.JSONDecodeError, RecursionError):
        sys.exit('Invalid migration input encoding, TOML or review JSON.')
    except OSError as exc:
        sys.exit(f'Migration file operation failed ({exc.errno}). Check private paths and available storage.')
    except ValueError as exc:
        sys.exit(f'Migration stopped. {exc}')
