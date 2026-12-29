# bindings.py|tests/integration/native/bindings.py|rev 5.0.0
"""Fingerprint only the public NetBranch source tree."""
from hashlib import sha256
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[3]
base = root / 'tests/integration/native'
manifest = json.loads((base / 'inputs.json').read_bytes())
if sorted(manifest) != ['administration','audit','credentials','desktop','exchange','issuer']:
    raise SystemExit('incomplete NetBranch inventory')
surfaces = {}
for area, paths in manifest.items():
    if not paths or sorted(set(paths)) != paths:
        raise SystemExit('invalid input order')
    rows = []
    for name in paths:
        path = (root / name).resolve(strict=True)
        if not path.is_relative_to(root) or path != root / name or not path.is_file():
            raise SystemExit('invalid local input')
        rows.append([name, sha256(path.read_bytes()).hexdigest()])
    encoded = json.dumps(['netbranch-5.0', 'netbranch', area, rows], separators=(',', ':'))
    surfaces[area] = sha256(encoded.encode('ascii')).hexdigest()
record = dict(contract='netbranch-5.0', component='netbranch', schema_version=5, surfaces=surfaces)
data = (json.dumps(record, sort_keys=True, indent=2) + '\n').encode('ascii')
if sys.argv[1:] == ['--emit']:
    sys.stdout.buffer.write(data)
elif sys.argv[1:]:
    raise SystemExit('usage: bindings.py [--emit]')
elif (base / 'contract.json').read_bytes() != data:
    raise SystemExit('stale NetBranch source inventory')
else:
    print('verified NetBranch source inputs', sha256(data).hexdigest())
