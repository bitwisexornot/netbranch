# check.py|docs/mesh5/check.py|rev 1.0.0
import json
from pathlib import Path

base = Path(__file__).resolve().parent
root = base.parent.parent
data = json.loads((base / 'acceptance.json').read_text())
rows = data['gates']
if [r['id'] for r in rows] != [f'Q{i:02}' for i in range(1, 25)]:
    raise SystemExit('gate sequence')
if {n for r in rows for n in r['requirements']} != {f'R{i:02}' for i in range(1, 19)}:
    raise SystemExit('requirement coverage')
for row in rows:
    if row['status'] not in {'PASS', 'FAIL', 'NOT_RUN', 'UNVERIFIED'}:
        raise SystemExit('invalid status')
    if row['status'] == 'PASS' and not row['evidence']:
        raise SystemExit('missing evidence')
peer = (root / 'shared/auth/jwt/peer.go').read_text()
for token in ('base64.StdEncoding.Strict()', 'len(raw) != 32', 'sha256.Sum256', 'ErrToken'):
    if token not in peer:
        raise SystemExit('inspect peer key validation before changing the network grant')
print('source check passed, 24 gates mapped to 18 requirements')
