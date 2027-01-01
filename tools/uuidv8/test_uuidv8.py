# test_uuidv8.py|tools/uuidv8/test_uuidv8.py|rev 1.0.0
"""Run with python3 -IB test_uuidv8.py /path/to/uuidv8."""
import re
import subprocess
import sys
import tomllib

def run(*args, code=0):
    result = subprocess.run([sys.argv[1], *args], capture_output=True, text=True, timeout=15)
    if result.returncode != code or (code and result.stdout):
        raise AssertionError((args, result.returncode, result.stderr))
    return result.stdout

def verify(ids, n):
    if len(ids) != n or len(set(ids)) != n:
        raise AssertionError("wrong batch size or duplicate UUIDs")
    for value in ids:
        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4})-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", value):
            raise AssertionError("invalid UUIDv8 or variant")

verify(run().splitlines(), 1)
verify(run("--count", "4096").splitlines(), 4096)
keys = ["organization_id", "node-2", "_group"]
doc = tomllib.loads(run("--toml", *keys))
if list(doc) != keys:
    raise AssertionError("unexpected TOML assignments")
verify(list(doc.values()), len(keys))
for bad in ("0", "-1", "+1", " 1", "1x", "", "4097", "99999999999999999"):
    run("--count", bad, code=2)
for bad in ("same", "bad.key", "bad\nkey", "1", "--bad", "", "key=", "é"):
    run("--toml", "same", bad, code=2)
for args in (("--toml",), ("--count",), ("--unknown",), ("--count", "1", "2")):
    run(*args, code=2)
print("PASS uuidv8 generation, TOML round-trip and invalid input")
