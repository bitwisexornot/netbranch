# notices.py|infrastructure_files/native/mesh/notices.py|rev 5.0.0
"""Stage byte-exact source notices for one Go role in a clean Debian tree."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile


def require(ok, label):
    if not ok:
        raise ValueError(label)


def copy_module(cache, destination, module, version, pin):
    require(re.fullmatch(r"[a-z0-9._/-]+", module) and
            not set(module.split("/")) & {"", ".", ".."} and
            re.fullmatch(r"v[0-9][a-z0-9.+-]*", version), "unsupported module path")
    archive = cache / "cache/download" / module / "@v" / (version + ".zip")
    prefix = f"{module}@{version}/"
    summary = hashlib.sha256()
    notices = {}
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        require(len(names) == len(set(names)), "duplicate module ZIP entry")
        for name in sorted(names):
            require(name.startswith(prefix) and "\n" not in name, "unexpected module entry")
            with bundle.open(name) as data:
                value = hashlib.file_digest(data, "sha256").hexdigest()
            summary.update(f"{value}  {name}\n".encode())
            if not name.endswith("/") and re.fullmatch(
                    r"(?:licen[cs]e|copying|notice|copyright|patents|authors)(?:[.-].*)?",
                    Path(name).name, re.IGNORECASE):
                require(re.fullmatch(r"[A-Za-z0-9_./@+-]+", name) and
                        not set(name.split("/")) & {"", ".", ".."}, "unsafe notice path")
                notices[name] = value
        require("h1:" + base64.b64encode(summary.digest()).decode() == pin,
                f"module archive mismatch {module}")
        require(any(name.startswith(prefix + "LICENSE") for name in notices),
                f"missing root license {module}")
        for name, value in notices.items():
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = bundle.read(name)
            require(hashlib.sha256(raw).hexdigest() == value, "notice digest mismatch")
            with target.open("xb") as output:
                output.write(raw)
    return {"version": version, "h1": pin, "files": notices}


def main(binary, pins, cache, destination):
    # Other roles and optional diagnostic executables may have extra entries.
    # A shipped dependency must agree with both local and repository pins.
    allowed = set(pins.read_text().splitlines()) & set(Path("go.sum").read_text().splitlines())
    info = subprocess.check_output(["go", "version", "-m", binary.resolve()], text=True)
    destination.mkdir()
    records = {}
    for line in info.splitlines()[1:]:
        fields = line.split()
        if not fields:
            continue
        require(fields[0] != "=>", "review module replacement before packaging")
        if fields[0] == "dep":
            _, module, version, pin = fields
            require(" ".join(fields[1:]) in allowed and module not in records,
                    f"unmatched or duplicate pin {module}")
            records[module] = copy_module(cache, destination, module, version, pin)
    require(records, "empty embedded module list")
    (destination / "modules.json").write_text(json.dumps(records, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
