# transport.py|tests/integration/native/transport.py|rev 5.0.0
"""Preflight the optional, unshipped Signal and Relay diagnostics on Linux amd64.

Run python3 -IB tests/integration/native/transport.py > /build/transport.json
from the NetBranch root using the builder's Go and a disposable module cache.
Exit 1 means an incomplete graph or failed verification. The sorted requests
are the first unresolved inputs. More imports can surface after filling the
cache. Obtain the listed module@version sources through the approved build
cache process, retaining source licenses. archive_h1 and go_mod_h1 are the
expected go.sum values. Archive presence alone does not verify its contents.
Rerun until complete, then build in new roots with --transport-checks using
retired/installers/_v4/native/build.sh. The preflight never builds or runs a
product and cannot establish successful compilation or license coverage.
"""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ENV = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOPROXY="off",
           GONOPROXY="none", GOFLAGS="", CGO_ENABLED="1", CGO_CFLAGS="-O2 -g0",
           CGO_CXXFLAGS="-O2 -g0", CGO_LDFLAGS="-O2 -g0")


def go(*args):
    return subprocess.run(["go", *args], text=True, capture_output=True, env=ENV)


def request(cache, pins, module, version):
    path = re.sub("[A-Z]", lambda x: "!" + x[0].lower(), module)
    if (not re.fullmatch("[a-z0-9!._/-]+", path) or
            set(path.split("/")) & {"", ".", ".."} or
            not re.fullmatch("v[0-9][a-zA-Z0-9.+-]*", version)):
        raise ValueError("invalid module or version")
    base = cache / "cache/download" / path / "@v"
    metadata = base / (version + ".mod")
    expected = pins[module, version + "/go.mod"]
    status = "missing"
    if metadata.is_file():
        line = sha256(metadata.read_bytes()).hexdigest() + "  go.mod\n"
        actual = "h1:" + base64.b64encode(sha256(line.encode()).digest()).decode()
        status = "verified" if actual == expected else "mismatch"
    return {"module": module, "version": version, "archive_h1": pins[module, version],
            "go_mod_h1": expected, "metadata": status,
            "archive_present": (base / (version + ".zip")).is_file()}


def main():
    source = ["go.mod", "go.sum", "installers/native/build.sh"]
    pins = {(m, v): h for m, v, h in map(str.split, Path("go.sum").read_text().splitlines())}
    tool = json.loads(go("env", "-json", "GOVERSION", "GOOS", "GOARCH", "GOAMD64",
                         "CGO_ENABLED", "GOMODCACHE").stdout)
    cache = Path(tool.pop("GOMODCACHE"))
    if (tool["GOVERSION"] not in ("go1.26.10", "go1.26.12") or
            (tool["GOOS"], tool["GOARCH"]) != ("linux", "amd64")):
        raise ValueError("unsupported build toolchain")
    args = ["list", "-mod=readonly", "-p", "4", "-deps", "-f", "{{.ImportPath}}",
            "./services/transport/signal", "./services/transport/relay"]
    graph = go(*args)
    missing = set(re.findall(r"^go: downloading (\S+) (\S+)$", graph.stderr, re.M))
    requests = [request(cache, pins, *item) for item in sorted(missing)]
    if graph.returncode:
        print(graph.stderr, file=sys.stderr, end="")
    verified = None
    if not graph.returncode and not requests:
        verify = go("mod", "verify")
        verified = verify.returncode
        if verified:
            print(verify.stderr, file=sys.stderr, end="")
    complete = graph.returncode == 0 and verified == 0
    result = {"scope": "optional transport diagnostics, graph only", "go": tool,
              "source_sha256": {name: sha256(Path(name).read_bytes()).hexdigest() for name in source},
              "go_args": args, "list_exit": graph.returncode, "mod_verify_exit": verified,
              "graph_complete": complete, "first_unresolved_count": len(requests),
              "first_unresolved": requests}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
