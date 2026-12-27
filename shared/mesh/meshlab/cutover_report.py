# cutover_report.py|shared/mesh/meshlab/cutover_report.py|rev 5.0.0
"""Check one isolated kernel traffic experiment in a verbose guest log."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

PHASES = {
    "coordinator": ("A", "B", "offline", "offline-held", "recovered-A"),
    "installed": ("installed-A", "installed-A-down", "installed-B"),
}


def require(ok, problem):
    if not ok:
        raise ValueError(problem)


def reconcile(mode, data):
    name = "Test" + mode.title() + "Cutover"
    lines = data.decode("utf-8", "replace").splitlines()
    start = [i for i, line in enumerate(lines) if line.strip() == "=== RUN   " + name]
    end = [i for i, line in enumerate(lines) if re.fullmatch(
        rf"--- PASS: {name} \([0-9.]+s\)", line.strip())]
    require(len(start) == len(end) == 1 and start[0] < end[0], "need one complete verbose test")
    marker = mode.upper() + "_CUTOVER_PASS"
    rows = [line.strip() for line in lines[start[0]+1:end[0]]
            if line.strip().startswith(("CUTOVER_", "COORDINATOR_CUTOVER_", "INSTALLED_CUTOVER_"))]
    phases = PHASES[mode]
    require(len(rows) == len(phases) + 3 + (mode == "coordinator") and rows[-1] == marker,
            "missing, extra or out-of-order records")
    report = dict(test=name, scope="kernel WireGuard direct traffic only",
                  stages=[], streams=[], synthetic=True, release_ready=False)
    previous = (0, 0, 0)
    for phase, row in zip(phases, rows):
        stage = re.fullmatch(rf"CUTOVER_STAGE phase={phase} select_us=(\d+) tcp_forward=(\d+) "
                             r"tcp_reverse=(\d+) udp_roundtrips=(\d+)", row)
        require(stage, "missing phase " + phase)
        elapsed, forward, reverse, udp = map(int, stage.groups())
        require(forward > previous[0] and reverse > previous[1] and udp >= previous[2]+2,
                "traffic failed to advance in " + phase)
        previous = forward, reverse, udp
        report["stages"].append(dict(phase=phase, select_us=elapsed, tcp_forward=forward,
                                     tcp_reverse=reverse, udp_roundtrips=udp))
    if mode == "coordinator":
        recovery = re.fullmatch(r"CUTOVER_RECOVERY first_probe_us=(\d+) outage_to_recovery_us=(\d+) "
                                r"ready_a=2 ready_b=1 identity_a=2 identity_b=1", rows[len(phases)])
        require(recovery, "missing identity or retry evidence")
        first, elapsed = map(int, recovery.groups())
        # The log starts this clock before the failed probe. Include that
        # call duration and round-off at the microsecond conversion.
        require(5_000_000 <= first <= 10_000_001 + report["stages"][2]["select_us"]
                and first <= elapsed, "unexpected recovery deadline")
        report.update(first_probe_us=first, outage_to_recovery_us=elapsed)
    for direction, row in enumerate(rows[-3:-1]):
        stream = re.fullmatch(rf"CUTOVER_STREAM direction={direction} attempted=(\d+) "
                              r"acknowledged=(\d+) udp_roundtrips=(\d+) max_rtt_us=(\d+) max_udp_us=(\d+)", row)
        require(stream, "incomplete direction " + str(direction))
        sent, ack, udp, tcp_max, udp_max = map(int, stream.groups())
        require(sent == ack == udp and ack >= previous[direction], "unreconciled traffic")
        report["streams"].append(dict(direction=direction, attempted=sent, acknowledged=ack,
                                      udp_roundtrips=udp, max_rtt_us=tcp_max, max_udp_us=udp_max))
    require(sum(s["udp_roundtrips"] for s in report["streams"]) >= previous[2], "lost UDP results")
    # Only fingerprint the fixed, public fixture records. Other guest
    # components may write unrelated operational data to the same console.
    report["records_sha256"] = sha256(("\n".join(rows)+"\n").encode("ascii")).hexdigest()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=PHASES)
    parser.add_argument("serial_log", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(reconcile(args.mode, args.serial_log.read_bytes()), indent=2))
    except (ValueError, OSError) as error:
        parser.error(str(error))
