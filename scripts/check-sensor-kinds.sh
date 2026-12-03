#!/usr/bin/env bash
# The sensor names each kernel event with a kind string (kindName in
# sensor/internal/daemon/events.go). The server decides what a kind means from
# two lists in backend/app/services/egress_sensor.py: TAMPER_KINDS (an attempt
# to get around the sensor: critical incident, quarantine) and ACTIVITY_KINDS
# (ordinary activity). This script fails if a kind the sensor can send is in
# neither list or in both, or if a list names a kind the sensor never sends, so
# a new kind cannot silently get no meaning on the server.
#
# Usage: scripts/check-sensor-kinds.sh   (run from anywhere in the repository)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

exec python3 - <<'PY'
import ast
import re
import sys

EVENTS = "sensor/internal/daemon/events.go"
SERVER = "backend/app/services/egress_sensor.py"

go = open(EVENTS, encoding="utf-8").read()
m = re.search(r"^func kindName\(.*?^}", go, re.S | re.M)
if not m:
    sys.exit(f"cannot find func kindName in {EVENTS}")
sensor = set(re.findall(r'return "([a-z_]+)"', m.group(0))) - {"unknown"}
if not sensor:
    sys.exit(f"no kinds found in kindName in {EVENTS}")

lists = {}
for node in ast.parse(open(SERVER, encoding="utf-8").read()).body:
    if isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, ast.Name) and t.id in ("TAMPER_KINDS", "ACTIVITY_KINDS"):
                lists[t.id] = list(ast.literal_eval(node.value))
for name in ("TAMPER_KINDS", "ACTIVITY_KINDS"):
    if name not in lists:
        sys.exit(f"cannot find {name} in {SERVER}")

tamper, activity = set(lists["TAMPER_KINDS"]), set(lists["ACTIVITY_KINDS"])
problems = []
for kind in sorted(sensor - tamper - activity):
    problems.append(f"sensor kind {kind!r} is in neither TAMPER_KINDS nor ACTIVITY_KINDS")
for kind in sorted(tamper & activity):
    problems.append(f"kind {kind!r} is in both TAMPER_KINDS and ACTIVITY_KINDS")
for name, kinds in lists.items():
    for kind in sorted(set(kinds) - sensor):
        problems.append(f"{name} has {kind!r}, which the sensor never sends")
    if len(kinds) != len(set(kinds)):
        problems.append(f"{name} lists a kind twice")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"ok  all {len(sensor)} sensor kinds are in exactly one of TAMPER_KINDS and ACTIVITY_KINDS")
PY
