#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
./apps/core-dashboard-cli/build.sh
TEST_DIR="$(mktemp -d /tmp/ozma-dashboard-test.XXXXXX)"
SOCKET="$TEST_DIR/broker.sock"
python3 apps/core-dashboard-cli/tests/fake_dashboard_broker.py "$SOCKET" &
BROKER_PID=$!
trap 'kill "$BROKER_PID" 2>/dev/null || true; wait "$BROKER_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  [[ -S "$SOCKET" ]] && break
  sleep 0.01
done
OUTPUT="$(target/core-dashboard-cli/ozma-dashboard "$SOCKET")"
wait "$BROKER_PID"
trap - EXIT
DASHBOARD_OUTPUT="$OUTPUT" python3 - <<'PY'
import json
import os

lines = os.environ["DASHBOARD_OUTPUT"].splitlines()
if len(lines) != 4 or lines[0] != "OzmaOS Core Dashboard (development terminal client)":
    raise SystemExit(f"unexpected dashboard output: {lines!r}")
status = json.loads(lines[1].removeprefix("status: "))
settings = json.loads(lines[2].removeprefix("dashboard.view: "))
if lines[3] != "log-sequenced-append: sequence=1 replayed=false":
    raise SystemExit(f"unexpected sequenced log result: {lines[3]!r}")
if status != {
    "profile": "org.ozma.indicators/1",
    "generation": 4,
    "sequence": 9,
    "captured_at_ms": 1000,
    "flags": {"online": True, "muted": False, "charging": True},
}:
    raise SystemExit(f"unexpected status payload: {status!r}")
if settings != {"revision": 1, "value": {"density": "compact"}}:
    raise SystemExit(f"unexpected setting payload: {settings!r}")
print("\n".join(lines))
PY
echo 'core-dashboard-cli fixture=passed'
