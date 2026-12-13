#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WINE="${WINE:-wine}"
OUT="$ROOT/target/core-dashboard-cli/windows"
PIPE="\\\\.\\pipe\\ozma-dashboard-$RANDOM-$$"
LOG="$(mktemp /tmp/ozma-dashboard-pipe.XXXXXX.log)"
cd "$ROOT"
command -v "$WINE" >/dev/null || { echo "missing Wine runner: $WINE" >&2; exit 2; }
apps/core-dashboard-cli/build-windows.sh

WINEDEBUG=-all "$WINE" "$OUT/fake-dashboard-pipe.exe" "$PIPE" >"$LOG" 2>&1 &
SERVER_PID=$!
cleanup() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
  rm -f "$LOG"
}
trap cleanup EXIT
for _ in $(seq 1 200); do
  if grep -q '^ready' "$LOG"; then break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$LOG" >&2
    echo "named-pipe fixture exited before becoming ready" >&2
    exit 1
  fi
  sleep 0.025
done
if ! grep -q '^ready' "$LOG"; then
  cat "$LOG" >&2
  echo "named-pipe fixture startup timed out" >&2
  exit 1
fi
OUTPUT="$(WINEDEBUG=-all "$WINE" "$OUT/ozma-dashboard.exe" "$PIPE")"
wait "$SERVER_PID"
trap - EXIT
python3 - "$OUTPUT" <<'PY'
import json
import sys

lines = sys.argv[1].splitlines()
if len(lines) != 7 or lines[0] != "OzmaOS Core Dashboard (development terminal client)":
    raise SystemExit(f"unexpected dashboard output: {lines!r}")
status = json.loads(lines[1].removeprefix("status: "))
workload = json.loads(lines[2].removeprefix("dashboard.process: "))
settings_retry = json.loads(lines[3].removeprefix("settings-retry: "))
settings = json.loads(lines[4].removeprefix("dashboard.view: "))
if status != {
    "profile": "org.ozma.indicators/1",
    "generation": 4,
    "sequence": 9,
    "captured_at_ms": 1000,
    "flags": {"online": True, "muted": False, "charging": True},
}:
    raise SystemExit(f"unexpected status payload: {status!r}")
if (workload.get("desired", {}).get("id") != "dashboard-self" or
        workload.get("desired", {}).get("artifact_digest") != "a" * 64 or
        workload.get("observed", {}).get("phase") != "running"):
    raise SystemExit(f"unexpected workload observation: {workload!r}")
if settings != {"revision": 1, "value": {"density": "compact"}}:
    raise SystemExit(f"unexpected setting payload: {settings!r}")
if settings_retry.get("revision") != 1 or len(settings_retry.get("request_id", "")) != 64:
    raise SystemExit(f"unexpected settings retry receipt: {settings_retry!r}")
if lines[5] != "log-drop-report: accepted=324 dropped=376 quota=1024":
    raise SystemExit(f"unexpected log quota report: {lines[5]!r}")
if lines[6] != "typed-denial: denied":
    raise SystemExit(f"unexpected typed denial: {lines[6]!r}")
print("\n".join(lines))
PY
echo 'core-dashboard-cli windows named pipe fixture=passed (Wine simulated)'
