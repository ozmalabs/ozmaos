#!/bin/sh
# Run the predeclared pressure comparison outside the archived evidence tree.
set -eu
cd "$(dirname "$0")/.."
binary=${CARGO_TARGET_DIR:-$PWD/target}/release/ozma-browser
case "$binary" in /*) ;; *) binary=$PWD/$binary ;; esac
test -x "$binary" || { echo 'Run sh check.sh first.' >&2; exit 1; }
out=$(mktemp -d "${TMPDIR:-/tmp}/ozma-wave2.XXXXXXXX")
echo "Evidence directory: $out"
"$binary" --profile-memory-format > "$out/formatter.json"
"$binary" --memory-status
"$binary" --memory-status --native-start
failed=0
python3 -B tests/pressure_negative.py "$binary" || failed=1
python3 -B tests/pressure.py "$binary" --output "$out/pressure-ab.json" || failed=1
python3 -B tests/pressure.py "$binary" --reverse --output "$out/pressure-ba.json" || failed=1
python3 -B plan/verify_wave2.py "$out" || failed=1
exit "$failed"
