#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
report_path="${OZMAOS_WINE_REPORT:-/tmp/ozmaos-windows-pipe-wine-report.json}"
log_path="${OZMAOS_WINE_LOG:-/tmp/ozmaos-windows-pipe-wine.log}"
wine_runner="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER:-wine}"

if ! command -v "$wine_runner" >/dev/null 2>&1 || ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    reason="requires Wine and x86_64-w64-mingw32-gcc in PATH"
    printf 'SKIP: %s\n' "$reason"
    python3 - "$report_path" "$reason" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({
    "evidence_level": "wine-simulated",
    "native_windows_qualification": False,
    "test": "sdk/c-abi/tests/windows_live_named_pipe.rs",
    "result": "skipped",
    "reason": sys.argv[2],
}, indent=2) + "\n")
print(f"Wine-simulated report: {path}")
PY
    exit 0
fi

cd "$repo_root"
set +e
PATH="${PATH}" CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER="$wine_runner" \
    cargo test -p ozmaos-sdk-c-abi --test windows_live_named_pipe \
        --target x86_64-pc-windows-gnu -- --nocapture 2>&1 | tee "$log_path"
result=${PIPESTATUS[0]}
set -e

python3 - "$report_path" "$log_path" "$result" <<'PY'
import hashlib
import json
import pathlib
import sys

report_path, log_path, result = sys.argv[1], sys.argv[2], int(sys.argv[3])
log = pathlib.Path(log_path)
report = {
    "evidence_level": "wine-simulated",
    "native_windows_qualification": False,
    "test": "sdk/c-abi/tests/windows_live_named_pipe.rs",
    "result": "passed" if result == 0 else "failed",
    "exit_code": result,
    "log_path": str(pathlib.Path(log_path).resolve()),
    "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
}
path = pathlib.Path(report_path)
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(report, indent=2) + "\n")
print(f"Wine-simulated report: {path}")
PY

exit "$result"
