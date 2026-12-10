#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET="${OZMA_DASHBOARD_WINDOWS_TARGET:-x86_64-pc-windows-gnu}"
CC="${MINGW_CC:-x86_64-w64-mingw32-gcc}"
OUT="$ROOT/target/core-dashboard-cli/windows"

command -v "$CC" >/dev/null || {
  echo "missing MinGW C compiler: $CC" >&2
  exit 2
}
cd "$ROOT"
cargo build --release -p ozmaos-sdk-c-abi --target "$TARGET"
mkdir -p "$OUT"
DLL="$ROOT/target/$TARGET/release/ozmaos_sdk_abi.dll"
[[ -r "$DLL" ]] || { echo "missing C ABI DLL: $DLL" >&2; exit 1; }
cp "$DLL" "$OUT/ozmaos_sdk_abi.dll"
"$CC" -std=c11 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  apps/core-dashboard-cli/dashboard.c \
  "$DLL" \
  -o "$OUT/ozma-dashboard.exe"
"$CC" -std=c11 -Wall -Wextra -Werror \
  apps/core-dashboard-cli/tests/fake_dashboard_pipe.c \
  -o "$OUT/fake-dashboard-pipe.exe"
printf 'built %s\n' "$OUT/ozma-dashboard.exe"
