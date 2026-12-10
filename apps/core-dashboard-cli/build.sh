#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
cargo build -p ozmaos-sdk-c-abi
mkdir -p target/core-dashboard-cli
cc -std=c11 -Wall -Wextra -Werror \
  -I sdk/c-abi/include \
  apps/core-dashboard-cli/dashboard.c \
  -L target/debug -Wl,-rpath,"$ROOT/target/debug" \
  -lozmaos_sdk_abi \
  -o target/core-dashboard-cli/ozma-dashboard
printf 'built %s\n' "$ROOT/target/core-dashboard-cli/ozma-dashboard"
