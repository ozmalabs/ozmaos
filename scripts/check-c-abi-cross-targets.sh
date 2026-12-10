#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

targets=(
  x86_64-pc-windows-gnu
  x86_64-pc-windows-msvc
  aarch64-apple-darwin
)

rustup target add "${targets[@]}"
for target in "${targets[@]}"; do
  echo "== Compile-check C ABI SDK for $target =="
  cargo check -p ozmaos-sdk-c-abi --all-targets --target "$target"
done
