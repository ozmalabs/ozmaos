#!/usr/bin/env bash
set -euo pipefail
umask 022

# This family-specific slice reuses the Core appliance base image. It does not
# configure OCI workloads or edge hardware backends.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-core-edge-dev-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR

Builds and boots the Core appliance base image using arbitrary development
inputs, then closes a Core Edge family report over the base run and edge
declarations. OCI/device runtime conformance and qualification remain open.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
[[ -r "$KERNEL" && -f "$KERNEL" ]] || { echo 'kernel input is not readable' >&2; exit 2; }
[[ -r "$OZMAD" && -f "$OZMAD" ]] || { echo 'Core input is not readable' >&2; exit 2; }
[[ -r "$BUSYBOX" && -f "$BUSYBOX" ]] || { echo 'helper input is not readable' >&2; exit 2; }
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
QEMU="$(command -v "$QEMU")"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
if [[ -n "$(find "$OUT" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "output directory must be empty to prevent overwriting existing evidence: $OUT" >&2
  exit 2
fi

mkdir -p "$OUT/metadata"
cp "$ROOT/core/ozmad/profiles/core-edge-dev.json" "$OUT/metadata/"
cp "$ROOT/core/ozmad/profiles/core-edge-dev-capabilities.json" "$OUT/metadata/"
python3 "$ROOT/scripts/render-core-edge-provenance.py" \
  --output "$OUT/metadata/core-edge-dev-provenance.json"
mkdir -p "$OUT/base"
"$ROOT/scripts/qemu-core-appliance-dev-smoke.sh" \
  "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT/base"
python3 "$ROOT/scripts/render-core-edge-image-report.py" \
  --output-dir "$OUT" --qemu "$QEMU"
echo 'result=passed family-core-edge base-image development scaffold'
echo 'scope=core-appliance-base-only'
echo 'classification=development-only qualification=none'
echo 'output_dir='"$OUT"
