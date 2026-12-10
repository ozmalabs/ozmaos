#!/usr/bin/env bash
set -euo pipefail

# Development-only family slice: build a reproducible initramfs, boot Core in
# QEMU, and retain a closed report tied to the appliance profile declaration.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-core-appliance-dev-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR

This is development-only QEMU evidence for family-core-appliance. Board,
Secure Boot, signed update, recovery, production trust, and hardware support
remain unqualified.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-10}"

for input in "$KERNEL" "$OZMAD" "$BUSYBOX"; do
  [[ -r "$input" && -f "$input" ]] || { echo "input is not a readable file: $input" >&2; exit 2; }
done
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || {
  echo 'OZMA_QEMU_BOOT_SECONDS must be a positive integer.' >&2
  exit 2
}
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
QEMU="$(command -v "$QEMU")"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
if [[ -n "$(find "$OUT" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "output directory must be empty to prevent overwriting existing evidence: $OUT" >&2
  exit 2
fi

python3 "$ROOT/scripts/render-core-appliance-image-report.py" prepare \
  --root "$ROOT" --output "$OUT" --kernel "$KERNEL" --ozmad "$OZMAD" \
  --busybox "$BUSYBOX" --qemu "$QEMU"

"$ROOT/scripts/qemu-dev-initramfs-smoke.sh" \
  "$OUT/inputs/kernel" "$OUT/inputs/ozmad" "$OUT/inputs/busybox" "$OUT/guest"

python3 "$ROOT/scripts/render-core-appliance-image-report.py" render --output "$OUT" --qemu "$QEMU"
echo "result=passed family-core-appliance development image build and boot"
echo "classification=development-only qualification=none"
echo "output_dir=$OUT"
