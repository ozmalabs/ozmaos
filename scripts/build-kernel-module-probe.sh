#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/build-kernel-module-probe.sh MATCHING_KERNEL_HEADERS MISMATCHED_KERNEL_HEADERS KERNEL_RELEASE OUTPUT_DIR

Builds the same harmless test module against a matching and a deliberately
mismatched kernel ABI. It does not sign modules or qualify production policy.
USAGE
  exit 2
fi

MATCH_HEADERS="$(realpath "$1")"
MISMATCH_HEADERS="$(realpath "$2")"
KERNEL_RELEASE="$3"
OUT="$(realpath -m "$4")"
for headers in "$MATCH_HEADERS" "$MISMATCH_HEADERS"; do
  [[ -d "$headers" && -f "$headers/Makefile" ]] || { echo "invalid kernel headers: $headers" >&2; exit 2; }
done
command -v make >/dev/null || { echo 'missing make' >&2; exit 2; }
command -v modinfo >/dev/null || { echo 'missing modinfo' >&2; exit 2; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
if [[ -n "$(find "$OUT" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "output directory must be empty: $OUT" >&2
  exit 2
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-module-probe-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
cp "$ROOT/scripts/kernel-module-probe/Makefile" "$ROOT/scripts/kernel-module-probe/ozmaos_probe.c" "$WORK/"
cp "$ROOT/scripts/kernel-module-probe/Makefile" "$ROOT/scripts/kernel-module-probe/ozmaos_probe.c" "$OUT/"

make -C "$MATCH_HEADERS" M="$WORK" modules
install -m 0644 "$WORK/ozmaos_probe.ko" "$OUT/matching.ko"
make -C "$MATCH_HEADERS" M="$WORK" clean >/dev/null
make -C "$MISMATCH_HEADERS" M="$WORK" modules
install -m 0644 "$WORK/ozmaos_probe.ko" "$OUT/mismatched.ko"

MATCH_VERMAGIC="$(modinfo -F vermagic "$OUT/matching.ko")"
MISMATCH_VERMAGIC="$(modinfo -F vermagic "$OUT/mismatched.ko")"
MATCH_MODULE_LAYOUT_CRC="$(awk '$2 == "module_layout" { print $1; exit }' "$MATCH_HEADERS/Module.symvers")"
MISMATCH_MODULE_LAYOUT_CRC="$(awk '$2 == "module_layout" { print $1; exit }' "$MISMATCH_HEADERS/Module.symvers")"
[[ "$MATCH_VERMAGIC" == "$KERNEL_RELEASE "* ]] || {
  echo "matching module vermagic does not match $KERNEL_RELEASE: $MATCH_VERMAGIC" >&2
  exit 1
}
[[ "$MISMATCH_VERMAGIC" != "$MATCH_VERMAGIC" ]] || {
  echo "negative module unexpectedly has matching vermagic: $MISMATCH_VERMAGIC" >&2
  exit 1
}
[[ -n "$MATCH_MODULE_LAYOUT_CRC" && -n "$MISMATCH_MODULE_LAYOUT_CRC" && "$MATCH_MODULE_LAYOUT_CRC" != "$MISMATCH_MODULE_LAYOUT_CRC" ]] || {
  echo 'matching and negative header trees do not provide a module_layout CRC mismatch' >&2
  exit 1
}
[[ -z "$(modinfo -F signer "$OUT/matching.ko")" && -z "$(modinfo -F signer "$OUT/mismatched.ko")" ]] || {
  echo 'probe modules unexpectedly carry signatures; use development unsigned module inputs only' >&2
  exit 1
}
python3 - "$OUT" "$MATCH_HEADERS" "$MISMATCH_HEADERS" "$KERNEL_RELEASE" "$MATCH_VERMAGIC" "$MISMATCH_VERMAGIC" "$MATCH_MODULE_LAYOUT_CRC" "$MISMATCH_MODULE_LAYOUT_CRC" <<'PY'
import hashlib
import json
import pathlib
import sys

out, matching_headers, mismatched_headers = map(pathlib.Path, sys.argv[1:4])
kernel_release, matching_vermagic, mismatched_vermagic, matching_crc, mismatched_crc = sys.argv[4:]

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def header_release(headers):
    release_file = headers / "include/config/kernel.release"
    return release_file.read_text(encoding="utf-8").strip()

report = {
    "classification": "development-only",
    "qualification": "none",
    "kernel_release": kernel_release,
    "matching_headers": str(matching_headers),
    "mismatched_headers": str(mismatched_headers),
    "matching_headers_release": header_release(matching_headers),
    "mismatched_headers_release": header_release(mismatched_headers),
    "matching_module_symvers_sha256": digest(matching_headers / "Module.symvers"),
    "mismatched_module_symvers_sha256": digest(mismatched_headers / "Module.symvers"),
    "matching_vermagic": matching_vermagic,
    "mismatched_vermagic": mismatched_vermagic,
    "matching_module_layout_crc": matching_crc,
    "mismatched_module_layout_crc": mismatched_crc,
    "module_source_sha256": digest(out / "ozmaos_probe.c"),
    "matching_module_sha256": digest(out / "matching.ko"),
    "mismatched_module_sha256": digest(out / "mismatched.ko"),
}
(out / "module-build-provenance.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
PY
echo "kernel_release=$KERNEL_RELEASE"
echo "matching_vermagic=$MATCH_VERMAGIC"
echo "mismatched_vermagic=$MISMATCH_VERMAGIC"
echo "matching_module_layout_crc=$MATCH_MODULE_LAYOUT_CRC"
echo "mismatched_module_layout_crc=$MISMATCH_MODULE_LAYOUT_CRC"
echo "matching_module_sha256=$(sha256sum "$OUT/matching.ko" | cut -d' ' -f1)"
echo "mismatched_module_sha256=$(sha256sum "$OUT/mismatched.ko" | cut -d' ' -f1)"
echo "source_sha256=$(sha256sum "$OUT/ozmaos_probe.c" | cut -d' ' -f1)"
echo "classification=development-only qualification=none"
echo "output_dir=$OUT"
