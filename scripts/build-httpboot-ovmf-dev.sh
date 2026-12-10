#!/usr/bin/env bash
set -euo pipefail

# Rebuild the development-only HTTP Boot + TLS + Secure Boot OVMF used by
# network boot and install probes. The exact upstream revision and feature
# switches are pinned here; this does not qualify physical firmware.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE_BASE="${XDG_CACHE_HOME:-${HOME:?HOME must be set}/.cache}/ozmaos"
CACHE_DIR="${OZMA_EDK2_HTTPBOOT_CACHE:-$CACHE_BASE/edk2-stable202611-httpboot}"
SOURCE_DIR="${OZMA_EDK2_HTTPBOOT_SOURCE:-$CACHE_DIR/source}"
EDK2_REV="556dcfb466e9f05affeaff881d738807f8156d3c"
EDK2_TAG="edk2-stable202611"
EDK2_URL="https://github.com/tianocore/edk2.git"

if ! git -C "$SOURCE_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  mkdir -p "$(dirname "$SOURCE_DIR")"
  git clone --branch "$EDK2_TAG" --depth 1 --recurse-submodules "$EDK2_URL" "$SOURCE_DIR"
fi
actual_rev="$(git -C "$SOURCE_DIR" rev-parse HEAD)"
if [[ "$actual_rev" != "$EDK2_REV" ]]; then
  echo "EDK2 source revision mismatch: expected $EDK2_REV ($EDK2_TAG), got $actual_rev at $SOURCE_DIR" >&2
  exit 2
fi
if [[ -n "$(git -C "$SOURCE_DIR" status --porcelain --untracked-files=no)" ]]; then
  echo "EDK2 source has tracked modifications: $SOURCE_DIR" >&2
  exit 2
fi

git -C "$SOURCE_DIR" submodule update --init --recursive
SOURCE_DATE_EPOCH="$(git -C "$SOURCE_DIR" show -s --format=%ct "$EDK2_REV")"
export SOURCE_DATE_EPOCH
for tool in gcc make nasm iasl python3 git sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing build tool: $tool" >&2; exit 2; }
done
(
  cd "$SOURCE_DIR"
  # EDK2's setup scripts intentionally reference unset optional variables.
  set +u
  . ./edksetup.sh BaseTools
  build -a X64 -t GCC -p OvmfPkg/OvmfPkgX64.dsc -b RELEASE \
    -D NETWORK_ENABLE=TRUE \
    -D NETWORK_TLS_ENABLE=TRUE \
    -D NETWORK_HTTP_BOOT_ENABLE=TRUE \
    -D NETWORK_PXE_BOOT_ENABLE=FALSE \
    -D SECURE_BOOT_ENABLE=TRUE
)

BUILD_DIR="$SOURCE_DIR/Build/OvmfX64/RELEASE_GCC/FV"
CODE_SOURCE="$BUILD_DIR/OVMF_CODE.fd"
VARS_SOURCE="$BUILD_DIR/OVMF_VARS.fd"
for file in "$CODE_SOURCE" "$VARS_SOURCE"; do
  [[ -s "$file" ]] || { echo "EDK2 build output missing: $file" >&2; exit 1; }
done
mkdir -p "$CACHE_DIR"
install -m 0644 "$CODE_SOURCE" "$CACHE_DIR/OVMF_CODE.fd"
install -m 0644 "$VARS_SOURCE" "$CACHE_DIR/OVMF_VARS.fd"
code_sha="$(sha256sum "$CACHE_DIR/OVMF_CODE.fd" | cut -d' ' -f1)"
vars_sha="$(sha256sum "$CACHE_DIR/OVMF_VARS.fd" | cut -d' ' -f1)"
python3 - "$CACHE_DIR/manifest.json" "$EDK2_URL" "$EDK2_TAG" "$actual_rev" "$SOURCE_DATE_EPOCH" "$code_sha" "$vars_sha" <<'PY'
import json, pathlib, platform, sys
path, url, tag, revision, source_date_epoch, code_sha, vars_sha = sys.argv[1:]
manifest = {
    "schema": "ozmaos-edk2-httpboot-firmware/1",
    "source": {"url": url, "tag": tag, "revision": revision},
    "build": {
        "architecture": "X64", "toolchain": "GCC", "target": "RELEASE",
        "platform": "OvmfPkg/OvmfPkgX64.dsc",
        "defines": {
            "NETWORK_ENABLE": True, "NETWORK_TLS_ENABLE": True,
            "NETWORK_HTTP_BOOT_ENABLE": True, "NETWORK_PXE_BOOT_ENABLE": False,
            "SECURE_BOOT_ENABLE": True,
        },
        "host": platform.platform(),
        "gcc": __import__("subprocess").check_output(["gcc", "--version"], text=True).splitlines()[0],
        "source_date_epoch": int(source_date_epoch),
    },
    "artifacts": {
        "OVMF_CODE.fd": {"sha256": code_sha},
        "OVMF_VARS.fd": {"sha256": vars_sha},
    },
    "qualification": "development-only; QEMU firmware observations do not qualify physical firmware",
}
pathlib.Path(path).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
PY
printf 'OVMF_CODE=%s\nOVMF_VARS=%s\nMANIFEST=%s\nCODE_SHA256=%s\nVARS_SHA256=%s\n' \
  "$CACHE_DIR/OVMF_CODE.fd" "$CACHE_DIR/OVMF_VARS.fd" "$CACHE_DIR/manifest.json" "$code_sha" "$vars_sha"
