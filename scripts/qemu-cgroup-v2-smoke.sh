#!/usr/bin/env bash
set -euo pipefail
umask 022

# Development-only cgroup v2 kernel probe. The guest itself mounts cgroup2 and
# performs PID1 bootstrap, resource-limit and privilege-drop checks. This does
# not qualify another kernel, filesystem/network isolation, or a production SKU.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 2 ]]; then
  echo 'Usage: scripts/qemu-cgroup-v2-smoke.sh PROVISIONAL_KERNEL OUTPUT_DIR' >&2
  exit 2
fi
KERNEL="$(realpath "$1")"
OUT="$(realpath -m "$2")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-20}"
TARGET="x86_64-unknown-linux-musl"

[[ -r "$KERNEL" ]] || { echo "kernel is not readable: $KERNEL" >&2; exit 2; }
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'invalid boot timeout' >&2; exit 2; }
for tool in "$QEMU" cargo rustup cpio gzip readelf timeout sha256sum python3 install find sort touch realpath; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
QEMU="$(command -v "$QEMU")"
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ROOTFS="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-cgroup-smoke.XXXXXX")"
trap 'rm -rf "$ROOTFS"' EXIT

RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" \
  -p ozmad --release --target "$TARGET" --features qemu-smoke --bin cgroup-v2-qemu-smoke
PROBE="$ROOT/target/$TARGET/release/cgroup-v2-qemu-smoke"
if readelf -l "$PROBE" | grep -q INTERP; then
  echo 'expected a statically linked musl cgroup probe' >&2
  exit 1
fi
mkdir -p "$ROOTFS"/{proc,sys,tmp}
install -m 0555 "$PROBE" "$ROOTFS/init"
chmod 0755 "$ROOTFS" "$ROOTFS/proc" "$ROOTFS/sys"
chmod 1777 "$ROOTFS/tmp"
find "$ROOTFS" -exec touch -h -d '@0' {} +
(
  cd "$ROOTFS"
  find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc \
    --reproducible --owner=0:0 > "$OUT/initramfs.cpio"
)
gzip --no-name --best --stdout "$OUT/initramfs.cpio" > "$OUT/initramfs.cpio.gz"

QEMU_LOG="$OUT/qemu.log"
set +e
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
  -kernel "$KERNEL" -initrd "$OUT/initramfs.cpio.gz" \
  -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
  > "$QEMU_LOG" 2>&1
QEMU_STATUS=$?
set -e

if grep -Fq 'cgroup-v2-smoke-error=' "$QEMU_LOG"; then
  echo 'guest cgroup v2 probe reported an error:' >&2
  grep -F 'cgroup-v2-smoke-error=' "$QEMU_LOG" >&2
  exit 1
fi
if [[ "$QEMU_STATUS" -ne 0 ]]; then
  echo "QEMU exited with status $QEMU_STATUS (expected guest poweroff)." >&2
  cat "$QEMU_LOG" >&2
  exit 1
fi
markers=(
  'cgroup-v2-root=mounted controllers-enabled=cpu,memory,pids'
  'cgroup-v2-limits=cpu,memory,pids applied cgroup.kill=available'
  'cgroup-v2-pre-exec-placement=passed'
  'cgroup-v2-privilege-drop=uid:65534,gid:65534,nnp:1,caps:0'
  'cgroup-v2-escape=denied'
  'cgroup-v2-pids-limit=denied-extra-fork'
  'cgroup-v2-descendant-cleanup=populated-0'
  'cgroup-v2-native-backend=fd-exec,uid-drop,start-stop-natural-exit-cleanup=passed'
  'cgroup-v2-trusted-launcher=fd-exec,identity-drop,session-grants,stop-natural-cleanup=passed'
  'cgroup-v2-smoke-result=passed qualification=none'
)
for marker in "${markers[@]}"; do
  if ! grep -Fq "$marker" "$QEMU_LOG"; then
    echo "guest cgroup log missing marker: $marker" >&2
    cat "$QEMU_LOG" >&2
    exit 1
  fi
done

python3 - "$OUT" "$KERNEL" "$PROBE" "$QEMU" "$BOOT_SECONDS" "$0" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

out, kernel, probe, qemu = map(pathlib.Path, sys.argv[1:5])
seconds = int(sys.argv[5])
runner = pathlib.Path(sys.argv[6])
out, kernel, probe, qemu, runner = [p.resolve() for p in (out, kernel, probe, qemu, runner)]
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()
qemu_version = subprocess.run([str(qemu), '--version'], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.splitlines()[0]
log = out / 'qemu.log'
report = {
    'report_version': 1,
    'classification': 'development-only',
    'qualification': 'none',
    'result': 'passed',
    'kernel_sha256': digest(kernel),
    'probe_sha256': digest(probe),
    'initramfs_sha256': digest(out / 'initramfs.cpio.gz'),
    'runner_sha256': digest(runner),
    'qemu': {'path': str(qemu), 'sha256': digest(qemu), 'version': qemu_version},
    'observation_timeout_seconds': seconds,
    'guest_log': {'path': log.name, 'size_bytes': log.stat().st_size, 'sha256': digest(log)},
    'guest_markers': [
        'cgroup-v2-root=mounted controllers-enabled=cpu,memory,pids',
        'cgroup-v2-limits=cpu,memory,pids applied cgroup.kill=available',
        'cgroup-v2-pre-exec-placement=passed',
        'cgroup-v2-privilege-drop=uid:65534,gid:65534,nnp:1,caps:0',
        'cgroup-v2-escape=denied',
        'cgroup-v2-pids-limit=denied-extra-fork',
        'cgroup-v2-descendant-cleanup=populated-0',
        'cgroup-v2-native-backend=fd-exec,uid-drop,start-stop-natural-exit-cleanup=passed',
        'cgroup-v2-trusted-launcher=fd-exec,identity-drop,session-grants,stop-natural-cleanup=passed',
    ],
}
path = out / 'boot-report.json'
path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n', encoding='utf-8')
print(f"guest_log_sha256={report['guest_log']['sha256']}")
print(f"boot_report_sha256={digest(path)}")
print('result=passed provisional-kernel cgroup v2 QEMU probe; qualification=none')
PY
