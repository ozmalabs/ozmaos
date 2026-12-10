#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
TARGET="x86_64-unknown-linux-musl"
OUT="${OZMA_QEMU_OUT:-$(mktemp -d /tmp/ozmaos-persistence-smoke.XXXXXX)}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-18}"

if [[ -z "$KERNEL" || ! -r "$KERNEL" ]]; then
  echo "Set OZMA_QEMU_KERNEL to a readable development Linux kernel image." >&2
  exit 2
fi
for tool in "$QEMU" cpio busybox musl-gcc mkfs.ext4 timeout; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi

mkdir -p "$OUT/root"/{bin,dev,proc,sys,tmp,var/lib/ozma}
chmod 0755 "$OUT/root/var" "$OUT/root/var/lib"
cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke
install -m 0755 "$ROOT/target/$TARGET/release/ozmad" "$OUT/root/bin/ozmad"
install -m 0755 "$(command -v busybox)" "$OUT/root/bin/busybox"
for app in sh mkdir mount sleep; do ln -sf busybox "$OUT/root/bin/$app"; done
if readelf -l "$OUT/root/bin/ozmad" | grep -q INTERP; then
  echo "expected a statically linked musl ozmad binary" >&2
  exit 1
fi

cat > "$OUT/root/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup /var/lib/ozma
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
tries=0
until mount -t ext4 /dev/vda /var/lib/ozma; do
  tries=$((tries + 1))
  if [ "$tries" -ge 20 ]; then
    echo "persistence-smoke: failed to mount /dev/vda" >&2
    exec /bin/busybox poweroff -f
  fi
  sleep 0.25
done
echo "persistence-smoke: mounted persistent state disk"
# mkfs.ext4 creates the filesystem root with mode 0755. The Supervisor
# deliberately requires its state root to be private, so tighten the mounted
# root before handing it to PID 1 rather than weakening that runtime check.
/bin/busybox chmod 0700 /var/lib/ozma
OZMA_QEMU_SMOKE_EXIT_ONCE=1 exec /bin/ozmad
INIT
chmod 0755 "$OUT/root/init"
(
  cd "$OUT/root"
  find . -print0 | cpio --null -o --owner=0:0 --format=newc > "$OUT/initramfs.cpio"
)

truncate -s 64M "$OUT/state.ext4"
mkfs.ext4 -q -F "$OUT/state.ext4"
run_boot() {
  local label="$1" rc=0
  timeout "${BOOT_SECONDS}s" "$QEMU" \
    -machine accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
    -kernel "$KERNEL" -initrd "$OUT/initramfs.cpio" \
    -drive "file=$OUT/state.ext4,format=raw,if=virtio" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
    > "$OUT/$label.log" 2>&1 || rc=$?
  if [[ "$rc" != 124 ]]; then
    echo "$label QEMU exited with status $rc (expected timeout after observations)" >&2
    cat "$OUT/$label.log" >&2
    return 1
  fi
}

run_boot boot1
grep -Fq 'persistence-smoke: mounted persistent state disk' "$OUT/boot1.log"
grep -Fq 'reconcile generation=2' "$OUT/boot1.log"
run_boot boot2
grep -Fq 'persistence-smoke: mounted persistent state disk' "$OUT/boot2.log"
grep -Fq 'reconcile generation=3' "$OUT/boot2.log"

echo "result=passed development guest persistence/restart smoke"
echo "kernel_sha256=$(sha256sum "$KERNEL" | cut -d' ' -f1)"
echo "initramfs_sha256=$(sha256sum "$OUT/initramfs.cpio" | cut -d' ' -f1)"
echo "state_disk_sha256=$(sha256sum "$OUT/state.ext4" | cut -d' ' -f1)"
echo "boot1_log_sha256=$(sha256sum "$OUT/boot1.log" | cut -d' ' -f1)"
echo "boot2_log_sha256=$(sha256sum "$OUT/boot2.log" | cut -d' ' -f1)"
python3 - "$OUT" "$KERNEL" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
kernel = Path(sys.argv[2])
def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

report = {
    "report_version": 1,
    "classification": "development-qemu-persistence-smoke",
    "result": "passed",
    "kernel_sha256": sha256(kernel),
    "initramfs_sha256": sha256(out / "initramfs.cpio"),
    "state_disk_sha256": sha256(out / "state.ext4"),
    "boot1_log_sha256": sha256(out / "boot1.log"),
    "boot2_log_sha256": sha256(out / "boot2.log"),
    "checks": ["persistent state disk mounted on both boots", "generation advanced from 2 to 3 across VM restart"],
    "limitations": ["provisional kernel and development image", "QEMU process restart only", "does not qualify physical power loss or production recovery"],
}
report_path = out / "persistence-report.json"
report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(f"report_path={report_path}")
PY
echo "output_dir=$OUT"
