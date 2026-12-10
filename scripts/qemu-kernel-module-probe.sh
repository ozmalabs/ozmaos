#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 7 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-kernel-module-probe.sh KERNEL KERNEL_RELEASE MATCHING_MODULE MISMATCHED_MODULE STATIC_BUSYBOX MODULE_BUILD_PROVENANCE OUTPUT_DIR

This bounded QEMU probe loads and unloads an unsigned test module whose
vermagic matches the provisional kernel, then checks that a module built
against a different kernel ABI is rejected. It does not qualify module trust,
Secure Boot, QUIC/UAPI, or transport security.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
KERNEL_RELEASE="$2"
MATCH_MODULE="$(realpath "$3")"
MISMATCH_MODULE="$(realpath "$4")"
BUSYBOX="$(realpath "$5")"
BUILD_PROVENANCE="$(realpath "$6")"
OUT="$(realpath -m "$7")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-12}"
CPU_MODEL="${OZMA_QEMU_CPU:-max}"
for input in "$KERNEL" "$MATCH_MODULE" "$MISMATCH_MODULE" "$BUSYBOX" "$BUILD_PROVENANCE"; do
  [[ -f "$input" && -r "$input" ]] || { echo "input is not a readable file: $input" >&2; exit 2; }
done
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'OZMA_QEMU_BOOT_SECONDS must be positive' >&2; exit 2; }
[[ "$CPU_MODEL" =~ ^[A-Za-z0-9_.+-]+$ ]] || { echo 'OZMA_QEMU_CPU contains unsupported characters' >&2; exit 2; }
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
command -v timeout >/dev/null || { echo 'missing timeout' >&2; exit 2; }
command -v modinfo >/dev/null || { echo 'missing modinfo' >&2; exit 2; }
QEMU="$(command -v "$QEMU")"
MATCH_VERMAGIC="$(modinfo -F vermagic "$MATCH_MODULE")"
MISMATCH_VERMAGIC="$(modinfo -F vermagic "$MISMATCH_MODULE")"
if [[ "$MATCH_VERMAGIC" != "$KERNEL_RELEASE "* || "$MISMATCH_VERMAGIC" == "$MATCH_VERMAGIC" ]]; then
  echo 'module vermagic does not provide the requested matching/mismatched ABI pair' >&2
  exit 2
fi
if [[ -n "$(modinfo -F signer "$MATCH_MODULE")$(modinfo -F signer "$MISMATCH_MODULE")" ]]; then
  echo 'module probe inputs must be unsigned development test modules' >&2
  exit 2
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
if [[ -n "$(find "$OUT" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "output directory must be empty: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT/inputs" "$OUT/root"/{bin,dev,proc,sys,tmp,lib/ozma}
cat > "$OUT/qemu-invocation.txt" <<INVOCATION
machine=q35,accel=tcg
cpu_model=$CPU_MODEL
memory_mib=${OZMA_QEMU_MEMORY:-768}
cpus=${OZMA_QEMU_CPUS:-2}
kernel_release=$KERNEL_RELEASE
INVOCATION
install -m 0644 "$KERNEL" "$OUT/inputs/provisional-vmlinuz"
install -m 0644 "$MATCH_MODULE" "$OUT/inputs/matching.ko"
install -m 0644 "$MISMATCH_MODULE" "$OUT/inputs/mismatched.ko"
install -m 0755 "$BUSYBOX" "$OUT/inputs/busybox"
install -m 0644 "$ROOT/scripts/kernel-module-probe/ozmaos_probe.c" "$OUT/inputs/ozmaos_probe.c"
install -m 0644 "$ROOT/scripts/kernel-module-probe/Makefile" "$OUT/inputs/Makefile"
install -m 0644 "$BUILD_PROVENANCE" "$OUT/inputs/module-build-provenance.json"
install -m 0755 "$ROOT/scripts/build-kernel-module-probe.sh" "$OUT/inputs/build-kernel-module-probe.sh"
install -m 0755 "$ROOT/scripts/qemu-kernel-module-probe.sh" "$OUT/inputs/qemu-kernel-module-probe.sh"
install -m 0755 "$ROOT/scripts/write-kernel-module-probe-report.py" "$OUT/inputs/write-kernel-module-probe-report.py"
install -m 0755 "$ROOT/scripts/validate-kernel-module-probe-report.py" "$OUT/inputs/validate-kernel-module-probe-report.py"
install -m 0755 "$QEMU" "$OUT/inputs/qemu-system-x86_64"

install -m 0755 "$OUT/inputs/busybox" "$OUT/root/bin/busybox"
ln -s busybox "$OUT/root/bin/sh"
ln -s busybox "$OUT/root/bin/mount"
install -m 0644 "$OUT/inputs/matching.ko" "$OUT/root/lib/ozma/matching.ko"
install -m 0644 "$OUT/inputs/mismatched.ko" "$OUT/root/lib/ozma/mismatched.ko"
cat > "$OUT/root/init" <<INIT
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
actual_release=\$(uname -r)
echo "module_probe_kernel_release=\$actual_release"
if [ "\$actual_release" != "$KERNEL_RELEASE" ]; then
  echo "module_probe_failure=unexpected-kernel-release"
  exec /bin/busybox poweroff -f
fi
if ! /bin/busybox insmod /lib/ozma/matching.ko; then
  echo "module_probe_failure=matching-module-load-failed"
  exec /bin/busybox poweroff -f
fi
if ! /bin/busybox grep -q '^ozmaos_probe ' /proc/modules; then
  echo "module_probe_failure=matching-module-not-listed"
  exec /bin/busybox poweroff -f
fi
if ! /bin/busybox dmesg | /bin/busybox grep -Fq 'ozmaos_probe: loaded'; then
  echo "module_probe_failure=matching-init-marker-missing"
  exec /bin/busybox poweroff -f
fi
echo "module_probe_matching_load=passed"
if ! /bin/busybox rmmod ozmaos_probe; then
  echo "module_probe_failure=matching-module-unload-failed"
  exec /bin/busybox poweroff -f
fi
if /bin/busybox grep -q '^ozmaos_probe ' /proc/modules; then
  echo "module_probe_failure=matching-module-still-listed"
  exec /bin/busybox poweroff -f
fi
if ! /bin/busybox dmesg | /bin/busybox grep -Fq 'ozmaos_probe: unloaded'; then
  echo "module_probe_failure=matching-exit-marker-missing"
  exec /bin/busybox poweroff -f
fi
echo "module_probe_matching_unload=passed"
if /bin/busybox insmod /lib/ozma/mismatched.ko > /tmp/mismatched-module.log 2>&1; then
  echo "module_probe_failure=mismatched-module-loaded"
  exec /bin/busybox poweroff -f
fi
if ! /bin/busybox dmesg | /bin/busybox grep -Fq 'disagrees about version of symbol module_layout'; then
  echo "module_probe_failure=abi-rejection-reason-not-module-layout-version"
  exec /bin/busybox poweroff -f
fi
echo "module_probe_abi_mismatch=module_layout_crc_rejected"
echo "module_probe_result=passed"
while true; do /bin/busybox sleep 1; done
INIT
chmod 0755 "$OUT/root/init"
find "$OUT/root" -type d -exec chmod 0755 {} +
chmod 1777 "$OUT/root/tmp"
(
  cd "$OUT/root"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible --owner=0:0 > "$OUT/initramfs.cpio"
)

rc=0
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "$CPU_MODEL" \
  -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
  -kernel "$OUT/inputs/provisional-vmlinuz" -initrd "$OUT/initramfs.cpio" \
  -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
  > "$OUT/qemu.log" 2>&1 || rc=$?
if [[ "$rc" != 124 ]]; then
  echo "QEMU exited with status $rc; expected observation timeout" >&2
  cat "$OUT/qemu.log" >&2
  exit 1
fi
for marker in \
  "module_probe_kernel_release=$KERNEL_RELEASE" \
  'ozmaos_probe: loaded' \
  'ozmaos_probe: unloaded' \
  'module_probe_matching_load=passed' \
  'module_probe_matching_unload=passed' \
  'module_probe_abi_mismatch=module_layout_crc_rejected' \
  'module_probe_result=passed'; do
  if ! grep -Fq "$marker" "$OUT/qemu.log"; then
    echo "guest log missing expected marker: $marker" >&2
    cat "$OUT/qemu.log" >&2
    exit 1
  fi
done

python3 "$ROOT/scripts/write-kernel-module-probe-report.py" \
  --output-dir "$OUT" --kernel-release "$KERNEL_RELEASE" \
  --matching-vermagic "$MATCH_VERMAGIC" --mismatched-vermagic "$MISMATCH_VERMAGIC" \
  --qemu-version "$("$QEMU" --version | head -n 1)" \
  --qemu-cpu-model "$CPU_MODEL"
python3 "$ROOT/scripts/validate-kernel-module-probe-report.py" \
  "$OUT/kernel-module-probe-report.json" --verify-files
echo "result=passed provisional QEMU kernel module load and ABI negative probe"
echo "classification=development-only qualification=none"
echo "output_dir=$OUT"
