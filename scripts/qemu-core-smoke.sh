#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
OUT="${OZMA_QEMU_OUT:-/tmp/opencode/ozmaos-qemu-smoke}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
SMOKE_EXIT_ONCE="${OZMA_QEMU_SMOKE_EXIT_ONCE:-0}"
TARGET="x86_64-unknown-linux-musl"

if [[ -z "$KERNEL" || ! -r "$KERNEL" ]]; then
  cat >&2 <<'MSG'
Set OZMA_QEMU_KERNEL to a readable x86_64 Linux kernel image.
This development smoke does not qualify the pinned linux-next/kernel-QUIC image.
MSG
  exit 2
fi

command -v "$QEMU" >/dev/null
command -v cpio >/dev/null
command -v busybox >/dev/null
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi
if ! command -v musl-gcc >/dev/null; then
  echo "musl-gcc is required for the static Core build (install musl-tools)" >&2
  exit 2
fi
mkdir -p "$OUT/root"/{bin,dev,proc,sys,tmp,var/lib/ozma,lib/x86_64-linux-gnu,lib64}
cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET"
if [[ "$SMOKE_EXIT_ONCE" == 1 ]]; then
  cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke
fi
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
exec /bin/ozmad
INIT
chmod 0755 "$OUT/root/init"
if [[ "$SMOKE_EXIT_ONCE" == 1 ]]; then
  sed -i 's|exec /bin/ozmad|OZMA_QEMU_SMOKE_EXIT_ONCE=1 exec /bin/ozmad|' "$OUT/root/init"
fi
(
  cd "$OUT/root"
  find . -print0 | cpio --null -o --format=newc > "$OUT/initramfs.cpio"
)
echo "kernel_sha256=$(sha256sum "$KERNEL" | cut -d' ' -f1)"
echo "initramfs_sha256=$(sha256sum "$OUT/initramfs.cpio" | cut -d' ' -f1)"
exec "$QEMU" -machine accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
  -kernel "$KERNEL" -initrd "$OUT/initramfs.cpio" \
  -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot
