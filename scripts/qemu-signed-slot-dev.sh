#!/usr/bin/env bash
set -euo pipefail

# Development-only signed artifact preflight and QEMU marker boots.
# Signature verification happens in this host script before QEMU starts. This
# does not implement or qualify boot-chain enforcement or an in-guest selector.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
TARGET="x86_64-unknown-linux-musl"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-12}"
OUT="${OZMA_2A_OUT:-$(mktemp -d /tmp/ozmaos-signed-slots.XXXXXX)}"
KEY_HEX="$(printf '2a%.0s' {1..32})"
WRONG_KEY_HEX="$(printf '3b%.0s' {1..32})"

if [[ -z "$KERNEL" || ! -r "$KERNEL" ]]; then
  echo "Set OZMA_QEMU_KERNEL to a readable provisional development kernel." >&2
  exit 2
fi
for tool in "$QEMU" cpio busybox musl-gcc readelf timeout sha256sum cargo; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi

mkdir -p "$OUT"
cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET"
cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --bin sign-core-generation
OZMAD="$ROOT/target/$TARGET/release/ozmad"
SIGNER="$ROOT/target/release/sign-core-generation"
if readelf -l "$OZMAD" | grep -q INTERP; then
  echo "expected a statically linked musl ozmad binary" >&2
  exit 1
fi

PUBKEY="$("$SIGNER" sign "$OZMAD" key-probe "$KEY_HEX" "$OUT/key-probe.json" | sed -n 's/^public_key_hex=//p')"
WRONG_PUBKEY="$("$SIGNER" sign "$OZMAD" wrong-key-probe "$WRONG_KEY_HEX" "$OUT/wrong-key-probe.json" | sed -n 's/^public_key_hex=//p')"
rm -f "$OUT/key-probe.json" "$OUT/wrong-key-probe.json"

build_slot() {
  local slot="$1"
  local root="$OUT/root-$slot"
  mkdir -p "$root"/{bin,dev,proc,sys,tmp,var/lib/ozma}
  install -m 0755 "$OZMAD" "$root/bin/ozmad"
  install -m 0755 "$(command -v busybox)" "$root/bin/busybox"
  for app in sh mkdir mount sleep; do ln -sf busybox "$root/bin/$app"; done
  cat > "$root/init" <<INIT
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mkdir -p /sys/fs/cgroup /var/lib/ozma
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
echo ozmaos-dev-selected-slot=$slot
exec /bin/ozmad
INIT
  chmod 0755 "$root/init"
  (
    cd "$root"
    find . -print0 | cpio --null -o --format=newc > "$OUT/$slot.initramfs"
  )
  "$SIGNER" sign "$OUT/$slot.initramfs" "dev-$slot" "$KEY_HEX" "$OUT/$slot.json" >/dev/null
  "$SIGNER" verify "$OUT/$slot.json" "$PUBKEY" > "$OUT/$slot.verify.log"
}

build_slot A
build_slot B
build_slot recovery

# Wrong signer must be denied before any guest is launched.
if "$SIGNER" verify "$OUT/A.json" "$WRONG_PUBKEY" > "$OUT/wrong-signer.log" 2>&1; then
  echo "wrong signer unexpectedly verified" >&2
  exit 1
fi
grep -Fq 'InvalidSignature' "$OUT/wrong-signer.log"

# A descriptor redirected to altered bytes must fail its signed digest check.
cp "$OUT/B.initramfs" "$OUT/B-tampered.initramfs"
printf '\n' >> "$OUT/B-tampered.initramfs"
python3 - "$OUT/B.json" "$OUT/B-tampered.json" "$OUT/B-tampered.initramfs" <<'PY'
import json, sys
descriptor = json.load(open(sys.argv[1], encoding="utf-8"))
descriptor["artifact_path"] = sys.argv[3]
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    json.dump(descriptor, stream)
PY
if "$SIGNER" verify "$OUT/B-tampered.json" "$PUBKEY" > "$OUT/tampered.log" 2>&1; then
  echo "tampered artifact unexpectedly verified" >&2
  exit 1
fi
grep -Fq 'DigestMismatch' "$OUT/tampered.log"

boot_slot() {
  local slot="$1" rc=0
  # Verify the exact selected descriptor immediately before launching QEMU.
  "$SIGNER" verify "$OUT/$slot.json" "$PUBKEY" > "$OUT/$slot.preboot-verify.log"
  timeout "${BOOT_SECONDS}s" "$QEMU" \
    -machine accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
    -kernel "$KERNEL" -initrd "$OUT/$slot.initramfs" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
    > "$OUT/$slot.qemu.log" 2>&1 || rc=$?
  if [[ "$rc" != 124 ]]; then
    echo "$slot QEMU exited with status $rc; expected observation timeout" >&2
    cat "$OUT/$slot.qemu.log" >&2
    return 1
  fi
  grep -Fq "ozmaos-dev-selected-slot=$slot" "$OUT/$slot.qemu.log"
  grep -Fq 'ozmad: reconcile generation=1' "$OUT/$slot.qemu.log"
}

# Host-side development selector boots each signed artifact independently.
for slot in A B recovery; do boot_slot "$slot"; done

echo "result=passed development signed-artifact preflight and QEMU slot boots"
echo "claim=host verification before launch only; no boot-chain enforcement qualification"
echo "source_revision=$(git -C "$ROOT" rev-parse HEAD)"
echo "kernel_sha256=$(sha256sum "$KERNEL" | cut -d' ' -f1)"
echo "ozmad_sha256=$(sha256sum "$OZMAD" | cut -d' ' -f1)"
echo "public_key_hex=$PUBKEY"
for slot in A B recovery; do
  echo "${slot}_artifact_sha256=$(sha256sum "$OUT/$slot.initramfs" | cut -d' ' -f1)"
  echo "${slot}_descriptor_sha256=$(sha256sum "$OUT/$slot.json" | cut -d' ' -f1)"
  echo "${slot}_verify_log_sha256=$(sha256sum "$OUT/$slot.verify.log" | cut -d' ' -f1)"
  echo "${slot}_qemu_log_sha256=$(sha256sum "$OUT/$slot.qemu.log" | cut -d' ' -f1)"
done
echo "wrong_signer_log_sha256=$(sha256sum "$OUT/wrong-signer.log" | cut -d' ' -f1)"
echo "tampered_artifact_log_sha256=$(sha256sum "$OUT/tampered.log" | cut -d' ' -f1)"
echo "output_dir=$OUT"
