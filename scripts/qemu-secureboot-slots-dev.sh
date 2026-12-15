#!/usr/bin/env bash
set -euo pipefail

# Development-only QEMU Secure Boot test. OVMF's distribution SnakeOil key
# signs the UKIs; it is a public test key and is never suitable for production.
# This checks firmware signature enforcement for complete UKIs, but does not
# provide a durable A/B selector, update transaction, or recovery journal.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
KERNEL_MODULE="${OZMA_QEMU_KERNEL_MODULE:-}"
KERNEL_HELPER="${OZMA_QEMU_KERNEL_HELPER:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
OUT="${OZMA_SECUREBOOT_OUT:-$(mktemp -d /tmp/ozmaos-secureboot-slots.XXXXXX)}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-12}"
TARGET="x86_64-unknown-linux-musl"
OVMF_CODE="${OZMA_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd}"
OVMF_VARS_TEMPLATE="${OZMA_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}"
SB_KEY="${OZMA_SECUREBOOT_TEST_KEY:-/usr/share/ovmf/PkKek-1-snakeoil.key}"
SB_KEY_PASSWORD="${OZMA_SECUREBOOT_TEST_KEY_PASSWORD:-snakeoil}"
SB_CERT="${OZMA_SECUREBOOT_TEST_CERT:-/usr/share/ovmf/PkKek-1-snakeoil.pem}"
UKIFY="${OZMA_UKIFY:-/tmp/ozmaos-uki-tools/extracted/usr/bin/ukify}"
UKI_STUB="${OZMA_UKI_STUB:-/tmp/ozmaos-uki-tools/extracted/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
PEFILE_PATH="${OZMA_PEFILE_PATH:-/tmp/ozmaos-uki-tools/extracted/usr/lib/python3/dist-packages}"

[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || {
  echo 'OZMA_QEMU_BOOT_SECONDS must be a positive integer' >&2
  exit 2
}

if [[ -z "$KERNEL" || ! -r "$KERNEL" ]]; then
  echo "Set OZMA_QEMU_KERNEL to a readable provisional Linux kernel." >&2
  exit 2
fi
if [[ -n "$KERNEL_MODULE" || -n "$KERNEL_HELPER" ]]; then
  [[ -n "$KERNEL_MODULE" && -r "$KERNEL_MODULE" ]] || {
    echo "OZMA_QEMU_KERNEL_MODULE and OZMA_QEMU_KERNEL_HELPER must both name readable files." >&2
    exit 2
  }
  [[ -n "$KERNEL_HELPER" && -r "$KERNEL_HELPER" ]] || {
    echo "OZMA_QEMU_KERNEL_MODULE and OZMA_QEMU_KERNEL_HELPER must both name readable files." >&2
    exit 2
  }
fi
for file in "$OVMF_CODE" "$OVMF_VARS_TEMPLATE" "$SB_KEY" "$SB_CERT" "$UKIFY" "$UKI_STUB"; do
  [[ -r "$file" ]] || { echo "missing required file: $file" >&2; exit 2; }
done
for tool in "$QEMU" cargo rustup cpio busybox musl-gcc readelf mkfs.vfat sfdisk mcopy mmd sbsign sbverify openssl timeout sha256sum python3; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi
mkdir -p "$OUT"
trap 'rm -f "$OUT/secureboot-test.key" "$OUT/wrong.key"' EXIT
openssl pkey -in "$SB_KEY" -passin "pass:$SB_KEY_PASSWORD" -out "$OUT/secureboot-test.key" \
  > "$OUT/test-key-export.log" 2>&1
chmod 0600 "$OUT/secureboot-test.key"

cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET"
OZMAD="$ROOT/target/$TARGET/release/ozmad"
if readelf -l "$OZMAD" | grep -q INTERP; then
  echo "expected a statically linked musl ozmad binary" >&2
  exit 1
fi

make_initrd() {
  local slot="$1" root="$OUT/root-$slot"
  mkdir -p "$root"/{bin,dev,proc,sys,run,tmp,var/lib/ozma}
  if [[ -n "$KERNEL_MODULE" ]]; then
    mkdir -p "$root/usr/lib/ozma/kernel"
    install -m 0644 "$KERNEL_MODULE" "$root/usr/lib/ozma/kernel/kernel-module"
    install -m 0755 "$KERNEL_HELPER" "$root/usr/lib/ozma/kernel/kernel-helper"
  fi
  install -m 0755 "$OZMAD" "$root/bin/ozmad"
  install -m 0755 "$(command -v busybox)" "$root/bin/busybox"
  for app in sh mkdir mount sleep cat dd od tr; do ln -sf busybox "$root/bin/$app"; done
  # A caller's umask must not make the Core state directory group-writable.
  find "$root" -type d -exec chmod 0755 {} +
  chmod 0700 "$root/var/lib/ozma"
  cat > "$root/init" <<INIT
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
mkdir -p /sys/firmware/efi/efivars
if ! mount -t efivarfs efivarfs /sys/firmware/efi/efivars; then
  echo "secureboot-state=unavailable"
  exec /bin/busybox poweroff -f
fi
secure_boot_var=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
if [ ! -r "\$secure_boot_var" ]; then
  echo "secureboot-state=missing"
  exec /bin/busybox poweroff -f
fi
secure_boot_value=\$(dd if="\$secure_boot_var" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
echo "secureboot-state=\$secure_boot_value"
if [ "\$secure_boot_value" != 1 ]; then
  exec /bin/busybox poweroff -f
fi
if [ -f /usr/lib/ozma/kernel/kernel-module ]; then
  if [ ! -x /usr/lib/ozma/kernel/kernel-helper ]; then
    echo "kernel-payload=invalid"
    exec /bin/busybox poweroff -f
  fi
  echo "kernel-payload=present"
fi
echo "ozmaos-secureboot-selected-slot=$slot"
exec /bin/ozmad
INIT
  chmod 0755 "$root/init"
  (
    cd "$root"
    # Preserve a root-owned initramfs even when the developer runs this smoke
    # as an unprivileged user. Core intentionally rejects user-owned state
    # directories.
    find . -print0 | cpio --null --owner=0:0 -o --format=newc > "$OUT/$slot.initrd"
  )
}

make_uki() {
  local slot="$1"
  PYTHONPATH="$PEFILE_PATH" python3 "$UKIFY" build \
    --linux "$KERNEL" --initrd "$OUT/$slot.initrd" \
    --cmdline 'console=ttyS0 panic=-1 rdinit=/init' \
    --stub "$UKI_STUB" --secureboot-private-key "$OUT/secureboot-test.key" \
    --secureboot-certificate "$SB_CERT" --output "$OUT/$slot.efi" \
    > "$OUT/$slot.ukify.log" 2>&1
  sbverify --cert "$SB_CERT" "$OUT/$slot.efi" > "$OUT/$slot.sbverify.log" 2>&1
}

for slot in A B recovery; do
  make_initrd "$slot"
  make_uki "$slot"
done

make_esp() {
  local name="$1" efi="$2"
  local esp="$OUT/$name.esp"
  truncate -s 64M "$esp"
  printf 'label: gpt\nstart=2048,size=128991,type=U\n' | sfdisk "$esp" > "$OUT/$name.partition.log" 2>&1
  local esp_fs="$esp@@1048576"
  mkfs.vfat -F 32 --offset=2048 -h 2048 "$esp" > "$OUT/$name.mkfs.log" 2>&1
  mmd -i "$esp_fs" ::/EFI ::/EFI/BOOT
  mcopy -i "$esp_fs" "$efi" ::/EFI/BOOT/BOOTX64.EFI
}

boot_esp() {
  local name="$1" efi="$2" expect_slot="$3" rc=0 pid started waited
  local vars="$OUT/$name.vars.fd"
  make_esp "$name" "$efi"
  cp "$OVMF_VARS_TEMPLATE" "$vars"
  if [[ "$expect_slot" == reject ]]; then
    timeout "${BOOT_SECONDS}s" "$QEMU" \
      -machine q35,smm=on,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
      -global driver=cfi.pflash01,property=secure,value=on \
      -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
      -drive "if=pflash,format=raw,unit=1,file=$vars" \
      -drive "if=none,id=esp,format=raw,file=$OUT/$name.esp" \
      -device virtio-blk-pci,drive=esp \
      -nographic -no-reboot \
      > "$OUT/$name.qemu.log" 2>&1 || rc=$?
    if grep -Fq 'ozmaos-secureboot-selected-slot=' "$OUT/$name.qemu.log"; then
      echo "$name invalid UKI reached guest init" >&2
      return 1
    fi
    if [[ "$rc" != 124 && "$rc" != 0 ]]; then
      echo "$name firmware run exited unexpectedly with status $rc" >&2
      cat "$OUT/$name.qemu.log" >&2
      return 1
    fi
    grep -Fq 'Access Denied' "$OUT/$name.qemu.log"
    return 0
  fi

  # Each A/B/recovery boot is a fresh QEMU process with its own ESP and EFI
  # variables. Stop only after firmware, slot selection, and Core recovery
  # markers are all visible; BOOT_SECONDS remains the hard marker deadline.
  "$QEMU" \
    -machine q35,smm=on,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$vars" \
    -drive "if=none,id=esp,format=raw,file=$OUT/$name.esp" \
    -device virtio-blk-pci,drive=esp \
    -nographic -no-reboot \
    > "$OUT/$name.qemu.log" 2>&1 &
  pid=$!
  started=$SECONDS
  while :; do
    if grep -Fq 'secureboot-state=1' "$OUT/$name.qemu.log" \
      && { [[ -z "$KERNEL_MODULE" ]] || grep -Fq 'kernel-payload=present' "$OUT/$name.qemu.log"; } \
      && grep -Fq "ozmaos-secureboot-selected-slot=$expect_slot" "$OUT/$name.qemu.log" \
      && grep -Fq 'ozmad: reconcile generation=1' "$OUT/$name.qemu.log"; then
      break
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      echo "$name QEMU exited with status $rc before all boot markers" >&2
      cat "$OUT/$name.qemu.log" >&2
      return 1
    fi
    if (( SECONDS - started >= BOOT_SECONDS )); then
      echo "$name marker deadline expired after ${BOOT_SECONDS}s" >&2
      cat "$OUT/$name.qemu.log" >&2
      kill -TERM "$pid" 2>/dev/null || true
      for ((waited = 0; waited < 20; waited++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
      wait "$pid" || true
      return 1
    fi
    sleep 0.1
  done

  kill -TERM "$pid" 2>/dev/null || true
  for ((waited = 0; waited < 20; waited++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" || true
    echo "$name QEMU did not stop after all boot markers" >&2
    return 1
  fi
  wait "$pid" || rc=$?
  if [[ "$rc" != 0 && "$rc" != 143 ]]; then
    echo "$name QEMU exited with status $rc after all boot markers" >&2
    cat "$OUT/$name.qemu.log" >&2
    return 1
  fi

  echo "$name QEMU stopped after all boot markers; elapsed=$((SECONDS - started))s; deadline=${BOOT_SECONDS}s; exit_status=$rc"
  grep -Fq 'secureboot-state=1' "$OUT/$name.qemu.log"
  if [[ -n "$KERNEL_MODULE" ]]; then
    grep -Fq 'kernel-payload=present' "$OUT/$name.qemu.log"
  fi
  grep -Fq "ozmaos-secureboot-selected-slot=$expect_slot" "$OUT/$name.qemu.log"
  grep -Fq 'ozmad: reconcile generation=1' "$OUT/$name.qemu.log"
}

for slot in A B recovery; do boot_esp "$slot" "$OUT/$slot.efi" "$slot"; done

# Firmware must reject both an image signed by an unrelated key and bytes
# changed after the trusted test-key signature was generated.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$OUT/wrong.key" \
  -out "$OUT/wrong.pem" -days 1 -subj '/CN=OzmaOS Wrong Development Key' \
  > "$OUT/wrong-keygen.log" 2>&1
PYTHONPATH="$PEFILE_PATH" python3 "$UKIFY" build \
  --linux "$KERNEL" --initrd "$OUT/A.initrd" \
  --cmdline 'console=ttyS0 panic=-1 rdinit=/init' --stub "$UKI_STUB" \
  --secureboot-private-key "$OUT/wrong.key" --secureboot-certificate "$OUT/wrong.pem" \
  --output "$OUT/wrong-signer.efi" > "$OUT/wrong-signer.ukify.log" 2>&1
cp "$OUT/B.efi" "$OUT/tampered.efi"
python3 - "$OUT/tampered.efi" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
offset = 8192
if len(data) <= offset:
    raise SystemExit("UKI too small for tamper fixture")
data[offset] ^= 0x01
path.write_bytes(data)
PY
boot_esp wrong-signer "$OUT/wrong-signer.efi" reject
boot_esp tampered "$OUT/tampered.efi" reject

if [[ -n "$KERNEL_MODULE" ]]; then
  python3 "$ROOT/scripts/write-kernel-payload-manifest.py" \
    --output-dir "$OUT" --kernel "$KERNEL" --module "$KERNEL_MODULE" \
    --helper "$KERNEL_HELPER" --runner "$ROOT/scripts/qemu-secureboot-slots-dev.sh"
fi

echo "result=passed QEMU OVMF Secure Boot UKI checks"
echo "claim=firmware signature enforcement for development UKIs only; no durable A/B selector or recovery journal"
echo "host=$(uname -srmo)"
echo "qemu_version=$("$QEMU" --version | head -n 1)"
echo "rust_version=$(rustc --version)"
echo "cargo_version=$(cargo --version)"
echo "source_revision=$(git -C "$ROOT" rev-parse HEAD)"
echo "kernel_sha256=$(sha256sum "$KERNEL" | cut -d' ' -f1)"
if [[ -n "$KERNEL_MODULE" ]]; then
  echo "kernel_module_payload_sha256=$(sha256sum "$KERNEL_MODULE" | cut -d' ' -f1)"
  echo "kernel_helper_payload_sha256=$(sha256sum "$KERNEL_HELPER" | cut -d' ' -f1)"
  echo "kernel_payload_claim=module-and-helper-are-present-in-signed-development-UKI-initrd; neither is loaded or ABI/security-qualified"
fi
echo "ovmf_code_sha256=$(sha256sum "$OVMF_CODE" | cut -d' ' -f1)"
echo "ovmf_vars_template_sha256=$(sha256sum "$OVMF_VARS_TEMPLATE" | cut -d' ' -f1)"
echo "test_certificate_sha256=$(sha256sum "$SB_CERT" | cut -d' ' -f1)"
echo "ozmad_sha256=$(sha256sum "$OZMAD" | cut -d' ' -f1)"
for slot in A B recovery; do
  echo "${slot}_uki_sha256=$(sha256sum "$OUT/$slot.efi" | cut -d' ' -f1)"
  echo "${slot}_qemu_log_sha256=$(sha256sum "$OUT/$slot.qemu.log" | cut -d' ' -f1)"
done
echo "wrong_signer_uki_sha256=$(sha256sum "$OUT/wrong-signer.efi" | cut -d' ' -f1)"
echo "wrong_signer_log_sha256=$(sha256sum "$OUT/wrong-signer.qemu.log" | cut -d' ' -f1)"
echo "tampered_uki_sha256=$(sha256sum "$OUT/tampered.efi" | cut -d' ' -f1)"
echo "tampered_log_sha256=$(sha256sum "$OUT/tampered.qemu.log" | cut -d' ' -f1)"
echo "output_dir=$OUT"
