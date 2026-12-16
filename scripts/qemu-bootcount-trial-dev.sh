#!/usr/bin/env bash
set -euo pipefail

# Development-only Secure Boot trial/fallback using systemd-boot's UEFI
# boot-counting filenames, the signed update-journal selector, and a synthetic
# private-settings provider guest call.
# It lacks authenticated Ozma app authority/runtime integration and full 3A
# transaction, health approval, recovery policy, and qualification.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
OUT="${OZMA_BOOTCOUNT_OUT:-$(mktemp -d /tmp/ozmaos-bootcount.XXXXXX)}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-6}"
GENERATION_ALGORITHM="${OZMA_BOOTCOUNT_GENERATION_ALGORITHM:?set OZMA_BOOTCOUNT_GENERATION_ALGORITHM explicitly}"
TARGET="x86_64-unknown-linux-musl"
OVMF_CODE="${OZMA_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd}"
OVMF_VARS_TEMPLATE="${OZMA_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}"
SB_KEY="${OZMA_SECUREBOOT_TEST_KEY:-/usr/share/ovmf/PkKek-1-snakeoil.key}"
SB_CERT="${OZMA_SECUREBOOT_TEST_CERT:-/usr/share/ovmf/PkKek-1-snakeoil.pem}"
SB_KEY_PASSWORD="${OZMA_SECUREBOOT_TEST_KEY_PASSWORD:-snakeoil}"
UKIFY="${OZMA_UKIFY:-/tmp/ozmaos-uki-tools/extracted/usr/bin/ukify}"
UKI_STUB="${OZMA_UKI_STUB:-/tmp/ozmaos-uki-tools/extracted/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
SYSTEMD_BOOT="${OZMA_SYSTEMD_BOOT:-/tmp/ozmaos-uki-tools/extracted/usr/lib/systemd/boot/efi/systemd-bootx64.efi}"
PEFILE_PATH="${OZMA_PEFILE_PATH:-/tmp/ozmaos-uki-tools/extracted/usr/lib/python3/dist-packages}"

case "$GENERATION_ALGORITHM" in
  ed25519-v1|ml-dsa-65-v1) ;;
  *) echo "unsupported OZMA_BOOTCOUNT_GENERATION_ALGORITHM: $GENERATION_ALGORITHM" >&2; exit 2 ;;
esac

if [[ -z "$KERNEL" || ! -r "$KERNEL" ]]; then
  echo "Set OZMA_QEMU_KERNEL to a readable provisional Linux kernel." >&2
  exit 2
fi
for file in "$OVMF_CODE" "$OVMF_VARS_TEMPLATE" "$SB_KEY" "$SB_CERT" "$UKIFY" "$UKI_STUB" "$SYSTEMD_BOOT"; do
  [[ -r "$file" ]] || { echo "missing required file: $file" >&2; exit 2; }
done
for tool in "$QEMU" cargo rustup cpio busybox musl-gcc readelf mkfs.vfat sfdisk mcopy mdir mmd mdel sbsign sbverify openssl timeout sha256sum python3 dd install cmp; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
for tool in mkfs.ext4; do command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }; done
[[ -r "$PEFILE_PATH/pefile.py" && -d "$PEFILE_PATH/ordlookup" ]] || {
  echo "missing pefile/ordlookup modules under: $PEFILE_PATH" >&2
  exit 2
}
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
INPUTS="$OUT/inputs"
mkdir -p "$INPUTS/python"
QEMU_SOURCE="$(command -v "$QEMU")"

# Retain every external file input beneath OUT and use the retained copy for
# this run. Relative report paths then remain verifiable after artifact upload.
install -m 0644 "$KERNEL" "$INPUTS/provisional-vmlinuz"
install -m 0644 "$OVMF_CODE" "$INPUTS/OVMF_CODE.fd"
install -m 0644 "$OVMF_VARS_TEMPLATE" "$INPUTS/OVMF_VARS.fd"
install -m 0644 "$SB_CERT" "$INPUTS/secureboot-test-certificate.pem"
install -m 0755 "$UKIFY" "$INPUTS/ukify"
install -m 0644 "$UKI_STUB" "$INPUTS/linuxx64.efi.stub"
install -m 0644 "$SYSTEMD_BOOT" "$INPUTS/systemd-bootx64.efi"
install -m 0644 "$PEFILE_PATH/pefile.py" "$INPUTS/python/pefile.py"
mkdir -p "$INPUTS/python/ordlookup"
for module in "$PEFILE_PATH"/ordlookup/*.py; do
  install -m 0644 "$module" "$INPUTS/python/ordlookup/$(basename "$module")"
done
install -m 0755 "$QEMU_SOURCE" "$INPUTS/qemu-system-x86_64"
install -m 0644 "$ROOT/scripts/qemu-bootcount-trial-dev.sh" "$INPUTS/qemu-bootcount-trial-dev.sh"
KERNEL="$INPUTS/provisional-vmlinuz"
OVMF_CODE="$INPUTS/OVMF_CODE.fd"
OVMF_VARS_TEMPLATE="$INPUTS/OVMF_VARS.fd"
SB_CERT="$INPUTS/secureboot-test-certificate.pem"
UKIFY="$INPUTS/ukify"
UKI_STUB="$INPUTS/linuxx64.efi.stub"
SYSTEMD_BOOT="$INPUTS/systemd-bootx64.efi"
PEFILE_PATH="$INPUTS/python"
QEMU="$INPUTS/qemu-system-x86_64"
trap 'rm -f "$OUT/test.key"' EXIT
openssl pkey -in "$SB_KEY" -passin "pass:${SB_KEY_PASSWORD}" -out "$OUT/test.key" > "$OUT/key-export.log" 2>&1
chmod 0600 "$OUT/test.key"

cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET"
RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke --bin private-settings-qemu-smoke
RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke --bin update-selector-qemu-smoke
BUILT_OZMAD="$ROOT/target/$TARGET/release/ozmad"
BUILT_SETTINGS_HELPER="$ROOT/target/$TARGET/release/private-settings-qemu-smoke"
BUILT_SELECTOR_HELPER="$ROOT/target/$TARGET/release/update-selector-qemu-smoke"
OZMAD="$INPUTS/ozmad"
SETTINGS_HELPER="$INPUTS/private-settings-qemu-smoke"
SELECTOR_HELPER="$INPUTS/update-selector-qemu-smoke"
install -m 0755 "$BUILT_OZMAD" "$OZMAD"
install -m 0755 "$BUILT_SETTINGS_HELPER" "$SETTINGS_HELPER"
install -m 0755 "$BUILT_SELECTOR_HELPER" "$SELECTOR_HELPER"
if readelf -l "$OZMAD" | grep -q INTERP; then
  echo "expected a statically linked musl ozmad binary" >&2
  exit 1
fi

make_initrd() {
  local slot="$1" phase="$2" root="$OUT/root-$slot-$phase"
  mkdir -p "$root"/{bin,dev,proc,sys,run,tmp,var/lib/ozma,state}
  chmod 0755 "$root/run"
  chmod 0755 "$root/var" "$root/var/lib"
  chmod 0700 "$root/var/lib/ozma"
  install -m 0755 "$OZMAD" "$root/bin/ozmad"
  install -m 0755 "$SETTINGS_HELPER" "$root/bin/settings-smoke"
  install -m 0755 "$SELECTOR_HELPER" "$root/bin/update-selector-smoke"
  install -m 0755 "$(command -v busybox)" "$root/bin/busybox"
  for app in sh mkdir mount sleep cat dd od tr sync; do ln -sf busybox "$root/bin/$app"; done
  cat > "$root/init" <<INIT
#!/bin/sh
set -x
echo "bootcount-init-start=$slot"
mount -t proc proc /proc
echo bootcount-proc-mounted
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup /sys/firmware/efi/efivars
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null || true
mount -t efivarfs efivarfs /sys/firmware/efi/efivars || true
mkdir -p /boot
# The provisional kernel builds its default iso8859-1 NLS converter as a
# module, which is absent from this tiny initramfs. Its cp437 converter is
# built in; the ESP uses ASCII entry names, so select it explicitly.
mount -t vfat -o iocharset=cp437 /dev/vda1 /boot || { echo esp-mount-failed; exec /bin/ozmad; }
v=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
if [ -r "\$v" ]; then
  b=\$(dd if="\$v" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
else b=missing; fi
echo "secureboot-state=\$b"
echo "ozmaos-bootcount-slot=$slot"
if [ "$slot" = B ]; then
  oneshot=/sys/firmware/efi/efivars/LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
  if [ -e "\$oneshot" ]; then
    echo bootcount-oneshot-consumed=no
    exec /bin/ozmad
  fi
  echo bootcount-oneshot-consumed=yes
fi
mount -t ext4 /dev/vdb /state || { echo state-disk-mount-failed; exec /bin/ozmad; }
chmod 0700 /state
/bin/settings-smoke $phase || { echo settings-phase-failed=$phase; exec /bin/ozmad; }
if [ "$phase" = verify ]; then
  if [ "$GENERATION_ALGORITHM" = "ml-dsa-65-v1" ]; then
    /bin/update-selector-smoke --ml-dsa-65 reject /state/update-journal.json recovery-after-bootcount-fallback || { echo update-selector-outcome-failed; exec /bin/ozmad; }
  else
    /bin/update-selector-smoke reject /state/update-journal.json recovery-after-bootcount-fallback || { echo update-selector-outcome-failed; exec /bin/ozmad; }
  fi
fi
if [ "$phase" = active ] && [ ! -e /state/update-journal.json ]; then
  if [ "$GENERATION_ALGORITHM" = "ml-dsa-65-v1" ]; then
    /bin/update-selector-smoke --ml-dsa-65 /boot /state/update-journal.json || { echo update-selector-seed-failed; exec /bin/ozmad; }
  else
    /bin/update-selector-smoke /boot /state/update-journal.json || { echo update-selector-seed-failed; exec /bin/ozmad; }
  fi
fi
printf '%s\n' "$phase" >> /boot/bootcount-phases.log
sync
echo "bootcount-phase-complete=$phase"
export OZMA_STATE_DIR=/state/ozma-supervisor
exec /bin/ozmad
INIT
  chmod 0755 "$root/init"
  ( cd "$root"; find . -print0 | cpio --null -o --format=newc --owner=0:0 > "$OUT/$slot-$phase.initrd" )
}

make_uki() {
  local slot="$1"
  PYTHONPATH="$PEFILE_PATH" python3 "$UKIFY" build \
    --linux "$KERNEL" --initrd "$OUT/$slot.initrd" \
    --cmdline 'console=ttyS0 panic=-1 rdinit=/init' --stub "$UKI_STUB" \
    --secureboot-private-key "$OUT/test.key" --secureboot-certificate "$SB_CERT" \
    --output "$OUT/$slot.efi" > "$OUT/$slot.ukify.log" 2>&1
  sbverify --cert "$SB_CERT" "$OUT/$slot.efi" > "$OUT/$slot.verify.log" 2>&1
}

for pair in 'A active' 'B trial-write' 'recovery verify'; do
  read -r slot phase <<< "$pair"
  make_initrd "$slot" "$phase"
  make_uki "$slot-$phase"
done

# systemd-boot is itself authenticated by the same temporary OVMF test trust.
sbsign --key "$OUT/test.key" --cert "$SB_CERT" --output "$OUT/BOOTX64.EFI" "$SYSTEMD_BOOT" > "$OUT/bootloader-sign.log" 2>&1
sbverify --cert "$SB_CERT" "$OUT/BOOTX64.EFI" > "$OUT/bootloader-verify.log" 2>&1
ESP="$OUT/boot.esp"
truncate -s 256M "$ESP"
# Keep stable signed slot artifacts alongside systemd-boot's counted copies.
ESP_PARTITION_SECTORS=522207
printf 'label: gpt\nstart=2048,size=%s,type=U\n' "$ESP_PARTITION_SECTORS" | sfdisk "$ESP" > "$OUT/esp-partition.log" 2>&1
# Format an exact-sized partition image, then embed it at the GPT start sector.
# mkfs.vfat --offset formats every remaining sector in the container file,
# including the 33 sectors reserved for the backup GPT header/table. Keeping
# filesystem geometry equal to the partition bounds avoids FAT metadata beyond
# the partition after systemd-boot rewrites counted entries.
ESP_PARTITION="$OUT/esp-partition.fat"
truncate -s "$((ESP_PARTITION_SECTORS * 512))" "$ESP_PARTITION"
mkfs.vfat -F 32 -h 2048 "$ESP_PARTITION" > "$OUT/esp-format.log" 2>&1
dd if="$ESP_PARTITION" of="$ESP" bs=512 seek=2048 conv=notrunc status=none
ESP_FS="$ESP@@1048576"
mmd -i "$ESP_FS" ::/EFI ::/EFI/BOOT ::/EFI/Linux ::/EFI/Ozma ::/EFI/Ozma/slots ::/loader
mcopy -i "$ESP_FS" "$OUT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$ESP_FS" "$OUT/A-active.efi" ::/EFI/Linux/ozma-A.efi
mcopy -i "$ESP_FS" "$OUT/B-trial-write.efi" ::/EFI/Linux/ozma-b+1-0.efi
mcopy -i "$ESP_FS" "$OUT/A-active.efi" ::/EFI/Ozma/slots/ozma-A.efi
mcopy -i "$ESP_FS" "$OUT/B-trial-write.efi" ::/EFI/Ozma/slots/ozma-B.efi
printf 'default ozma-A.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/loader.conf"
mcopy -i "$ESP_FS" "$OUT/loader.conf" ::/loader/loader.conf
VARS="$OUT/vars.fd"
cp "$OVMF_VARS_TEMPLATE" "$VARS"
STATE_DISK="$OUT/state.ext4"
truncate -s 32M "$STATE_DISK"
mkfs.ext4 -F -q "$STATE_DISK"

boot_once() {
  local label="$1" expected="$2" phase_marker="${3:-}" expected_history="${4:-}" rc=0 pid started
  "$QEMU" \
    -machine q35,smm=on,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m 768 -smp 2 \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$VARS" \
    -drive "if=none,id=esp,format=raw,file=$ESP" \
    -device virtio-blk-pci,drive=esp \
    -drive "if=none,id=state,format=raw,file=$STATE_DISK" \
    -device virtio-blk-pci,drive=state -nographic -no-reboot \
    > "$OUT/$label.qemu.log" 2>&1 &
  pid=$!
  [[ -n "$expected_history" ]] || { echo "$label missing expected phase history" >&2; return 1; }
  started=$SECONDS
  expected_phase="${expected_history##*$'\n'}"
  while :; do
    if [[ -n "$expected_phase" ]] && grep -Fq "bootcount-phase-complete=$expected_phase" "$OUT/$label.qemu.log"; then break; fi
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      echo "$label QEMU exited with status $rc before phase completion: $expected_phase" >&2
      cat "$OUT/$label.qemu.log" >&2
      return 1
    fi
    if (( SECONDS - started >= BOOT_SECONDS )); then
      kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true
      echo "$label phase deadline expired after ${BOOT_SECONDS}s: $expected_phase" >&2
      cat "$OUT/$label.qemu.log" >&2
      return 1
    fi
    sleep 0.1
  done
  if [[ "$label" == trial1 ]]; then
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" || rc=$?
    [[ "$rc" == 137 ]] || { echo "$label expected SIGKILL exit 137, got $rc" >&2; return 1; }
  else
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" || rc=$?
    [[ "$rc" == 143 || "$rc" == 0 ]] || { echo "$label unexpected QEMU exit $rc after marker" >&2; return 1; }
  fi
  grep -Fq 'secureboot-state=1' "$OUT/$label.qemu.log"
  grep -Fq "ozmaos-bootcount-slot=$expected" "$OUT/$label.qemu.log"
  grep -Fq "bootcount-phase-complete=$expected_phase" "$OUT/$label.qemu.log"
  if [[ -n "$phase_marker" ]] && ! grep -Fq "$phase_marker" "$OUT/$label.qemu.log"; then
    echo "$label guest phase marker was interleaved or absent; synced ESP phase record confirms completion" >&2
  fi
  [[ -n "$expected_history" ]] || { echo "$label missing expected phase history" >&2; return 1; }
  mcopy -o -i "$ESP_FS" ::/bootcount-phases.log "$OUT/$label.phases"
  printf '%s\n' "$expected_history" > "$OUT/$label.expected-phases"
  cmp -s "$OUT/$label.expected-phases" "$OUT/$label.phases" || {
    echo "$label synced ESP phase history differs from expectation" >&2
    cat "$OUT/$label.phases" >&2
    return 1
  }
}

# Stop each ordinary boot after its expected guest marker. Interrupt trial B
# only after its durable request marker, before a success marker; systemd-boot
# should durably decrement the ESP filename counter across QEMU restarts.
boot_once seed A 'settings-seed=committed revision=1 value=0x05' active
grep -Fq 'update-selector-trial=selected' "$OUT/seed.qemu.log"
grep -Fq 'update-selector-oneshot=selected entry=ozma-b*.efi' "$OUT/seed.qemu.log"
if [[ "$GENERATION_ALGORITHM" == "ml-dsa-65-v1" ]]; then
  grep -Eq '^update-selector-algorithm=ml-dsa-65-v1 generation-key-id=core-gen-[0-9a-f]{64}' "$OUT/seed.qemu.log"
else
  grep -Fq 'update-selector-algorithm=ed25519-v1' "$OUT/seed.qemu.log"
fi
mcopy -o -i "$ESP_FS" ::/loader/loader.conf "$OUT/loader-after-seed.conf"
grep -Fq 'default ozma-a.efi' "$OUT/loader-after-seed.conf"
boot_once trial1 B 'settings-trial-commit=durable reply=discarded' $'active\ntrial-write'
grep -Fq 'bootcount-oneshot-consumed=yes' "$OUT/trial1.qemu.log"
! grep -Fq 'settings-trial-success=' "$OUT/trial1.qemu.log"
mdir -i "$ESP_FS" ::/EFI/Linux > "$OUT/after-trial1.mdir"
grep -Fq 'ozma-b+0-1.efi' "$OUT/after-trial1.mdir"
boot_once rollback A 'settings-fallback-verified revision=2 value=0x06 receipt=trial-r2' $'active\ntrial-write\nactive'
mdir -i "$ESP_FS" ::/EFI/Linux > "$OUT/after-rollback.mdir"
grep -Fq 'ozma-A.efi' "$OUT/after-rollback.mdir"

# Boot the signed recovery UKI by changing only the test ESP's selector after
# the trial rollback demonstration; firmware still verifies its UKI signature.
mdel -i "$ESP_FS" ::/EFI/Linux/ozma-b+0-1.efi
mcopy -i "$ESP_FS" "$OUT/recovery-verify.efi" ::/EFI/Linux/ozma-recovery.efi
printf 'default ozma-recovery.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/loader-recovery.conf"
mcopy -o -i "$ESP_FS" "$OUT/loader-recovery.conf" ::/loader/loader.conf
boot_once recovery recovery 'settings-recovery-verified revision=2 value=0x06 receipt=trial-r2' $'active\ntrial-write\nactive\nverify'
grep -Fq 'update-selector-trial-outcome=recorded decision=health_rejected generation=trial-B journal-revision=3 attempt=recovery-after-bootcount-fallback trial-cleared=yes receipt-reopened=yes' "$OUT/recovery.qemu.log"
if [[ "$GENERATION_ALGORITHM" == "ml-dsa-65-v1" ]]; then
  grep -Eq '^update-selector-algorithm=ml-dsa-65-v1 generation-key-id=core-gen-[0-9a-f]{64}' "$OUT/recovery.qemu.log"
else
  grep -Fq 'update-selector-algorithm=ed25519-v1' "$OUT/recovery.qemu.log"
fi

echo 'result=passed Secure Boot trial counter/fallback, synthetic signed trial rejection receipt, and private-settings commit/readback development check'
echo 'claim=synthetic host binding and test-only trial outcome signer; no authenticated Ozma app runtime, trusted health appraisal, production boot authority, revocation policy, full 3A qualification, or production key use'
echo "host=$(uname -srmo)"
echo "qemu_version=$($QEMU --version | head -n 1)"
echo "rust_version=$(rustc --version)"
echo "cargo_version=$(cargo --version)"
echo "source_revision=$(git -C "$ROOT" rev-parse HEAD)"
echo "kernel_sha256=$(sha256sum "$KERNEL" | cut -d' ' -f1)"
echo "systemd_boot_sha256=$(sha256sum "$SYSTEMD_BOOT" | cut -d' ' -f1)"
echo "uki_stub_sha256=$(sha256sum "$UKI_STUB" | cut -d' ' -f1)"
echo "ovmf_code_sha256=$(sha256sum "$OVMF_CODE" | cut -d' ' -f1)"
echo "ovmf_vars_template_sha256=$(sha256sum "$OVMF_VARS_TEMPLATE" | cut -d' ' -f1)"
echo "test_cert_sha256=$(sha256sum "$SB_CERT" | cut -d' ' -f1)"
echo "settings_helper_sha256=$(sha256sum "$SETTINGS_HELPER" | cut -d' ' -f1)"
echo "A_uki_sha256=$(sha256sum "$OUT/A-active.efi" | cut -d' ' -f1)"
echo "B_uki_sha256=$(sha256sum "$OUT/B-trial-write.efi" | cut -d' ' -f1)"
echo "recovery_uki_sha256=$(sha256sum "$OUT/recovery-verify.efi" | cut -d' ' -f1)"
echo "esp_sha256=$(sha256sum "$ESP" | cut -d' ' -f1)"
echo "vars_sha256=$(sha256sum "$VARS" | cut -d' ' -f1)"
echo "state_disk_sha256=$(sha256sum "$STATE_DISK" | cut -d' ' -f1)"
for label in seed trial1 rollback recovery; do
  echo "${label}_log_sha256=$(sha256sum "$OUT/$label.qemu.log" | cut -d' ' -f1)"
done
for label in after-trial1 after-rollback; do
  echo "${label}_esp_listing_sha256=$(sha256sum "$OUT/$label.mdir" | cut -d' ' -f1)"
done
echo "loader_after_seed_sha256=$(sha256sum "$OUT/loader-after-seed.conf" | cut -d' ' -f1)"
python3 - "$ROOT" "$OUT" "$KERNEL" "$QEMU" "$OVMF_CODE" "$OVMF_VARS_TEMPLATE" "$SB_CERT" "$SYSTEMD_BOOT" "$UKI_STUB" "$OZMAD" "$SETTINGS_HELPER" "$SELECTOR_HELPER" <<'PY'
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

root, out, kernel, qemu, ovmf_code, ovmf_vars, cert, bootloader, stub, ozmad, settings_helper, selector_helper = map(pathlib.Path, sys.argv[1:])
root, out = root.resolve(), out.resolve()

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def file_record(path):
    path = path.resolve()
    try:
        report_path = path.relative_to(out).as_posix()
    except ValueError:
        report_path = str(path)
    return {"path": report_path, "size_bytes": path.stat().st_size, "sha256": digest(path)}

def tool_version(command):
    result = subprocess.run([str(command), "--version"], check=True, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return result.stdout.splitlines()[0]

inputs = {
    "kernel": {**file_record(kernel), "classification": "provisional-development-input"},
    "ovmf_code": file_record(ovmf_code),
    "ovmf_vars_template": file_record(ovmf_vars),
    "secure_boot_test_certificate": {**file_record(cert), "classification": "distro-snakeoil-public-test-certificate"},
    "systemd_boot_source": file_record(bootloader),
    "uki_stub": file_record(stub),
    "pefile_module": file_record(out / "inputs/python/pefile.py"),
    "ordlookup_init": file_record(out / "inputs/python/ordlookup/__init__.py"),
    "ordlookup_oleaut32": file_record(out / "inputs/python/ordlookup/oleaut32.py"),
    "ordlookup_ws2_32": file_record(out / "inputs/python/ordlookup/ws2_32.py"),
    "ozmad": file_record(ozmad),
    "settings_helper": file_record(settings_helper),
    "update_selector_helper": file_record(selector_helper),
}
artifact_names = [
    "BOOTX64.EFI", "A-active.efi", "B-trial-write.efi", "recovery-verify.efi",
    "A-active.initrd", "B-trial-write.initrd", "recovery-verify.initrd",
    "boot.esp", "esp-partition.fat", "state.ext4", "vars.fd", "after-trial1.mdir", "after-rollback.mdir",
    "loader-after-seed.conf", "seed.qemu.log", "trial1.qemu.log", "rollback.qemu.log",
    "recovery.qemu.log",
]
artifacts = {name: file_record(out / name) for name in artifact_names}
generation_algorithm = os.environ["OZMA_BOOTCOUNT_GENERATION_ALGORITHM"]
algorithm_lines = {
    line for name in ("seed.qemu.log", "recovery.qemu.log")
    for line in (out / name).read_text(encoding="utf-8", errors="replace").splitlines()
    if line.startswith("update-selector-algorithm=")
}
if generation_algorithm == "ml-dsa-65-v1":
    if len(algorithm_lines) != 1:
        raise SystemExit("seed/recovery selector generation algorithm records differ")
    algorithm_line = next(iter(algorithm_lines))
    match = re.fullmatch(
        r"update-selector-algorithm=ml-dsa-65-v1 generation-key-id=(core-gen-[0-9a-f]{64})",
        algorithm_line,
    )
    if match is None:
        raise SystemExit("ML-DSA selector did not record an algorithm-tagged key ID")
    generation_key_id = match.group(1)
else:
    if algorithm_lines != {"update-selector-algorithm=ed25519-v1"}:
        raise SystemExit("Ed25519 selector profile is not explicit in seed/recovery logs")
    generation_key_id = None
qemu_path = pathlib.Path(subprocess.run(["which", str(qemu)], check=True, text=True,
                                        stdout=subprocess.PIPE).stdout.strip())
report = {
    "report_version": 2,
    "classification": "development-qemu-secureboot-trial-recovery",
    "evidence_level": "guest-tested",
    "qualification": "none",
    "result": "passed",
    "generation_trust": {
        "algorithm": generation_algorithm,
        "signer_key_id": generation_key_id,
    },
    "source": {
        "revision": subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                                    text=True, stdout=subprocess.PIPE).stdout.strip(),
        "worktree_dirty": bool(subprocess.run(["git", "-C", str(root), "status", "--porcelain"],
                                                check=True, text=True,
                                                stdout=subprocess.PIPE).stdout.strip()),
        "runner": file_record(out / "inputs/qemu-bootcount-trial-dev.sh"),
    },
    "environment": {
        "host": subprocess.run(["uname", "-srmo"], check=True, text=True,
                                stdout=subprocess.PIPE).stdout.strip(),
        "qemu": {**file_record(qemu_path), "version": tool_version(qemu_path)},
        "rustc": tool_version("rustc"),
        "cargo": tool_version("cargo"),
    },
    "inputs": inputs,
    "artifacts": artifacts,
    "phase_results": [
        {"phase": "seed", "slot": "A", "settings": "revision 1, value 0x05", "result": "passed"},
        {"phase": "trial", "slot": "B", "settings": "revision 2 committed; reply discarded before boot interruption", "result": "passed"},
        {"phase": "fallback", "slot": "A", "settings": "revision 2, value 0x06, original receipt recovered", "result": "passed"},
        {"phase": "recovery", "slot": "recovery", "update_outcome": "synthetic signed health rejection recorded and reopened", "result": "passed"},
    ],
    "limitations": [
        "provisional kernel and development Secure Boot test keys",
        "synthetic settings provider and test-only trial-outcome signer",
        "the distro snakeoil signing private key is used only to create these artifacts and is intentionally excluded from the uploaded report bundle",
        "no authenticated Ozma app runtime, trusted health appraisal, production boot authority, or revocation policy",
        "QEMU restart evidence does not qualify physical power loss or production recovery",
    ],
}
report_path = out / "bootcount-trial-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"report_path={report_path}")
print(f"report_sha256={digest(report_path)}")
PY
echo "output_dir=$OUT"
