#!/usr/bin/env bash
set -euo pipefail
umask 077

# Development-only Secure Boot trial/fallback with one test-signed app
# instance writing settings in B and recovering the exact receipt in fallback
# A. This is a synthetic continuity binding, not production app authority.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
OUT="${OZMA_3B_JOINED_OUT:-$(mktemp -d /tmp/ozmaos-3b-joined-settings.XXXXXX)}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-60}"
APP_WAIT_SECONDS="${OZMA_QEMU_APP_WAIT_SECONDS:-40}"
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

if [[ -z "$KERNEL" || ! -r "$KERNEL" ]]; then
  echo "Set OZMA_QEMU_KERNEL to a readable provisional Linux kernel." >&2
  exit 2
fi
for file in "$OVMF_CODE" "$OVMF_VARS_TEMPLATE" "$SB_KEY" "$SB_CERT" "$UKIFY" "$UKI_STUB" "$SYSTEMD_BOOT"; do
  [[ -r "$file" ]] || { echo "missing required file: $file" >&2; exit 2; }
done
for tool in "$QEMU" cargo rustup cpio busybox musl-gcc readelf mkfs.vfat sfdisk mcopy mdir mmd mdel sbsign sbverify openssl timeout sha256sum python3 dd install; do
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
install -m 0644 "$ROOT/scripts/qemu-3b-joined-settings-e2e-smoke.sh" "$INPUTS/qemu-3b-joined-settings-e2e-smoke.sh"
KERNEL="$INPUTS/provisional-vmlinuz"
OVMF_CODE="$INPUTS/OVMF_CODE.fd"
OVMF_VARS_TEMPLATE="$INPUTS/OVMF_VARS.fd"
SB_CERT="$INPUTS/secureboot-test-certificate.pem"
UKIFY="$INPUTS/ukify"
UKI_STUB="$INPUTS/linuxx64.efi.stub"
SYSTEMD_BOOT="$INPUTS/systemd-bootx64.efi"
PEFILE_PATH="$INPUTS/python"
QEMU="$INPUTS/qemu-system-x86_64"
trap 'rm -f "$OUT/test.key" "$OUT/app-private/app-signing.key"' EXIT
openssl pkey -in "$SB_KEY" -passin "pass:${SB_KEY_PASSWORD}" -out "$OUT/test.key" > "$OUT/key-export.log" 2>&1
chmod 0600 "$OUT/test.key"

cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke
RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke --bin update-selector-qemu-smoke
RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke --bin qemu-3b-joined-settings-e2e
BUILT_OZMAD="$ROOT/target/$TARGET/release/ozmad"
BUILT_SELECTOR_HELPER="$ROOT/target/$TARGET/release/update-selector-qemu-smoke"
BUILT_APP="$ROOT/target/$TARGET/release/qemu-3b-joined-settings-e2e"
OZMAD="$INPUTS/ozmad"
SELECTOR_HELPER="$INPUTS/update-selector-qemu-smoke"
APP="$INPUTS/qemu-3b-joined-settings-e2e"
install -m 0755 "$BUILT_OZMAD" "$OZMAD"
install -m 0755 "$BUILT_SELECTOR_HELPER" "$SELECTOR_HELPER"
install -m 0755 "$BUILT_APP" "$APP"
if readelf -l "$OZMAD" | grep -q INTERP; then
  echo "expected a statically linked musl ozmad binary" >&2
  exit 1
fi

APP_WORK="$OUT/app-private"
mkdir -m 0700 "$APP_WORK"
APP_MANIFEST="$APP_WORK/app-manifest.json"
APP_ENVELOPE="$APP_WORK/app-envelope.json"
STATUS_CONFIG="$APP_WORK/status-profile.json"
APP_KEY="$APP_WORK/app-signing.key"
cat > "$APP_MANIFEST" <<'MANIFEST'
{"manifest_version":1,"app_id":"org.ozmaos.qemu.3b-joined-settings","required_capabilities":["org.ozma.status.read","org.ozma.app.settings.private"],"optional_capabilities":["org.ozma.generation.manage"],"settings":{"namespace":"org.ozmaos.qemu.3b-joined-settings.private","max_value_bytes":128},"max_log_bytes":1024}
MANIFEST
python3 - "$STATUS_CONFIG" <<'PY'
import json, pathlib, sys, time
path = pathlib.Path(sys.argv[1])
path.write_text(json.dumps({"format":1,"enabled":True,"profile":"org.ozma.indicators/1","generation":4,"sequence":9,"captured_at_ms":time.time_ns()//1_000_000,"flags_v1":[0x05],"max_age_ms":300000},sort_keys=True,separators=(",",":"))+"\n")
path.chmod(0o600)
PY
PUBLIC_LINE="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- keygen-ml-dsa "$APP_KEY")"
APP_PUBLIC_KEY="$(sed -n 's/^public_key_hex=//p' <<<"$PUBLIC_LINE")"
printf '%s\n' "$APP_PUBLIC_KEY" > "$OUT/app-public-key.txt"
cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$APP_MANIFEST" "$APP" "$APP_KEY" "$APP_ENVELOPE" > "$OUT/app-sign.log"
chmod 0600 "$APP_MANIFEST" "$APP_ENVELOPE" "$STATUS_CONFIG"
install -m 0600 "$APP_MANIFEST" "$OUT/app-manifest.json"
install -m 0600 "$APP_ENVELOPE" "$OUT/app-envelope.json"
install -m 0600 "$STATUS_CONFIG" "$OUT/status-profile.json"
cat > "$OUT/generation-management.json" <<'CONFIG'
{"format":1,"enabled":true,"owner":"owner:3b-qemu","app_instance":"org.ozmaos.qemu.3b-joined-settings.instance","initial_generation":4,"plan_revision":"plan-3b-qemu","disposition":"cutover"}
CONFIG
chmod 0600 "$OUT/generation-management.json"
cat > "$OUT/settings-continuity-policy.json" <<'POLICY'
{"format":1,"settings_instance_continuity":true}
POLICY
chmod 0600 "$OUT/settings-continuity-policy.json"
cat > "$OUT/settings-continuity-policy-disabled.json" <<'POLICY'
{"format":1,"settings_instance_continuity":false}
POLICY
chmod 0600 "$OUT/settings-continuity-policy-disabled.json"
cat > "$OUT/3b-update-transaction.json" <<'UPDATE_CONFIG'
{"format":2,"signature_algorithm":"ml-dsa-65-v1","journal_path":"/state/update-journal.json","report_path":"/run/ozma/update-transaction-outcome.json","expected_active_generation":"active-A","expected_trial_generation":"trial-B","boot_attempt_id":"qemu-3b-fallback-A-after-B"}
UPDATE_CONFIG
chmod 0600 "$OUT/3b-update-transaction.json"
"$SELECTOR_HELPER" --ml-dsa-65 write-root-policy "$OUT/core-generation-trust.json"

make_initrd() {
  local slot="$1" phase="$2" root="$OUT/root-$slot-$phase"
  mkdir -p "$root"/{bin,dev,proc,sys,run,tmp,var/lib/ozma,state}
  mkdir -p "$root/etc/ozma"
  chmod 0755 "$root" "$root/bin" "$root/dev" "$root/proc" "$root/sys" "$root/run" "$root/var" "$root/var/lib" "$root/state" "$root/etc" "$root/etc/ozma"
  chmod 1777 "$root/tmp"
  chmod 0700 "$root/var/lib/ozma"
  cat > "$root/etc/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
PASSWD
  cat > "$root/etc/group" <<'GROUP'
root:x:0:
nobody:x:65534:
GROUP
  chmod 0644 "$root/etc/passwd" "$root/etc/group"
  install -m 0755 "$OZMAD" "$root/bin/ozmad"
  install -m 0755 "$SELECTOR_HELPER" "$root/bin/update-selector-smoke"
  install -m 0555 "$APP" "$root/bin/qemu-3b-joined-settings-e2e"
  install -m 0600 "$STATUS_CONFIG" "$root/etc/ozma/status-profile.json"
  if [ "$phase" = continuity-disabled ]; then
    install -m 0600 "$OUT/settings-continuity-policy-disabled.json" "$root/etc/ozma/settings-continuity-policy.json"
  else
    install -m 0600 "$OUT/settings-continuity-policy.json" "$root/etc/ozma/settings-continuity-policy.json"
  fi
  install -m 0600 "$OUT/3b-update-transaction.json" "$root/etc/ozma/3b-update-transaction.json"
  install -m 0600 "$OUT/core-generation-trust.json" "$root/etc/ozma/core-generation-trust.json"
  install -m 0600 "$OUT/generation-management.json" "$root/etc/ozma/generation-management.json"
  python3 - "$root/etc/ozma/apps-v1.json" "$APP_PUBLIC_KEY" "$APP_ENVELOPE" "$phase" "$ROOT" <<'PY'
import json, pathlib, sys
out, public_key, envelope_path, phase, repository = sys.argv[1:]
sys.path.insert(0, repository)
from scripts.qemu_app_admission_fixture import QEMU_APP_LIMITS, QEMU_UID_RANGE
update_policy = json.loads(pathlib.Path(out).with_name("3b-update-transaction.json").read_text())
update_algorithm = update_policy["signature_algorithm"]
envelope = json.loads(pathlib.Path(envelope_path).read_text())
scenario = {
    "trial-write": "trial",
    "verify": "recovery",
    "different-instance": "different-instance",
    "continuity-disabled": "continuity-disabled",
}.get(phase, "active")
instance = "org.ozmaos.qemu.3b-joined-settings.instance-different" if phase == "different-instance" else "org.ozmaos.qemu.3b-joined-settings.instance"
catalog = {
    "format": 1,
    "signer_algorithm": "ml-dsa-65-v1",
    "signer_public_key_hex": public_key,
    "uid_range_start": QEMU_UID_RANGE["start"],
    "uid_range_end": QEMU_UID_RANGE["end"],
    "limits": QEMU_APP_LIMITS,
    "replay_capacity": 16,
    "apps": [{
        "app_id": "org.ozmaos.qemu.3b-joined-settings",
        "executable": "/bin/qemu-3b-joined-settings-e2e",
        "executable_sha256": "".join(f"{byte:02x}" for byte in envelope["executable_sha256"]),
        "arguments": [scenario, update_algorithm], "environment": {}, "manifest": envelope,
        "allowed_operations": ["health", "status_read", "settings_get", "settings_put", "generation_management_reconcile", "generation_management_inspect"],
        "owner": "owner:3b-qemu",
        "app_instance": instance,
        "settings": {"namespace":"org.ozmaos.qemu.3b-joined-settings.private","limits":{"max_value_bytes":128,"max_total_bytes":512},"instance_continuity_authorized":True},
        "autostart": True,
    }],
}
path = pathlib.Path(out)
path.write_text(json.dumps(catalog, sort_keys=True, separators=(",", ":")) + "\n")
path.chmod(0o600)
PY
  install -m 0600 "$root/etc/ozma/apps-v1.json" "$OUT/apps-$slot.json"
  install -m 0755 "$(command -v busybox)" "$root/bin/busybox"
  python3 - "$root" "$ROOT" <<'PY'
import pathlib, sys
sys.path.insert(0, sys.argv[2])
from scripts.qemu_app_admission_fixture import (
    validate_fixture,
    write_native_workload_backend,
    write_resource_budget,
)
rootfs = pathlib.Path(sys.argv[1])
write_resource_budget(rootfs / "etc/ozma/resource-budget.json")
write_native_workload_backend(rootfs)
validate_fixture(rootfs)
PY
  for app in sh mkdir mount sleep cat dd od tr; do ln -sf busybox "$root/bin/$app"; done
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
status_now=\$(/bin/busybox date +%s 2>/dev/null)
case "\$status_now" in ''|*[!0-9]*) echo 3b-status-profile-clock-unavailable; exec /bin/ozmad ;; esac
/bin/busybox sed "s/\"captured_at_ms\":[0-9]*/\"captured_at_ms\":\$((status_now * 1000))/" /etc/ozma/status-profile.json > /etc/ozma/status-profile.json.tmp || { echo 3b-status-profile-refresh-failed; exec /bin/ozmad; }
chmod 0600 /etc/ozma/status-profile.json.tmp
mv /etc/ozma/status-profile.json.tmp /etc/ozma/status-profile.json
echo "3b-status-profile-refreshed-ms=\$((status_now * 1000))"
if [ "$phase" = active ] && [ ! -e /state/update-journal.json ]; then
  /bin/update-selector-smoke --ml-dsa-65 --root-generation-policy /etc/ozma/core-generation-trust.json /boot /state/update-journal.json || { echo update-selector-seed-failed; exec /bin/ozmad; }
fi
mkdir -p /run/ozma
chmod 0700 /run/ozma
if [ "$slot" = A ] && [ -e /boot/EFI/Linux/ozma-b+0-1.efi ]; then
  echo '3b-counted-trial-fallback-detected=yes'
  export OZMA_3B_FALLBACK_DETECTED=1
fi
export OZMA_STATE_DIR=/state/ozma-supervisor
mkdir -p "\$OZMA_STATE_DIR"
chmod 0700 "\$OZMA_STATE_DIR"
(
  tries=0
  while [ "\$tries" -lt $APP_WAIT_SECONDS ]; do
    if [ -f /tmp/ozma-3b-joined-app-complete ]; then
      marker=\$(/bin/busybox cat /tmp/ozma-3b-joined-app-complete)
      case "\$marker" in failed:*) echo "3b-app-failed=\$marker"; exit 1 ;; esac
      if [ "\$marker" = fallback-replay-read-generation-ok ]; then
        if [ ! -s /run/ozma/update-transaction-outcome.json ]; then
          echo 3b-app-failed:missing-supervisor-update-outcome
          exit 1
        fi
        outcome=\$(/bin/busybox cat /run/ozma/update-transaction-outcome.json)
        echo "3b-update-outcome=\$outcome"
        if [ ! -s /tmp/ozma-3b-fallback-boot-claim.json ]; then
          echo 3b-app-failed:missing-fallback-boot-claim
          exit 1
        fi
        claim=\$(/bin/busybox cat /tmp/ozma-3b-fallback-boot-claim.json)
        echo "3b-fallback-boot-claim=\$claim"
      fi
      echo "3b-app-result=\$marker"
      exit 0
    fi
    /bin/sleep 1
    tries=\$((tries + 1))
  done
  echo 3b-app-timeout
) &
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

for pair in 'A active' 'B trial-write' 'recovery verify' 'different different-instance' 'disabled continuity-disabled'; do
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
mcopy -i "$ESP_FS" "$OUT/different-different-instance.efi" ::/EFI/Linux/ozma-different-instance.efi
mcopy -i "$ESP_FS" "$OUT/disabled-continuity-disabled.efi" ::/EFI/Linux/ozma-continuity-disabled.efi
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
  local label="$1" expected="$2" phase_marker="${3:-}" rc=0 pid started
  "$QEMU" \
    -machine q35,smm=on,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m 768 -smp 2 \
    -device virtio-rng-pci \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$VARS" \
    -drive "if=none,id=esp,format=raw,file=$ESP" \
    -device virtio-blk-pci,drive=esp \
    -drive "if=none,id=state,format=raw,file=$STATE_DISK" \
    -device virtio-blk-pci,drive=state -nographic -no-reboot \
    > "$OUT/$label.qemu.log" 2>&1 &
  pid=$!
  started=$SECONDS
  while :; do
    if [[ -n "$phase_marker" ]] && grep -Fq "$phase_marker" "$OUT/$label.qemu.log"; then break; fi
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || rc=$?
      echo "$label QEMU exited with status $rc before marker: $phase_marker" >&2
      cat "$OUT/$label.qemu.log" >&2
      return 1
    fi
    if (( SECONDS - started >= BOOT_SECONDS )); then
      kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true
      echo "$label marker deadline expired after ${BOOT_SECONDS}s: $phase_marker" >&2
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
  grep -Eq '3b-status-profile-refreshed-ms=[0-9]+' "$OUT/$label.qemu.log"
}

# Stop each ordinary boot after its expected guest marker. Interrupt trial B
# only after its durable request marker, before a success marker; systemd-boot
# should durably decrement the ESP filename counter across QEMU restarts.
boot_once seed A '3b-app-result=seeded-r1'
grep -Fq 'update-selector-trial=selected' "$OUT/seed.qemu.log"
grep -Fq 'update-selector-oneshot=selected entry=ozma-b*.efi' "$OUT/seed.qemu.log"
printf 'default ozma-a.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/loader-seed-expected.conf"
mcopy -o -i "$ESP_FS" ::/loader/loader.conf "$OUT/loader-after-seed.conf"
cmp -s "$OUT/loader-seed-expected.conf" "$OUT/loader-after-seed.conf"
boot_once trial1 B '3b-app-result=trial-request-sent-reply-not-read'
grep -Fq 'bootcount-oneshot-consumed=yes' "$OUT/trial1.qemu.log"
! grep -Fq '3b-app-result=trial-success' "$OUT/trial1.qemu.log"
mdir -i "$ESP_FS" ::/EFI/Linux > "$OUT/after-trial1.mdir"
grep -Fq 'ozma-b+0-1.efi' "$OUT/after-trial1.mdir"
boot_once rollback A '3b-app-result=fallback-replay-read-generation-ok'
grep -Fq 'ozmad-update-transaction-fallback=applied-and-reopened active=active-A' "$OUT/rollback.qemu.log"
grep -Fq '3b-counted-trial-fallback-detected=yes' "$OUT/rollback.qemu.log"
mdir -i "$ESP_FS" ::/EFI/Linux > "$OUT/after-rollback.mdir"
grep -Fq 'ozma-A.efi' "$OUT/after-rollback.mdir"

# Boot the signed recovery UKI by changing only the test ESP's selector after
# the trial rollback demonstration; firmware still verifies its UKI signature.
mdel -i "$ESP_FS" ::/EFI/Linux/ozma-b+0-1.efi
mcopy -i "$ESP_FS" "$OUT/recovery-verify.efi" ::/EFI/Linux/ozma-recovery.efi
printf 'default ozma-recovery.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/loader-recovery.conf"
mcopy -o -i "$ESP_FS" "$OUT/loader-recovery.conf" ::/loader/loader.conf
boot_once recovery recovery '3b-app-result=recovery-value-ok'

# These boots use the same durable state disk and restarted Supervisor/broker,
# then challenge receipt recovery under a new instance and disabled continuity.
printf 'default ozma-different-instance.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/loader-different-instance.conf"
mcopy -o -i "$ESP_FS" "$OUT/loader-different-instance.conf" ::/loader/loader.conf
boot_once different-instance different '3b-app-result=different-instance-replay-outcome-uncertain'
printf 'default ozma-continuity-disabled.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/loader-continuity-disabled.conf"
mcopy -o -i "$ESP_FS" "$OUT/loader-continuity-disabled.conf" ::/loader/loader.conf
boot_once continuity-disabled disabled '3b-app-result=continuity-disabled-replay-outcome-uncertain'

echo 'result=passed Secure Boot trial/fallback with same test app instance seed, no-reply write, exact receipt retry, different-instance receipt denial, disabled-continuity uncertainty, status read, and generation-management action'
echo 'claim=development-signed app, synthetic instance continuity, and same-run test-signed A boot-evidence appraisal/SDK claim; no independent appraisal, production app identity, production boot authority, or kernel transport qualification'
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
echo "A_uki_sha256=$(sha256sum "$OUT/A-active.efi" | cut -d' ' -f1)"
echo "B_uki_sha256=$(sha256sum "$OUT/B-trial-write.efi" | cut -d' ' -f1)"
echo "recovery_uki_sha256=$(sha256sum "$OUT/recovery-verify.efi" | cut -d' ' -f1)"
echo "esp_sha256=$(sha256sum "$ESP" | cut -d' ' -f1)"
echo "vars_sha256=$(sha256sum "$VARS" | cut -d' ' -f1)"
echo "state_disk_sha256=$(sha256sum "$STATE_DISK" | cut -d' ' -f1)"
for label in seed trial1 rollback recovery different-instance continuity-disabled; do
  echo "${label}_log_sha256=$(sha256sum "$OUT/$label.qemu.log" | cut -d' ' -f1)"
done
for label in after-trial1 after-rollback; do
  echo "${label}_esp_listing_sha256=$(sha256sum "$OUT/$label.mdir" | cut -d' ' -f1)"
done
echo "loader_trial_default_sha256=$(sha256sum "$OUT/loader-after-seed.conf" | cut -d' ' -f1)"
python3 - "$ROOT" "$OUT" "$KERNEL" "$QEMU" "$OVMF_CODE" "$OVMF_VARS_TEMPLATE" "$SB_CERT" "$SYSTEMD_BOOT" "$UKI_STUB" "$OZMAD" "$SELECTOR_HELPER" "$APP" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

root, out, kernel, qemu, ovmf_code, ovmf_vars, cert, bootloader, stub, ozmad, selector_helper, app = map(pathlib.Path, sys.argv[1:])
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
    "update_selector_helper": file_record(selector_helper),
    "app": file_record(app),
    "app_manifest": file_record(out / "app-manifest.json"),
    "app_envelope": file_record(out / "app-envelope.json"),
    "status_profile": file_record(out / "status-profile.json"),
    "status_provider": {
        "classification": "simulated-development",
        "transport": "none",
        "qualification": "none",
        "runtime_observation": {
            "log_artifact": "rollback.qemu.log",
            "marker": "ozmad-broker: status_provider_classification=",
            "value": "simulated-development",
        },
    },
    "settings_continuity_core_policy": {**file_record(out / "settings-continuity-policy.json"), "guest_owner_uid": 0, "guest_mode": "0600"},
    "settings_continuity_disabled_policy": {**file_record(out / "settings-continuity-policy-disabled.json"), "guest_owner_uid": 0, "guest_mode": "0600"},
    "core_generation_trust_policy": {**file_record(out / "core-generation-trust.json"), "guest_owner_uid": 0, "guest_mode": "0600"},
    "app_signer_public_key": {"value": pathlib.Path(out / "app-public-key.txt").read_text().strip(), "classification": "ephemeral-development-signer"},
}
artifact_names = [
    "BOOTX64.EFI", "A-active.efi", "B-trial-write.efi", "recovery-verify.efi",
    "different-different-instance.efi", "disabled-continuity-disabled.efi",
    "A-active.initrd", "B-trial-write.initrd", "recovery-verify.initrd",
    "different-different-instance.initrd", "disabled-continuity-disabled.initrd",
    "boot.esp", "esp-partition.fat", "state.ext4", "vars.fd", "after-trial1.mdir", "after-rollback.mdir",
    "seed.qemu.log", "trial1.qemu.log", "rollback.qemu.log",
    "recovery.qemu.log", "different-instance.qemu.log", "continuity-disabled.qemu.log",
    "apps-A.json", "apps-B.json", "apps-recovery.json", "apps-different.json", "apps-disabled.json", "generation-management.json",
    "app-sign.log", "A-active.initrd", "B-trial-write.initrd", "recovery-verify.initrd",
    "settings-continuity-policy.json", "settings-continuity-policy-disabled.json",
    "loader-after-seed.conf", "loader-seed-expected.conf",
]
artifacts = {name: file_record(out / name) for name in artifact_names}
qemu_path = pathlib.Path(subprocess.run(["which", str(qemu)], check=True, text=True,
                                        stdout=subprocess.PIPE).stdout.strip())
rollback_log_text = (out / "rollback.qemu.log").read_text(errors="replace")
status_provider_marker = "ozmad-broker: status_provider_classification="
status_provider_lines = [line[len(status_provider_marker):] for line in rollback_log_text.splitlines() if line.startswith(status_provider_marker)]
if status_provider_lines != ["simulated-development"]:
    raise SystemExit("fallback guest did not report exactly one simulated-development status provider")
claim_prefix = "3b-fallback-boot-claim="
claim_lines = [line[len(claim_prefix):] for line in rollback_log_text.splitlines() if line.startswith(claim_prefix)]
outcome_prefix = "3b-update-outcome="
outcome_lines = [line[len(outcome_prefix):] for line in rollback_log_text.splitlines() if line.startswith(outcome_prefix)]
if len(claim_lines) != 1 or len(outcome_lines) != 1:
    raise SystemExit("fallback log must contain exactly one claim and Supervisor outcome report")
claim_value = json.loads(claim_lines[0])
outcome_value = json.loads(outcome_lines[0])
active_generation = next((g for g in claim_value.get("generations", []) if g.get("role") == "active"), {})
trial_generation = next((g for g in claim_value.get("generations", []) if g.get("id") == "trial-B"), {})
activation_transition = next((t for t in claim_value.get("transitions", []) if t.get("kind") == "activation"), {})
rollback_transition = next((t for t in claim_value.get("transitions", []) if t.get("kind") == "rollback"), {})
rollback_receipts = rollback_transition.get("receipts", [])
if len(rollback_receipts) != 1:
    raise SystemExit("fallback claim must have exactly one rollback receipt")
trial_outcome = outcome_value.get("trial_outcome", {})
fallback_claim = {
    "log_artifact": "rollback.qemu.log",
    "log_marker": claim_prefix,
    "active_generation": active_generation.get("id"),
    "activation_transition": activation_transition.get("id"),
    "rollback_transition": rollback_transition.get("id"),
    "rollback_receipt": rollback_receipts[0].get("id"),
    "qualification": "test-signed-model-only",
}
update_transaction_outcome = {
    "log_artifact": "rollback.qemu.log",
    "log_marker": outcome_prefix,
    "report_sha256": hashlib.sha256(outcome_lines[0].encode()).hexdigest(),
    "active_generation": outcome_value.get("active_generation"),
    "active_artifact_sha256": outcome_value.get("active_artifact_sha256"),
    "trial_generation": trial_outcome.get("generation_id"),
    "trial_artifact_sha256": trial_outcome.get("artifact_sha256"),
    "decision": trial_outcome.get("decision"),
    "boot_attempt_id": trial_outcome.get("boot_attempt_id"),
    "journal_revision": outcome_value.get("journal_revision"),
    "classification": outcome_value.get("classification"),
    "qualification": outcome_value.get("qualification"),
}
report = {
    "report_version": 2,
    "classification": "development-qemu-3b-cross-boot-app-settings",
    "evidence_level": "guest-tested",
    "qualification": "none",
    "result": "passed",
    "source": {
        "revision": subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                                    text=True, stdout=subprocess.PIPE).stdout.strip(),
        "worktree_dirty": bool(subprocess.run(["git", "-C", str(root), "status", "--porcelain"],
                                                check=True, text=True,
                                                stdout=subprocess.PIPE).stdout.strip()),
        "runner": file_record(out / "inputs/qemu-3b-joined-settings-e2e-smoke.sh"),
        "application_source": {"path": "core/ozmad/src/bin/qemu-3b-joined-settings-e2e.rs", "sha256": digest(root / "core/ozmad/src/bin/qemu-3b-joined-settings-e2e.rs")},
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
    "app_identity": {
        "app_id": "org.ozmaos.qemu.3b-joined-settings",
        "app_instance": "org.ozmaos.qemu.3b-joined-settings.instance",
        "owner": "owner:3b-qemu",
        "instance_continuity_authorized": True,
        "classification": "explicit-test-policy-input",
    },
    "fallback_boot_claim": fallback_claim,
    "update_transaction_outcome": update_transaction_outcome,
    "phase_results": [
        {"phase": "seed", "slot": "A", "app_action": "status read; committed r1/0x05", "result": "passed"},
        {"phase": "trial", "slot": "B", "app_action": "sent r2/0x06 request and closed without reading response", "result": "passed"},
        {"phase": "fallback", "slot": "A", "app_action": "exact retry recovered r2 receipt and value; status read, generation reconcile/inspect, test-signed A appraisal, and SDK claim passed", "result": "passed"},
        {"phase": "recovery", "slot": "recovery", "app_action": "read r2/0x06 and status after synthetic trial rejection", "result": "passed"},
        {"phase": "different-instance", "slot": "different", "app_action": "same request ID under a distinct app_instance returned outcome_uncertain", "result": "passed"},
        {"phase": "continuity-disabled", "slot": "disabled", "app_action": "same-instance replay with root continuity disabled returned outcome_uncertain", "result": "passed"},
    ],
    "limitations": [
        "provisional kernel and development Secure Boot test keys",
        "same app_id/instance settings continuity is explicitly authorized by a root-owned development catalog; signer and owner are test inputs, not production identity",
        "the distro snakeoil signing private key is used only to create these artifacts and is intentionally excluded from the uploaded report bundle",
        "the 3B guest app action is test-signed and uses a synthetic status provider; no production-authenticated identity, trusted health appraisal, boot authority, or revocation policy",
        "fallback A emits same-run test-signed synthetic BootEvidence appraisal and SDK claim; this is not independent appraisal or production authority",
        "QEMU restart evidence does not qualify physical power loss or production recovery",
        "different-instance and continuity-disabled phases verify receipt replay uncertainty; settings values remain scoped to app_id/namespace and are not claimed to be instance-private",
    ],
}
report_path = out / "3b-joined-settings-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"report_path={report_path}")
print(f"report_sha256={digest(report_path)}")
PY
echo "output_dir=$OUT"
