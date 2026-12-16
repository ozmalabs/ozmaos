#!/usr/bin/env bash
set -euo pipefail
umask 077

# Development-only signed app smoke for explicitly configured local generation
# management. Boots once without config and once with root-owned local policy.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  echo 'Usage: scripts/qemu-generation-management-e2e-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR' >&2
  exit 2
fi
KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-15}"
MEMORY="${OZMA_QEMU_MEMORY:-1024}"
CPUS="${OZMA_QEMU_CPUS:-2}"
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'OZMA_QEMU_BOOT_SECONDS must be positive.' >&2; exit 2; }
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
QEMU="$(command -v "$QEMU")"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ozma-generation-e2e.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
BUILD_TARGET_DIR="${OZMA_QEMU_TARGET_DIR:-$OUT/cargo-target}"
RUSTFLAGS='-C target-feature=+crt-static' cargo build --target-dir "$BUILD_TARGET_DIR" \
  --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target x86_64-unknown-linux-musl \
  --features qemu-smoke --bin qemu-generation-management-e2e
APP="$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/qemu-generation-management-e2e"
"$ROOT/scripts/build-qemu-dev-initramfs.sh" "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT/base"

MANIFEST="$WORK/app-manifest.json"
KEY="$WORK/app-signing.key"
ENVELOPE="$WORK/app-envelope.json"
STATUS_CONFIG="$WORK/status-profile.json"
python3 - "$MANIFEST" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-generation-management",
    "required_capabilities": [
        "org.ozma.status.read",
        "org.ozma.app.settings.private",
    ],
    "optional_capabilities": ["org.ozma.generation.manage"],
    "settings": {
        "namespace": "org.ozmaos.qemu-generation-management.private",
        "max_value_bytes": 128,
    },
    "max_log_bytes": 1024,
}, sort_keys=True) + "\n", encoding="utf-8")
PY
python3 - "$STATUS_CONFIG" <<'PY'
import json, pathlib, sys, time
path = pathlib.Path(sys.argv[1])
config = {
    "format": 1,
    "enabled": True,
    "profile": "org.ozma.indicators/1",
    "generation": 4,
    "sequence": 9,
    "captured_at_ms": time.time_ns() // 1_000_000,
    "flags_v1": [0x05],
    "max_age_ms": 300_000,
}
path.write_text(json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
PUBLIC_LINE="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- keygen-ml-dsa "$KEY")"
PUBLIC_KEY="$(sed -n 's/^public_key_hex=//p' <<<"$PUBLIC_LINE")"
SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$MANIFEST" "$APP" "$KEY" "$ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$SIGN_OUTPUT"
install -m 0555 "$APP" "$OUT/qemu-generation-management-e2e-app"
install -m 0600 "$MANIFEST" "$OUT/app-manifest.json"
install -m 0600 "$ENVELOPE" "$OUT/app-envelope.json"
install -m 0600 "$STATUS_CONFIG" "$OUT/status-profile.json"

for scenario in missing enabled; do
  ROOTFS="$WORK/rootfs-$scenario"
  mkdir -p "$ROOTFS"
  gzip --decompress --stdout "$OUT/base/initramfs.cpio.gz" |
    (cd "$ROOTFS" && cpio --quiet --extract --make-directories --no-absolute-filenames)
  chmod 0755 "$ROOTFS"
  mkdir -p "$ROOTFS/etc/ozma" "$ROOTFS/var/lib/ozma"
  chmod 0755 "$ROOTFS/etc" "$ROOTFS/etc/ozma"
  chmod 0700 "$ROOTFS/var/lib/ozma"
  install -m 0555 "$APP" "$ROOTFS/bin/qemu-generation-management-e2e"
  install -m 0600 "$STATUS_CONFIG" "$ROOTFS/etc/ozma/status-profile.json"
  python3 - "$ROOTFS/etc/ozma/apps-v1.json" "$PUBLIC_KEY" "$ENVELOPE" "$scenario" <<'PY'
import json, pathlib, sys
out, key, envelope_path, scenario = sys.argv[1:]
envelope = json.loads(pathlib.Path(envelope_path).read_text(encoding="utf-8"))
catalog = {
    "format": 1,
    "signer_algorithm": "ml-dsa-65-v1",
    "signer_public_key_hex": key,
    "uid_range_start": 61000,
    "uid_range_end": 61010,
    "limits": {"cpu_quota_us": 50000, "cpu_period_us": 100000,
               "memory_max_bytes": 67108864, "pids_max": 8},
    "replay_capacity": 8,
    "apps": [{
        "app_id": "org.ozmaos.qemu-generation-management",
        "executable": "/bin/qemu-generation-management-e2e",
        "executable_sha256": "".join(f"{byte:02x}" for byte in envelope["executable_sha256"]),
        "arguments": [scenario], "environment": {}, "manifest": envelope,
        "allowed_operations": ["health", "status_read", "settings_get", "settings_put",
                               "generation_management_reconcile",
                               "generation_management_inspect", "generation_management_cancel",
                               "generation_management_release"],
        "owner": "owner:generation-qemu",
        "app_instance": "org.ozmaos.qemu-generation-management.initramfs",
        "settings": {
            "namespace": "org.ozmaos.qemu-generation-management.private",
            "limits": {"max_value_bytes": 128, "max_total_bytes": 512},
            "instance_continuity_authorized": False,
        },
        "autostart": True,
    }],
}
path = pathlib.Path(out)
path.write_text(json.dumps(catalog, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
  install -m 0600 "$ROOTFS/etc/ozma/apps-v1.json" "$OUT/apps-$scenario.json"
  if [[ "$scenario" == enabled ]]; then
    cat > "$ROOTFS/etc/ozma/generation-management.json" <<'CONFIG'
{"format":1,"enabled":true,"owner":"owner:generation-qemu","app_instance":"org.ozmaos.qemu-generation-management.initramfs","initial_generation":4,"plan_revision":"plan-qemu","disposition":"cutover"}
CONFIG
    chmod 0600 "$ROOTFS/etc/ozma/generation-management.json"
    install -m 0600 "$ROOTFS/etc/ozma/generation-management.json" "$OUT/generation-management.json"
  fi
  cat > "$ROOTFS/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup /var/lib/ozma
(
  tries=0
  while [ "$tries" -lt 22 ]; do
    if /bin/busybox test -f /tmp/generation-management-passed; then
      echo 'ozmaos-generation-e2e: signed app generation-management scenario passed'
      echo 'ozmaos-generation-e2e: status_read and private settings roundtrip passed in the same signed app session'
      case "$(/bin/busybox cat /tmp/generation-management-passed)" in
        enabled) echo 'ozmaos-generation-e2e: reconcile, inspect, exact replay, release, and root-policy disposition passed' ;;
        missing) echo 'ozmaos-generation-e2e: generation routes denied without opt-in config' ;;
        *) echo 'ozmaos-generation-e2e: invalid completion marker' ; exit 1 ;;
      esac
      exit 0
    fi
    if /bin/busybox test -f /tmp/generation-management-failed; then
      echo -n 'ozmaos-generation-e2e: app failed: '
      /bin/busybox cat /tmp/generation-management-failed
      exit 1
    fi
    /bin/sleep 1
    tries=$((tries + 1))
  done
  echo 'ozmaos-generation-e2e: timed out waiting for app completion'
) &
exec /bin/ozmad
INIT
  chmod 0755 "$ROOTFS/init"
  find "$ROOTFS" -exec touch -h -d '@0' {} +
  (cd "$ROOTFS" && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --owner=0:0 > "$OUT/initramfs-generation-$scenario.cpio")
  gzip --no-name --best --stdout "$OUT/initramfs-generation-$scenario.cpio" > "$OUT/initramfs-generation-$scenario.cpio.gz"
  LOG="$OUT/qemu-generation-$scenario.log"
  set +e
  timeout "${BOOT_SECONDS}s" "$QEMU" -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "$MEMORY" -smp "$CPUS" \
    -kernel "$KERNEL" -initrd "$OUT/initramfs-generation-$scenario.cpio.gz" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot > "$LOG" 2>&1
  status=$?
  set -e
  [[ "$status" -eq 124 ]] || { echo "QEMU $scenario exited with status $status" >&2; cat "$LOG" >&2; exit 1; }
  grep -Fq 'ozmad-app-host: catalog validation passed; autostart launch returned success app_id=org.ozmaos.qemu-generation-management' "$LOG"
  grep -Fq 'ozmaos-generation-e2e: signed app generation-management scenario passed' "$LOG"
  grep -Fq 'ozmaos-generation-e2e: status_read and private settings roundtrip passed in the same signed app session' "$LOG"
  if [[ "$scenario" == enabled ]]; then
    grep -Fq 'reconcile, inspect, exact replay, release, and root-policy disposition passed' "$LOG"
  else
    grep -Fq 'generation routes denied without opt-in config' "$LOG"
  fi
done

python3 - "$ROOT" "$OUT" "$KERNEL" "$OZMAD" "$BUSYBOX" "$APP" "$QEMU" "$BOOT_SECONDS" <<'PY'
import hashlib, json, pathlib, subprocess, sys
root, out, kernel, ozmad, busybox, app, qemu = map(lambda p: pathlib.Path(p).resolve(), sys.argv[1:8])
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
report = {
    "report_version": 1, "classification": "development-only", "qualification": "none",
    "result": "passed", "kernel_sha256": digest(kernel), "ozmad_sha256": digest(ozmad),
    "busybox_sha256": digest(busybox), "app_sha256": digest(app),
    "qemu_version": subprocess.run([str(qemu), "--version"], check=True, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.splitlines()[0],
    "observation_timeout_seconds": int(sys.argv[8]),
    "source_sha256": {
        "core/ozmad/src/bin/qemu-generation-management-e2e.rs": digest(root / "core/ozmad/src/bin/qemu-generation-management-e2e.rs"),
        "scripts/qemu-generation-management-e2e-smoke.sh": digest(root / "scripts/qemu-generation-management-e2e-smoke.sh"),
    },
    "scenarios": {},
}
for scenario in ("missing", "enabled"):
    log = out / f"qemu-generation-{scenario}.log"
    initramfs = out / f"initramfs-generation-{scenario}.cpio.gz"
    report["scenarios"][scenario] = {
        "log_sha256": digest(log), "initramfs_sha256": digest(initramfs),
        "log_path": log.name,
        "catalog_sha256": digest(out / f"apps-{scenario}.json"),
    }
report["joined_scope"] = [
    "status_read",
    "private_settings_put_get",
    "generation_reconcile_inspect_replay_release",
]
report["artifacts"] = {
    "signed_app_sha256": digest(out / "qemu-generation-management-e2e-app"),
    "manifest_sha256": digest(out / "app-manifest.json"),
    "envelope_sha256": digest(out / "app-envelope.json"),
    "status_config_sha256": digest(out / "status-profile.json"),
    "generation_config_sha256": digest(out / "generation-management.json"),
}
report_path = out / "generation-management-qemu-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"report_sha256={digest(report_path)}")
print("result=passed joined signed QEMU status/settings/generation-management smoke")
print("qualification=none")
PY
