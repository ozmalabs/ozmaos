#!/usr/bin/env bash
set -euo pipefail
umask 077

# Development-only signed app smoke for config-gated admitted native workloads.
# Both boots provide the bounded app-launch backend and budget. The positive
# catalog grants workload routes; the negative catalog withholds those grants
# and verifies the app cannot use the optional workload capabilities.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-runtime-admitted-workload-e2e-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR

The kernel, Supervisor, and BusyBox are provisional development inputs.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
TARGET="x86_64-unknown-linux-musl"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-30}"

[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'OZMA_QEMU_BOOT_SECONDS must be positive.' >&2; exit 2; }
for tool in "$QEMU" cargo cpio gzip timeout sha256sum python3 install find sort touch realpath; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
QEMU="$(command -v "$QEMU")"
for input in "$KERNEL" "$OZMAD" "$BUSYBOX"; do
  [[ -f "$input" && -r "$input" ]] || { echo "input is not a readable file: $input" >&2; exit 2; }
done

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-admitted-workload-e2e.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
BUILD_TARGET_DIR="${OZMA_QEMU_CARGO_TARGET_DIR:-$WORK/cargo-target}"
BUILD_STARTED=$SECONDS
RUSTFLAGS='-C target-feature=+crt-static' cargo build \
  --target-dir "$BUILD_TARGET_DIR" \
  --manifest-path "$ROOT/Cargo.toml" -p ozmad --release \
  --target "$TARGET" --features qemu-smoke \
  --bin qemu-runtime-admitted-workload-e2e
APP="$BUILD_TARGET_DIR/$TARGET/release/qemu-runtime-admitted-workload-e2e"
APP_SHA256="$(sha256sum "$APP" | cut -d ' ' -f 1)"
BUILD_SECONDS=$((SECONDS - BUILD_STARTED))
INITRAMFS_STARTED=$SECONDS
"$ROOT/scripts/build-qemu-dev-initramfs.sh" "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT/base"
INITRAMFS_SECONDS=$((SECONDS - INITRAMFS_STARTED))

SIGNING_STARTED=$SECONDS
MANIFEST="$WORK/app-manifest.json"
KEY="$WORK/app-signing.key"
ENVELOPE="$WORK/app-envelope.json"
python3 - "$MANIFEST" <<'PY'
import json
import pathlib
import sys

pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-admitted-workload-e2e",
    "required_capabilities": [],
    "optional_capabilities": [
        "org.ozma.status.read",
        "org.ozma.workload.submit",
        "org.ozma.workload.get",
        "org.ozma.workload.stop",
    ],
    "settings": None,
    "max_log_bytes": 4096,
}, sort_keys=True) + "\n", encoding="utf-8")
PY
PUBLIC_LINE="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- keygen-ml-dsa "$KEY")"
PUBLIC_KEY="$(sed -n 's/^public_key_hex=//p' <<<"$PUBLIC_LINE")"
[[ "$PUBLIC_KEY" =~ ^[[:xdigit:]]{3904}$ ]] || { echo 'signer CLI did not report a ML-DSA-65 public key' >&2; exit 1; }
SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$MANIFEST" "$APP" "$KEY" "$ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$SIGN_OUTPUT"
SIGNING_SECONDS=$((SECONDS - SIGNING_STARTED))

POSITIVE_SETUP_SECONDS=0
POSITIVE_QEMU_SECONDS=0
NEGATIVE_SETUP_SECONDS=0
NEGATIVE_QEMU_SECONDS=0

run_guest() {
  local mode="$1"
  local setup_started=$SECONDS
  local rootfs="$WORK/rootfs-$mode"
  local log="$OUT/qemu-admitted-workload-$mode.log"
  local expected_marker
  if [[ "$mode" == positive ]]; then
    expected_marker='ozma-admitted-workload-e2e: storage-exclusive-conflict-stop-reclaim-passed'
  else
    expected_marker='ozma-admitted-workload-e2e: workload-grant-submit-denied'
  fi

  mkdir -p "$rootfs"
  gzip --decompress --stdout "$OUT/base/initramfs.cpio.gz" |
    (cd "$rootfs" && cpio --quiet --extract --make-directories --no-absolute-filenames)
  chmod 0755 "$rootfs"
  mkdir -p "$rootfs/etc/ozma" "$rootfs/var/lib/ozma" "$rootfs/tmp"
  if [[ "$mode" == positive ]]; then
    mkdir -p "$rootfs/storage"
  fi
  chmod 0755 "$rootfs/etc" "$rootfs/etc/ozma"
  chmod 0700 "$rootfs/var/lib/ozma"
  chmod 1777 "$rootfs/tmp"
  install -m 0555 "$APP" "$rootfs/bin/qemu-runtime-admitted-workload-e2e"

  python3 - "$rootfs/etc/ozma/apps-v1.json" "$PUBLIC_KEY" "$ENVELOPE" "$mode" <<'PY'
import json
import pathlib
import sys

catalog_path = pathlib.Path(sys.argv[1])
public_key = sys.argv[2]
envelope = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
mode = sys.argv[4]
catalog = {
    "format": 1,
    "signer_algorithm": "ml-dsa-65-v1",
    "signer_public_key_hex": public_key,
    "uid_range_start": 61000,
    "uid_range_end": 61100,
    "limits": {
        "cpu_quota_us": 50000,
        "cpu_period_us": 100000,
        "memory_max_bytes": 67108864,
        "pids_max": 8,
    },
    "replay_capacity": 32,
    "apps": [{
        "app_id": "org.ozmaos.qemu-admitted-workload-e2e",
        "executable": "/bin/qemu-runtime-admitted-workload-e2e",
        "executable_sha256": "".join(f"{byte:02x}" for byte in envelope["executable_sha256"]),
        "arguments": ["--expect-denied"] if mode == "negative" else [],
        "environment": {},
        "manifest": envelope,
        "allowed_operations": ["health", "workload_submit", "workload_get", "workload_stop"] if mode == "positive" else ["health"],
        "owner": "owner:qemu-admitted-workload-e2e",
        "app_instance": "org.ozmaos.qemu-admitted-workload-e2e.initramfs",
        "settings": None,
        "autostart": True,
    }],
}
catalog_path.write_text(json.dumps(catalog, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
catalog_path.chmod(0o600)
PY

  python3 - "$rootfs/etc/ozma/workload-backend.json" "$APP_SHA256" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
path.write_text(json.dumps({
    "format": 1,
    "enabled": True,
    "uid_range": {"start": 62000, "end": 62100},
    "limits": {
        "cpu_quota_us": 10000,
        "cpu_period_us": 100000,
        "memory_max_bytes": 67108864,
        "pids_max": 1,
    },
    "artifacts": [{
        "digest": sys.argv[2],
        "executable": "/bin/qemu-runtime-admitted-workload-e2e",
        "arguments": ["--workload-child"],
        "environment": {},
    }],
}, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
    python3 - "$rootfs/etc/ozma/resource-budget.json" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
path.write_text(json.dumps({
    # The autostart app holds 500 CPU-millis from its catalog limits. The
    # admitted workload needs another 100; leave bounded room for both.
    "cpu_quota_us": 1000000,
    "cpu_period_us": 1000000,
    "memory_max_bytes": 268435456,
    "pids_max": 16,
}, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
python3 - "$rootfs/etc/ozma/apps-v1.json" "$rootfs/etc/ozma/resource-budget.json" "$rootfs/etc/ozma/workload-backend.json" <<'PY'
import json
import pathlib
import sys

catalog = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
budget = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
backend = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
limits = catalog["limits"]
per_app_cpu = (limits["cpu_quota_us"] * 1000 + limits["cpu_period_us"] - 1) // limits["cpu_period_us"]
app_cpu = per_app_cpu * sum(bool(app["autostart"]) for app in catalog["apps"])
workload_limits = backend["limits"]
workload_cpu = (workload_limits["cpu_quota_us"] * 1000 + workload_limits["cpu_period_us"] - 1) // workload_limits["cpu_period_us"]
if workload_cpu > 100 or workload_limits["memory_max_bytes"] > 67108864 or workload_limits["pids_max"] > 1:
    raise SystemExit("native workload backend limits exceed the trusted admission claims")
capacity = budget["cpu_quota_us"] * 1000 // budget["cpu_period_us"]
if capacity < app_cpu + workload_cpu:
    raise SystemExit(
        f"CPU budget {capacity}m cannot cover autostart apps {app_cpu}m "
        f"plus admitted workload {workload_cpu}m"
    )
PY
    python3 - "$rootfs/etc/ozma/workload-storage-scopes.json" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
owner = "owner:qemu-admitted-workload-e2e"
entries = [
    {
        "owner": owner,
        "workload_id": workload_id,
        "accounting_pool_id": "qemu-pool",
        "volume_id": "qemu-exclusive-volume",
        "maximum_storage_claim_bytes": 65536,
        "storage_claim_bytes": 4096,
    }
    for workload_id in ("app.workload.e2e", "app.workload.e2e.conflict")
]
path.write_text(json.dumps({"format": 1, "entries": entries}, sort_keys=True,
                           separators=(",", ":")) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
  if [[ "$mode" == positive ]]; then
    python3 - "$rootfs/etc/ozma/storage-pools.json" <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
path.write_text(json.dumps({
    "format": 1,
    "pools": [{
        "accounting_pool_id": "qemu-pool",
        "mountpoint": "/storage",
        "reserved_headroom_bytes": 1048576,
        "max_observation_age_ms": 600000,
    }],
}, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
path.chmod(0o600)
PY
  fi

  cat > "$rootfs/init" <<INIT
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup /var/lib/ozma
if [ '$mode' = positive ]; then
  mount -t tmpfs -o size=64m tmpfs /storage || exit 1
fi
echo 'ozmaos-admitted-workload-e2e: starting ozmad mode=$mode'
(
  tries=0
  while [ "\$tries" -lt 20 ]; do
    if [ -r /tmp/ozma-admitted-workload-result ]; then
      if /bin/busybox grep -Fxq '$([[ "$mode" == positive ]] && echo storage-exclusive-conflict-stop-reclaim-passed || echo capability-denied)' /tmp/ozma-admitted-workload-result; then
        echo '$expected_marker'
        /bin/busybox poweroff -f
        exit 0
      fi
      echo 'ozma-admitted-workload-e2e: app-result-failed'
      /bin/busybox cat /tmp/ozma-admitted-workload-result
      exit 1
    fi
    /bin/sleep 1
    tries=\$((tries + 1))
  done
  echo 'ozma-admitted-workload-e2e: root-monitor-timeout'
) &
exec /bin/ozmad
INIT
  chmod 0755 "$rootfs/init"

  find "$rootfs" -exec touch -h -d '@0' {} +
  (
    cd "$rootfs"
    find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc \
      --reproducible --owner=0:0 > "$OUT/initramfs-admitted-workload-$mode.cpio"
  )
  gzip --no-name --best --stdout "$OUT/initramfs-admitted-workload-$mode.cpio" > "$OUT/initramfs-admitted-workload-$mode.cpio.gz"
  local setup_seconds=$((SECONDS - setup_started))
  local qemu_started=$SECONDS

  set +e
  timeout "${BOOT_SECONDS}s" "$QEMU" \
    -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-1024}" -smp "${OZMA_QEMU_CPUS:-2}" \
    -kernel "$KERNEL" -initrd "$OUT/initramfs-admitted-workload-$mode.cpio.gz" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
    > "$log" 2>&1
  local qemu_status=$?
  set -e
  local qemu_seconds=$((SECONDS - qemu_started))
  if [[ "$qemu_status" -ne 0 ]]; then
    echo "QEMU ($mode) exited with status $qemu_status (expected guest shutdown after scenario completion)." >&2
    cat "$log" >&2
    return 1
  fi
  grep -Fq "$expected_marker" "$log" || {
    echo "guest log missing marker: $expected_marker" >&2
    cat "$log" >&2
    return 1
  }
  case "$mode" in
    positive)
      POSITIVE_SETUP_SECONDS=$setup_seconds
      POSITIVE_QEMU_SECONDS=$qemu_seconds
      ;;
    negative)
      NEGATIVE_SETUP_SECONDS=$setup_seconds
      NEGATIVE_QEMU_SECONDS=$qemu_seconds
      ;;
  esac
}

run_guest positive
run_guest negative

python3 - "$OUT" "$KERNEL" "$OZMAD" "$BUSYBOX" "$APP" "$QEMU" "$BOOT_SECONDS" "$0" \
  "$BUILD_SECONDS" "$INITRAMFS_SECONDS" "$SIGNING_SECONDS" \
  "$POSITIVE_SETUP_SECONDS" "$POSITIVE_QEMU_SECONDS" \
  "$NEGATIVE_SETUP_SECONDS" "$NEGATIVE_QEMU_SECONDS" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

out, kernel, ozmad, busybox, app, qemu, seconds, runner = sys.argv[1:9]
phase_seconds = dict(zip((
    "cargo_build", "base_initramfs_build", "signing_and_catalog_setup",
    "positive_initramfs_setup", "positive_qemu", "negative_initramfs_setup",
    "negative_qemu",
), map(int, sys.argv[9:16])))
out, kernel, ozmad, busybox, app, qemu, runner = map(pathlib.Path, (out, kernel, ozmad, busybox, app, qemu, runner))

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

qemu_version = subprocess.run([str(qemu), "--version"], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.splitlines()[0]
reports = {}
for mode in ("positive", "negative"):
    log = out / f"qemu-admitted-workload-{mode}.log"
    reports[mode] = {
        "initramfs_sha256": digest(out / f"initramfs-admitted-workload-{mode}.cpio.gz"),
        "guest_log_sha256": digest(log),
        "guest_log_size_bytes": log.stat().st_size,
    }
report = {
    "report_version": 1,
    "classification": "development-only",
    "qualification": "none",
    "result": "passed",
    "runner_sha256": digest(runner),
    "app_sha256": digest(app),
    "inputs": {
        "kernel_sha256": digest(kernel),
        "ozmad_sha256": digest(ozmad),
        "busybox_sha256": digest(busybox),
    },
    "qemu": {"path": str(qemu), "sha256": digest(qemu), "version": qemu_version},
    "observation_timeout_seconds_per_boot": int(seconds),
    "phase_seconds": phase_seconds,
    "app_id": "org.ozmaos.qemu-admitted-workload-e2e",
    "artifact_digest_bound_to_signed_app": True,
    "positive_storage_exclusive_lifecycle": reports["positive"],
    "negative_catalog_grant_denial": reports["negative"],
    "storage_claim_source": "root-owned workload storage scope config",
    "storage_claim_enforcement": "observe_only; no filesystem quota is enforced",
    "storage_capacity_source": "read-only statvfs of guest-local development tmpfs",
}
report_path = out / "runtime-admitted-workload-e2e-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"positive_guest_log_sha256={reports['positive']['guest_log_sha256']}")
print(f"negative_guest_log_sha256={reports['negative']['guest_log_sha256']}")
print(f"report_sha256={digest(report_path)}")
print("result=passed signed admitted-workload exclusive storage conflict/stop/reclaim QEMU smoke")
print("negative_result=passed workload submit denied without a catalog grant")
print("storage_claim_enforcement=observe_only; qualification=none")
print("qualification=none")
PY
