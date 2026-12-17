#!/usr/bin/env bash
set -euo pipefail
umask 077

# Development-only QEMU smoke for the root-owned runtime app catalog. It
# proves one configured app completed manifest verification, digest checking,
# cgroup placement, session binding and the pre-exec release path. It does not
# qualify a kernel, image, signer lifecycle, or production app sandbox.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-runtime-app-catalog-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR

Set OZMA_QEMU_BOOT_SECONDS to change the observation window (default: 30).
The kernel and base initramfs remain provisional development inputs.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-30}"
MEMORY="${OZMA_QEMU_MEMORY:-1024}"
CPUS="${OZMA_QEMU_CPUS:-2}"

[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || {
  echo 'OZMA_QEMU_BOOT_SECONDS must be a positive integer.' >&2
  exit 2
}
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
command -v timeout >/dev/null || { echo 'missing required tool: timeout' >&2; exit 2; }
command -v cpio >/dev/null || { echo 'missing required tool: cpio' >&2; exit 2; }
command -v gzip >/dev/null || { echo 'missing required tool: gzip' >&2; exit 2; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
QEMU="$(command -v "$QEMU")"

for input in "$KERNEL" "$OZMAD" "$BUSYBOX"; do
  [[ -f "$input" && -r "$input" ]] || { echo "input is not a readable file: $input" >&2; exit 2; }
done

"$ROOT/scripts/build-qemu-dev-initramfs.sh" "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT/base"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-app-catalog-smoke.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
ROOTFS="$WORK/rootfs"
mkdir -p "$ROOTFS"
gzip --decompress --stdout "$OUT/base/initramfs.cpio.gz" |
  (cd "$ROOTFS" && cpio --quiet --extract --make-directories --no-absolute-filenames)

# The supervisor's app-host state must be private, and the packaged catalog
# must be root-owned/readable only by root after the cpio owner normalization.
mkdir -p "$ROOTFS/etc/ozma"
chmod 0755 "$ROOTFS/etc" "$ROOTFS/etc/ozma"
mkdir -p "$ROOTFS/var/lib/ozma"
chmod 0700 "$ROOTFS/var/lib/ozma"
# The trusted launcher rejects all write bits on app executables, including
# root-owner write permission. PID1 and initramfs helpers need execute only.
chmod 0555 "$ROOTFS/bin/busybox"

MANIFEST="$WORK/app-manifest.json"
KEY="$WORK/app-signing.key"
ENVELOPE="$WORK/app-envelope.json"
python3 - "$MANIFEST" <<'PY'
import json
import pathlib
import sys

pathlib.Path(sys.argv[1]).write_text(json.dumps({
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-app-host-smoke",
    # Status is not configured in this catalog smoke. Keep it optional so the
    # runtime can omit it while granting only the independent health route.
    "required_capabilities": [],
    "optional_capabilities": ["org.ozma.status.read"],
    "settings": None,
    "max_log_bytes": 4096,
}, sort_keys=True) + "\n", encoding="utf-8")
PY

PUBLIC_LINE="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- keygen-ml-dsa "$KEY")"
PUBLIC_KEY="$(sed -n 's/^public_key_hex=//p' <<<"$PUBLIC_LINE")"
[[ "$PUBLIC_KEY" =~ ^[[:xdigit:]]{3904}$ ]] || { echo 'signer CLI did not report a ML-DSA-65 public key' >&2; exit 1; }
SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$MANIFEST" "$BUSYBOX" "$KEY" "$ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$SIGN_OUTPUT"

python3 - "$ROOTFS/etc/ozma/apps-v1.json" "$PUBLIC_KEY" "$ENVELOPE" "$ROOT" <<'PY'
import json
import pathlib
import sys

catalog_path = pathlib.Path(sys.argv[1])
public_key = sys.argv[2]
envelope = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
sys.path.insert(0, sys.argv[4])
from scripts.qemu_app_admission_fixture import QEMU_APP_LIMITS, QEMU_UID_RANGE
catalog = {
    "format": 1,
    "signer_algorithm": "ml-dsa-65-v1",
    "signer_public_key_hex": public_key,
    "uid_range_start": QEMU_UID_RANGE["start"],
    "uid_range_end": QEMU_UID_RANGE["end"],
    "limits": QEMU_APP_LIMITS,
    "replay_capacity": 32,
    "apps": [{
        "app_id": "org.ozmaos.qemu-app-host-smoke",
        "executable": "/bin/busybox",
        "executable_sha256": "".join(f"{byte:02x}" for byte in envelope["executable_sha256"]),
        "arguments": ["sleep", "60"],
        "environment": {},
        "manifest": envelope,
        "allowed_operations": ["health"],
        "owner": "owner:qemu-smoke",
        "app_instance": "org.ozmaos.qemu-app-host-smoke@initramfs",
        "settings": None,
        "autostart": True,
    }],
}
catalog_path.write_text(json.dumps(catalog, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
catalog_path.chmod(0o600)
PY

# Catalog apps require the same explicit hard resource admission inputs as the
# isolated StatusRead runner. The finite resource budget and catalog limits
# bound this app; the native backend selects the local cgroup-backed provider
# path and does not configure O1 authority.
python3 - "$ROOTFS" "$ROOT" <<'PY'
import pathlib
import sys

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

find "$ROOTFS" -exec touch -h -d '@0' {} +
(
  cd "$ROOTFS"
  find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc \
    --reproducible --owner=0:0 > "$OUT/initramfs-app-catalog.cpio"
)
gzip --no-name --best --stdout "$OUT/initramfs-app-catalog.cpio" > "$OUT/initramfs-app-catalog.cpio.gz"

QEMU_LOG="$OUT/qemu-app-catalog.log"
RUNNER="$(realpath "$0")"
set +e
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "$MEMORY" -smp "$CPUS" \
  -kernel "$KERNEL" -initrd "$OUT/initramfs-app-catalog.cpio.gz" \
  -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
  > "$QEMU_LOG" 2>&1
QEMU_STATUS=$?
set -e

if [[ "$QEMU_STATUS" -ne 124 ]]; then
  echo "QEMU exited with status $QEMU_STATUS (expected observation timeout)." >&2
  cat "$QEMU_LOG" >&2
  exit 1
fi

markers=(
  'ozmaos-dev-initramfs: starting ozmad (development image)'
  'ozmad: supervisor role=forked-child'
  'ozmad: reconcile generation=1 desired_workloads=0 workload_backend=native_process_cgroup_v2'
  'ozmad-app-host: catalog validation passed; autostart launch returned success'
  'org.ozmaos.qemu-app-host-smoke pid='
  'ozmad-broker: owner-UID read-only health socket ready; app access follows catalog and session policy'
)
for marker in "${markers[@]}"; do
  if ! grep -Fq "$marker" "$QEMU_LOG"; then
    echo "guest log missing expected marker: $marker" >&2
    cat "$QEMU_LOG" >&2
    exit 1
  fi
done

python3 - "$OUT" "$KERNEL" "$OZMAD" "$BUSYBOX" "$QEMU" \
  "$ROOTFS/etc/ozma/apps-v1.json" "$ROOTFS/etc/ozma/workload-backend.json" \
  "$ROOTFS/etc/ozma/resource-budget.json" "$BOOT_SECONDS" "$QEMU_STATUS" \
  "$RUNNER" "$MEMORY" "$CPUS" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

out, kernel, ozmad, busybox, qemu, catalog, workload_backend, resource_budget = map(
    lambda v: pathlib.Path(v).resolve(), sys.argv[1:9]
)
seconds, status = int(sys.argv[9]), int(sys.argv[10])
runner = pathlib.Path(sys.argv[11]).resolve()
memory, cpus = sys.argv[12:14]

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

qemu_version = subprocess.run([str(qemu), "--version"], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True).stdout.splitlines()[0]
log = out / "qemu-app-catalog.log"
report = {
    "report_version": 1,
    "classification": "development-only",
    "qualification": "none",
    "result": "passed",
    "runner_sha256": digest(runner),
    "inputs": {
        "kernel_sha256": digest(kernel),
        "ozmad_sha256": digest(ozmad),
        "busybox_sha256": digest(busybox),
        "catalog_sha256": digest(catalog),
        "workload_backend_sha256": digest(workload_backend),
        "resource_budget_sha256": digest(resource_budget),
        "initramfs_sha256": digest(out / "initramfs-app-catalog.cpio.gz"),
    },
    "qemu": {
        "path": str(qemu),
        "sha256": digest(qemu),
        "version": qemu_version,
        "memory_mib": memory,
        "cpus": cpus,
    },
    "observation_timeout_seconds": seconds,
    "qemu_exit_status": status,
    "app_id": "org.ozmaos.qemu-app-host-smoke",
    "expected_launch_marker": "ozmad-app-host: catalog validation passed; autostart launch returned success",
    "guest_log": {
        "path": log.name,
        "size_bytes": log.stat().st_size,
        "sha256": digest(log),
    },
}
report_path = out / "runtime-app-catalog-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                       encoding="utf-8")
print(f"catalog_sha256={report['inputs']['catalog_sha256']}")
print(f"guest_log_sha256={report['guest_log']['sha256']}")
print(f"report_sha256={digest(report_path)}")
print("result=passed development runtime app catalog QEMU smoke")
print("qualification=none")
PY
