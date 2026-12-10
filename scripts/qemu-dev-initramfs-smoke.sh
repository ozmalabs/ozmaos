#!/usr/bin/env bash
set -euo pipefail

# Build and boot the development initramfs under QEMU. This is a bounded
# development smoke and does not qualify the kernel, image, or security path.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-dev-initramfs-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR

Set OZMA_QEMU_BOOT_SECONDS to change the observation window (default: 10).
The selected kernel is an arbitrary provisional development input.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-10}"
MEMORY="${OZMA_QEMU_MEMORY:-768}"
CPUS="${OZMA_QEMU_CPUS:-2}"
CPU_MODEL="${OZMA_QEMU_CPU:-max}"

[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || {
  echo 'OZMA_QEMU_BOOT_SECONDS must be a positive integer.' >&2
  exit 2
}
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
QEMU="$(command -v "$QEMU")"
command -v timeout >/dev/null || { echo 'missing required tool: timeout' >&2; exit 2; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

"$ROOT/scripts/build-qemu-dev-initramfs.sh" "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT"

QEMU_LOG="$OUT/qemu.log"
RUNNER="$(realpath "$0")"
set +e
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "$CPU_MODEL" -m "$MEMORY" -smp "$CPUS" \
  -kernel "$KERNEL" -initrd "$OUT/initramfs.cpio.gz" \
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
  'ozmad: reconcile generation=1 desired_workloads=0 workload_backend=unconfigured'
  'ozmad-broker: owner-UID read-only health socket ready'
)
for marker in "${markers[@]}"; do
  if ! grep -Fq "$marker" "$QEMU_LOG"; then
    echo "guest log missing expected marker: $marker" >&2
    cat "$QEMU_LOG" >&2
    exit 1
  fi
done

python3 - "$OUT" "$KERNEL" "$QEMU" "$BOOT_SECONDS" "$QEMU_STATUS" "$RUNNER" "$MEMORY" "$CPUS" "$CPU_MODEL" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

out = pathlib.Path(sys.argv[1]).resolve()
kernel = pathlib.Path(sys.argv[2]).resolve()
qemu = pathlib.Path(sys.argv[3]).resolve()
seconds = int(sys.argv[4])
status = int(sys.argv[5])
runner = pathlib.Path(sys.argv[6]).resolve()
memory = sys.argv[7]
cpus = sys.argv[8]
cpu_model = sys.argv[9]

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

provenance_path = out / "provenance.json"
provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
if provenance["inputs"]["kernel"]["sha256"] != digest(kernel):
    raise SystemExit("boot kernel does not match the kernel recorded in provenance")
if status != 124:
    raise SystemExit("guest boot did not end at the requested timeout")
qemu_version = subprocess.run([str(qemu), "--version"], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True).stdout.splitlines()[0]
log = out / "qemu.log"
report = {
    "report_version": 1,
    "classification": "development-only",
    "qualification": "none",
    "result": "passed",
    "provenance_sha256": digest(provenance_path),
    "runner_sha256": digest(runner),
    "kernel_sha256": digest(kernel),
    "qemu": {"path": str(qemu), "sha256": digest(qemu), "version": qemu_version},
    "qemu_arguments": [
        "-machine", "q35,accel=tcg", "-cpu", cpu_model, "-m", memory, "-smp", cpus,
        "-kernel", str(kernel), "-initrd", str(out / "initramfs.cpio.gz"),
        "-append", "console=ttyS0 panic=-1 rdinit=/init", "-nographic", "-no-reboot",
    ],
    "host_kernel": subprocess.run(["uname", "-sr"], check=True, stdout=subprocess.PIPE,
                                   text=True).stdout.strip(),
    "cpu_model": cpu_model,
    "observation_timeout_seconds": seconds,
    "qemu_exit_status": status,
    "expected_guest_markers": [
        "ozmaos-dev-initramfs: starting ozmad (development image)",
        "ozmad: supervisor role=forked-child",
        "ozmad: reconcile generation=1 desired_workloads=0 workload_backend=unconfigured",
        "ozmad-broker: owner-UID read-only health socket ready",
    ],
    "guest_log": {"path": log.name, "size_bytes": log.stat().st_size, "sha256": digest(log)},
}
report_path = out / "boot-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"guest_log_sha256={report['guest_log']['sha256']}")
print(f"boot_report_sha256={digest(report_path)}")
print("result=passed development initramfs QEMU boot smoke")
print("qualification=none")
PY
