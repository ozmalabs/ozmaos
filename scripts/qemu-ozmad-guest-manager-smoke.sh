#!/usr/bin/env bash
set -euo pipefail
umask 022

# Runs the Rust QemuGuestManager against arbitrary provisional guest inputs.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  echo 'Usage: scripts/qemu-ozmad-guest-manager-smoke.sh QEMU PROVISIONAL_KERNEL INITRAMFS OUTPUT_DIR' >&2
  exit 2
fi
QEMU="$(realpath "$1")"
KERNEL="$(realpath "$2")"
INITRAMFS="$(realpath "$3")"
OUT="$(realpath -m "$4")"
for input in "$QEMU" "$KERNEL" "$INITRAMFS"; do
  [[ -f "$input" && -r "$input" ]] || { echo "input is not readable: $input" >&2; exit 2; }
done
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
if [[ -n "$(find "$OUT" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "output directory must be empty: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT/inputs" "$OUT/metadata" "$OUT/state"
chmod 0700 "$OUT/state"
cp "$QEMU" "$OUT/inputs/qemu-system-x86_64"
cp "$KERNEL" "$OUT/inputs/provisional-kernel"
cp "$INITRAMFS" "$OUT/inputs/initramfs.cpio"
cp "$ROOT/core/ozmad/profiles/core-hypervisor-dev-probe.json" "$OUT/metadata/"
cp "$ROOT/core/ozmad/profiles/core-hypervisor-dev-capabilities.json" "$OUT/metadata/"
cp "$ROOT/docs/build-families/matrix.json" "$OUT/metadata/matrix.json"
cp "$ROOT/scripts/qemu-ozmad-guest-manager-smoke.sh" "$OUT/inputs/"
cp "$ROOT/scripts/qemu_ozmad_guest_manager_report.py" "$OUT/inputs/"
cp "$ROOT/core/ozmad/src/qemu_guest_manager.rs" "$OUT/inputs/"
cp "$ROOT/core/ozmad/src/bin/qemu-guest-manager-smoke.rs" "$OUT/inputs/"

(
  cd "$ROOT"
  cargo run --release -p ozmad --features qemu-smoke --bin qemu-guest-manager-smoke -- \
    start "$QEMU" "$KERNEL" "$INITRAMFS" "$OUT/state" hypervisor-dev
) 2>&1 | tee "$OUT/manager-start.log"
(
  cd "$ROOT"
  cargo run --release -p ozmad --features qemu-smoke --bin qemu-guest-manager-smoke -- \
    adopt "$QEMU" "$KERNEL" "$INITRAMFS" "$OUT/state" hypervisor-dev
) 2>&1 | tee "$OUT/manager-adopt.log"
cat "$OUT/manager-start.log" "$OUT/manager-adopt.log" > "$OUT/guest-manager.log"

python3 - "$OUT" "$QEMU" "$KERNEL" "$INITRAMFS" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

out = pathlib.Path(sys.argv[1]).resolve()
qemu, kernel, initramfs = [pathlib.Path(arg).resolve() for arg in sys.argv[2:]]
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

report = {
    'report_version': 1,
    'classification': 'development-only',
    'qualification': 'none',
    'result': 'passed',
    'family_id': 'family-core-hypervisor',
    'scope': 'ozmad-child-qemu-lifecycle-smoke',
    'events': ['booted', 'paused', 'fresh-manager-adopted', 'resumed', 'stopped'],
    'manager': {
        'process_identity_bound': True,
        'qmp_control': True,
        'checksummed_journal': True,
        'single_writer_lock': True,
        'manager_process_restart_adoption': True,
        'supervisor_backend_integrated': False,
    },
    'qemu': {
        'version': subprocess.run([str(qemu), '--version'], check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.splitlines()[0],
        'sha256': digest(qemu),
        'acceleration': 'tcg',
        'cpu_model': 'max',
    },
    'inputs': {
        'provisional_kernel': {'path': 'inputs/provisional-kernel', 'sha256': digest(kernel)},
        'initramfs': {'path': 'inputs/initramfs.cpio', 'sha256': digest(initramfs)},
        'qemu': {'path': 'inputs/qemu-system-x86_64', 'sha256': digest(qemu)},
        'manager_source': {'path': 'inputs/qemu_guest_manager.rs', 'sha256': digest(out / 'inputs/qemu_guest_manager.rs')},
        'smoke_source': {'path': 'inputs/qemu-guest-manager-smoke.rs', 'sha256': digest(out / 'inputs/qemu-guest-manager-smoke.rs')},
        'runner': {'path': 'inputs/qemu-ozmad-guest-manager-smoke.sh', 'sha256': digest(out / 'inputs/qemu-ozmad-guest-manager-smoke.sh')},
        'report_validator': {'path': 'inputs/qemu_ozmad_guest_manager_report.py', 'sha256': digest(out / 'inputs/qemu_ozmad_guest_manager_report.py')},
    },
    'artifacts': {
        'profile': {'path': 'metadata/core-hypervisor-dev-probe.json', 'sha256': digest(out / 'metadata/core-hypervisor-dev-probe.json')},
        'capabilities': {'path': 'metadata/core-hypervisor-dev-capabilities.json', 'sha256': digest(out / 'metadata/core-hypervisor-dev-capabilities.json')},
        'family_matrix': {'path': 'metadata/matrix.json', 'sha256': digest(out / 'metadata/matrix.json')},
        'guest_manager_log': {'path': 'guest-manager.log', 'sha256': digest(out / 'guest-manager.log')},
        'serial_log': {'path': 'state/hypervisor-dev/serial.log', 'sha256': digest(out / 'state/hypervisor-dev/serial.log')},
        'journal': {'path': 'state/hypervisor-dev/guest.json', 'sha256': digest(out / 'state/hypervisor-dev/guest.json')},
    },
    'limitations': [
        'provisional kernel and initramfs are development-only transitive inputs',
        'QEMU uses TCG; this does not establish KVM or hardware virtualization capability',
        'the guest manager is a reusable library and smoke binary, not a configured Supervisor workload backend',
        'guest filesystem, network, device, isolation, admission, resource enforcement, and passthrough leases are not qualified',
        'the local checksummed journal covers manager state publication; no physical power-loss guarantee is claimed',
    ],
}
path = out / 'qemu-ozmad-guest-manager-report.json'
path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
print(f'report_sha256={digest(path)}')
print('result=passed ozmad-side QEMU guest manager development smoke')
print('qualification=none')
PY
python3 "$ROOT/scripts/qemu_ozmad_guest_manager_report.py" "$OUT"
