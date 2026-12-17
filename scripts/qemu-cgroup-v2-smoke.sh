#!/usr/bin/env bash
set -euo pipefail
umask 022

# Development-only cgroup v2 kernel probe. The guest itself mounts cgroup2 and
# performs PID1 bootstrap, resource-limit and privilege-drop checks. This does
# not qualify another kernel, filesystem/network isolation, or a production SKU.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
P2_ENABLED=0
if [[ "${1:-}" == '--p2' ]]; then
  P2_ENABLED=1
  shift
fi
if [[ "$#" -ne 2 ]]; then
  echo 'Usage: scripts/qemu-cgroup-v2-smoke.sh [--p2] PROVISIONAL_KERNEL OUTPUT_DIR' >&2
  exit 2
fi
KERNEL="$(realpath "$1")"
OUT="$(realpath -m "$2")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-20}"
TARGET="x86_64-unknown-linux-musl"

[[ -r "$KERNEL" ]] || { echo "kernel is not readable: $KERNEL" >&2; exit 2; }
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'invalid boot timeout' >&2; exit 2; }
for tool in "$QEMU" cargo rustup cpio gzip readelf timeout sha256sum python3 install find sort touch realpath; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
QEMU="$(command -v "$QEMU")"
if ! rustup target list --installed | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ROOTFS="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-cgroup-smoke.XXXXXX")"
trap 'rm -rf "$ROOTFS"' EXIT

RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" \
  -p ozmad --release --target "$TARGET" --features qemu-smoke --bin cgroup-v2-qemu-smoke
PROBE="$ROOT/target/$TARGET/release/cgroup-v2-qemu-smoke"
if readelf -l "$PROBE" | grep -q INTERP; then
  echo 'expected a statically linked musl cgroup probe' >&2
  exit 1
fi
mkdir -p "$ROOTFS"/{proc,sys,tmp,run}
install -m 0555 "$PROBE" "$ROOTFS/init"
chmod 0755 "$ROOTFS" "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/run"
chmod 1777 "$ROOTFS/tmp"
find "$ROOTFS" -exec touch -h -d '@0' {} +
(
  cd "$ROOTFS"
  find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc \
    --reproducible --owner=0:0 > "$OUT/initramfs.cpio"
)
gzip --no-name --best --stdout "$OUT/initramfs.cpio" > "$OUT/initramfs.cpio.gz"

QEMU_LOG="$OUT/qemu.log"
KERNEL_CMDLINE='console=ttyS0 panic=-1 rdinit=/init'
if [[ "$P2_ENABLED" -eq 1 ]]; then
  KERNEL_CMDLINE="$KERNEL_CMDLINE ozma.p2=1"
fi
set +e
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "${OZMA_QEMU_MEMORY:-768}" -smp "${OZMA_QEMU_CPUS:-2}" \
  -kernel "$KERNEL" -initrd "$OUT/initramfs.cpio.gz" \
  -append "$KERNEL_CMDLINE" -nographic -no-reboot \
  > "$QEMU_LOG" 2>&1
QEMU_STATUS=$?
set -e

if grep -Fq 'cgroup-v2-smoke-error=' "$QEMU_LOG"; then
  echo 'guest cgroup v2 probe reported an error:' >&2
  grep -F 'cgroup-v2-smoke-error=' "$QEMU_LOG" >&2
  exit 1
fi
if [[ "$QEMU_STATUS" -ne 0 ]]; then
  echo "QEMU exited with status $QEMU_STATUS (expected guest poweroff)." >&2
  cat "$QEMU_LOG" >&2
  exit 1
fi
markers=(
  'cgroup-v2-root=mounted controllers-enabled=cpu,memory,pids'
  'cgroup-v2-limits=cpu,memory,pids applied cgroup.kill=available'
  'cgroup-v2-pre-exec-placement=passed'
  'cgroup-v2-privilege-drop=uid:65534,gid:65534,nnp:1,caps:0'
  'cgroup-v2-escape=denied'
  'cgroup-v2-pids-limit=denied-extra-fork'
  'cgroup-v2-descendant-cleanup=populated-0'
  'cgroup-v2-native-backend=fd-exec,uid-drop,start-stop-natural-exit-cleanup=passed'
  'cgroup-v2-trusted-launcher=fd-exec,identity-drop,session-grants,stop-natural-cleanup=passed'
  'cgroup-v2-smoke-result=passed qualification=none'
)
if [[ "$P2_ENABLED" -eq 1 ]]; then
  markers+=(
    'p2-cgroup-capability=ProcessTreeContainment:hard'
    'p2-cgroup-prepare=committed,spawned=0'
    'p2-cgroup-o1-capabilities=trusted_artifact_verification:hard,process_tree_containment:hard'
    'p2-cgroup-o1-prepare=trusted-intent,committed,spawned=0'
    'p2-cgroup-start=one-owner,one-effect,populated-1'
    'p2-cgroup-readiness=authenticated,interrupted-reply-replayed,observe=running,uid-drop=nnp:1,caps:0'
    'p2-cgroup-readiness-ack=first-reply-dropped,exact-retry-replayed=true'
    'p2-cgroup-o1-transport=forwarded-unix-socket,bounded-owner-queue,serialized-runtime-owner,peer-policy,persisted-dispatch,ozc1-grant,allowlist=capabilities,prepare,start,observe,reconcile,revoke,stop,cancel'
    'p2-cgroup-o1-receipts=auth-before-receipt,pending-durable,reopen-unresolved,changed-typed-request-conflict,reply-dropped,reopened-exact-response-replay,outer-receipt-replays=1,inner-workload-start-effects=1,owners=1'
    'p2-cgroup-o1-reconcile=recovery-required,readmission-unsupported,replacement-starts=0'
    'p2-cgroup-o1-revoke=signed-snapshot,fence-drain,observed-stopped'
    'p2-cgroup-revoke-stop=one-fence,late-readiness-denied,active-sessions=0'
    'p2-cgroup-cleanup=populated-0,cgroup-removed'
    'p2-cgroup-result=passed'
  )
fi
for marker in "${markers[@]}"; do
  if ! grep -Fq "$marker" "$QEMU_LOG"; then
    echo "guest cgroup log missing marker: $marker" >&2
    cat "$QEMU_LOG" >&2
    exit 1
  fi
done

python3 - "$OUT" "$KERNEL" "$PROBE" "$QEMU" "$BOOT_SECONDS" "$0" "$P2_ENABLED" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

out, kernel, probe, qemu = map(pathlib.Path, sys.argv[1:5])
seconds = int(sys.argv[5])
runner = pathlib.Path(sys.argv[6])
p2_enabled = sys.argv[7] == '1'
out, kernel, probe, qemu, runner = [p.resolve() for p in (out, kernel, probe, qemu, runner)]
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()
qemu_version = subprocess.run([str(qemu), '--version'], check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.splitlines()[0]
log = out / 'qemu.log'
fixture_digest = None
if p2_enabled:
    for line in log.read_text(encoding='utf-8', errors='replace').splitlines():
        marker = 'p2-cgroup-fixture-sha256='
        if marker in line:
            fixture_digest = line.split(marker, 1)[1].strip()
            break
    if fixture_digest is None:
        raise SystemExit('missing P2 fixture digest marker')
guest_markers = [
    'cgroup-v2-root=mounted controllers-enabled=cpu,memory,pids',
    'cgroup-v2-limits=cpu,memory,pids applied cgroup.kill=available',
    'cgroup-v2-pre-exec-placement=passed',
    'cgroup-v2-privilege-drop=uid:65534,gid:65534,nnp:1,caps:0',
    'cgroup-v2-escape=denied',
    'cgroup-v2-pids-limit=denied-extra-fork',
    'cgroup-v2-descendant-cleanup=populated-0',
    'cgroup-v2-native-backend=fd-exec,uid-drop,start-stop-natural-exit-cleanup=passed',
    'cgroup-v2-trusted-launcher=fd-exec,identity-drop,session-grants,stop-natural-cleanup=passed',
]
if p2_enabled:
    guest_markers += [
        'p2-cgroup-capability=ProcessTreeContainment:hard',
        'p2-cgroup-prepare=committed,spawned=0',
        'p2-cgroup-o1-capabilities=trusted_artifact_verification:hard,process_tree_containment:hard',
        'p2-cgroup-o1-prepare=trusted-intent,committed,spawned=0',
        'p2-cgroup-start=one-owner,one-effect,populated-1',
        'p2-cgroup-readiness=authenticated,interrupted-reply-replayed,observe=running,uid-drop=nnp:1,caps:0',
        'p2-cgroup-readiness-ack=first-reply-dropped,exact-retry-replayed=true',
        'p2-cgroup-o1-transport=forwarded-unix-socket,bounded-owner-queue,serialized-runtime-owner,peer-policy,persisted-dispatch,ozc1-grant,allowlist=capabilities,prepare,start,observe,reconcile,revoke,stop,cancel',
        'p2-cgroup-o1-receipts=auth-before-receipt,pending-durable,reopen-unresolved,changed-typed-request-conflict,reply-dropped,reopened-exact-response-replay,outer-receipt-replays=1,inner-workload-start-effects=1,owners=1',
        'p2-cgroup-o1-reconcile=recovery-required,readmission-unsupported,replacement-starts=0',
        'p2-cgroup-o1-revoke=signed-snapshot,fence-drain,observed-stopped',
        'p2-cgroup-revoke-stop=one-fence,late-readiness-denied,active-sessions=0',
        'p2-cgroup-cleanup=populated-0,cgroup-removed',
        'p2-cgroup-result=passed',
    ]
report = {
    'report_version': 1,
    'classification': 'development-only',
    'qualification': 'none',
    'result': 'passed',
    'kernel_sha256': digest(kernel),
    'probe_sha256': digest(probe),
    'initramfs_sha256': digest(out / 'initramfs.cpio.gz'),
    'runner_sha256': digest(runner),
    'qemu': {'path': str(qemu), 'sha256': digest(qemu), 'version': qemu_version},
    'observation_timeout_seconds': seconds,
    'guest_log': {'path': log.name, 'size_bytes': log.stat().st_size, 'sha256': digest(log)},
    'guest_markers': guest_markers,
}
if p2_enabled:
    report['capability_p2'] = {
        'fixture_sha256': fixture_digest,
        'process_tree_containment': 'hard',
        'prepare_spawned': False,
        'o1_capabilities': {
            'trusted_artifact_verification': 'hard',
            'process_tree_containment': 'hard',
        },
        'start_live_owners': 1,
        'start_effects': 1,
        'cgroup_populated_during_run': True,
        'worker_readiness_authenticated': True,
        'interrupted_readiness_replayed': True,
        'worker_readiness_ack_retry': 'first_reply_dropped_exact_retry_replayed',
        'readmit_after_restart': 'unsupported',
        'replacement_after_readmit_attempt': False,
        'fences': 1,
        'late_readiness_denied': True,
        'active_sessions_after_revoke': 0,
        'cgroup_populated_after_cleanup': False,
        'cgroup_removed_after_cleanup': True,
        'o1_transport': {
            'transport': 'forwarded Unix socket + bounded owner queue + serialized runtime owner loop',
            'authorization': 'synthetic peer policy + exact persisted dispatch + ozc1 verifier; A4 grant not wired',
            'operations': ['capabilities', 'prepare', 'start', 'observe', 'reconcile', 'revoke', 'stop', 'cancel'],
            'qualification': 'none',
        },
        'o1_receipts': {
            'scope': 'authorized controller/peer/dispatch/provider scope; bearer token excluded',
            'pending_before_handler': True,
            'unauthorized_request_persisted': False,
            'reopened_pending': 'unresolved',
            'changed_typed_request': 'conflict',
            'start_reply_dropped': True,
            'journal_reopened_before_exact_retry': True,
            'outer_response': 'exact_serialized_replay',
            'outer_request_receipt_replays': 1,
            'inner_workload_start_effects': 1,
            'max_live_owners': 1,
            'automatic_pending_reexecution': False,
            'production_endpoint': False,
            'qualification': 'none',
        },
        'qualification': 'none',
    }
path = out / 'boot-report.json'
path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n', encoding='utf-8')
subprocess.run([sys.executable, str(pathlib.Path(sys.argv[6]).with_name('validate-qemu-cgroup-v2-report.py')), str(path)], check=True)
print(f"guest_log_sha256={report['guest_log']['sha256']}")
print(f"boot_report_sha256={digest(path)}")
print('result=passed provisional-kernel cgroup v2 QEMU probe' + (' + P2' if p2_enabled else '') + '; qualification=none')
PY
