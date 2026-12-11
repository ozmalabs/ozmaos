#!/usr/bin/env bash
set -euo pipefail
umask 077

# Development-only probe of local 0D/0E/2B control paths under a provisional kernel.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
OUT="${OZMA_0D_0E_2B_OUT:-$(mktemp -d /tmp/ozmaos-0d-0e-2b.XXXXXX)}"
TIMEOUT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-15}"
TARGET=x86_64-unknown-linux-musl
[[ -n "$KERNEL" && -r "$KERNEL" ]] || { echo 'Set OZMA_QEMU_KERNEL to a readable provisional kernel.' >&2; exit 2; }
for tool in "$QEMU" cargo rustup cpio timeout readelf sha256sum python3 install; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
if [[ -e "$OUT" ]]; then
  [[ -d "$OUT" ]] || { echo "output path is not a directory: $OUT" >&2; exit 2; }
  [[ -z "$(find "$OUT" -mindepth 1 -print -quit)" ]] || { echo "output directory must be empty: $OUT" >&2; exit 2; }
else
  mkdir -p "$OUT"
fi
if ! rustup target list --installed | grep -qx "$TARGET"; then rustup target add "$TARGET"; fi
mkdir -p "$OUT/inputs" "$OUT/root"
OUT="$(cd "$OUT" && pwd)"
install -m 0644 "$KERNEL" "$OUT/inputs/provisional-vmlinuz"
install -m 0755 "$(command -v "$QEMU")" "$OUT/inputs/qemu-system-x86_64"
install -m 0644 "$ROOT/scripts/qemu-0d-0e-2b-guest-smoke.sh" "$OUT/inputs/runner.sh"
install -m 0644 "$ROOT/scripts/write-qemu-0d-0e-2b-guest-report.py" "$OUT/inputs/write-report.py"
install -m 0644 "$ROOT/scripts/validate-qemu-0d-0e-2b-guest-report.py" "$OUT/inputs/validate-report.py"
install -m 0644 "$ROOT/core/ozmad/src/bin/qemu-0d-0e-2b-guest-e2e.rs" "$OUT/inputs/helper.rs"
for source in core/ozmad/src/model/forced_kernel_status.rs core/ozmad/src/forced_kernel_status_broker.rs core/ozmad/src/kernel_quic_status_source.rs core/ozmad/src/broker_runtime.rs core/ozmad/src/model/mapping_bootstrap.rs core/ozmad/src/mapping_bootstrap_broker.rs core/ozmad/src/boot_integrity.rs core/ozmad/src/boot_integrity_claim.rs core/ozmad/src/broker.rs core/ozmad/src/broker_services.rs core/ozmad/src/lib.rs core/ozmad/Cargo.toml sdk/c-abi/src/unix_provider.rs sdk/c-abi/src/named_pipe_protocol.rs sdk/c-abi/contracts/broker-faults-v1.json Cargo.toml Cargo.lock; do
  install -D -m 0644 "$ROOT/$source" "$OUT/inputs/sources/$source"
done
RUSTFLAGS='-C target-feature=+crt-static' cargo build --manifest-path "$ROOT/Cargo.toml" -p ozmad --release --target "$TARGET" --features qemu-smoke --bin qemu-0d-0e-2b-guest-e2e
HELPER="$ROOT/target/$TARGET/release/qemu-0d-0e-2b-guest-e2e"
install -m 0555 "$HELPER" "$OUT/inputs/helper"
if readelf -l "$OUT/inputs/helper" | grep -q INTERP; then echo 'guest helper is not static' >&2; exit 1; fi
install -m 0555 "$OUT/inputs/helper" "$OUT/root/init"
(cd "$OUT/root" && find . -print0 | cpio --null -o --format=newc --owner=0:0 > "$OUT/guest.initrd")
rc=0
timeout "$TIMEOUT_SECONDS" "$OUT/inputs/qemu-system-x86_64" -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m 512 -smp 2 -device virtio-rng-pci \
  -kernel "$OUT/inputs/provisional-vmlinuz" -initrd "$OUT/guest.initrd" \
  -append 'console=ttyS0 rdinit=/init panic=-1' -nographic -no-reboot > "$OUT/guest.qemu.log" 2>&1 || rc=$?
if [[ "$rc" != 124 && "$rc" != 0 ]]; then echo "QEMU exited unexpectedly: $rc" >&2; cat "$OUT/guest.qemu.log" >&2; exit 1; fi
for marker in mapping-bootstrap-synthetic-channel-ready mapping-bootstrap-wrong-binding-denied signed-test-evidence-appraised-claim-emitted forced-kernel-unavailable-empty-no-fallback forced-kernel-wrong-binding-denied-zero-effects broker-status-read-backend-unavailable-empty-no-provider-fallback runtime-forced-handler-adapter-fail-closed 'guest-result=passed qualification=none'; do
  grep -Fq "$marker" "$OUT/guest.qemu.log" || { echo "missing guest marker: $marker" >&2; exit 1; }
done
python3 "$ROOT/scripts/write-qemu-0d-0e-2b-guest-report.py" "$ROOT" "$OUT" "$TIMEOUT_SECONDS"
python3 "$ROOT/scripts/validate-qemu-0d-0e-2b-guest-report.py" "$OUT/0d-0e-2b-guest-report.json"
echo "output_dir=$OUT"
