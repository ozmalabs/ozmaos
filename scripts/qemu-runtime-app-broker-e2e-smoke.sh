#!/usr/bin/env bash
set -euo pipefail
umask 077

# Development-only signed app integration smoke. The app reads an explicitly
# configured synthetic status snapshot through the session-authorized local
# broker, exercises settings and OzmaFS, then publishes a completion marker.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 && "$#" -ne 5 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-runtime-app-broker-e2e-smoke.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR [2B_CANDIDATE_OUTPUT]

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
CANDIDATE=""
if [[ "$#" -eq 5 ]]; then CANDIDATE="$(realpath "$5")"; fi
NEGATIVE_CASE="${OZMA_2B_APP_STATUS_CASE:-}"
UNAVAILABLE_HELPER_STUB="${OZMA_2B_UNAVAILABLE_HELPER_STUB:-0}"
if [[ "$UNAVAILABLE_HELPER_STUB" == 1 && ( "$NEGATIVE_CASE" != unavailable-kernel || -z "$CANDIDATE" ) ]]; then
  echo 'the unavailable helper stub is limited to the candidate-backed unavailable-kernel case' >&2
  exit 2
fi
if [[ "$UNAVAILABLE_HELPER_STUB" != 0 && "$UNAVAILABLE_HELPER_STUB" != 1 ]]; then
  echo 'OZMA_2B_UNAVAILABLE_HELPER_STUB must be 0 or 1' >&2
  exit 2
fi
if [[ -n "$NEGATIVE_CASE" && -z "$CANDIDATE" ]]; then
  echo '2B negative status cases require the candidate bundle' >&2
  exit 2
fi
if [[ -n "$NEGATIVE_CASE" && ! "$NEGATIVE_CASE" =~ ^(wrong-pin|wrong-identity|revoked-pin|stale-policy|unauthorized-profile|unauthorized-subscription|unavailable-kernel|mapping-no-common-profile|mapping-ready)$ ]]; then
  echo "unsupported OZMA_2B_APP_STATUS_CASE: $NEGATIVE_CASE" >&2
  exit 2
fi

[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'OZMA_QEMU_BOOT_SECONDS must be positive.' >&2; exit 2; }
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
if [[ -n "$CANDIDATE" ]]; then
  [[ -s "$CANDIDATE/kernel-quic-candidate-report.json" ]] || { echo '2B candidate report missing' >&2; exit 2; }
  [[ -s "$CANDIDATE/inputs/provisional-vmlinuz" && -s "$CANDIDATE/inputs/libquic.so.1.0.0" ]] || { echo '2B candidate kernel/helper missing' >&2; exit 2; }
  for module in e1000 udp_tunnel ip6_udp_tunnel; do
    [[ -s "$CANDIDATE/inputs/$module.ko" ]] || { echo "2B candidate guest module missing: $module.ko" >&2; exit 2; }
  done
  if [[ "${OZMA_2B_LOCAL_COMPOSITE:-0}" == 1 ]]; then
    export OZMA_2B_CANDIDATE_VALIDATION='local-composite; full candidate bundle validation not run'
  elif [[ -f "$CANDIDATE/inputs/qemu_kernel_quic_candidate_report.py" ]]; then
    python3 "$CANDIDATE/inputs/qemu_kernel_quic_candidate_report.py" validate \
      "$CANDIDATE/kernel-quic-candidate-report.json" --verify-files
    export OZMA_2B_CANDIDATE_VALIDATION=full-file-hash-validation-passed
  else
    echo '2B candidate bundle validator missing' >&2
    exit 2
  fi
  KERNEL="$CANDIDATE/inputs/provisional-vmlinuz"
fi

# This development app is a static executable in the guest, so it exercises
# exactly the same per-process broker boundary as a packaged portable app.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-app-broker-e2e.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
BUILD_TARGET_DIR="${OZMA_QEMU_CARGO_TARGET_DIR:-$WORK/cargo-target}"
mkdir -p "$BUILD_TARGET_DIR"
RUSTFLAGS='-C target-feature=+crt-static' cargo build \
  --target-dir "$BUILD_TARGET_DIR" \
  --manifest-path "$ROOT/Cargo.toml" -p ozmad --release \
  --target x86_64-unknown-linux-musl --features qemu-smoke \
  --bin qemu-runtime-app-broker-e2e
APP="$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/qemu-runtime-app-broker-e2e"
RUSTFLAGS='-C target-feature=+crt-static' cargo build \
  --target-dir "$BUILD_TARGET_DIR" \
  --manifest-path "$ROOT/Cargo.toml" -p ozmaos-sdk-c-abi --release \
  --target x86_64-unknown-linux-musl
CC="${MUSL_CC:-musl-gcc}"
command -v "$CC" >/dev/null || { echo "missing musl C compiler: $CC" >&2; exit 2; }
C_ABI_APP="$WORK/ozmaos-cabi-status"
STATUS_EXPECTATION=()
if [[ -n "$CANDIDATE" ]]; then STATUS_EXPECTATION=(-DOZMA_2B_STATUS_CANDIDATE=1); fi
"$CC" -static -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -fno-stack-protector "${STATUS_EXPECTATION[@]}" -Dmain=ozma_cabi_status_main -std=c11 -Wall -Wextra -Werror \
  -I "$ROOT/sdk/c-abi/include" \
  -c "$ROOT/sdk/c-abi/examples/unix_status_client.c" \
  -o "$WORK/cabi-status-client.o"
cat > "$WORK/cabi-status-wrapper.rs" <<'RUST'
unsafe extern "C" {
    fn ozma_cabi_status_main() -> i32;
}

fn main() {
    let code = unsafe { ozma_cabi_status_main() };
    std::process::exit(code);
}
RUST
rustc --edition=2021 --target x86_64-unknown-linux-musl \
  -C target-feature=+crt-static \
  -C "link-arg=$WORK/cabi-status-client.o" \
  -C "link-arg=$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/libozmaos_sdk_abi.a" \
  -C link-arg=-lc -C link-arg=-ldl -C link-arg=-lpthread -C link-arg=-lm \
  "$WORK/cabi-status-wrapper.rs" -o "$C_ABI_APP"
C_ABI_SETTINGS_APP="$WORK/ozmaos-cabi-settings"
"$CC" -static -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -fno-stack-protector -Dmain=ozma_cabi_settings_main -std=c11 -Wall -Wextra -Werror \
  -I "$ROOT/sdk/c-abi/include" \
  -c "$ROOT/sdk/c-abi/examples/unix_settings_roundtrip_client.c" \
  -o "$WORK/cabi-settings-client.o"
cat > "$WORK/cabi-settings-wrapper.rs" <<'RUST'
unsafe extern "C" {
    fn ozma_cabi_settings_main() -> i32;
}

fn main() {
    let code = unsafe { ozma_cabi_settings_main() };
    std::process::exit(code);
}
RUST
rustc --edition=2021 --target x86_64-unknown-linux-musl \
  -C target-feature=+crt-static \
  -C "link-arg=$WORK/cabi-settings-client.o" \
  -C "link-arg=$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/libozmaos_sdk_abi.a" \
  -C link-arg=-lc -C link-arg=-ldl -C link-arg=-lpthread -C link-arg=-lm \
  "$WORK/cabi-settings-wrapper.rs" -o "$C_ABI_SETTINGS_APP"
DASHBOARD_APP="$WORK/ozmaos-dashboard-cli"
"$CC" -static -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -fno-stack-protector -Dmain=ozma_dashboard_cli_main -std=c11 -Wall -Wextra -Werror \
  -I "$ROOT/sdk/c-abi/include" \
  -c "$ROOT/apps/core-dashboard-cli/dashboard.c" \
  -o "$WORK/dashboard-cli.o"
cat > "$WORK/dashboard-cli-wrapper.rs" <<'RUST'
use std::ffi::{c_char, c_int};
use std::ptr;

unsafe extern "C" {
    fn ozma_dashboard_cli_main(argc: c_int, argv: *mut *mut c_char) -> c_int;
}

fn main() {
    static APP_NAME: &[u8] = b"ozma-dashboard-cli\0";
    let mut argv = [APP_NAME.as_ptr() as *mut c_char, ptr::null_mut()];
    let code = unsafe { ozma_dashboard_cli_main(1, argv.as_mut_ptr()) };
    let marker = if code == 0 {
        "/tmp/ozmaos-dashboard-cli-passed"
    } else {
        "/tmp/ozmaos-dashboard-cli-failed"
    };
    let detail = format!("exit={code}\n");
    let _ = std::fs::write(marker, detail);
    std::process::exit(code);
}
RUST
rustc --edition=2021 --target x86_64-unknown-linux-musl \
  -C target-feature=+crt-static \
  -C "link-arg=$WORK/dashboard-cli.o" \
  -C "link-arg=$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/libozmaos_sdk_abi.a" \
  -C link-arg=-lc -C link-arg=-ldl -C link-arg=-lpthread -C link-arg=-lm \
  "$WORK/dashboard-cli-wrapper.rs" -o "$DASHBOARD_APP"
"$ROOT/scripts/build-qemu-dev-initramfs.sh" "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT/base"

ROOTFS="$WORK/rootfs"
mkdir -p "$ROOTFS"
gzip --decompress --stdout "$OUT/base/initramfs.cpio.gz" |
  (cd "$ROOTFS" && cpio --quiet --extract --make-directories --no-absolute-filenames)

if [[ -n "$CANDIDATE" ]]; then
  CANDIDATE_INPUTS="$CANDIDATE/inputs"
  KERNEL_RELEASE="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["kernel_release"])' "$CANDIDATE/kernel-quic-candidate-report.json")"
  if [[ "$UNAVAILABLE_HELPER_STUB" == 1 ]]; then
    UNAVAILABLE_STUB_SOURCE="$ROOT/scripts/fixtures/unavailable_kernel_libquic_stub.c"
    UNAVAILABLE_STUB_SOURCE_OUT="$OUT/unavailable-kernel-helper-stub.c"
    UNAVAILABLE_STUB_LIBRARY="$OUT/unavailable-kernel-helper-stub.so.1.0.0"
    install -m 0644 "$UNAVAILABLE_STUB_SOURCE" "$UNAVAILABLE_STUB_SOURCE_OUT"
    cc -shared -fPIC -Wl,-soname,libquic.so.1 \
      -o "$UNAVAILABLE_STUB_LIBRARY" "$UNAVAILABLE_STUB_SOURCE_OUT"
    HELPER="$UNAVAILABLE_STUB_LIBRARY"
  else
    HELPER="$CANDIDATE_INPUTS/libquic.so.1.0.0"
  fi
  LINK_DIR="${OZMA_2B_LINK_DIR:-$ROOT/target/ozma-2b-link}"
  mkdir -p "$LINK_DIR"
  install -m 0644 "$HELPER" "$LINK_DIR/libquic.so.1.0.0"
  ln -sf libquic.so.1.0.0 "$LINK_DIR/libquic.so.1"
  ln -sf libquic.so.1.0.0 "$LINK_DIR/libquic.so"
  RUSTFLAGS="-Lnative=$LINK_DIR" cargo build --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$ROOT/Cargo.toml" -p ozmad --features qemu-smoke,kernel-quic-helper --bin ozmad
  DYNAMIC_OZMAD="$ROOT/target/x86_64-unknown-linux-gnu/release/ozmad"
  install -m 0755 "$DYNAMIC_OZMAD" "$ROOTFS/bin/ozmad"
  mkdir -p "$ROOTFS/libquic"
  install -m 0644 "$HELPER" "$ROOTFS/libquic/libquic.so.1.0.0"
  ln -sf libquic.so.1.0.0 "$ROOTFS/libquic/libquic.so.1"
  ln -sf libquic.so.1.0.0 "$ROOTFS/libquic/libquic.so"
  for binary in "$DYNAMIC_OZMAD" "$HELPER"; do
    ldd "$binary" | awk '/=> \/|^[[:space:]]*\// {for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}'
  done | sort -u | while read -r library; do
    [[ -f "$library" ]] && install -D -m "$(stat -c '%a' "$library")" "$library" "$ROOTFS$library"
  done
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$WORK/2b-server-key.pem" \
    -out "$WORK/2b-server-cert.pem" -subj '/CN=server.test' \
    -addext 'subjectAltName=DNS:server.test' >/dev/null 2>&1
  mkdir -p "$ROOTFS/etc/ssl/certs"
  cat /etc/ssl/certs/ca-certificates.crt "$WORK/2b-server-cert.pem" > "$ROOTFS/etc/ssl/certs/ca-certificates.crt"
  chmod 0644 "$ROOTFS/etc/ssl/certs/ca-certificates.crt"
  PIN="$(openssl x509 -in "$WORK/2b-server-cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')"
  NOW_MS="$(date +%s%3N)"
  POLICY_PIN="$PIN"
  POLICY_IDENTITY="spki-sha256:$PIN"
  REVOKED_PINS='[]'
  VALID_FROM_MS="$((NOW_MS-86400000))"
  VALID_UNTIL_MS="$((NOW_MS+86400000))"
  case "$NEGATIVE_CASE" in
    wrong-pin)
      if [[ "${PIN:0:1}" == 0 ]]; then POLICY_PIN="1${PIN:1}"; else POLICY_PIN="0${PIN:1}"; fi
      ;;
    wrong-identity)
      if [[ "${PIN:0:1}" == 0 ]]; then POLICY_IDENTITY="spki-sha256:1${PIN:1}"; else POLICY_IDENTITY="spki-sha256:0${PIN:1}"; fi
      ;;
    revoked-pin) REVOKED_PINS="[\"$PIN\"]" ;;
    stale-policy)
      VALID_FROM_MS="$((NOW_MS-172800000))"
      VALID_UNTIL_MS="$((NOW_MS-86400000))"
      ;;
  esac
  mkdir -p "$ROOTFS/etc/ozma" "$ROOTFS/lib/modules"
  forced_mode=kernel
  if [[ "$NEGATIVE_CASE" == unavailable-kernel ]]; then forced_mode=kernel-unavailable; fi
  if [[ "$NEGATIVE_CASE" == mapping-no-common-profile || "$NEGATIVE_CASE" == mapping-ready ]]; then forced_mode=kernel-mapping-test; fi
  cat > "$ROOTFS/etc/ozma/forced-kernel-status.json" <<CONFIG
{"format":1,"mode":"$forced_mode","policy_path":"/etc/ozma/kernel-quic-status.json"}
CONFIG
  cat > "$ROOTFS/etc/ozma/kernel-quic-status.json" <<POLICY
{"format":1,"classification":"development-only","qualification":"none","mode":"development-kernel-quic-status","endpoint_ipv4":"192.168.77.2","endpoint_port":4444,"profile":"org.ozma.indicators/1","service_id":"status-peer-development","trusted_peer_identity":"$POLICY_IDENTITY","trusted_server_name":"server.test","trusted_peer_pin_sha256":"$POLICY_PIN","revocation":{"mode":"development-test-fixture","valid_from_ms":$VALID_FROM_MS,"valid_until_ms":$VALID_UNTIL_MS,"revoked_peer_pins_sha256":$REVOKED_PINS}}
POLICY
  if [[ -n "$NEGATIVE_CASE" ]]; then
    cat > "$ROOTFS/etc/ozma/2b-status-case.json" <<CASE
{"format":1,"classification":"development-only","qualification":"none","case":"$NEGATIVE_CASE"}
CASE
    chmod 0600 "$ROOTFS/etc/ozma/2b-status-case.json"
  fi
  chmod 0600 "$ROOTFS/etc/ozma/forced-kernel-status.json" "$ROOTFS/etc/ozma/kernel-quic-status.json"
  for module in e1000 udp_tunnel ip6_udp_tunnel; do
    install -m 0644 "$CANDIDATE_INPUTS/$module.ko" "$ROOTFS/$module.ko"
  done
  install -m 0644 "$CANDIDATE_INPUTS/quic.ko" "$ROOTFS/quic.ko"
  (cd "$ROOT/scripts/quic-independent-peer" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -mod=mod -trimpath -ldflags='-s -w' -modfile go.mod -o "$WORK/2b-status-server" go-status-server.go)
  mkdir -p "$WORK/peer-root/bin" "$WORK/peer-root/dev" "$WORK/peer-root/proc" "$WORK/peer-root/sys" "$WORK/peer-root/tmp"
  install -m 0755 "$BUSYBOX" "$WORK/peer-root/bin/busybox"
  ln -sf busybox "$WORK/peer-root/bin/sh"
  install -m 0755 "$WORK/2b-status-server" "$WORK/peer-root/status-server"
  install -m 0644 "$WORK/2b-server-cert.pem" "$WORK/peer-root/server-cert.pem"
  install -m 0644 "$WORK/2b-server-key.pem" "$WORK/peer-root/server-key.pem"
  install -m 0644 "$ROOTFS/e1000.ko" "$WORK/peer-root/e1000.ko"
  if [[ -n "$NEGATIVE_CASE" ]]; then
    printf '%s\n' "$NEGATIVE_CASE" > "$WORK/peer-root/negative-case"
  fi
  cat > "$WORK/peer-root/init" <<'PEERINIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.2 netmask 255.255.255.0 up || exit 12
/bin/busybox sleep 2
echo status_peer_network_configured=passed
if [ -f /negative-case ]; then NEGATIVE_CASE="$(/bin/busybox cat /negative-case)"; else NEGATIVE_CASE=""; fi
case "$NEGATIVE_CASE" in
  wrong-pin|wrong-identity|revoked-pin|stale-policy) OZMA_STATUS_EXPECT_NO_REQUEST=1 /status-server ;;
  unauthorized-profile|unauthorized-subscription|unavailable-kernel|mapping-no-common-profile) OZMA_STATUS_EXPECT_NO_CONNECTION=1 /status-server ;;
  mapping-ready) OZMA_STATUS_MAX_REQUESTS=1 OZMA_STATUS_FLAGS_V1=5 /status-server ;;
  *) OZMA_STATUS_MAX_REQUESTS=3 OZMA_STATUS_FLAGS_V1=5 /status-server ;;
esac
rc=$?
echo status_peer_server_rc=$rc
/bin/busybox poweroff -f
PEERINIT
  chmod 0755 "$WORK/peer-root/init"
  (cd "$WORK/peer-root" && find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible --owner=0:0 > "$OUT/2b-peer-initramfs.cpio")
fi
chmod 0755 "$ROOTFS"
mkdir -p "$ROOTFS/etc/ozma" "$ROOTFS/var/lib/ozma"
[[ -x "$ROOTFS/bin/busybox" ]] || { echo 'base initramfs is missing /bin/busybox required by the native workload fixture' >&2; exit 1; }
chmod 0755 "$ROOTFS/etc" "$ROOTFS/etc/ozma"
chmod 0700 "$ROOTFS/var/lib/ozma"
cat > "$ROOTFS/etc/ozma/settings-continuity-policy.json" <<'CONFIG'
{"format":1,"settings_instance_continuity":true}
CONFIG
chmod 0600 "$ROOTFS/etc/ozma/settings-continuity-policy.json"
cat > "$ROOTFS/etc/ozma/log-store.json" <<'CONFIG'
{"format":1,"enabled":true,"retention_per_stream":256}
CONFIG
chmod 0600 "$ROOTFS/etc/ozma/log-store.json"
python3 - "$ROOTFS" "$ROOT" <<'PY'
import pathlib
import sys

sys.path.insert(0, sys.argv[2])
from scripts.qemu_app_admission_fixture import write_native_workload_backend, write_resource_budget

rootfs = pathlib.Path(sys.argv[1])
write_resource_budget(rootfs / "etc/ozma/resource-budget.json")
write_native_workload_backend(rootfs)
PY
python3 - "$ROOTFS/etc/ozma/status-profile.json" <<'PY'
import json
import pathlib
import sys
import time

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
install -m 0555 "$APP" "$ROOTFS/bin/qemu-runtime-app-broker-e2e"
install -m 0555 "$C_ABI_APP" "$ROOTFS/bin/ozmaos-cabi-status"
install -m 0555 "$C_ABI_SETTINGS_APP" "$ROOTFS/bin/ozmaos-cabi-settings"
install -m 0555 "$DASHBOARD_APP" "$ROOTFS/bin/ozmaos-dashboard-cli"

MANIFEST="$WORK/app-manifest.json"
KEY="$WORK/app-signing.key"
ENVELOPE="$WORK/app-envelope.json"
PEER_MANIFEST="$WORK/peer-app-manifest.json"
STATUS_C_MANIFEST="$WORK/cabi-status-manifest.json"
C_ABI_SETTINGS_MANIFEST="$WORK/cabi-settings-manifest.json"
DASHBOARD_MANIFEST="$WORK/dashboard-cli-manifest.json"
python3 - "$MANIFEST" "$PEER_MANIFEST" "$STATUS_C_MANIFEST" "$C_ABI_SETTINGS_MANIFEST" "$DASHBOARD_MANIFEST" "$NEGATIVE_CASE" "$ROOT" <<'PY'
import json
import pathlib
import sys

negative_case = sys.argv[6]
root = pathlib.Path(sys.argv[7])
sys.path.insert(0, str(root))
from scripts.dashboard_portable_manifest import (
    DASHBOARD_QEMU_ALLOWED_OPERATIONS,
    dashboard_session_manifest,
    load_json,
    validate_required_capability_operations,
)
capabilities = [
    "org.ozma.app.settings.private",
    "org.ozma.fs.read",
    "org.ozma.fs.write",
    "org.ozma.fs.collaboration.read",
    "org.ozma.fs.collaboration.payload.read",
    "org.ozma.fs.collaboration.write",
    "org.ozma.log.append",
    "org.ozma.log.read",
]
if negative_case != "unauthorized-subscription":
    capabilities.append("org.ozma.status.read")
if negative_case in {"mapping-no-common-profile", "mapping-ready"}:
    capabilities.append("org.ozma.mapping.bootstrap")
host = {
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-broker-e2e",
    "required_capabilities": capabilities,
    "optional_capabilities": [],
    "settings": {
        "namespace": "org.ozmaos.qemu-broker-e2e.private",
        "max_value_bytes": 128,
    },
    "max_log_bytes": 4096,
    "log_limits": {
        "max_record_bytes": 4096,
        "max_records_per_minute": 100,
        "max_total_bytes_per_minute": 1048576,
    },
}
peer = {
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-broker-e2e-peer",
    "required_capabilities": [
        "org.ozma.fs.read",
        "org.ozma.fs.collaboration.read",
        "org.ozma.fs.collaboration.payload.read",
        "org.ozma.fs.collaboration.write",
    ],
    "optional_capabilities": [],
    "max_log_bytes": 1024,
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(host, sort_keys=True) + "\n", encoding="utf-8")
pathlib.Path(sys.argv[2]).write_text(json.dumps(peer, sort_keys=True) + "\n", encoding="utf-8")
status_c = {
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-cabi-status",
    "required_capabilities": ["org.ozma.status.read"],
    "optional_capabilities": [],
    "max_log_bytes": 1024,
}
pathlib.Path(sys.argv[3]).write_text(json.dumps(status_c, sort_keys=True) + "\n", encoding="utf-8")
settings_c = {
    "manifest_version": 1,
    "app_id": "org.ozmaos.qemu-cabi-settings",
    "required_capabilities": ["org.ozma.app.settings.private"],
    "optional_capabilities": [],
    "settings": {
        "namespace": "org.ozmaos.qemu-cabi-settings.private",
        "max_value_bytes": 128,
    },
    "max_log_bytes": 1024,
}
pathlib.Path(sys.argv[4]).write_text(json.dumps(settings_c, sort_keys=True) + "\n", encoding="utf-8")
portable_manifest = load_json(root / "apps/core-dashboard-cli/app-manifest.json")
deployment = load_json(root / "apps/core-dashboard-cli/deployment-v1.json")
dashboard = dashboard_session_manifest(portable_manifest, deployment)
validate_required_capability_operations(dashboard)
pathlib.Path(sys.argv[5]).write_text(json.dumps(dashboard, sort_keys=True) + "\n", encoding="utf-8")
PY

PUBLIC_LINE="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- keygen-ml-dsa "$KEY")"
PUBLIC_KEY="$(sed -n 's/^public_key_hex=//p' <<<"$PUBLIC_LINE")"
[[ "$PUBLIC_KEY" =~ ^[[:xdigit:]]{3904}$ ]] || { echo 'signer CLI did not report a ML-DSA-65 public key' >&2; exit 1; }
SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$MANIFEST" "$APP" "$KEY" "$ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$SIGN_OUTPUT"
PEER_ENVELOPE="$WORK/peer-app-envelope.json"
PEER_SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$PEER_MANIFEST" "$APP" "$KEY" "$PEER_ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$PEER_SIGN_OUTPUT"
C_ABI_ENVELOPE="$WORK/cabi-status-envelope.json"
C_ABI_SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$STATUS_C_MANIFEST" "$C_ABI_APP" "$KEY" "$C_ABI_ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$C_ABI_SIGN_OUTPUT"
C_ABI_SETTINGS_ENVELOPE="$WORK/cabi-settings-envelope.json"
C_ABI_SETTINGS_SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$C_ABI_SETTINGS_MANIFEST" "$C_ABI_SETTINGS_APP" "$KEY" "$C_ABI_SETTINGS_ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$C_ABI_SETTINGS_SIGN_OUTPUT"
DASHBOARD_ENVELOPE="$WORK/dashboard-cli-envelope.json"
DASHBOARD_SIGN_OUTPUT="$(cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p ozmad --bin sign-portable-app -- sign-ml-dsa "$DASHBOARD_MANIFEST" "$DASHBOARD_APP" "$KEY" "$DASHBOARD_ENVELOPE")"
grep -Fq "signer_public_key_hex=$PUBLIC_KEY" <<<"$DASHBOARD_SIGN_OUTPUT"

python3 - "$ROOTFS/etc/ozma/apps-v1.json" "$PUBLIC_KEY" "$ENVELOPE" "$PEER_ENVELOPE" "$C_ABI_ENVELOPE" "$C_ABI_SETTINGS_ENVELOPE" "$DASHBOARD_ENVELOPE" "$NEGATIVE_CASE" "$ROOT" <<'PY'
import json
import pathlib
import sys

catalog_path = pathlib.Path(sys.argv[1])
public_key = sys.argv[2]
envelope = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
peer_envelope = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
c_abi_envelope = json.loads(pathlib.Path(sys.argv[5]).read_text(encoding="utf-8"))
settings_envelope = json.loads(pathlib.Path(sys.argv[6]).read_text(encoding="utf-8"))
dashboard_envelope = json.loads(pathlib.Path(sys.argv[7]).read_text(encoding="utf-8"))
negative_case = sys.argv[8]
root = pathlib.Path(sys.argv[9])
sys.path.insert(0, str(root))
from scripts.qemu_app_admission_fixture import QEMU_APP_LIMITS
from scripts.dashboard_portable_manifest import DASHBOARD_QEMU_ALLOWED_OPERATIONS
status_operation = [] if negative_case == "unauthorized-subscription" else ["status_read"]
mapping_operation = ["mapping_bootstrap"] if negative_case in {"mapping-no-common-profile", "mapping-ready"} else []
catalog = {
    "format": 1,
    "signer_algorithm": "ml-dsa-65-v1",
    "signer_public_key_hex": public_key,
    "uid_range_start": 61000,
    "uid_range_end": 61100,
    "limits": QEMU_APP_LIMITS,
    "replay_capacity": 32,
    "apps": [{
        "app_id": "org.ozmaos.qemu-broker-e2e",
        "executable": "/bin/qemu-runtime-app-broker-e2e",
        "executable_sha256": "".join(f"{byte:02x}" for byte in envelope["executable_sha256"]),
        "arguments": (["status-mapping-ready"] if negative_case == "mapping-ready" else ["status-negative", negative_case]) if negative_case else [],
        "environment": {},
        "manifest": envelope,
        "allowed_operations": ["health", *status_operation, *mapping_operation, "settings_get", "settings_put", "ozma_fs_get", "ozma_fs_put", "ozma_fs_open", "ozma_fs_read", "ozma_fs_renew", "ozma_fs_release", "ozma_fs_snapshot", "ozma_fs_committed_feed", "ozma_fs_index_query", "ozma_fs_observe", "ozma_fs_warm", "ozma_fs_residency_read", "ozma_fs_residency_renew", "ozma_fs_session_open", "ozma_fs_session_join", "ozma_fs_session_propose", "ozma_fs_session_observe", "ozma_fs_session_observe_payloads", "ozma_fs_session_revoke", "ozma_fs_session_close", "ozma_log_append", "ozma_log_append_sequenced", "ozma_log_head", "ozma_log_tail", "ozma_log_export"],
        "owner": "owner:qemu-broker-e2e",
        "app_instance": "org.ozmaos.qemu-broker-e2e.initramfs",
        "settings": {
            "namespace": "org.ozmaos.qemu-broker-e2e.private",
            "limits": {"max_value_bytes": 128, "max_total_bytes": 512},
            "instance_continuity_authorized": False,
        },
        "autostart": True,
    }, {
        "app_id": "org.ozmaos.qemu-cabi-status",
        "executable": "/bin/ozmaos-cabi-status",
        "executable_sha256": "".join(f"{byte:02x}" for byte in c_abi_envelope["executable_sha256"]),
        "arguments": [],
        "manifest": c_abi_envelope,
        "allowed_operations": ["health", "status_read"],
        "environment": {},
        "owner": "owner:qemu-cabi-status",
        "app_instance": "org.ozmaos.qemu-cabi-status.initramfs",
        "autostart": not negative_case,
    }, {
        "app_id": "org.ozmaos.qemu-cabi-settings",
        "executable": "/bin/ozmaos-cabi-settings",
        "executable_sha256": "".join(f"{byte:02x}" for byte in settings_envelope["executable_sha256"]),
        "arguments": [],
        "environment": {},
        "manifest": settings_envelope,
        "allowed_operations": ["health", "settings_get", "settings_put"],
        "owner": "owner:qemu-cabi-settings",
        "app_instance": "org.ozmaos.qemu-cabi-settings.initramfs",
        "settings": {
            "namespace": "org.ozmaos.qemu-cabi-settings.private",
            "limits": {"max_value_bytes": 128, "max_total_bytes": 512},
            "instance_continuity_authorized": True,
        },
        "autostart": True,
    }, {
        "app_id": "org.ozma.core-dashboard-cli",
        "executable": "/bin/ozmaos-dashboard-cli",
        "executable_sha256": "".join(f"{byte:02x}" for byte in dashboard_envelope["executable_sha256"]),
        "arguments": [],
        "environment": {},
        "manifest": dashboard_envelope,
        "allowed_operations": DASHBOARD_QEMU_ALLOWED_OPERATIONS,
        "owner": "owner:core-dashboard-cli",
        "app_instance": "org.ozma.core-dashboard-cli.qemu",
        "settings": {
            "namespace": "org.ozma.core-dashboard-cli.private",
            "limits": {"max_value_bytes": 4096, "max_total_bytes": 8192},
            "instance_continuity_authorized": False,
        },
        "autostart": not negative_case,
    }, {
        "app_id": "org.ozmaos.qemu-broker-e2e-peer",
        "executable": "/bin/qemu-runtime-app-broker-e2e",
        "executable_sha256": "".join(f"{byte:02x}" for byte in peer_envelope["executable_sha256"]),
        "arguments": ["participant"],
        "environment": {},
        "manifest": peer_envelope,
        "allowed_operations": ["ozma_fs_get", "ozma_fs_session_open", "ozma_fs_session_join", "ozma_fs_session_propose", "ozma_fs_session_observe", "ozma_fs_session_observe_payloads", "ozma_fs_session_revoke", "ozma_fs_session_close"],
        "owner": "owner:qemu-broker-e2e",
        "app_instance": "org.ozmaos.qemu-broker-e2e.peer",
        "settings": {
            "namespace": "org.ozmaos.qemu-broker-e2e-peer.private",
            "limits": {"max_value_bytes": 128, "max_total_bytes": 512},
            "instance_continuity_authorized": False,
        },
        "autostart": True,
    }],
}
catalog_path.write_text(json.dumps(catalog, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
catalog_path.chmod(0o600)
PY
python3 "$ROOT/scripts/qemu_app_admission_fixture.py" "$ROOTFS"

# Retain the C ABI source, signed envelopes, and policy inputs needed to audit
# the settings result. Never include the temporary signer private key.
mkdir -p "$OUT/cabi-settings/inputs" "$OUT/cabi-settings/metadata"
cp "$ROOT/sdk/c-abi/examples/unix_settings_roundtrip_client.c" "$OUT/cabi-settings/inputs/"
cp "$ROOT/sdk/c-abi/examples/unix_status_client.c" "$OUT/cabi-settings/inputs/"
cp "$ROOT/sdk/c-abi/include/ozmaos_sdk.h" "$OUT/cabi-settings/inputs/"
cp "$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/libozmaos_sdk_abi.a" "$OUT/cabi-settings/inputs/"
cp "$C_ABI_APP" "$OUT/cabi-settings/inputs/cabi-status-app"
cp "$C_ABI_SETTINGS_APP" "$OUT/cabi-settings/inputs/cabi-settings-app"
cp "$C_ABI_ENVELOPE" "$OUT/cabi-settings/metadata/cabi-status-envelope.json"
cp "$C_ABI_SETTINGS_ENVELOPE" "$OUT/cabi-settings/metadata/cabi-settings-envelope.json"
cp "$STATUS_C_MANIFEST" "$OUT/cabi-settings/metadata/cabi-status-manifest.json"
cp "$C_ABI_SETTINGS_MANIFEST" "$OUT/cabi-settings/metadata/cabi-settings-manifest.json"
cp "$ROOTFS/etc/ozma/apps-v1.json" "$OUT/cabi-settings/metadata/apps-v1.json"
cp "$ROOTFS/etc/ozma/settings-continuity-policy.json" "$OUT/cabi-settings/metadata/settings-continuity-policy.json"
mkdir -p "$OUT/status-authorization/metadata"
cp "$MANIFEST" "$OUT/status-authorization/metadata/app-manifest.json"
cp "$ENVELOPE" "$OUT/status-authorization/metadata/app-envelope.json"
cp "$ROOTFS/etc/ozma/apps-v1.json" "$OUT/status-authorization/metadata/apps-v1.json"
mkdir -p "$OUT/dashboard-cli/inputs" "$OUT/dashboard-cli/metadata"
cp "$ROOT/apps/core-dashboard-cli/dashboard.c" "$OUT/dashboard-cli/inputs/"
cp "$WORK/dashboard-cli-wrapper.rs" "$OUT/dashboard-cli/inputs/"
cp "$ROOT/sdk/c-abi/include/ozmaos_sdk.h" "$OUT/dashboard-cli/inputs/"
cp "$BUILD_TARGET_DIR/x86_64-unknown-linux-musl/release/libozmaos_sdk_abi.a" \
  "$OUT/dashboard-cli/inputs/"
cp "$DASHBOARD_APP" "$OUT/dashboard-cli/inputs/ozmaos-dashboard-cli"
cp "$DASHBOARD_MANIFEST" "$OUT/dashboard-cli/metadata/dashboard-cli-manifest.json"
cp "$DASHBOARD_ENVELOPE" "$OUT/dashboard-cli/metadata/dashboard-cli-envelope.json"
cp "$ROOTFS/etc/ozma/apps-v1.json" "$OUT/dashboard-cli/metadata/apps-v1.json"

# The host-side root monitor prints a serial marker only when it observes the
# value written after the app verified the preceding read response.
cat > "$ROOTFS/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup /var/lib/ozma
echo 'ozmaos-dev-initramfs: starting ozmad (development image)'
(
  tries=0
  while [ "$tries" -lt 20 ]; do
    if /bin/busybox test -f /tmp/ozmafs-broker-e2e-passed && \
       /bin/busybox test -f /tmp/ozmaos-cabi-settings-passed && \
       { [ -f /etc/ozma/2b-status-case.json ] || { \
           /bin/busybox test -f /tmp/ozmaos-cabi-status-passed && \
           /bin/busybox test -f /tmp/ozmaos-dashboard-cli-passed && \
           { [ ! -f /etc/ozma/forced-kernel-status.json ] || /bin/busybox test -f /tmp/ozmaos-2b-app-status-delivered; }; \
         }; } && \
       { [ ! -f /etc/ozma/2b-status-case.json ] || \
         { /bin/busybox grep -q '"case":"mapping-ready"' /etc/ozma/2b-status-case.json && /bin/busybox test -f /tmp/ozmaos-2b-mapping-ready; } || \
         /bin/busybox test -f /tmp/ozmaos-2b-app-status-denied; }; then
      if [ -f /etc/ozma/2b-status-case.json ]; then
        if /bin/busybox grep -q '"case":"mapping-ready"' /etc/ozma/2b-status-case.json; then
          echo -n 'ozmaos-2b-mapping-ready '
          /bin/busybox cat /tmp/ozmaos-2b-mapping-ready
        else
          echo -n 'ozmaos-2b-app-status-denied '
          /bin/busybox cat /tmp/ozmaos-2b-app-status-denied
          if /bin/busybox grep -q '"case":"mapping-no-common-profile"' /etc/ozma/2b-status-case.json; then
            echo -n 'ozmaos-2b-mapping-no-common-profile '
            /bin/busybox cat /tmp/ozmaos-2b-mapping-no-common-profile
          fi
        fi
      else
        echo 'ozmaos-cabi-status: operation 30 passed and ungranted private-settings read denied'
      fi
      echo 'ozmaos-cabi-settings: scoped put/get, lost-reply replay request_id=303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5 first_reply_unread=true replay_receipt_revision=1 readback_unchanged=true, exact receipt replay, and namespace override denial passed'
      if [ ! -f /etc/ozma/2b-status-case.json ]; then
        echo 'ozmaos-dashboard-cli: signed client read status and optional private setting through operations 30/5; response bounds passed'
        echo 'ozmaos-app-e2e: status profile read and peer status_read session denial, settings, OzmaFS put/get, CAS replay, residency warm/renew/read/expiry with source preservation and denied release, local log append replay/tail/export digest, lease lifecycle, observe batch replay/read positions, owner-scoped snapshot/feed/index, stale-index cursor denial, cross-owner cursor denial, FS7 session open/join/propose/observe/revoke/close with nonpublication and revocation denial, and ungranted-operation denial passed'
      elif /bin/busybox grep -q '"case":"mapping-ready"' /etc/ozma/2b-status-case.json; then
        echo 'ozmaos-app-e2e: mapping READY and StatusRead, settings, OzmaFS and FS7 checks passed'
      else
        echo 'ozmaos-app-e2e: status denial, settings, OzmaFS and FS7 checks passed'
      fi
      if [ -f /etc/ozma/forced-kernel-status.json ] && { [ ! -f /etc/ozma/2b-status-case.json ] || /bin/busybox grep -q '"case":"mapping-ready"' /etc/ozma/2b-status-case.json; }; then
        echo -n 'ozmaos-2b-app-status-delivered '
        /bin/busybox cat /tmp/ozmaos-2b-app-status-delivered
      fi
      /bin/busybox poweroff -f
      exit 0
    fi
    if /bin/busybox test -f /tmp/ozmafs-broker-e2e-failed; then
      echo -n 'ozmaos-app-e2e: app failed: '
      /bin/busybox cat /tmp/ozmafs-broker-e2e-failed
      /bin/busybox poweroff -f
      exit 1
    fi
    for app in status settings; do
      if /bin/busybox test -f "/tmp/ozmaos-cabi-${app}-failed"; then
        echo "ozmaos-cabi-${app}: failed:"
        /bin/busybox cat "/tmp/ozmaos-cabi-${app}-failed"
        /bin/busybox poweroff -f
        exit 1
      fi
    done
    if /bin/busybox test -f /tmp/ozmaos-dashboard-cli-failed; then
      echo 'ozmaos-dashboard-cli: failed:'
      /bin/busybox cat /tmp/ozmaos-dashboard-cli-failed
      /bin/busybox poweroff -f
      exit 1
    fi
    /bin/sleep 1
    tries=$((tries + 1))
  done
  echo 'ozmaos-app-e2e: root monitor timed out waiting for app completion marker'
  /bin/busybox poweroff -f
) &
if [ -f /etc/ozma/forced-kernel-status.json ]; then
  /bin/busybox insmod /e1000.ko || exit 21
  /bin/busybox ifconfig eth0 192.168.77.1 netmask 255.255.255.0 up || exit 22
  /bin/busybox sleep 2
  peer_ping_passed=0
  for attempt in 1 2 3 4 5; do
    if /bin/busybox ping -c 1 -W 1 192.168.77.2; then
      echo "2B status peer ping passed attempt=$attempt"
      peer_ping_passed=1
      break
    fi
    /bin/busybox sleep 1
  done
  if [ "$peer_ping_passed" -ne 1 ]; then
    if [ -f /etc/ozma/2b-status-case.json ]; then
      echo '2B status peer ping readiness=not_observed attempts=5'
    else
      echo '2B status peer ping failed after 5 attempts'
      exit 26
    fi
  fi
  /bin/busybox insmod /udp_tunnel.ko || exit 23
  /bin/busybox insmod /ip6_udp_tunnel.ko || exit 24
  /bin/busybox insmod /quic.ko || exit 25
  echo 'ozmad: forced kernel status selected; userspace fallback disabled (development-only)'
fi
export LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu
export OZMA_QUIC_STATUS_DEBUG=1
exec /bin/ozmad
INIT
chmod 0755 "$ROOTFS/init"


find "$ROOTFS" -exec touch -h -d '@0' {} +
(
  cd "$ROOTFS"
  find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc \
    --reproducible --owner=0:0 > "$OUT/initramfs-app-broker-e2e.cpio"
)
gzip --no-name --best --stdout "$OUT/initramfs-app-broker-e2e.cpio" > "$OUT/initramfs-app-broker-e2e.cpio.gz"

QEMU_LOG="$OUT/qemu-app-broker-e2e.log"
RUNNER="$(realpath "$0")"
PEER_PID=""
PEER_PORT="${OZMA_2B_RUNTIME_PORT:-35555}"
cleanup_peer() {
  if [[ -n "$PEER_PID" ]]; then
    pkill -P "$PEER_PID" 2>/dev/null || true
    kill "$PEER_PID" 2>/dev/null || true
    wait "$PEER_PID" 2>/dev/null || true
  fi
}
trap cleanup_peer EXIT
QEMU_NET_ARGS=()
if [[ -n "$CANDIDATE" ]]; then
  (cd "$WORK/peer-root" && find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible --owner=0:0 > "$OUT/2b-peer-initramfs.cpio")
  timeout "${OZMA_2B_RUNTIME_QEMU_SECONDS:-90}" "$QEMU" \
    -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m 512 -smp 2 \
    -kernel "$KERNEL" -initrd "$OUT/2b-peer-initramfs.cpio" \
    -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
    -netdev "socket,id=peer,listen=127.0.0.1:$PEER_PORT" -device e1000,netdev=peer,mac=52:54:00:12:34:02 \
    > "$OUT/2b-status-peer-qemu.log" 2>&1 &
  PEER_PID=$!
  for _ in $(seq 1 300); do
    grep -Fq status_peer_listening=passed "$OUT/2b-status-peer-qemu.log" && break
    kill -0 "$PEER_PID" 2>/dev/null || { cat "$OUT/2b-status-peer-qemu.log" >&2; exit 1; }
    sleep .1
  done
  grep -Fq status_peer_listening=passed "$OUT/2b-status-peer-qemu.log" || { echo '2B status peer did not start' >&2; exit 1; }
  for _ in $(seq 1 100); do
    grep -Fq 'eth0 NIC Link is Up' "$OUT/2b-status-peer-qemu.log" && break
    kill -0 "$PEER_PID" 2>/dev/null || { cat "$OUT/2b-status-peer-qemu.log" >&2; exit 1; }
    sleep .1
  done
  grep -Fq 'eth0 NIC Link is Up' "$OUT/2b-status-peer-qemu.log" || { echo '2B status peer network link did not become ready' >&2; exit 1; }
  QEMU_NET_ARGS=(-netdev "socket,id=peer,connect=127.0.0.1:$PEER_PORT" -device e1000,netdev=peer,mac=52:54:00:12:34:01)
fi
set +e
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m "$MEMORY" -smp "$CPUS" \
  -kernel "$KERNEL" -initrd "$OUT/initramfs-app-broker-e2e.cpio.gz" \
  -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot "${QEMU_NET_ARGS[@]}" \
  > "$QEMU_LOG" 2>&1
QEMU_STATUS=$?
set -e
PEER_STATUS=0
if [[ -n "$PEER_PID" ]]; then
  wait "$PEER_PID" || PEER_STATUS=$?
  PEER_PID=""
  [[ "$PEER_STATUS" -eq 0 ]] || { echo "2B peer QEMU exited with status $PEER_STATUS" >&2; cat "$OUT/2b-status-peer-qemu.log" >&2; exit 1; }
fi
if [[ "$QEMU_STATUS" -ne 0 ]]; then
  echo "QEMU exited with status $QEMU_STATUS (expected guest shutdown after scenario completion)." >&2
  cat "$QEMU_LOG" >&2
  exit 1
fi
markers=(
  'ozmad-app-host: catalog validation passed; autostart launch returned success app_id=org.ozmaos.qemu-broker-e2e'
  'ozmad-app-host: catalog validation passed; autostart launch returned success app_id=org.ozmaos.qemu-cabi-settings'
  'ozmaos-cabi-settings: scoped put/get, lost-reply replay request_id=303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5 first_reply_unread=true replay_receipt_revision=1 readback_unchanged=true, exact receipt replay, and namespace override denial passed'
)
if [[ -z "$NEGATIVE_CASE" ]]; then
  markers+=(
    'ozmad-app-host: catalog validation passed; autostart launch returned success app_id=org.ozmaos.qemu-cabi-status'
    'ozmad-app-host: catalog validation passed; autostart launch returned success app_id=org.ozma.core-dashboard-cli'
    'ozmaos-cabi-status: operation 30 passed and ungranted private-settings read denied'
    'ozmaos-dashboard-cli: signed client read status and optional private setting through operations 30/5; response bounds passed'
    'ozmaos-app-e2e: status profile read and peer status_read session denial, settings, OzmaFS put/get, CAS replay, residency warm/renew/read/expiry with source preservation and denied release, local log append replay/tail/export digest, lease lifecycle, observe batch replay/read positions, owner-scoped snapshot/feed/index, stale-index cursor denial, cross-owner cursor denial, FS7 session open/join/propose/observe/revoke/close with nonpublication and revocation denial, and ungranted-operation denial passed'
  )
elif [[ "$NEGATIVE_CASE" == mapping-ready ]]; then
  markers+=(
    'ozmaos-app-e2e: mapping READY and StatusRead, settings, OzmaFS and FS7 checks passed'
    'ozmaos-2b-mapping-protocol descriptor_sha256='
    'ozmaos-2b-mapping-ready synthetic_responder=READY status_read=delivered carrier_negotiation=none'
    'ozmaos-2b-app-status-delivered profile=org.ozma.indicators/1 generation=7 sequence=19'
  )
else
  markers+=(
    'ozmaos-app-e2e: status denial, settings, OzmaFS and FS7 checks passed'
    "ozmaos-2b-app-status-denied case=$NEGATIVE_CASE"
  )
fi
for marker in "${markers[@]}"; do
  grep -Fq "$marker" "$QEMU_LOG" || { echo "guest log missing marker: $marker" >&2; cat "$QEMU_LOG" >&2; exit 1; }
done
if [[ -n "$CANDIDATE" ]]; then
  if [[ -z "$NEGATIVE_CASE" || "$NEGATIVE_CASE" == mapping-ready ]]; then
    expected_peer_response_index=3
    if [[ "$NEGATIVE_CASE" == mapping-ready ]]; then
      # Only the signed app's per-caller READY binding reaches the source.
      expected_peer_response_index=1
    fi
    grep -Fq 'ozmaos-2b-app-status-delivered profile=org.ozma.indicators/1 generation=7 sequence=19' "$QEMU_LOG" || { echo 'catalog-authorized app did not log candidate peer sample' >&2; cat "$QEMU_LOG" >&2; exit 1; }
    grep -Fq 'status_peer_handshake=passed request_index=1' "$OUT/2b-status-peer-qemu.log" || { echo '2B peer handshake missing' >&2; exit 1; }
    grep -Fq 'status_peer_request_validated=passed request_index=1' "$OUT/2b-status-peer-qemu.log" || { echo '2B peer request missing' >&2; exit 1; }
    grep -Fq "status_peer_response_sent=passed request_index=$expected_peer_response_index" "$OUT/2b-status-peer-qemu.log" || { echo '2B peer responses missing for the authorized request count' >&2; exit 1; }
    if [[ "$NEGATIVE_CASE" == mapping-ready ]]; then
      grep -Fq 'ozmaos-2b-mapping-protocol descriptor_sha256=' "$QEMU_LOG" || { echo 'signed app did not complete mapping READY' >&2; exit 1; }
      grep -Fq 'ozmaos-2b-mapping-ready synthetic_responder=READY status_read=delivered carrier_negotiation=none' "$QEMU_LOG" || { echo 'mapping-ready result did not disclose its synthetic responder limitation' >&2; exit 1; }
    fi
  else
    expected_fault=backend_unavailable
    case "$NEGATIVE_CASE" in unauthorized-profile|unauthorized-subscription|wrong-identity|mapping-no-common-profile) expected_fault=denied ;; esac
    grep -Fq "ozmaos-2b-app-status-denied case=$NEGATIVE_CASE fault=$expected_fault payload=none" "$QEMU_LOG" || { echo 'catalog-authorized app did not observe the expected empty denial' >&2; cat "$QEMU_LOG" >&2; exit 1; }
    if [[ "$NEGATIVE_CASE" == mapping-no-common-profile ]]; then
      grep -Fq 'ozmad-broker: forced kernel mapping-gated status handler installed (development-only)' "$QEMU_LOG" || { echo 'mapping-gated forced status route was not installed' >&2; exit 1; }
    elif [[ "$NEGATIVE_CASE" == unavailable-kernel ]]; then
      grep -Fq 'ozmad-broker: forced kernel unavailable-source handler installed (development-only)' "$QEMU_LOG" || { echo 'forced unavailable-source route was not installed' >&2; exit 1; }
    else
      grep -Fq 'ozmad-broker: forced kernel status handler installed (development-only)' "$QEMU_LOG" || { echo 'forced kernel route was not installed' >&2; exit 1; }
    fi
    grep -Fq 'ozmad-broker: forced kernel status selected; userspace fallback is disabled' "$QEMU_LOG" || { echo 'forced mode did not report fallback disabled' >&2; exit 1; }
    if grep -Fq 'ozmad-broker: simulated status provider snapshot accessed by StatusRead request' "$QEMU_LOG"; then
      echo 'userspace status provider was accessed in forced mode' >&2; exit 1
    fi
    if grep -Fq 'ozmaos-2b-app-status-delivered' "$QEMU_LOG" || grep -Fq 'status_peer_request_validated=' "$OUT/2b-status-peer-qemu.log" || grep -Fq 'status_peer_response_sent=' "$OUT/2b-status-peer-qemu.log"; then
      echo 'negative 2B case delivered a status payload' >&2; exit 1
    fi
    case "$NEGATIVE_CASE" in
      unauthorized-profile)
        grep -Fq 'status_peer_no_connection=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'unauthorized profile reached the peer' >&2; exit 1; }
        ;;
      unauthorized-subscription)
        grep -Fq 'status_peer_no_connection=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'unauthorized subscription reached the peer' >&2; exit 1; }
        ;;
      unavailable-kernel)
        grep -Fq 'status_peer_no_connection=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'unavailable source sent a peer StatusRead request' >&2; exit 1; }
        grep -Fq 'ozmad-broker: forced kernel unavailable-source handler installed (development-only)' "$QEMU_LOG" || { echo 'unavailable kernel source was not explicitly composed' >&2; exit 1; }
        ;;
      mapping-no-common-profile)
        grep -Fq 'ozmaos-2b-mapping-no-common-profile descriptor_sha256=' "$QEMU_LOG" || { echo 'signed app did not observe NO_COMMON_PROFILE before READY' >&2; exit 1; }
        grep -Fq 'status_peer_no_connection=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'mapping mismatch reached the status peer' >&2; exit 1; }
        ;;
      revoked-pin)
        grep -Fq 'status_peer_handshake=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'revocation case did not authenticate the peer before denial' >&2; exit 1; }
        grep -Fq 'kernel_quic_status_stage=authenticated_lease fault=BackendUnavailable' "$QEMU_LOG" || { echo 'revoked pin did not fail during authenticated lease issuance before token delivery' >&2; exit 1; }
        grep -Fq 'status_peer_no_status_request=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'revoked peer received a StatusRead request' >&2; exit 1; }
        ;;
      wrong-identity)
        grep -Fq 'status_peer_handshake=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'wrong identity case did not authenticate the peer before denial' >&2; exit 1; }
        grep -Fq 'kernel_quic_status_stage=authenticated_lease fault=Denied' "$QEMU_LOG" || { echo 'wrong peer identity was not denied during authenticated lease issuance' >&2; exit 1; }
        grep -Fq 'status_peer_no_status_request=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'wrong identity peer received a StatusRead request' >&2; exit 1; }
        ;;
      wrong-pin)
        if ! grep -Eq 'status_peer_(handshake_aborted=observed|handshake=passed)' "$OUT/2b-status-peer-qemu.log"; then echo 'wrong-pin peer attempt was not observed' >&2; exit 1; fi
        grep -Fq 'status_peer_no_status_request=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'wrong-pin peer received a StatusRead request' >&2; exit 1; }
        ;;
      stale-policy)
        grep -Fq 'status_peer_handshake=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'stale policy case did not authenticate the peer before denial' >&2; exit 1; }
        grep -Fq 'status_peer_no_status_request=passed' "$OUT/2b-status-peer-qemu.log" || { echo 'stale policy peer received a StatusRead request' >&2; exit 1; }
        ;;
    esac
  fi
  if [[ "$NEGATIVE_CASE" == mapping-no-common-profile || "$NEGATIVE_CASE" == mapping-ready ]]; then
    grep -Fq 'forced kernel mapping-gated status handler installed (development-only)' "$QEMU_LOG" || { echo 'runtime rejected or did not install the mapping-gated status route' >&2; cat "$QEMU_LOG" >&2; exit 1; }
  elif [[ "$NEGATIVE_CASE" == unavailable-kernel ]]; then
    grep -Fq 'forced kernel unavailable-source handler installed (development-only)' "$QEMU_LOG" || { echo 'runtime rejected or did not install root-owned unavailable-source policy' >&2; cat "$QEMU_LOG" >&2; exit 1; }
  else
    grep -Fq 'forced kernel status handler installed (development-only)' "$QEMU_LOG" || { echo 'runtime rejected or did not install root-owned forced status policy' >&2; cat "$QEMU_LOG" >&2; exit 1; }
  fi
  python3 - "$ROOTFS/etc/ozma/forced-kernel-status.json" "$ROOTFS/etc/ozma/kernel-quic-status.json" <<'PY'
import json, os, pathlib, sys
for item in sys.argv[1:]:
    path = pathlib.Path(item)
    st = path.stat()
    if st.st_mode & 0o022 or st.st_nlink != 1:
        raise SystemExit(f"unsafe development status policy: {path}")
json.loads(pathlib.Path(sys.argv[1]).read_text())
policy = json.loads(pathlib.Path(sys.argv[2]).read_text())
if policy.get("classification") != "development-only" or policy.get("qualification") != "none":
    raise SystemExit("candidate policy is not labeled development-only")
PY
  sha256sum "$OUT/2b-status-peer-qemu.log" "$OUT/2b-peer-initramfs.cpio" "$ROOTFS/etc/ozma/forced-kernel-status.json" "$ROOTFS/etc/ozma/kernel-quic-status.json" "$ROOTFS/etc/ssl/certs/ca-certificates.crt" > "$OUT/2b-app-status-artifact-sha256.txt"
  if [[ "$NEGATIVE_CASE" == mapping-no-common-profile || "$NEGATIVE_CASE" == mapping-ready ]]; then
    cp "$ROOT/sdk/c-abi/contracts/status-mapping-descriptor-v1.json" "$OUT/status-mapping-descriptor-v1.json"
  fi
  if [[ "$UNAVAILABLE_HELPER_STUB" == 1 ]]; then
    if grep -Fq 'OZMA_UNAVAILABLE_QUIC_STUB_CALLED' "$QEMU_LOG"; then
      echo 'unavailable test helper was called; source did not fail closed before QUIC' >&2
      exit 1
    fi
    printf 'candidate_transport_used=false\n' > "$OUT/unavailable-kernel-helper-stub-result.txt"
  fi
fi

python3 - "$OUT" "$KERNEL" "$OZMAD" "$BUSYBOX" "$APP" "$C_ABI_APP" "$C_ABI_SETTINGS_APP" "$QEMU" "$BOOT_SECONDS" "$QEMU_STATUS" "$RUNNER" "$MEMORY" "$CPUS" "$DASHBOARD_APP" "$CANDIDATE" "$ROOTFS" "$NEGATIVE_CASE" "$UNAVAILABLE_HELPER_STUB" <<'PY'
import hashlib
import json
import os
import pathlib
import subprocess
import sys

out, kernel, ozmad, busybox, app, c_abi_app, c_abi_settings_app, qemu = map(lambda v: pathlib.Path(v).resolve(), sys.argv[1:9])
seconds, status = int(sys.argv[9]), int(sys.argv[10])
runner = pathlib.Path(sys.argv[11]).resolve()
memory, cpus = sys.argv[12:14]
dashboard_app = pathlib.Path(sys.argv[14]).resolve()
candidate = pathlib.Path(sys.argv[15]).resolve() if sys.argv[15] else None
rootfs = pathlib.Path(sys.argv[16]).resolve()
negative_case = sys.argv[17]
unavailable_helper_stub = sys.argv[18] == "1"

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

qemu_version = subprocess.run([str(qemu), "--version"], check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True).stdout.splitlines()[0]
log = out / "qemu-app-broker-e2e.log"
c_abi_artifacts = {
    "settings_client_source": "cabi-settings/inputs/unix_settings_roundtrip_client.c",
    "status_client_source": "cabi-settings/inputs/unix_status_client.c",
    "sdk_header": "cabi-settings/inputs/ozmaos_sdk.h",
    "sdk_static_library": "cabi-settings/inputs/libozmaos_sdk_abi.a",
    "settings_app": "cabi-settings/inputs/cabi-settings-app",
    "status_app": "cabi-settings/inputs/cabi-status-app",
    "settings_envelope": "cabi-settings/metadata/cabi-settings-envelope.json",
    "settings_manifest": "cabi-settings/metadata/cabi-settings-manifest.json",
    "status_envelope": "cabi-settings/metadata/cabi-status-envelope.json",
    "status_manifest": "cabi-settings/metadata/cabi-status-manifest.json",
    "apps_catalog": "cabi-settings/metadata/apps-v1.json",
    "settings_continuity_policy": "cabi-settings/metadata/settings-continuity-policy.json",
}
dashboard_cli_artifacts = {
    "client_source": "dashboard-cli/inputs/dashboard.c",
    "wrapper_source": "dashboard-cli/inputs/dashboard-cli-wrapper.rs",
    "sdk_header": "dashboard-cli/inputs/ozmaos_sdk.h",
    "sdk_static_library": "dashboard-cli/inputs/libozmaos_sdk_abi.a",
    "app": "dashboard-cli/inputs/ozmaos-dashboard-cli",
    "manifest": "dashboard-cli/metadata/dashboard-cli-manifest.json",
    "envelope": "dashboard-cli/metadata/dashboard-cli-envelope.json",
    "apps_catalog": "dashboard-cli/metadata/apps-v1.json",
}
settings_envelope = json.loads((out / c_abi_artifacts["settings_envelope"]).read_text())
settings_manifest = json.loads(bytes(settings_envelope["manifest_bytes"]).decode("utf-8"))
dashboard_envelope = json.loads((out / dashboard_cli_artifacts["envelope"]).read_text())
dashboard_manifest = json.loads(bytes(dashboard_envelope["manifest_bytes"]).decode("utf-8"))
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
        "app_sha256": digest(app),
        "c_abi_status_app_sha256": digest(c_abi_app),
        "c_abi_settings_app_sha256": digest(c_abi_settings_app),
        "dashboard_cli_app_sha256": digest(dashboard_app),
        "initramfs_sha256": digest(out / "initramfs-app-broker-e2e.cpio.gz"),
    },
    "qemu": {
        "path": str(qemu), "sha256": digest(qemu), "version": qemu_version,
        "memory_mib": memory, "cpus": cpus,
    },
    "observation_timeout_seconds": seconds,
    "qemu_exit_status": status,
    "app_id": "org.ozmaos.qemu-broker-e2e",
    "c_abi_settings": {
        "app_id": "org.ozmaos.qemu-cabi-settings",
        "namespace": "org.ozmaos.qemu-cabi-settings.private",
        "put_get_readback": True,
        "exact_receipt_replay": True,
        "lost_reply_replay": {
            "request_id": "303530dfb64de20b5901fbfb3ceb65cd481dc6d2c1787bb9eae5124f5b61b1e5",
            "first_reply_deliberately_unread": True,
            "replay_receipt_revision": 1,
            "readback_unchanged": True,
        },
        "caller_namespace_override_denied": True,
        "status_only_app_settings_denied": True,
        "signed_manifest_binding": {
            "app_id": settings_manifest["app_id"],
            "envelope_sha256": digest(out / c_abi_artifacts["settings_envelope"]),
            "required_capabilities": settings_manifest["required_capabilities"],
        },
        "continuity_authorization": {
            "root_policy_enabled": True,
            "root_policy_owner_uid": 0,
            "root_policy_mode": "0600",
            "settings_app_catalog_opt_in": True,
            "main_app_catalog_opt_in": False,
            "peer_app_catalog_opt_in": False,
            "status_app_catalog_opt_in": False,
            "manifest_capability": "org.ozma.app.settings.private",
        },
        "artifacts": {name: {"path": path, "sha256": digest(out / path)}
                      for name, path in c_abi_artifacts.items()},
    },
    "dashboard_cli": {
        "app_id": "org.ozma.core-dashboard-cli",
        "settings_namespace": "org.ozma.core-dashboard-cli.private",
        "status_profile": "org.ozma.indicators/1",
        "operations": {"status_read": 30, "settings_get": 5},
        "max_response_bytes": 4096,
        "missing_setting_is_optional": True,
        "signed_manifest_binding": {
            "app_id": dashboard_manifest["app_id"],
            "envelope_sha256": digest(out / dashboard_cli_artifacts["envelope"]),
            "required_capabilities": dashboard_manifest["required_capabilities"],
        },
        "artifacts": {name: {"path": path, "sha256": digest(out / path)}
                      for name, path in dashboard_cli_artifacts.items()},
    },
    "guest_log": {
        "path": log.name, "size_bytes": log.stat().st_size, "sha256": digest(log),
    },
}
if candidate is not None:
    forced_status = {
        "evidence": "guest-tested",
        "classification": "development-only",
        "qualification": "none",
        "passed_gate": False,
        "runtime_session": "signed root-catalog-authorized app launched by ozmad; app-session context derived by broker",
        "runtime_path": (
            "app Unix broker request -> catalog/session authorization -> ForcedKernelStatusBrokerService -> UnavailableKernelQuicStatusSource"
            if negative_case == "unavailable-kernel" else
            "signed app operation 31 -> OFFER/SELECT/CONFIRM/READY with a synthetic broker-session responder -> shared READY gate -> operation 30 -> DevelopmentKernelQuicStatusSource -> candidate QUIC status peer; no carrier negotiation"
            if negative_case == "mapping-ready" else
            "app Unix broker operation 31 -> catalog/session authorization -> MappingBootstrapBrokerService (synthetic peer no-common-profile before READY); operation 30 -> shared session READY gate denied before forced status source"
            if negative_case == "mapping-no-common-profile" else
            "app Unix broker request -> catalog/session authorization -> ForcedKernelStatusBrokerService -> DevelopmentKernelQuicStatusSource -> candidate QUIC peer"
        ),
        "candidate_report_sha256": digest(candidate / "kernel-quic-candidate-report.json"),
        "candidate_bundle_validation": os.environ.get("OZMA_2B_CANDIDATE_VALIDATION", "not-validated-by-runner"),
        "peer_log_sha256": digest(out / "2b-status-peer-qemu.log"),
        "peer_initramfs_sha256": digest(out / "2b-peer-initramfs.cpio"),
        "guest_ca_bundle_sha256": digest(rootfs / "etc/ssl/certs/ca-certificates.crt"),
        "peer": (
            "synthetic NO_COMMON_PROFILE record sent by the signed app through its broker session; quic-go peer was not contacted"
            if negative_case == "mapping-no-common-profile" else
            "quic-go TLS 1.3 ozma-status/1; development test certificate and fixture revocation policy"
        ),
    }
    if negative_case and negative_case != "mapping-ready":
        expected_fault = "denied" if negative_case in {"unauthorized-profile", "unauthorized-subscription", "wrong-identity", "mapping-no-common-profile"} else "backend_unavailable"
        peer_expectation = {
            "unauthorized-profile": "no_connection",
            "unauthorized-subscription": "no_connection",
            "unavailable-kernel": "no_connection",
            "mapping-no-common-profile": "no_connection",
            "wrong-pin": "connection_attempted_no_status_stream",
            "wrong-identity": "authenticated_handshake_no_status_stream",
            "revoked-pin": "authenticated_handshake_no_status_stream",
            "stale-policy": "authenticated_handshake_no_status_stream",
        }[negative_case]
        forced_status["negative_case"] = {
            "case": negative_case,
            "expected_typed_fault": expected_fault,
            "failure_stage": {
                "unauthorized-profile": "broker_profile_authorization",
                "unauthorized-subscription": "session_capability_authorization",
                "unavailable-kernel": "authenticated_source_unavailable",
                "mapping-no-common-profile": "mapping_peer_no_common_profile_before_ready",
                "wrong-pin": "authenticated_lease",
                "wrong-identity": "authenticated_lease",
                "revoked-pin": "authenticated_lease",
                "stale-policy": "authenticated_lease",
            }[negative_case],
            "payload_delivered": False,
            "fallback_provider_accessed": False,
            "network_ping_readiness": (
                "passed" if "2B status peer ping passed attempt=" in log.read_text(encoding="utf-8", errors="replace")
                else "not_observed"
            ),
            "peer_expectation": peer_expectation,
        }
        if negative_case == "mapping-no-common-profile":
            forced_status["negative_case"]["requested_profile"] = "org.ozma.indicators/1"
            forced_status["negative_case"]["authorization_artifacts"] = {
                name: {"path": path, "sha256": digest(out / path)}
                for name, path in {
                    "signed_app_manifest": "status-authorization/metadata/app-manifest.json",
                    "signed_app_envelope": "status-authorization/metadata/app-envelope.json",
                    "app_catalog": "status-authorization/metadata/apps-v1.json",
                }.items()
            }
            forced_status["mapping_bootstrap"] = {
                "operation": 31,
                "peer_response": "NO_COMMON_PROFILE",
                "ready_reached": False,
                "payload_activation": False,
                "sdk_descriptor": {
                    "path": "status-mapping-descriptor-v1.json",
                    "sha256": digest(out / "status-mapping-descriptor-v1.json"),
                },
                "status_read_denied_before_source": True,
                "channel": "synthetic peer exchange over the signed app's actual broker session; no carrier claim",
            }
        if negative_case == "unauthorized-subscription":
            forced_status["negative_case"]["requested_profile"] = "org.ozma.indicators/1"
            forced_status["negative_case"]["authorization_artifacts"] = {
                name: {"path": path, "sha256": digest(out / path)}
                for name, path in {
                    "signed_app_manifest": "status-authorization/metadata/app-manifest.json",
                    "signed_app_envelope": "status-authorization/metadata/app-envelope.json",
                    "app_catalog": "status-authorization/metadata/apps-v1.json",
                }.items()
            }
        forced_status["limitations"] = [
            "provisional candidate kernel/module and development peer identity/pin",
            "peer identity is bound to the development SPKI fingerprint; the certificate is test-only",
            "development revocation fixture is not a live authority",
            "negative-case evidence does not establish production authority, provenance, or 2B qualification",
        ]
        if negative_case == "unavailable-kernel":
            forced_status["limitations"].append(
                "authenticated status source was deliberately composed as unavailable for this case"
            )
            if unavailable_helper_stub:
                forced_status["helper_test_stub"] = {
                    "kind": "link-only-unavailable-source-test-stub",
                    "candidate_transport_used": False,
                    "source": {
                        "path": "unavailable-kernel-helper-stub.c",
                        "sha256": digest(out / "unavailable-kernel-helper-stub.c"),
                    },
                    "library": {
                        "path": "unavailable-kernel-helper-stub.so.1.0.0",
                        "sha256": digest(out / "unavailable-kernel-helper-stub.so.1.0.0"),
                    },
                    "called": False,
                }
                forced_status["limitations"].append(
                    "a link-only QUIC ABI test stub satisfied dynamic loading and was not called; candidate transport was not used"
                )
                if "OZMA_UNAVAILABLE_QUIC_STUB_CALLED" in log.read_text(encoding="utf-8", errors="replace"):
                    raise SystemExit("unavailable helper test stub was called")
    else:
        forced_status["status_sample"] = {"profile": "org.ozma.indicators/1", "generation": 7, "sequence": 19}
        forced_status["limitations"] = [
            "provisional candidate kernel/module and development peer identity/pin",
            "development revocation fixture is not a live authority",
            "negative peer identity/pin, revocation race, and production provenance remain open",
            "this positive session delivery does not pass or qualify 2B",
        ]
        if negative_case == "mapping-ready":
            forced_status["mapping_bootstrap"] = {
                "operation": 31,
                "records": ["OFFER", "SELECT", "CONFIRM", "READY"],
                "ready_reached": True,
                "status_read_operation": 30,
                "status_delivered_after_ready": True,
                "sdk_descriptor": {
                    "path": "status-mapping-descriptor-v1.json",
                    "sha256": digest(out / "status-mapping-descriptor-v1.json"),
                },
                "channel": "synthetic responder over the signed app's actual broker session",
                "carrier_negotiation": False,
                "authorization_artifacts": {
                    name: {"path": path, "sha256": digest(out / path)}
                    for name, path in {
                        "signed_app_manifest": "status-authorization/metadata/app-manifest.json",
                        "signed_app_envelope": "status-authorization/metadata/app-envelope.json",
                        "app_catalog": "status-authorization/metadata/apps-v1.json",
                    }.items()
                },
            }
            forced_status["limitations"] += [
                "synthetic broker responder exchanges control records; no real carrier negotiation was exercised",
                "successful development path does not pass or qualify 2B",
            ]
    report["forced_kernel_status"] = forced_status
report_path = out / "runtime-app-broker-e2e-report.json"
report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"guest_log_sha256={report['guest_log']['sha256']}")
print(f"report_sha256={digest(report_path)}")
print("result=passed signed runtime app broker QEMU smoke")
print("qualification=none")
PY
python3 "$ROOT/scripts/validate_cabi_private_settings_report.py" \
  "$OUT/runtime-app-broker-e2e-report.json"
