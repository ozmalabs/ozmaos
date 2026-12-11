#!/usr/bin/env bash
set -euo pipefail
umask 077

# Candidate-backed forced-kernel StatusRead through the runtime handler in a
# synthetic app session. This is development evidence only.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ $# -ne 2 ]]; then echo "Usage: $0 CANDIDATE_OUTPUT OUTPUT_DIR" >&2; exit 2; fi
CANDIDATE="$(realpath "$1")"
OUT="$(realpath -m "$2")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
SECONDS="${OZMA_2B_RUNTIME_QEMU_SECONDS:-75}"
PORT="${OZMA_2B_RUNTIME_PORT:-35553}"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    pkill -P "$SERVER_PID" 2>/dev/null || true
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
for tool in cargo go gcc cpio timeout openssl sha256sum python3 install tar xz zstd readelf ldd; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
command -v "$QEMU" >/dev/null || { echo "missing QEMU: $QEMU" >&2; exit 2; }
[[ -s "$CANDIDATE/kernel-quic-candidate-report.json" ]] || { echo 'candidate report missing' >&2; exit 2; }
if [[ "${OZMA_2B_LOCAL_COMPOSITE:-0}" == 1 ]]; then
  export OZMA_2B_CANDIDATE_VALIDATION='local-composite; full candidate bundle validation not run'
elif [[ -f "$CANDIDATE/inputs/qemu_kernel_quic_candidate_report.py" ]]; then
  python3 "$CANDIDATE/inputs/qemu_kernel_quic_candidate_report.py" validate \
    "$CANDIDATE/kernel-quic-candidate-report.json" --verify-files
  export OZMA_2B_CANDIDATE_VALIDATION=full-file-hash-validation-passed
else
  echo 'candidate bundle validator missing' >&2
  exit 2
fi
[[ -z "$(find "$OUT" -mindepth 1 -print -quit 2>/dev/null || true)" ]] || { echo 'output directory must be empty' >&2; exit 2; }
mkdir -p "$OUT/inputs" "$OUT/work" "$OUT/server-root" "$OUT/client-root"
OUT="$(cd "$OUT" && pwd)"
cp -a "$CANDIDATE/." "$OUT/inputs/"
INPUTS="$OUT/inputs/inputs"
KERNEL_RELEASE="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["kernel_release"])' "$OUT/inputs/kernel-quic-candidate-report.json")"
KERNEL="$INPUTS/provisional-vmlinuz"
HELPER="$INPUTS/libquic.so.1.0.0"
RUNTIME_LIBS="$INPUTS/runtime-libraries"
LINK_DIR="$ROOT/target/ozma-2b-libquic"
HEADERS="/usr/src/linux-headers-$KERNEL_RELEASE"
[[ -s "$KERNEL" && -s "$HELPER" && -f "$HEADERS/Module.symvers" ]] || { echo 'candidate inputs or matching headers missing' >&2; exit 2; }

(cd "$ROOT/scripts/quic-independent-peer" && \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=mod -trimpath -ldflags='-s -w' -modfile go.mod \
    -o "$OUT/inputs/go-status-server" go-status-server.go)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$OUT/inputs/server-key.pem" \
  -out "$OUT/inputs/server-cert.pem" -subj '/CN=server.test' \
  -addext 'subjectAltName=DNS:server.test' >/dev/null 2>&1
PIN="$(openssl x509 -in "$OUT/inputs/server-cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')"
PEER_IDENTITY="spki-sha256:$PIN"
cat /etc/ssl/certs/ca-certificates.crt "$OUT/inputs/server-cert.pem" > "$OUT/inputs/ca-certificates.crt"
NOW_MS="$(date +%s%3N)"
# QEMU's emulated RTC may trail the host wall clock. Keep the explicitly
# development-only fixture window broad while per-request freshness remains
# capped by the source.
VALID_FROM="$((NOW_MS - 86400000))"
VALID_UNTIL="$((NOW_MS + 86400000))"
mkdir -p "$OUT/client-root/etc/ozma"
cat > "$OUT/client-root/etc/ozma/kernel-quic-status.json" <<POLICY
{
  "format": 1,
  "classification": "development-only",
  "qualification": "none",
  "mode": "development-kernel-quic-status",
  "endpoint_ipv4": "192.168.77.2",
  "endpoint_port": 4444,
  "profile": "org.ozma.indicators/1",
  "service_id": "status-peer-development",
  "trusted_peer_identity": "$PEER_IDENTITY",
  "trusted_server_name": "server.test",
  "trusted_peer_pin_sha256": "$PIN",
  "revocation": {
    "mode": "development-test-fixture",
    "valid_from_ms": $VALID_FROM,
    "valid_until_ms": $VALID_UNTIL,
    "revoked_peer_pins_sha256": []
  }
}
POLICY

mkdir -p "$LINK_DIR"
install -m 0644 "$HELPER" "$LINK_DIR/libquic.so.1.0.0"
ln -sf libquic.so.1.0.0 "$LINK_DIR/libquic.so.1"
ln -sf libquic.so.1.0.0 "$LINK_DIR/libquic.so"
RUSTFLAGS="-Lnative=$LINK_DIR" cargo build --release --target x86_64-unknown-linux-gnu \
  --manifest-path "$ROOT/Cargo.toml" -p ozmad --features qemu-smoke,kernel-quic-helper \
  --bin qemu-2b-runtime-status-e2e
PROBE="$ROOT/target/x86_64-unknown-linux-gnu/release/qemu-2b-runtime-status-e2e"
[[ -x "$PROBE" ]] || { echo 'runtime probe build missing' >&2; exit 1; }

find_module() {
  local name="$1" file
  file="$(find "/lib/modules/$KERNEL_RELEASE" -type f \( -name "$name.ko" -o -name "$name.ko.xz" -o -name "$name.ko.zst" \) -print -quit)"
  [[ -n "$file" ]] || { echo "matching module missing: $name" >&2; return 1; }
  case "$file" in *.ko) cp "$file" "$OUT/inputs/$name.ko";; *.ko.xz) xz -dc "$file" > "$OUT/inputs/$name.ko";; *.ko.zst) zstd -dc "$file" > "$OUT/inputs/$name.ko";; esac
}
find_module e1000
find_module udp_tunnel
find_module ip6_udp_tunnel
for root in "$OUT/server-root" "$OUT/client-root"; do
  mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/sys" "$root/tmp" "$root/libquic" "$root/etc/ssl/certs" "$root/lib/x86_64-linux-gnu"
  install -m 0755 "$INPUTS/busybox" "$root/bin/busybox"
  ln -sf busybox "$root/bin/sh"
  install -m 0644 "$OUT/inputs/e1000.ko" "$root/e1000.ko"
  install -m 0644 "$OUT/inputs/udp_tunnel.ko" "$root/udp_tunnel.ko"
  install -m 0644 "$OUT/inputs/ip6_udp_tunnel.ko" "$root/ip6_udp_tunnel.ko"
  install -m 0644 "$INPUTS/quic.ko" "$root/quic.ko"
  install -m 0644 "$HELPER" "$root/libquic/libquic.so.1.0.0"
  ln -sf libquic.so.1.0.0 "$root/libquic/libquic.so.1"
  [[ -d "$RUNTIME_LIBS/lib" ]] && cp -a "$RUNTIME_LIBS/lib/." "$root/lib/"
  [[ -d "$RUNTIME_LIBS/lib64" ]] && cp -a "$RUNTIME_LIBS/lib64/." "$root/lib64/"
  cp "$OUT/inputs/ca-certificates.crt" "$root/etc/ssl/certs/ca-certificates.crt"
done
install -m 0755 "$OUT/inputs/go-status-server" "$OUT/server-root/status-server"
install -m 0644 "$OUT/inputs/server-cert.pem" "$OUT/server-root/server-cert.pem"
install -m 0644 "$OUT/inputs/server-key.pem" "$OUT/server-root/server-key.pem"
install -m 0755 "$PROBE" "$OUT/client-root/runtime-status-probe"

# Copy the GNU runtime closure of the probe and helper into the guest.
for binary in "$PROBE" "$HELPER"; do
  ldd "$binary" | awk '/=> \/|^[[:space:]]*\// {for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}'
done | sort -u | while read -r library; do
  [[ -f "$library" ]] || continue
  for root in "$OUT/server-root" "$OUT/client-root"; do
    install -D -m "$(stat -c '%a' "$library")" "$library" "$root$library"
  done
done

cat > "$OUT/server-root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.2 netmask 255.255.255.0 up || exit 12
echo status_peer_network_configured=passed
/status-server
rc=$?
echo status_peer_rc=$rc
/bin/busybox poweroff -f
INIT
cat > "$OUT/client-root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.1 netmask 255.255.255.0 up || exit 12
/bin/busybox date +%s
/bin/busybox sleep 2
/bin/busybox ping -c 1 -W 3 192.168.77.2 || { echo status_peer_ping=failed; exit 13; }
echo status_peer_ping=passed
/bin/busybox insmod /udp_tunnel.ko || exit 12
/bin/busybox insmod /ip6_udp_tunnel.ko || exit 14
/bin/busybox insmod /quic.ko || exit 15
echo runtime_quic_module_load=passed
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu OZMA_QUIC_STATUS_DEBUG=1 OZMA_2B_STATUS_POLICY=/etc/ozma/kernel-quic-status.json /runtime-status-probe
rc=$?
echo runtime_status_probe_rc=$rc
/bin/busybox poweroff -f
INIT
chmod 0755 "$OUT/server-root/init" "$OUT/client-root/init"
for pair in "server-root:$OUT/inputs/server-initrd.cpio" "client-root:$OUT/inputs/client-initrd.cpio"; do
  name="${pair%%:*}"; archive="${pair#*:}"
  (cd "$OUT/$name" && find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible --owner=0:0 > "$archive")
done

timeout "$SECONDS" "$QEMU" -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m 768 -smp 2 \
  -kernel "$KERNEL" -initrd "$OUT/inputs/server-initrd.cpio" -append 'console=ttyS0 panic=-1 rdinit=/init' \
  -nographic -no-reboot -netdev "socket,id=net0,listen=127.0.0.1:$PORT" -device e1000,netdev=net0 \
  > "$OUT/status-server-qemu.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 300); do
  grep -Fq status_peer_listening=passed "$OUT/status-server-qemu.log" && break
  kill -0 "$SERVER_PID" 2>/dev/null || { cat "$OUT/status-server-qemu.log" >&2; exit 1; }
  sleep .1
done
grep -Fq status_peer_listening=passed "$OUT/status-server-qemu.log" || { echo 'status peer did not start' >&2; exit 1; }
CLIENT_RC=0
timeout "$SECONDS" "$QEMU" -machine q35,accel=tcg -cpu "${OZMA_QEMU_CPU:-max}" -m 768 -smp 2 \
  -kernel "$KERNEL" -initrd "$OUT/inputs/client-initrd.cpio" -append 'console=ttyS0 panic=-1 rdinit=/init' \
  -nographic -no-reboot -netdev "socket,id=net0,connect=127.0.0.1:$PORT" -device e1000,netdev=net0 \
  > "$OUT/runtime-client-qemu.log" 2>&1 || CLIENT_RC=$?
SERVER_RC=0
wait "$SERVER_PID" || SERVER_RC=$?
SERVER_PID=""
printf 'runtime_client_qemu_rc=%s\nstatus_peer_qemu_rc=%s\n' "$CLIENT_RC" "$SERVER_RC" > "$OUT/exit-status.txt"
[[ "$CLIENT_RC" -eq 0 && "$SERVER_RC" -eq 0 ]] || { cat "$OUT/status-server-qemu.log" "$OUT/runtime-client-qemu.log" >&2; exit 1; }
for marker in runtime_quic_module_load=passed runtime-kernel-quic-status-read=passed runtime-context=synthetic-host-authorized-fixture 'guest-result=passed qualification=none'; do
  grep -Fq "$marker" "$OUT/runtime-client-qemu.log" || { echo "missing marker: $marker" >&2; exit 1; }
done
for marker in status_peer_handshake=passed status_peer_request_validated=passed status_peer_response_sent=passed; do
  grep -Fq "$marker" "$OUT/status-server-qemu.log" || { echo "missing peer marker: $marker" >&2; exit 1; }
done
sha256sum "$OUT/runtime-client-qemu.log" "$OUT/status-server-qemu.log" "$OUT/inputs/client-initrd.cpio" "$OUT/inputs/server-initrd.cpio" > "$OUT/artifact-sha256.txt"
cat > "$OUT/classification.txt" <<CLASS
evidence=guest-tested
classification=development-only
qualification=none
runtime_session=synthetic-host-authorized-fixture
production_authority=not_established
CLASS
python3 "$ROOT/scripts/write-qemu-2b-runtime-status-report.py" "$ROOT" "$OUT"
sha256sum "$OUT/2b-runtime-status-report.json" >> "$OUT/artifact-sha256.txt"
echo "output_dir=$OUT"
