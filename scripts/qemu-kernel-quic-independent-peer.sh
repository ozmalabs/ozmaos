#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 2 ]]; then
  echo "Usage: $0 CANDIDATE_OUTPUT OUTPUT_DIR" >&2
  exit 2
fi
CANDIDATE="$(realpath "$1")"
OUT="$(realpath -m "$2")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
CPU_MODEL="${OZMA_QEMU_CPU:-max}"
BOOT_SECONDS="${OZMA_QUIC_INTEROP_QEMU_SECONDS:-75}"
PORT_A="${OZMA_QUIC_INTEROP_PORT_A:-35551}"
PORT_B="${OZMA_QUIC_INTEROP_PORT_B:-35552}"
for tool in go gcc ldd cpio timeout openssl sha256sum python3 install tar xz zstd; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
command -v "$QEMU" >/dev/null || { echo "missing QEMU: $QEMU" >&2; exit 2; }
[[ -s "$CANDIDATE/kernel-quic-candidate-report.json" ]] || { echo 'candidate report missing' >&2; exit 2; }
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ ]] || { echo 'QEMU timeout must be positive' >&2; exit 2; }
for port in "$PORT_A" "$PORT_B"; do
  [[ "$port" =~ ^[0-9]+$ ]] || { echo 'socket-netdev port must be decimal' >&2; exit 2; }
  port_value=$((10#$port))
  [[ "$port_value" -ge 1 && "$port_value" -le 65535 ]] || { echo 'socket-netdev port must be in 1..65535' >&2; exit 2; }
done
[[ $((10#$PORT_A)) -ne $((10#$PORT_B)) ]] || { echo 'socket-netdev ports must be distinct' >&2; exit 2; }
[[ -z "$(find "$OUT" -mindepth 1 -print -quit 2>/dev/null || true)" ]] || { echo 'output directory must be empty' >&2; exit 2; }
mkdir -p "$OUT/inputs/candidate" "$OUT/inputs/go" "$OUT/inputs/certs" \
  "$OUT/inputs/peer-sources" "$OUT/inputs/peer-binaries" "$OUT/inputs/runner" "$OUT/work/source"
OUT="$(cd "$OUT" && pwd)"
cp -a "$CANDIDATE/." "$OUT/inputs/candidate/"
install -m 0755 "$ROOT/scripts/qemu-kernel-quic-independent-peer.sh" "$OUT/inputs/runner/"
install -m 0644 "$ROOT/scripts/qemu_kernel_quic_independent_peer_report.py" "$OUT/inputs/runner/"
python3 "$OUT/inputs/candidate/inputs/qemu_kernel_quic_candidate_report.py" validate \
  "$OUT/inputs/candidate/kernel-quic-candidate-report.json" --verify-files
KERNEL_RELEASE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["kernel_release"])' "$OUT/inputs/candidate/kernel-quic-candidate-report.json")"
KERNEL="$OUT/inputs/candidate/inputs/provisional-vmlinuz"
BUSYBOX="$OUT/inputs/candidate/inputs/busybox"
MODULES="$OUT/inputs/candidate/inputs"
HELPER="$MODULES/libquic.so.1.0.0"
HEADERS="/usr/src/linux-headers-$KERNEL_RELEASE"
[[ -s "$KERNEL" && -s "$BUSYBOX" && -s "$HELPER" && -f "$HEADERS/Module.symvers" ]] || { echo 'candidate or matching headers missing' >&2; exit 2; }

# Build the small kernel peer clients against the exact pinned UAPI and helper.
tar -xzf "$MODULES/candidate-source.tar.gz" -C "$OUT/work/source"
SOURCE="$(find "$OUT/work/source" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ -f "$SOURCE/libquic/netinet/quic.h" ]] || { echo 'pinned QUIC header missing' >&2; exit 1; }
mkdir -p "$OUT/work/libquic"
install -m 0644 "$HELPER" "$OUT/work/libquic/libquic.so.1.0.0"
ln -s libquic.so.1.0.0 "$OUT/work/libquic/libquic.so.1"
ln -s libquic.so.1.0.0 "$OUT/work/libquic/libquic.so"
for src in kernel-client.c kernel-server.c; do
  install -m 0644 "$ROOT/scripts/quic-independent-peer/$src" "$OUT/inputs/peer-sources/"
  gcc -O2 -Wall -Werror -I"$SOURCE/modules/include/uapi" -I"$SOURCE/libquic" \
    "$OUT/inputs/peer-sources/$src" -L"$OUT/work/libquic" \
    -Wl,-rpath,/libquic -lquic -lgnutls -o "$OUT/inputs/peer-binaries/${src%.c}"
done

# The candidate bundle carries its own runtime closure for func_test, but the
# independently compiled C peers use the CI host's libc/GnuTLS closure. Copy
# that closure by its ELF paths so the guests can load both the peers and
# libquic regardless of whether their loader lives under lib or lib64.
python3 - "$OUT/inputs/peer-binaries" "$OUT/work/libquic" \
  "$OUT/inputs/peer-runtime-libraries" <<'PY'
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys

binaries, helper_dir, destination = map(Path, sys.argv[1:])
destination.mkdir(parents=True, exist_ok=True)
environment = dict(os.environ, LD_LIBRARY_PATH=str(helper_dir))
paths = set()
for executable in sorted(binaries.iterdir()):
    result = subprocess.run(
        ["ldd", str(executable)],
        check=True,
        text=True,
        capture_output=True,
        env=environment,
    )
    for line in result.stdout.splitlines():
        if "not found" in line:
            raise SystemExit(f"unresolved peer runtime library: {line.strip()}")
        match = re.search(r"=>\s+(/\S+)", line) or re.match(r"\s*(/\S+)\s+\(", line)
        if match:
            path = Path(match.group(1))
            if path.parent != helper_dir:
                paths.add(path)
for source in sorted(paths):
    if not source.is_file():
        raise SystemExit(f"peer runtime library disappeared: {source}")
    target = destination / source.relative_to("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)
if not paths:
    raise SystemExit("peer runtime library closure was empty")
PY

# Build static, version-pinned quic-go peers.
cp "$ROOT/scripts/quic-independent-peer/go.mod" "$ROOT/scripts/quic-independent-peer/go.sum" \
  "$ROOT/scripts/quic-independent-peer/go-client.go" "$ROOT/scripts/quic-independent-peer/go-server.go" "$OUT/work/"
(
  cd "$OUT/work"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$OUT/inputs/go/go-client" go-client.go
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$OUT/inputs/go/go-server" go-server.go
)
cp "$ROOT/scripts/quic-independent-peer/go.mod" "$ROOT/scripts/quic-independent-peer/go.sum" \
  "$ROOT/scripts/quic-independent-peer/go-client.go" "$ROOT/scripts/quic-independent-peer/go-server.go" "$OUT/inputs/go/"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$OUT/inputs/certs/server-key.pem" \
  -out "$OUT/inputs/certs/server-cert.pem" -subj '/CN=server.test' \
  -addext 'subjectAltName=DNS:server.test' >/dev/null 2>&1
cp "$OUT/inputs/certs/server-cert.pem" "$OUT/inputs/certs/test-root.pem"
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || { echo 'system CA bundle missing' >&2; exit 2; }
cp /etc/ssl/certs/ca-certificates.crt "$OUT/inputs/system-ca-bundle.pem"
cat "$OUT/inputs/certs/server-cert.pem" >> "$OUT/inputs/system-ca-bundle.pem"

find_module() {
  local name="$1" path
  path="$(find "/lib/modules/$KERNEL_RELEASE" -type f \( -name "$name.ko" -o -name "$name.ko.xz" -o -name "$name.ko.zst" \) -print -quit)"
  [[ -n "$path" ]] || { echo "matching module missing: $name" >&2; return 1; }
  case "$path" in
    *.ko) cp "$path" "$OUT/inputs/$name.ko" ;;
    *.ko.xz) xz -dc "$path" > "$OUT/inputs/$name.ko" ;;
    *.ko.zst) zstd -dc "$path" > "$OUT/inputs/$name.ko" ;;
  esac
}
find_module e1000

make_root() {
  local root="$1"
  local runtime_libraries=0
  mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/sys" "$root/tmp" \
    "$root/libquic" "$root/lib/x86_64-linux-gnu" "$root/etc/ssl/certs"
  cp "$BUSYBOX" "$root/bin/busybox"
  ln -sf busybox "$root/bin/sh"
  cp "$MODULES/udp_tunnel.ko" "$root/udp_tunnel.ko"
  cp "$MODULES/ip6_udp_tunnel.ko" "$root/ip6_udp_tunnel.ko"
  cp "$MODULES/quic.ko" "$root/quic.ko"
  cp "$OUT/inputs/e1000.ko" "$root/e1000.ko"
  cp "$HELPER" "$root/libquic/libquic.so.1.0.0"
  ln -sf libquic.so.1.0.0 "$root/libquic/libquic.so.1"
  for libdir in "$MODULES/runtime-libraries/lib" "$MODULES/runtime-libraries/lib64"; do
    if [[ -d "$libdir" ]]; then
      install -d "$root/$(basename "$libdir")"
      cp -a "$libdir/." "$root/$(basename "$libdir")/"
      runtime_libraries=1
    fi
  done
  [[ "$runtime_libraries" -eq 1 ]] || { echo 'candidate runtime libraries are missing' >&2; return 1; }
  cp -a "$OUT/inputs/peer-runtime-libraries/." "$root/"
  cp "$OUT/inputs/system-ca-bundle.pem" "$root/etc/ssl/certs/ca-certificates.crt"
}
pack_root() {
  local root="$1" archive="$2"
  (cd "$root" && find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible --owner=0:0 > "$archive")
}
make_init() {
  local root="$1" role="$2"
  case "$role" in
    kernel-client)
      cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.1 netmask 255.255.255.0 up
/bin/busybox sleep 2
/bin/busybox ping -c 1 -W 3 192.168.77.2 || { echo peer_ping=failed; exit 12; }
echo peer_ping=passed
/bin/busybox insmod /udp_tunnel.ko || exit 13
/bin/busybox insmod /ip6_udp_tunnel.ko || exit 14
/bin/busybox insmod /quic.ko || exit 15
echo quic_module_load=passed
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu:/lib64 /kernel-client
rc=$?
echo kernel_client_rc=$rc
/bin/busybox poweroff -f
INIT
      cp "$OUT/inputs/peer-binaries/kernel-client" "$root/kernel-client"
      chmod 0755 "$root/kernel-client"
      ;;
    go-server)
      cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.2 netmask 255.255.255.0 up
echo go_server_starting=passed
/go-server
rc=$?
echo go_server_rc=$rc
/bin/busybox poweroff -f
INIT
      cp "$OUT/inputs/go/go-server" "$root/go-server"
      cp "$OUT/inputs/certs/server-cert.pem" "$root/server-cert.pem"
      cp "$OUT/inputs/certs/server-key.pem" "$root/server-key.pem"
      chmod 0755 "$root/go-server"
      ;;
    kernel-server)
      cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.1 netmask 255.255.255.0 up
/bin/busybox insmod /udp_tunnel.ko || exit 12
/bin/busybox insmod /ip6_udp_tunnel.ko || exit 13
/bin/busybox insmod /quic.ko || exit 14
echo quic_module_load=passed
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu:/lib64 /kernel-server
rc=$?
echo kernel_server_rc=$rc
/bin/busybox poweroff -f
INIT
      cp "$OUT/inputs/peer-binaries/kernel-server" "$root/kernel-server"
      cp "$OUT/inputs/certs/server-cert.pem" "$root/server-cert.pem"
      cp "$OUT/inputs/certs/server-key.pem" "$root/server-key.pem"
      chmod 0755 "$root/kernel-server"
      ;;
    go-client)
      cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/busybox insmod /e1000.ko || exit 11
/bin/busybox ifconfig eth0 192.168.77.2 netmask 255.255.255.0 up
/bin/busybox sleep 2
/bin/busybox ping -c 1 -W 3 192.168.77.1 || { echo peer_ping=failed; exit 12; }
echo peer_ping=passed
echo go_client_starting=passed
/go-client
rc=$?
echo go_client_rc=$rc
/bin/busybox poweroff -f
INIT
      cp "$OUT/inputs/go/go-client" "$root/go-client"
      cp "$OUT/inputs/certs/test-root.pem" "$root/test-root.pem"
      chmod 0755 "$root/go-client"
      ;;
  esac
  chmod 0755 "$root/init"
}

run_pair() {
  local name="$1" port="$2" server_initrd="$3" client_initrd="$4" ready_marker="$5"
  local server_pid server_rc client_rc
  local client_pid ready=0
  local server_log="$OUT/$name-server-qemu.log"
  local client_log="$OUT/$name-client-qemu.log"
  timeout "${BOOT_SECONDS}s" "$QEMU" -machine q35,accel=tcg -cpu "$CPU_MODEL" -m 768 -smp 2 \
    -kernel "$KERNEL" -initrd "$server_initrd" -append 'console=ttyS0 panic=-1 rdinit=/init' \
    -nographic -no-reboot -netdev "socket,id=net0,listen=127.0.0.1:$port" -device e1000,netdev=net0 \
    > "$server_log" 2>&1 &
  server_pid=$!
  for _ in $(seq 1 100); do
    if grep -Fq "$ready_marker" "$server_log"; then ready=1; break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if [[ "$ready" -ne 1 ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    cat "$server_log" >&2
    echo "peer server did not become ready: $name" >&2
    return 1
  fi
  timeout "${BOOT_SECONDS}s" "$QEMU" -machine q35,accel=tcg -cpu "$CPU_MODEL" -m 768 -smp 2 \
    -kernel "$KERNEL" -initrd "$client_initrd" -append 'console=ttyS0 panic=-1 rdinit=/init' \
    -nographic -no-reboot -netdev "socket,id=net0,connect=127.0.0.1:$port" -device e1000,netdev=net0 \
    > "$client_log" 2>&1 &
  client_pid=$!
  if wait "$client_pid"; then client_rc=0; else client_rc=$?; fi
  if wait "$server_pid"; then server_rc=0; else server_rc=$?; fi
  printf 'client_qemu_rc=%s server_qemu_rc=%s\n' "$client_rc" "$server_rc" > "$OUT/$name-exit-status.txt"
  [[ "$client_rc" -eq 0 && "$server_rc" -eq 0 ]] || { cat "$OUT/$name-server-qemu.log" "$OUT/$name-client-qemu.log" >&2; return 1; }
}

for mode in kernel-client go-server kernel-server go-client; do
  root="$OUT/work/$mode-root"
  mkdir -p "$root"
  make_root "$root"
  make_init "$root" "$mode"
  pack_root "$root" "$OUT/inputs/$mode-initramfs.cpio"
done
run_pair kernel-client-to-quic-go-server "$PORT_A" \
  "$OUT/inputs/go-server-initramfs.cpio" "$OUT/inputs/kernel-client-initramfs.cpio" go_server_listening=passed
for marker in go_server_handshake=passed go_server_stream=passed go_server_datagram=passed; do
  grep -Fq "$marker" "$OUT/kernel-client-to-quic-go-server-server-qemu.log"
done
for marker in peer_ping=passed quic_module_load=passed kernel_client_handshake=passed kernel_client_stream=passed kernel_client_datagram=passed kernel_client_rc=0; do
  grep -Fq "$marker" "$OUT/kernel-client-to-quic-go-server-client-qemu.log"
done
run_pair quic-go-client-to-kernel-server "$PORT_B" \
  "$OUT/inputs/kernel-server-initramfs.cpio" "$OUT/inputs/go-client-initramfs.cpio" kernel_server_listening=passed
for marker in quic_module_load=passed kernel_server_handshake=passed kernel_server_stream_recv=passed kernel_server_stream_send=passed kernel_server_datagram_recv=passed kernel_server_datagram_send=passed kernel_server_rc=0; do
  grep -Fq "$marker" "$OUT/quic-go-client-to-kernel-server-server-qemu.log"
done
for marker in peer_ping=passed go_client_handshake=passed go_client_stream=passed go_client_datagram=passed go_client_rc=0; do
  grep -Fq "$marker" "$OUT/quic-go-client-to-kernel-server-client-qemu.log"
done
QEMU_VERSION="$("$QEMU" --version | head -n 1)"
GO_VERSION="$(go version)"
cat > "$OUT/qemu-invocation.txt" <<INVOCATION
machine=q35,accel=tcg
cpu_model=$CPU_MODEL
kernel_release=$KERNEL_RELEASE
qemu_version=$QEMU_VERSION
go_version=$GO_VERSION
peer_mode=two-guest-socket-netdev
go_quic_version=v0.48.2
security=development-test-certificate-trust-anchor
qualification=none
INVOCATION
python3 "$ROOT/scripts/qemu_kernel_quic_independent_peer_report.py" write "$OUT"
python3 "$ROOT/scripts/qemu_kernel_quic_independent_peer_report.py" validate "$OUT/quic-independent-peer-report.json" --verify-files
