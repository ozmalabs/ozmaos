#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PINNED_COMMIT="a8132140d1544fa3a9a0f14081153dda53a5b7d8"
SOURCE_URL="https://github.com/lxin/quic.git"
if [[ "$#" -ne 5 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/qemu-kernel-quic-candidate.sh KERNEL KERNEL_RELEASE MATCHING_HEADERS STATIC_BUSYBOX OUTPUT_DIR

Builds the pinned external QUIC candidate and runs its client/server stream and
datagram functional suite in a provisional QEMU guest using same-guest loopback.
The test uses generated development PSK files and does not qualify peer trust,
separate endpoints, role swap, broker correlation, or production transport.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
KERNEL_RELEASE="$2"
HEADERS="$(realpath "$3")"
BUSYBOX="$(realpath "$4")"
OUT="$(realpath -m "$5")"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
BOOT_SECONDS="${OZMA_QUIC_QEMU_SECONDS:-120}"
CPU_MODEL="${OZMA_QEMU_CPU:-max}"
JOBS="${OZMA_QUIC_BUILD_JOBS:-2}"
for input in "$KERNEL" "$BUSYBOX"; do
  [[ -f "$input" && -r "$input" ]] || { echo "input is not a readable file: $input" >&2; exit 2; }
done
[[ -f "$HEADERS/Makefile" && -f "$HEADERS/Module.symvers" ]] || { echo 'matching kernel headers are incomplete' >&2; exit 2; }
[[ "$(cat "$HEADERS/include/config/kernel.release")" == "$KERNEL_RELEASE" ]] || { echo 'header release differs from selected QEMU kernel' >&2; exit 2; }
[[ "$KERNEL_RELEASE" =~ ^[A-Za-z0-9._+-]+$ ]] || { echo 'kernel release contains unsupported characters' >&2; exit 2; }
[[ "$BOOT_SECONDS" =~ ^[1-9][0-9]*$ && "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo 'timeout and build jobs must be positive integers' >&2; exit 2; }
for tool in git autoconf automake libtoolize make gcc pkg-config cpio timeout modinfo ldd readelf sha256sum python3 install xz openssl nm; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
command -v "$QEMU" >/dev/null || { echo "missing QEMU executable: $QEMU" >&2; exit 2; }
pkg-config --exists 'gnutls >= 3.7.2' || { echo 'libgnutls development files are required' >&2; exit 2; }
QEMU="$(command -v "$QEMU")"
if [[ -n "$(find "$OUT" -mindepth 1 -print -quit 2>/dev/null || true)" ]]; then
  echo "output directory must be empty: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT" "$OUT/inputs" "$OUT/root" "$OUT/build"
OUT="$(cd "$OUT" && pwd)"
SOURCE="$OUT/build/quic-source"
git clone --quiet --no-checkout "$SOURCE_URL" "$SOURCE"
git -C "$SOURCE" checkout --quiet --detach "$PINNED_COMMIT"
[[ "$(git -C "$SOURCE" rev-parse HEAD)" == "$PINNED_COMMIT" ]] || { echo 'candidate source revision mismatch' >&2; exit 1; }

# The pinned upstream configure.ac assumes headers for the build host's uname.
# Patch only that path selection to an explicit environment variable, then bind
# the patch and patched configure.ac into the closed development report.
python3 - "$SOURCE/configure.ac" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
old = 'kernel="/lib/modules/`uname -r`"'
new = 'kernel="${OZMA_QUIC_KERNEL_MODULES:-/lib/modules/`uname -r`}"'
if source.count(old) != 1:
    raise SystemExit("pinned configure.ac kernel path changed; review patch before proceeding")
path.write_text(source.replace(old, new), encoding="utf-8")
PY
git -C "$SOURCE" diff -- configure.ac > "$OUT/inputs/configure-ac.patch"
AUTHENTICATED_HANDSHAKE_PATCH="$ROOT/transport/kernel-quic/lxin-a8132140-authenticated-client.patch"
install -m 0644 "$AUTHENTICATED_HANDSHAKE_PATCH" "$OUT/inputs/authenticated-client-handshake.patch"
git -C "$SOURCE" apply "$AUTHENTICATED_HANDSHAKE_PATCH"

mkdir -p "$OUT/kernel-modules"
ln -s "$HEADERS" "$OUT/kernel-modules/build"
export OZMA_QUIC_KERNEL_MODULES="$OUT/kernel-modules"
(
  cd "$SOURCE"
  ./autogen.sh
  ./configure --prefix="$OUT/install" --with-modules=yes
  make -j"$JOBS"
)

MODULE="$SOURCE/modules/net/quic/quic.ko"
UAPI="$SOURCE/modules/include/uapi/linux/quic.h"
HELPER="$SOURCE/libquic/.libs/libquic.so.1.0.0"
FUNC_TEST="$SOURCE/tests/.libs/func_test"
for input in "$MODULE" "$UAPI" "$HELPER" "$FUNC_TEST"; do
  [[ -s "$input" ]] || { echo "candidate build artifact is missing: $input" >&2; exit 1; }
done
nm -D "$HELPER" | grep -Fq 'quic_client_authenticated_handshake' || {
  echo 'patched libquic lacks authenticated peer handshake entry point' >&2
  exit 1
}
VERMAGIC="$(modinfo -F vermagic "$MODULE")"
[[ "$VERMAGIC" == "$KERNEL_RELEASE "* ]] || { echo "candidate module vermagic differs from kernel: $VERMAGIC" >&2; exit 1; }
MODULE_SIGNER="$(modinfo -F signer "$MODULE")"
[[ -z "$MODULE_SIGNER" ]] || { echo 'candidate module must remain unsigned in this development probe' >&2; exit 1; }
DEPENDS="$(modinfo -F depends "$MODULE")"
[[ "$DEPENDS" == *udp_tunnel* && "$DEPENDS" == *ip6_udp_tunnel* ]] || { echo "unexpected candidate dependencies: $DEPENDS" >&2; exit 1; }

find_module() {
  local module_name="$1" found
  found="$(find "/lib/modules/$KERNEL_RELEASE" -type f \( -name "$module_name.ko" -o -name "$module_name.ko.xz" -o -name "$module_name.ko.zst" \) -print -quit)"
  [[ -n "$found" ]] || { echo "matching dependency not found: $module_name" >&2; return 1; }
  case "$found" in
    *.ko) install -m 0644 "$found" "$OUT/inputs/$module_name.ko" ;;
    *.ko.xz) xz -dc "$found" > "$OUT/inputs/$module_name.ko" ;;
    *.ko.zst) command -v zstd >/dev/null || { echo 'zstd is required to decompress kernel module dependencies' >&2; return 1; }; zstd -dc "$found" > "$OUT/inputs/$module_name.ko" ;;
  esac
}
find_module e1000
find_module udp_tunnel
find_module ip6_udp_tunnel
for dependency in e1000 udp_tunnel ip6_udp_tunnel; do
  dependency_vermagic="$(modinfo -F vermagic "$OUT/inputs/$dependency.ko")"
  [[ "$dependency_vermagic" == "$KERNEL_RELEASE "* ]] || {
    echo "guest module $dependency vermagic differs from selected QEMU kernel: $dependency_vermagic" >&2
    exit 1
  }
done
install -m 0644 "$MODULE" "$OUT/inputs/quic.ko"
install -m 0644 "$UAPI" "$OUT/inputs/quic-uapi.h"
install -m 0644 "$HELPER" "$OUT/inputs/libquic.so.1.0.0"
install -m 0755 "$FUNC_TEST" "$OUT/inputs/func_test"
install -m 0755 "$BUSYBOX" "$OUT/inputs/busybox"
install -m 0644 "$KERNEL" "$OUT/inputs/provisional-vmlinuz"
install -m 0755 "$QEMU" "$OUT/inputs/qemu-system-x86_64"
install -m 0644 "$ROOT/scripts/qemu-kernel-quic-candidate.sh" "$OUT/inputs/qemu-kernel-quic-candidate.sh"
install -m 0644 "$ROOT/scripts/qemu_kernel_quic_candidate_report.py" "$OUT/inputs/qemu_kernel_quic_candidate_report.py"
git -C "$SOURCE" archive --format=tar.gz --prefix="quic-$PINNED_COMMIT/" HEAD > "$OUT/inputs/candidate-source.tar.gz"
(
  cd "$SOURCE/tests/keys"
  bash ./ca_cert_pkey_psk.sh
)
install -m 0644 "$SOURCE/tests/keys/client-psk.txt" "$OUT/inputs/client-psk.txt"
install -m 0644 "$SOURCE/tests/keys/server-psk.txt" "$OUT/inputs/server-psk.txt"

# Collect the dynamic loader closure of func_test with the just-built helper.
python3 - "$FUNC_TEST" "$HELPER" "$SOURCE/libquic/.libs" "$OUT/root" <<'PY'
from pathlib import Path
import os
import re
import subprocess
import sys

binary, helper, helper_dir, root = sys.argv[1:]
env = dict(os.environ, LD_LIBRARY_PATH=helper_dir)
paths = set()
for executable in (binary, helper):
    result = subprocess.run(["ldd", executable], check=True, text=True, capture_output=True, env=env)
    for line in result.stdout.splitlines():
        match = re.search(r"=>\s+(/\S+)", line) or re.match(r"\s*(/\S+)\s+\(", line)
        if match:
            paths.add(Path(match.group(1)))
        elif "not found" in line:
            raise SystemExit(f"unresolved dynamic library: {line.strip()}")
for source in sorted(paths):
    if source.parent == Path(helper_dir) and source.name.startswith("libquic.so"):
        continue
    if not source.is_file():
        raise SystemExit(f"dynamic library disappeared: {source}")
    target = Path(root) / source.relative_to("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.read_bytes())
    target.chmod(source.stat().st_mode & 0o777)
PY

mkdir -p "$OUT/root/bin" "$OUT/root/dev" "$OUT/root/proc" "$OUT/root/sys" "$OUT/root/tmp" "$OUT/root/libquic"
install -m 0755 "$OUT/inputs/busybox" "$OUT/root/bin/busybox"
ln -s busybox "$OUT/root/bin/sh"
install -m 0755 "$OUT/inputs/func_test" "$OUT/root/bin/func_test"
install -m 0644 "$OUT/inputs/libquic.so.1.0.0" "$OUT/root/libquic/libquic.so.1.0.0"
ln -s libquic.so.1.0.0 "$OUT/root/libquic/libquic.so.1"
# Rust's native `-lquic` linker lookup requires the unversioned development
# alias, while the runtime loader uses the SONAME link above.
ln -s libquic.so.1.0.0 "$OUT/root/libquic/libquic.so"
test "$(readlink "$OUT/root/libquic/libquic.so")" = libquic.so.1.0.0
install -m 0644 "$OUT/inputs/udp_tunnel.ko" "$OUT/root/udp_tunnel.ko"
install -m 0644 "$OUT/inputs/ip6_udp_tunnel.ko" "$OUT/root/ip6_udp_tunnel.ko"
install -m 0644 "$OUT/inputs/quic.ko" "$OUT/root/quic.ko"
install -m 0644 "$OUT/inputs/client-psk.txt" "$OUT/root/client-psk.txt"
install -m 0644 "$OUT/inputs/server-psk.txt" "$OUT/root/server-psk.txt"
cat > "$OUT/inputs/guest-init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "quic_peer_kernel_release=$(uname -r)"
/bin/busybox ifconfig lo 127.0.0.1 up || { echo quic_peer_loopback=failed; exec /bin/busybox poweroff -f; }
/bin/busybox insmod /udp_tunnel.ko || { echo quic_peer_udp_tunnel=failed; /bin/busybox dmesg | tail -30; exec /bin/busybox poweroff -f; }
/bin/busybox insmod /ip6_udp_tunnel.ko || { echo quic_peer_ip6_udp_tunnel=failed; /bin/busybox dmesg | tail -30; exec /bin/busybox poweroff -f; }
/bin/busybox insmod /quic.ko || { echo quic_peer_module=failed; /bin/busybox dmesg | tail -40; exec /bin/busybox poweroff -f; }
echo quic_peer_module_load=passed
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu /bin/func_test server 127.0.0.1 1234 /server-psk.txt >/server-test.log 2>&1 &
server_pid=$!
/bin/busybox sleep 1
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu /bin/func_test client 127.0.0.1 1234 /client-psk.txt >/client-test.log 2>&1
client_rc=$?
wait "$server_pid"
server_rc=$?
cat /client-test.log
cat /server-test.log
printf 'quic_peer_client_rc=%s\n' "$client_rc"
printf 'quic_peer_server_rc=%s\n' "$server_rc"
if [ "$client_rc" -eq 0 ] && [ "$server_rc" -eq 0 ]; then
  echo quic_peer_test=passed
else
  echo quic_peer_test=failed
fi
/bin/busybox poweroff -f
INIT
install -m 0755 "$OUT/inputs/guest-init" "$OUT/root/init"
python3 - "$OUT/root" "$OUT/inputs/runtime-libraries" <<'PY'
from pathlib import Path
import shutil
import sys

root, destination = map(Path, sys.argv[1:])
destination.mkdir(parents=True, exist_ok=True)
for directory in (root / "lib", root / "lib64"):
    if not directory.exists():
        continue
    for source in directory.rglob("*"):
        if not source.is_file():
            continue
        relative = source.relative_to(root)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
PY
find "$OUT/root" -type d -exec chmod 0755 {} +
(
  cd "$OUT/root"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible --owner=0:0 > "$OUT/initramfs.cpio"
)
cat > "$OUT/qemu-invocation.txt" <<INVOCATION
machine=q35,accel=tcg
cpu_model=$CPU_MODEL
memory_mib=768
cpus=2
kernel_release=$KERNEL_RELEASE
candidate_commit=$PINNED_COMMIT
peer_mode=same-guest-loopback
INVOCATION
cat > "$OUT/build-provenance.json" <<PROVENANCE
{
  "candidate_source_url": "$SOURCE_URL",
  "candidate_commit": "$PINNED_COMMIT",
  "kernel_release": "$KERNEL_RELEASE",
  "headers_release": "$(cat "$HEADERS/include/config/kernel.release")",
  "headers_module_symvers_sha256": "$(sha256sum "$HEADERS/Module.symvers" | awk '{print $1}')",
  "headers_config_sha256": "$(sha256sum "$HEADERS/.config" | awk '{print $1}')",
  "configure_patch_sha256": "$(sha256sum "$OUT/inputs/configure-ac.patch" | awk '{print $1}')",
  "authenticated_handshake_patch_sha256": "$(sha256sum "$OUT/inputs/authenticated-client-handshake.patch" | awk '{print $1}')",
  "authenticated_handshake_symbol": "quic_client_authenticated_handshake",
  "authenticated_handshake_helper_sha256": "$(sha256sum "$OUT/inputs/libquic.so.1.0.0" | awk '{print $1}')",
  "module_vermagic": "$VERMAGIC",
  "module_signer": "$MODULE_SIGNER",
  "module_dependencies": "$DEPENDS",
  "guest_module_sha256": {
    "e1000.ko": "$(sha256sum "$OUT/inputs/e1000.ko" | awk '{print $1}')",
    "udp_tunnel.ko": "$(sha256sum "$OUT/inputs/udp_tunnel.ko" | awk '{print $1}')",
    "ip6_udp_tunnel.ko": "$(sha256sum "$OUT/inputs/ip6_udp_tunnel.ko" | awk '{print $1}')"
  },
  "build_command": "./autogen.sh && ./configure --prefix=<output>/install --with-modules=yes && make -j$JOBS; nm -D libquic/.libs/libquic.so.1.0.0 | grep quic_client_authenticated_handshake"
}
PROVENANCE

QEMU_VERSION="$("$QEMU" --version | head -n 1)"
cat > "$OUT/qemu-invocation.txt" <<INVOCATION
machine=q35,accel=tcg
cpu_model=$CPU_MODEL
memory_mib=768
cpus=2
kernel_release=$KERNEL_RELEASE
qemu_version=$QEMU_VERSION
candidate_commit=$PINNED_COMMIT
peer_mode=same-guest-loopback
INVOCATION
rc=0
timeout "${BOOT_SECONDS}s" "$QEMU" \
  -machine q35,accel=tcg -cpu "$CPU_MODEL" -m 768 -smp 2 \
  -kernel "$OUT/inputs/provisional-vmlinuz" -initrd "$OUT/initramfs.cpio" \
  -append 'console=ttyS0 panic=-1 rdinit=/init' -nographic -no-reboot \
  > "$OUT/qemu.log" 2>&1 || rc=$?
if [[ "$rc" -ne 0 ]]; then
  echo "QEMU peer guest exited with status $rc" >&2
  cat "$OUT/qemu.log" >&2
  exit 1
fi
for marker in \
  "quic_peer_kernel_release=$KERNEL_RELEASE" \
  'quic_peer_module_load=passed' \
  'HANDSHAKE DONE' \
  'test36: PASS (not allowed to send data with FIN on a reset stream set by peer stop_sending)' \
  'test26: PASS (send and recv datagram)' \
  'test27: PASS (do not allow to send datagram bigger than max_datagram)' \
  'quic_peer_client_rc=0' \
  'quic_peer_server_rc=0' \
  'quic_peer_test=passed'; do
  grep -Fq "$marker" "$OUT/qemu.log" || { echo "QEMU log lacks marker: $marker" >&2; cat "$OUT/qemu.log" >&2; exit 1; }
done
# Keep the staged guest root: the closed report binds the runtime helper and
# both loader/linker aliases under root/libquic. Removing it here makes report
# generation fail after a successful QEMU peer run and discards those inputs.
rm -rf "$OUT/build" "$OUT/kernel-modules" "$OUT/install"
python3 "$ROOT/scripts/qemu_kernel_quic_candidate_report.py" write "$OUT" "$KERNEL_RELEASE" "$QEMU_VERSION" "$CPU_MODEL"
python3 "$ROOT/scripts/qemu_kernel_quic_candidate_report.py" validate "$OUT/kernel-quic-candidate-report.json" --verify-files
echo "result=passed provisional candidate loopback peer suite; qualification=none"
echo "output_dir=$OUT"
