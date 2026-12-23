#!/usr/bin/env bash
set -euo pipefail
umask 077

# Build from the caller's pinned source tree, without modifying it.
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SOURCE="${1:?reviewed source}"
LINUX="${2:?pinned Linux tree}"
KBUILD="${3:?kernel build output}"
OUT="${4:?fresh output}"
JOBS="${OZMA_QUIC_BUILD_JOBS:-2}"
PATCH="$ROOT/transport/kernel-quic/lxin-a8132140-authenticated-client.patch"

SOURCE="$(realpath "$SOURCE")"
LINUX="$(realpath "$LINUX")"
KBUILD="$(realpath "$KBUILD")"
OUT="$(realpath -m "$OUT")"
[[ -d "$SOURCE/modules/net/quic" && -f "$SOURCE/configure.ac" ]] || { echo "invalid pinned QUIC source: $SOURCE" >&2; exit 2; }
[[ -f "$KBUILD/Makefile" && -f "$KBUILD/Module.symvers" ]] || { echo "incomplete Kbuild output: $KBUILD" >&2; exit 2; }
[[ -f "$PATCH" ]] || { echo "authenticated handshake patch missing: $PATCH" >&2; exit 2; }
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo 'OZMA_QUIC_BUILD_JOBS must be a positive integer' >&2; exit 2; }
for tool in autoconf automake libtoolize make gcc pkg-config git; do command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }; done
pkg-config --exists 'gnutls >= 3.7.2' || { echo 'libgnutls development files (>= 3.7.2) are required' >&2; exit 2; }
[[ ! -e "$OUT" ]] || { echo "output already exists (refusing to overwrite): $OUT" >&2; exit 2; }
SOURCE_TREE_SHA256="$(tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner --exclude='./.git' -cf - -C "$SOURCE" . | sha256sum | awk '{print $1}')"
EXPECTED_SOURCE_TREE_SHA256=f42c8497bdd02f8c25caddd21c6bd1f5b7376748ad77935f3628e238fa092d2b
[[ "$SOURCE_TREE_SHA256" == "$EXPECTED_SOURCE_TREE_SHA256" ]] || { echo "pinned source tree hash mismatch: $SOURCE_TREE_SHA256" >&2; exit 2; }
[[ "$(realpath "$KBUILD/source")" == "$LINUX" && "$(git -C "$LINUX" rev-parse HEAD)" == 742bc5bf1c12d4ca86de3d45fc3347781332dd54 ]] || exit 2
mkdir -p "$OUT/build" "$OUT/artifacts"
WORK="$OUT/build/source"
mkdir "$WORK"
tar --exclude='./.git' -cf - -C "$SOURCE" . | tar -xf - -C "$WORK"
PRIVATE_KBUILD="$OUT/kernel-modules"
mkdir -p "$PRIVATE_KBUILD"
ln -s "$KBUILD" "$PRIVATE_KBUILD/build"
ln -s "$LINUX/include" "$PRIVATE_KBUILD/include"

python3 - "$WORK/configure.ac" "$PRIVATE_KBUILD" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); s=p.read_text()
old='kernel="/lib/modules/`uname -r`"'
new=f'kernel="{sys.argv[2]}"'
if s.count(old) != 1: raise SystemExit('configure.ac kernel path changed; review before adjusting')
p.write_text(s.replace(old,new))
PY
python3 - "$WORK/modules/net/quic/family.c" "$WORK/modules/net/quic/socket.c" "$WORK/modules/net/quic/protocol.c" "$WORK/modules/net/quic/path.c" "$WORK/modules/net/quic/frame.c" "$WORK/modules/net/quic/inqueue.c" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); s=p.read_text()
# The pinned candidate has compatibility branches that miss the 6.8+ final
# ipcb_flags/ip6cb_flags argument. Current headers expose these signatures.
if '#ifndef LINUX_KERNEL_NO_e3411e326fa4' not in s or '#ifndef LINUX_KERNEL_NO_f78c75d84fe8' not in s:
    raise SystemExit('unexpected udp tunnel compatibility source; review before patching')
# Force the current-header branches whose calls include the trailing flags.
s=s.replace('#ifndef LINUX_KERNEL_NO_e3411e326fa4', '#if 1 /* current kernel includes ipcb_flags */', 1)
s=s.replace('#ifndef LINUX_KERNEL_NO_f78c75d84fe8', '#if 1 /* current kernel includes ip6cb_flags */', 1)
p.write_text(s)
# The pinned API predates current struct proto callback signatures. Preserve
# the implementations while adapting callback parameters at the boundary.
p=Path(sys.argv[2]); s=p.read_text()
s=s.replace('#ifndef LINUX_KERNEL_NO_e1d001fa5b47', '#if 1 /* current ioctl callback takes int * */')
s=s.replace('#ifndef LINUX_KERNEL_NO_449f68f8fffa', '#if 1 /* current sockaddr_unsized API */')
s=s.replace('#ifndef LINUX_KERNEL_NO_92ef0fd55ac8', '#if 1 /* current proto_accept_arg API */')
s=s.replace('nnp->ipv6_fl_list = NULL;', '/* ipv6_fl_list was removed from ipv6_pinfo */')
p.write_text(s)
p=Path(sys.argv[3]); s=p.read_text()
s=s.replace('#ifndef LINUX_KERNEL_NO_449f68f8fffa', '#if 1 /* current sockaddr_unsized API */')
s=s.replace('sock_rps_record_flow(sk); /* Record flow\'s CPU association for RFS. */', '/* sock_rps_record_flow was removed from this kernel API. */')
p.write_text(s)
p=Path(sys.argv[4]); s=p.read_text()
s=s.replace('udp_tunnel_sock_release(sk->sk_socket);', 'udp_tunnel_sock_release(sk->sk_socket->sk);')
s=s.replace('setup_udp_tunnel_sock(net, sock, &tuncfg);', 'setup_udp_tunnel_sock(net, sock->sk, &tuncfg);')
p.write_text(s)
p=Path(sys.argv[5]); s=p.read_text()
if 'sk_under_memory_pressure(sk)' not in s: raise SystemExit('expected pressure check missing')
s=s.replace('sk_under_memory_pressure(sk)', 'READ_ONCE(sk->sk_wmem_queued) > READ_ONCE(sk->sk_sndbuf)')
p.write_text(s)
p=Path(sys.argv[6]); s=p.read_text()
s=s.replace('sk_under_memory_pressure(sk)', 'READ_ONCE(sk->sk_wmem_queued) > READ_ONCE(sk->sk_sndbuf)')
p.write_text(s)
PY
python3 - "$WORK/modules/net/quic/common.c" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); s=p.read_text()
old='#include <asm/unaligned.h>'
if s.count(old) != 1: raise SystemExit('unexpected unaligned include; review compatibility edit')
p.write_text(s.replace(old, '#include <linux/unaligned.h>'))
PY
(cd "$WORK" && ./autogen.sh && ./configure --prefix="$OUT/install" --with-modules=yes)
(cd "$WORK" && git apply --check "$PATCH" && git apply "$PATCH")
(cd "$WORK" && make -j"$JOBS")
# Keep the version-pinned upstream tree pristine and apply only the documented
# userspace TLS helper change in the private build copy.

MODULE="$WORK/modules/net/quic/quic.ko"
UAPI="$WORK/modules/include/uapi/linux/quic.h"
HELPER="$WORK/libquic/.libs/libquic.so.1.0.0"
TEST="$WORK/tests/.libs/func_test"
for f in "$MODULE" "$UAPI" "$HELPER" "$TEST"; do [[ -s "$f" ]] || { echo "missing build artifact: $f" >&2; exit 1; }; done
REL="$(cat "$KBUILD/include/config/kernel.release")"
VM="$(modinfo -F vermagic "$MODULE")"
[[ "$VM" == "$REL "* ]] || { echo "vermagic mismatch: $VM (expected $REL)" >&2; exit 1; }
nm -D "$HELPER" | grep -F 'quic_client_authenticated_handshake' >/dev/null
install -m 0644 "$MODULE" "$OUT/artifacts/quic.ko"
install -m 0644 "$UAPI" "$OUT/artifacts/quic-uapi.h"
install -m 0644 "$HELPER" "$OUT/artifacts/libquic.so.1.0.0"
install -m 0755 "$TEST" "$OUT/artifacts/func_test"
install -m 0644 "$PATCH" "$OUT/artifacts/authenticated-client-handshake.patch"
cp "$KBUILD/arch/x86/boot/bzImage" "$OUT/artifacts/bzImage"
install -m 0644 "$OUT/artifacts/quic.ko" "$OUT/artifacts/quic.unsigned.ko"
"$KBUILD/scripts/sign-file" sha256 "$KBUILD/certs/signing_key.pem" "$KBUILD/certs/signing_key.x509" "$OUT/artifacts/quic.ko"
modinfo -F signer "$OUT/artifacts/quic.ko" | grep -q .
modinfo -F vermagic "$OUT/artifacts/quic.ko" | grep -q "^$REL "

cat > "$OUT/build-info.txt" <<INFO
source=$SOURCE
source_tree_sha256=$SOURCE_TREE_SHA256
kernel_source=$LINUX
kernel_build_output=$KBUILD
kernel_release=$REL
kernel_config_sha256=$(sha256sum "$KBUILD/.config" | cut -d' ' -f1)
module_vermagic=$VM
build_command=kernel/quic/build.sh "$SOURCE" "$LINUX" "$KBUILD" "$OUT"
tls_helper_symbol=quic_client_authenticated_handshake
INFO
echo "build=passed"
echo "output=$OUT"
echo "kernel_release=$REL"
