#!/bin/bash
# Dedicated source and private output only. Never installs on the build host.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
src=$(realpath "${1:?linux-next source}")
out=$(realpath -m "${2:?private output}")
mkdir -p "$out"
test "$(stat -c '%u:%a' "$out")" = "$UID:700" || { echo 'expected owned 0700 output' >&2; exit 1; }
python3 "$here/prepare.py" "$src"
export ARCH=x86_64 KBUILD_BUILD_USER=ozma KBUILD_BUILD_HOST=builder KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP="$(git -C "$src" show -s --format=%cD HEAD)"
kmake() { make -C "$src" O="$out" -j"${JOBS:-12}" "$@"; }
kmake rustavailable
kmake tinyconfig
"$src/scripts/kconfig/merge_config.sh" -m -O "$out" "$out/.config" "$here/qemu.config"
kmake olddefconfig
for item in RUST=y MODULE_SIG_FORCE=y VIRTIO_NET=y VIRTIO_CONSOLE=y BPF_SYSCALL=y IP_QUIC=m CRYPTO_LIB_CHACHA20POLY1305=y CAN_RAW=y CAN_VCAN=y; do
    grep -qx "CONFIG_$item" "$out/.config" || { echo "missing $item" >&2; exit 1; }
done
kmake bzImage modules
bash "$here/module.sh" "$out"
export CARGO_TARGET_DIR="$out/cargo"
cargo build --locked --release --manifest-path "$here/../Cargo.toml" --target x86_64-unknown-linux-musl -p ozmad --example native-attachment
install -m 700 "$out/cargo/x86_64-unknown-linux-musl/release/examples/native-attachment" "$out/attachment"
