# Browser and Ozma Core in a disposable guest

This local test boots an Ubuntu kernel with a temporary root, real `ozmad`
as PID 1 and its forked Supervisor. A companion test process starts a
separate UID 1000 Xvfb and D-Bus session. The browser runs without broker
grants. The guest checks the same Supervisor PID and start time before and
after the GUI tests. The host requires the cgroup setup and health socket
readiness messages, process and image identities, sandbox checks and poweroff.
See [evidence](evidence.json). PSS rows correspond to the normal greeting
with page JS on, then native greeting with page JS off.

This is a co-boot experiment. The companion starts independently of app
admission. There is no authenticated login, physical GPU, accessibility bus,
provisioning, persistent disk, external NIC, signed update or rollback. The
private Wayland experiment runs [separately](../wayland/README.md).

## Reproduce locally

From the app directory, on Ubuntu Noble amd64 with KVM, QEMU 8.2, a static
BusyBox, GNU cpio, binutils, Python 3.12, `musl-gcc`, the Rust musl target,
locked Cargo caches and installed browser/X11 runtime files in `build.py`.
Use only trusted local binaries. The builder copies system libraries and
fonts into the local test artifact. Do not redistribute it or execute guest
init scripts directly on the host.

```sh
set -eu
out=$(mktemp -d)
sh check.sh
cargo build --manifest-path ../../Cargo.toml -p ozmad --bin ozmad --release --locked --offline --target x86_64-unknown-linux-musl --target-dir "$out/core"
core="$out/core/x86_64-unknown-linux-musl/release/ozmad"
deb=linux-image-6.8.0-155-generic_6.8.0-155.155_amd64.deb
curl -fSL "https://archive.ubuntu.com/ubuntu/pool/main/l/linux-signed/$deb" -o "$out/kernel.deb"
echo "eab1d540837a2c00ef51d32292eeaebff4513356c8de77de90889c989b1723fd  $out/kernel.deb" | sha256sum -c -
dpkg-deb -x "$out/kernel.deb" "$out/kernel"
python3 -B guest/build.py "$out/a.cpio" "$core"
python3 -B guest/build.py "$out/b.cpio" "$core"
cmp "$out/a.cpio" "$out/b.cpio"
python3 -B guest/run.py "$out/kernel/boot/vmlinuz-6.8.0-155-generic" "$out/a.cpio" "$core"
```

The package digest came from the host APT index. Repeated image builds on
the same host matched byte for byte. Runtime files, compilers and versions
vary between hosts. Early trials timed out with default VM memory backing;
preallocated memfd backing worked here. Initial boots exposed missing GLES
and Bubblewrap's inability to pivot directly from kernel rootfs. The builder
includes GLES and switches to tmpfs before starting Core. No sandbox override.
