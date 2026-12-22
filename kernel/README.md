# OzmaOS native Ethernet development kernel

This x86-64 QEMU target pins `next-20261221` at
`742bc5bf1c12d4ca86de3d45fc3347781332dd54`. The local family reservation
changes five files in a dedicated Linux checkout. The resulting release is
`7.4.0-next-20261221-ozma-dev-dirty`; the suffix reflects those edits.
Keep this image and its keys out of production. No install step is needed.

## Build and exercise

Use a dedicated work directory on a local filesystem. Requirements include
Git, GCC with static libc, make, bc, bison, flex, libelf and OpenSSL development
files, Python 3.12 with cryptography, the SDK checkout with `ozmapack_kernel`,
QEMU x86-64, cpio and static BusyBox with ip, insmod, rmmod and poweroff.
The tested Rust environment was rustc 1.100.1 with rust-src, bindgen-cli
0.72.1 and libclang 18. Run as an unprivileged user from the OzmaOS root:

```sh
export SDK=/absolute/path/to/ozma-sdk BUSYBOX=/absolute/path/to/static/busybox
export PYTHONPATH="$SDK/python"
work=$(mktemp -d)
git clone --depth=1 --branch next-20261221 https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git "$work/linux"
kernel/build.sh "$work/linux" "$work/out"
rustc --edition 2021 --test kernel/ozma/transport.rs -o "$work/transport-test"
"$work/transport-test"
kernel/smoke.py "$work/out" "$SDK" "$BUSYBOX" "$work/run"
```

`prepare.py` checks the tag and commit, exact patch inputs and tracked edits.
Use a fresh, trusted source and output directory; this is not hermetic build
attestation. `build.sh` uses tinyconfig plus `qemu.config`. Kbuild generates a
local key under the private output directory. `module.sh` rebuilds and signs
the external module and signs a copy of the upstream QUIC module. The guest
enforces module signatures. Never publish the output tree or reuse its key.

`smoke.py` creates a development OzmaPack containing the kernel, release,
config, native module, public signer certificate and C interface. It checks
the returned generation head on reopen, stages into a fresh directory and
boots the staged kernel twice. The local head is a round-trip check; a
distributor must authenticate the expected head independently. The SDK
checks module signature trailers; the guest loader verifies signatures.
The QUIC negative probe uses a separate signed build artifact. No QUIC
bundle is published without a matching helper and UAPI.

## What is tested

The kernel module combines Rust header construction, validation and sequence
checks with C Linux socket and Ethernet integration. Family 46 and EtherType
0x88b5 are private experimental choices. The SDK checks a family-specific
socket option before use. Socket creation and binding require CAP_NET_ADMIN
in the initial namespace. Each guest binds a fixture node ID and service,
checks duplicate and foreign binds, rejects an unknown route, and exchanges
one ping/pong over virtio-net. A private socketpair relay forwards only the
experimental EtherType and injects a corrupt tag and replay in each direction.
The runner checks both rejection counters, receive timeout, clean unload,
rejection of a modified module and serial logs. No TAP or host IP route is used.

One pair uses a fresh random fixture secret in disposable initramfs images.
The kernel ChaCha20-Poly1305 API authenticates an 80-byte test header and
protects the payload. Each sender uses a distinct nonce range. Never reload
with the same secret. Sequence checks drop reordered datagrams. This fixed
test mapping, module argument provisioning, hard-coded two-peer routing and
1024-byte payload limit apply only to trusted fixtures. They establish no
enrolled identity, service authorization or codec interoperability.

## Remaining gates

1. Bind socket admission to ozmad identity, policy, revocation and TLS exporter
   keys. Replace the fixture mapping with the negotiated SDK BPF codec ABI,
   verify per-attachment programs and test ordering, loss and retransmission.
2. Select a transport-complete QUIC source and matching TLS helper. At this
   pin `net/quic/socket.c` returns `-EOPNOTSUPP` for bind, connect, sendmsg
   and recvmsg. Both IPv4 socket types reproduced the bind failure. The
   smoke test checks that limitation explicitly. It cannot qualify QUIC.
3. Validate both endpoint roles, peer rejection, ALPN, streams, datagrams
   and dashboard status on a signed Core generation and after A/B rollback.
   Add physical carrier and board qualification separately. This direct
   kernel boot does not exercise Secure Boot or the platform rollback floor.
