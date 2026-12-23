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
Install the Rust target `x86_64-unknown-linux-musl` for the ozmad attachment
example. The tested Rust environment was rustc 1.100.1 with rust-src, bindgen-cli
0.72.1 and libclang 18. Run as an unprivileged user from the OzmaOS root:

```sh
export SDK=/absolute/path/to/ozma-sdk BUSYBOX=/absolute/path/to/static/busybox
export PYTHONPATH="$SDK/python"
# Optional kernel message profile and concurrent routing qualification:
export OZMA_BTF=1 OZMA_STRUCT_OPS=1 OZMA_MULTI_PEER=1
work=$(mktemp -d)
git clone --depth=1 --branch next-20261221 https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git "$work/linux"
kernel/build.sh "$work/linux" "$work/out"
rustc --edition 2021 --test kernel/ozma/transport.rs -o "$work/transport-test"
"$work/transport-test"
kernel/smoke.py "$work/out" "$SDK" "$BUSYBOX" "$work/run"
export OZMA_ATTACHMENT="$work/out/attachment"
PYTHONPATH="$SDK/python:$PWD/kernel" python3 -m unittest test_attachment test_slots
cc -Wall -Werror -I"$SDK/include" kernel/serial.c "$SDK/native/device.c" -lutil -o "$work/serial"
cc -static -Wall -Werror -I"$SDK/include" kernel/vcan.c "$SDK/native/canfd.c" -o "$work/vcan"
export OZMA_SERIAL_RELAY="$work/serial" OZMA_VCAN_TEST="$work/vcan"
kernel/build.sh "$work/linux" "$work/second"
bash kernel/seat-smoke.sh "$work/out" "$BUSYBOX" "$work/seat"
# Optionally set OZMA_QUIC_BUILD as described in quic/README.md before trials.
python3 kernel/trials.py "$work/out" "$work/second" "$SDK" "$BUSYBOX" "$work/trials"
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
Each native bundle includes the enrollment helper, local mapping loader,
SDK headers, reliable record source and an in-tree module for a negative
capability probe. The [external candidate](quic/README.md) adds the signed
transport, matching TLS library and UAPI. The test harness compiles trusted
fixture sources and resolves local libraries on the build host; use only
reviewed inputs. Keep all output directories private.

`trials.py` requires two different kernel images, even when built from the
same pin. It signs the slot name, commit, tag and independent pack head with a
disposable Ed25519 key, tests B, explicitly rolls back to A, then corrupts B's
manifest to exercise fallback and corrupts A's to require dual rejection.
`slots.py` consumes manifests next to the packs, an independent public key
and heads. Always use a fresh work directory. These are direct kernel boots
with an ephemeral test authority. No firmware selector or floor changes occur.

## What is tested

The kernel module combines Rust header construction, validation and sequence
checks with C Linux socket and Ethernet integration. Family 46 and EtherType
0x88b5 are private experimental choices. The SDK checks a family-specific
socket option before use. Socket creation and binding require CAP_NET_ADMIN
in the initial namespace. Each guest binds a fixture node ID and service,
checks duplicate and foreign binds, rejects an unknown route, and exchanges
one ping/pong over virtio-net. A private socketpair relay forwards only the
experimental EtherType and injects a wrong mapping, corrupt tag and replay
in each direction. A local eBPF socket filter checks the mapping prefix on
both paths. The kernel checks authentication and sequence separately. The
SDK then sends an ordered 4097-byte transfer, an empty transfer and a final
record. The relay drops the first fragment and its first ACK. The receiver
acknowledges a duplicate without appending it twice. Both negotiated profiles
use the same SDK fragmentation format and a total transfer deadline.
`OZMA_SERIAL_RELAY` additionally round-trips sealed bytes through a raw PTY
before forwarding. `OZMA_VCAN_TEST` runs a separate minimum/maximum record
test on two SocketCAN descriptors on guest vcan0. Both executables are trusted
test inputs supplied outside the kernel pack. No TAP or host IP route is used.

The harness issues signed offline development enrollment credentials for
both ephemeral certificate IDs, scoped to a service and the digest of the
locally built BPF instructions. The ozmad `native-attachment` example verifies
the credential and signed offer, checks expiry and a local revocation list,
then runs mutually pinned TLS 1.3 over a separate virtio-serial stream.
Both peers check ALPN and confirm the ordered IDs, services and mapping
digest before exporting a key. Wrong credentials, authority, mapping and
revocation are exercised separately. The private one-use parameter file is
removed before `finit_module`; the key is absent from command-line arguments.
The kernel ChaCha20-Poly1305 API authenticates an 80-byte test header and
protects the payload. Each sender uses a distinct nonce range. Never reload
with the same secret. Sequence checks drop reordered datagrams.

In supervised mode the credential covers a bundle of two locally compiled
filters. The ozmad mapping-bootstrap state machines negotiate a 1024-byte
or 512-byte payload ceiling. The exporter binds the selected digest and
OFFER/SELECT/CONFIRM/READY transcript. The supervisor rechecks membership
and revocation, watches the TLS channel and retires within 55 active seconds.
The module pins its PID object, checks liveness on traffic, caps lifetime at
60 seconds and schedules cleanup every 50 ms. Revocation wipes the key,
purges socket queues and wakes receivers. The second session reloads the
module, selects the compact filter, rejects a 513-byte send and rejects a
saved first-session datagram before accepting fresh traffic. Peer 2 then
revokes peer 1. This test uses one peer per module and interrupts service
during renewal.

### Concurrent peer and BTF profiles

`OZMA_MULTI_PEER=1` adds four isolated guests. Three TLS supervisors authorize
different certificate identities on eth0 through eth2. The first installs the
module, and each additional loader submits its own key, nodes, profile and filter
FD through `/dev/ozma-attach` (0600, initial-user-namespace CAP_NET_ADMIN).
The local node and service must match. Each route has independent sequence
numbers, keys, queues and lifetime. A single bound hub socket exchanges
messages with three peers, replaces eth1 after fresh enrollment and continues
using eth2. After eth0 retires, eth1 still replies. The last retirement wakes
receivers. The kernel allows seven recyclable secondary slots while another
route is live. It checks the route epoch on queued datagrams and refuses key
reuse or more than 128 admissions during a module lifetime.

`OZMA_BTF=1` adds DWARF/BTF to the kernel and modules. It requires `SDK`,
pahole (tested 1.25), clang with BPF support, and static libelf, zlib and
zstd. The loader links the kernel build's libbpf. Rebuild external QUIC
against this configuration; release-string equality alone is insufficient.
`OZMA_STRUCT_OPS=1` packages the loader and both BPF objects together with
the native bundle. The two-session test binds their digests to enrollment
and mapping selection. It requires a live struct_ops link before traffic,
calls encode and decode with SDK v1 context layouts and queries the maximum
frame through `ozma_flow_param`. The compact program denies 513 bytes.
Concurrent routes select one of two shared struct_ops links alongside their
individual socket filters. The verifier tracks acquired payload, plaintext,
body and sealed handles. BPF appends the complete message, requests sealing
and emission, and selects whole-message delivery after authentication. The
kernel retains keys and constructs the wire header. Calls are serialized;
the profile has no kernel stream reassembly, retention or custom framing.
The route pins its link generation on first use. Successful encodes schedule
one replaceable delayed-work timer per route. The BPF timer callback checks
the local role and MTU and cancels the timer. Delays round to kernel ticks.
The guest requires a completed callback in both enrollment epochs.

`seat-smoke.sh` compiles a signed evdev module from the same pin and boots
an isolated virtual input device. It uses SDK-published grant and revocation
files with an ozmad probe. No host input descriptor is opened. The optional
root-owned private `/etc/ozma/input-seats-v1.json` inventory takes entries
such as `[{"resource":"seat:0","events":[0,1]}]`. Each event index (0–31)
belongs to one seat. The runtime binds `/run/ozma/input-seats.sock` only at
a fresh path in a protected directory. The launch registry resolves the
connecting process via SO_PEERCRED. An authorized occupant receives a count
byte and the matching evdev descriptors in one SCM_RIGHTS message. Receive
with MSG_CMSG_CLOEXEC and keep the socket open without writing. Disconnect,
input on the socket or loss of the lease withdraws focus. Operators must
verify and remove stale socket paths after an unclean exit.

## Remaining gates

1. Integrate live enrollment, durable revocation, channel lifetime and key
   renewal with the running daemon. Complete the remaining SDK codec kfuncs,
   descriptor verification and stream semantics.
2. Qualify the external source and its TLS helper for mesh policy. At this
   pin `net/quic/socket.c` returns `-EOPNOTSUPP` for bind, connect, sendmsg
   and recvmsg. Both IPv4 socket types reproduced the bind failure. The
   smoke test checks that limitation explicitly. It cannot qualify QUIC.
3. Extend independent peer, revocation and `StatusRead` fixture coverage to
   an enrolled live dashboard subscription on the production Core selector.
   Add physical carrier and board qualification separately. This direct
   kernel boot does not exercise Secure Boot or the platform rollback floor.
