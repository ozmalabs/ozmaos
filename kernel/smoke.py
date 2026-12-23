#!/usr/bin/env python3
"""Boot a staged OzmaPack kernel twice on a private Ethernet segment."""

import argparse
import hashlib
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from identities import enroll, identity, provision
from ozma_sdk.ozmapack import Package
from ozma_sdk.ozmapack_kernel import capture, stage
from prepare import COMMIT, TAG, prepare

HERE = Path(__file__).resolve().parent
INIT = """#!/bin/busybox sh
set -e
b=/bin/busybox
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6
$b ip link set eth0 up
VCAN_TEST
if $b insmod /bad.ko; then exit 1; fi
echo 'tampered module refused'
$b insmod /quic.ko
/loader mapping > /mapping
if test -f /ops-loader; then
    $b cat /ops-digests >> /mapping
    export OZMA_REQUIRE_OPS=1
fi
for epoch in 1 2; do
exec 3<>/dev/vport0p$epoch
echo "bootstrap ready $epoch"
if test ROLE = 2 && test "$epoch" = 2; then export OZMA_MAPPING_POLICY=compact; fi
OZMA_SUPERVISE=1 /tls --role SIDE --cert /local.der --key /key.der --peer-cert /peer.der --codec /mapping --revocations /revoked --secret-out /attachment <&3 >&3 &
owner=$!
while ! test -f /active; do $b kill -0 "$owner"; $b sleep 0.1; done
test "$($b cat /active)" = "$((epoch - 1))"
echo 'TLS attachment admitted'
if test -f /ops-loader; then
    /ops-loader /$((1024 / ($($b cat /active) + 1))).bpf.o &
    ops=$!
    while ! test -f /ops-ready; do $b kill -0 "$ops"; $b sleep 0.05; done
fi
/guest ROLE "$epoch"
if test -f /ops-loader; then
    echo done >/ops-stop
    wait "$ops"
    $b rm /ops-ready /ops-stop
fi
wait "$owner" || { test ROLE = 2 && test "$epoch" = 2; }
$b sleep 0.2
$b rmmod ozma
$b rm -f /active /retire
exec 3>&-
done
$b rm /key.der
echo 'native cleanup passed'
$b poweroff -f
"""


def capture_kernel(out, sdk, package):
    if os.geteuid() == 0:
        raise PermissionError("use an unprivileged account")
    if os.getenv("OZMA_STATUS_RENEW") == "1" and not (
        os.getenv("OZMA_STATUS_PROBE") and os.getenv("OZMA_STATUS_PUSH") == "1"
    ):
        raise ValueError("status renewal requires the push probe")
    if (
        os.getenv("OZMA_QUIC_INTEROP")
        or os.getenv("OZMA_STATUS_PROBE")
        or os.getenv("OZMA_STATUS_SUBSCRIPTION")
        or os.getenv("OZMA_STATUS_PUSH")
    ) and not os.getenv("OZMA_QUIC_BUILD"):
        raise ValueError("external QUIC checks require OZMA_QUIC_BUILD")
    prepare((out / "source").resolve(strict=True), check_only=True)
    if TAG not in (out / "include/config/kernel.release").read_text():
        raise ValueError("unexpected kernel release")
    paths = {
        "release": out / "include/config/kernel.release",
        "bzImage": out / "arch/x86/boot/bzImage",
        "config": out / ".config",
        "ozma.ko": out / "ozma.ko",
        "uapi": sdk / "include/ozma/native_socket.h",
        "reliable_uapi": sdk / "include/ozma/native_reliable.h",
        "reliable_source": sdk / "native/reliable.c",
        "carrier_uapi": sdk / "include/ozma/native_carrier.h",
        "mapping_loader": out / "mapping_loader",
        "attachment": out / "attachment",
        "probe_module": out / "quic.ko",
    }
    if os.getenv("OZMA_STRUCT_OPS") == "1":
        paths.update(
            ops_loader=out / "ops-loader",
            ops_standard=out / "1024.bpf.o",
            ops_compact=out / "512.bpf.o",
        )
    if os.getenv("OZMA_QUIC_BUILD"):
        artifacts = Path(os.environ["OZMA_QUIC_BUILD"]) / "artifacts"
        info = dict(
            line.split("=", 1)
            for line in (artifacts.parent / "build-info.txt").read_text().splitlines()
            if "=" in line
        )
        expected = info.get("kernel_config_sha256")
        if not expected:
            # Older local builds record the original output directory.
            expected = hashlib.sha256(
                (Path(info["kernel_build_output"]) / ".config").read_bytes()
            ).hexdigest()
        if expected != hashlib.sha256(paths["config"].read_bytes()).hexdigest():
            raise ValueError(
                "rebuild QUIC against the selected kernel configuration before signing"
            )
        # Only sign an explicitly supplied, locally reviewed candidate.
        signed = out / "candidate-quic.ko"
        shutil.copyfile(artifacts / "quic.unsigned.ko", signed)
        if signed.read_bytes().endswith(b"~Module signature appended~\n"):
            raise ValueError("expected an unsigned external build artifact")
        subprocess.run(
            [
                out / "scripts/sign-file",
                "sha256",
                out / "certs/signing_key.pem",
                out / "certs/signing_key.x509",
                signed,
            ],
            check=True,
        )
        paths.update(
            {
                "quic.ko": signed,
                "quic_uapi": artifacts / "quic-uapi.h",
                "tls_helper": artifacts / "libquic.so.1.0.0",
            }
        )
    with Package.create(package) as pack:
        head = capture(
            pack,
            tag=TAG,
            commit=COMMIT,
            paths=paths,
            signer_cert=out / "certs/signing_key.x509",
        )["head"]
    print("development kernel head:", head, flush=True)
    return head


def run(out, sdk, busybox, work):
    work.mkdir(mode=0o700)
    package = work / "kernel.pack"
    staged = work / "staged"
    head = capture_kernel(out, sdk, package)
    with Package.open(package) as pack:
        stage(pack, staged, tag=TAG, commit=COMMIT, head=head)
    boot(out, staged, busybox, work)


def boot(out, staged, busybox, work):
    if os.geteuid() == 0:
        raise PermissionError("use an unprivileged account")
    if os.getenv("OZMA_MULTI_PEER") == "1":
        from peers import run as check_peers

        check_peers(staged, busybox, work / "peers")
    if (staged / "quic.ko").exists():
        from quic.pinned import run as qualify

        qualify(Path(os.environ["OZMA_QUIC_BUILD"]), staged, busybox, work / "quic")
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        for directory in ("bin", "sys", "proc", "dev", "ozma"):
            (root / directory).mkdir()
        shutil.copy(busybox, root / "bin/busybox")
        shutil.copy(staged / "uapi", root / "ozma/native_socket.h")
        shutil.copy(staged / "reliable_uapi", root / "ozma/native_reliable.h")
        shutil.copy(staged / "reliable_source", root / "reliable.c")
        shutil.copy(staged / "carrier_uapi", root / "ozma/native_carrier.h")
        for origin, target in [("attachment", "tls"), ("mapping_loader", "loader")]:
            shutil.copy(staged / origin, root / target)
            (root / target).chmod(0o700)
        shutil.copy(staged / "ozma.ko", root / "ozma.ko")
        # Negative capability probe only: no TLS helper for this upstream stub.
        shutil.copy(staged / "probe_module", root / "quic.ko")
        bad = bytearray((root / "ozma.ko").read_bytes())
        bad[len(bad) // 2] ^= 1
        (root / "bad.ko").write_bytes(bad)
        subprocess.run(
            [
                "cc",
                "-Wall",
                "-Werror",
                "-static",
                "-I",
                root,
                HERE / "guest.c",
                root / "reliable.c",
                "-o",
                root / "guest",
            ],
            check=True,
        )
        vcan = ""
        ops = (staged / "ops_loader").is_file()
        digests = b""
        if os.getenv("OZMA_STRUCT_OPS") == "1" and not ops:
            raise ValueError("missing signed struct_ops artifact set")
        if ops:
            shutil.copy(staged / "ops_loader", root / "ops-loader")
            (root / "ops-loader").chmod(0o700)
            for name, limit in (("ops_standard", 1024), ("ops_compact", 512)):
                data = (staged / name).read_bytes()
                (root / f"{limit}.bpf.o").write_bytes(data)
                digests += hashlib.sha256(data).digest()
            (root / "ops-digests").write_bytes(digests)
        if os.getenv("OZMA_VCAN_TEST"):
            shutil.copy(os.environ["OZMA_VCAN_TEST"], root / "vcan")
            vcan = "$b ip link add vcan0 type vcan\n$b ip link set vcan0 up\n/vcan"
        identities = {role: identity(role) for role in (1, 2)}
        # Derive admission from the locally reviewed mapping. Never execute the
        # package's loader on the host. A different guest mapping fails enrollment.
        with tempfile.TemporaryDirectory(dir=work) as build:
            local_loader = Path(build) / "local-loader"
            subprocess.run(["cc", HERE / "load.c", "-o", local_loader], check=True)
            enrollment = enroll(
                identities, subprocess.check_output([local_loader, "mapping"]) + digests
            )
        channels = []
        processes = []
        serials = []
        if os.getenv("OZMA_SERIAL_RELAY"):
            serials = [
                subprocess.Popen(
                    [os.environ["OZMA_SERIAL_RELAY"]],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                )
                for _ in range(2)
            ]
        hosts = []
        threads = []
        counts = [[0, 0], [0, 0]]
        previous = [None, None]
        ready = [threading.Event(), threading.Event()]

        def relay(index):
            with hosts[index].makefile("rb") as src:
                while prefix := src.read(4):
                    size = int.from_bytes(prefix, "big")
                    if not 14 <= size <= 65536:
                        return
                    frame = src.read(size)
                    if frame[12:14] != b"\x88\xb5":
                        continue
                    if serials:
                        relay_process = serials[index]
                        payload = frame[14:]
                        record = len(payload).to_bytes(2, "big") + payload
                        relay_process.stdin.write(record)
                        relay_process.stdin.flush()
                        received = relay_process.stdout.read(len(record))
                        if received != record:
                            return
                        frame = frame[:14] + received[2:]
                    if (
                        not 114 <= len(frame) <= 1134
                        or frame[14:18] != b"OZD1"
                        or frame[94:98] in (b"ping", b"pong")
                    ):
                        return
                    try:
                        # The only 4-byte application datagram is the initial ping/pong.
                        if len(frame) == 114 and previous[index] is not None:
                            if not ready[1].wait(15):
                                return
                            hosts[1 - index].sendall(previous[index])
                        epoch = int(ready[1].is_set())
                        if counts[epoch][index] == 0:
                            if not epoch:
                                previous[index] = prefix + frame
                            # First inject a wrong mapping, corrupted tag and replay.
                            corrupt = frame[:-1] + bytes([frame[-1] ^ 1])
                            mismatch = frame[:14] + b"BAD!" + frame[18:]
                            hosts[1 - index].sendall(
                                prefix
                                + mismatch
                                + prefix
                                + corrupt
                                + (prefix + frame) * 2
                            )
                        elif counts[epoch][index] > 1:
                            # Drop the first record and first ACK, forcing independent retries.
                            hosts[1 - index].sendall(prefix + frame)
                    except BrokenPipeError:
                        return
                    counts[epoch][index] += 1

        try:
            for role in (1, 2):
                provision(root, identities, role, enrollment)
                (root / "init").write_text(
                    INIT.replace("VCAN_TEST", vcan)
                    .replace("ROLE", str(role))
                    .replace("SIDE", "initiator" if role == 1 else "responder")
                )
                (root / "init").chmod(0o755)
                names = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
                host, link = socket.socketpair()
                hosts.append(host)
                channel, port = socket.socketpair()
                channels.append(channel)
                renewed, second = socket.socketpair()
                channels.append(renewed)
                with (
                    second,
                    port,
                    link,
                    tempfile.TemporaryFile(dir=work) as archive,
                    (work / f"{role}.log").open("wb") as log,
                ):
                    subprocess.run(
                        ["cpio", "-oH", "newc", "--owner=0:0"],
                        input=("\n".join(names) + "\n").encode(),
                        cwd=root,
                        stdout=archive,
                        check=True,
                    )
                    archive.seek(0)
                    processes.append(
                        subprocess.Popen(
                            [
                                "qemu-system-x86_64",
                                "-no-user-config",
                                "-nodefaults",
                                "-no-reboot",
                                "-sandbox",
                                "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                                "-machine",
                                "q35,accel=tcg",
                                "-cpu",
                                "max",
                                "-m",
                                "384",
                                "-display",
                                "none",
                                "-serial",
                                "stdio",
                                "-chardev",
                                f"socket,id=boot,fd={port.fileno()}",
                                "-device",
                                "virtio-serial-pci",
                                "-device",
                                "virtserialport,chardev=boot,name=org.ozma.attachment,nr=1",
                                "-chardev",
                                f"socket,id=renew,fd={second.fileno()}",
                                "-device",
                                "virtserialport,chardev=renew,name=org.ozma.renew,nr=2",
                                "-kernel",
                                staged / "bzImage",
                                "-initrd",
                                f"/proc/self/fd/{archive.fileno()}",
                                "-append",
                                "console=ttyS0 panic=-1 rdinit=/init",
                                "-netdev",
                                f"socket,id=private,fd={link.fileno()}",
                                "-device",
                                f"virtio-net-pci,netdev=private,mac=02:00:00:00:00:0{role}",
                            ],
                            pass_fds=(
                                link.fileno(),
                                archive.fileno(),
                                port.fileno(),
                                second.fileno(),
                            ),
                            stdout=log,
                            stderr=subprocess.STDOUT,
                        )
                    )
            deadline = time.monotonic() + 50

            def bridge(index):
                try:
                    while data := channels[index].recv(4096):
                        if os.getenv("OZMA_DEBUG_LINK"):
                            print("TLS channel", index, len(data), flush=True)
                        channels[index ^ 2].sendall(data)
                except OSError:
                    return

            def barrier(marker):
                for role in (1, 2):
                    while marker.encode() not in (work / f"{role}.log").read_bytes():
                        if (
                            processes[role - 1].poll() is not None
                            or time.monotonic() > deadline
                        ):
                            raise RuntimeError(
                                f"guest {role} failed at {marker}; inspect serial log"
                            )
                        time.sleep(0.05)

            for epoch in range(2):
                barrier(f"bootstrap ready {epoch + 1}")
                for index in (epoch, epoch + 2):
                    thread = threading.Thread(target=bridge, args=(index,))
                    thread.start()
                    threads.append(thread)
                barrier(f"native socket ready {epoch + 1}")
                ready[epoch].set()
                if epoch == 0:
                    for index in range(2):
                        thread = threading.Thread(target=relay, args=(index,))
                        thread.start()
                        threads.append(thread)
            for proc in processes:
                if proc.wait(timeout=40):
                    raise RuntimeError("guest failed, inspect serial logs")
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
            for proc in serials:
                proc.kill()
                proc.wait()
            for host in hosts + channels:
                host.close()
            for thread in threads:
                thread.join(2)
        for role in (1, 2):
            text = (work / f"{role}.log").read_text(errors="replace")
            for marker in (
                "Key was rejected by service",
                "tampered module refused",
                "QUIC BLOCKED:",
                "TLS attachment admitted",
                "record delivery verified",
                "active socket revoked",
                "attachment revoked and queues cleared",
                f"AF_OZMA peer {role} verified",
                "native cleanup passed",
            ):
                if (
                    marker not in text
                    or (ops and text.count("struct_ops released") != 2)
                    or (
                        ops
                        and len(re.findall(r"ozma: timer flushes=[1-9]\d*", text)) != 2
                    )
                    or (vcan and "SocketCAN FD min/max records verified" not in text)
                    or "ozma fixture: rejected auth=1 sequence=1 mapping=1" not in text
                    or "ozma fixture: rejected auth=2 sequence=1 mapping=1" not in text
                    or text.count("active socket revoked") != 2
                    or text.count("ordered transfer verified") != 2
                    or any(tx < 14 or ack < 13 for tx, ack in counts)
                    or any(e in text for e in ("BUG:", "WARNING:", "Kernel panic"))
                ):
                    raise RuntimeError(
                        f"peer {role}: check {marker} and serial log: {text[-1000:]}"
                    )
        print("native Ethernet passed:", counts, "in-tree QUIC bind: EOPNOTSUPP")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "sdk", "busybox", "work"):
        p.add_argument(name, type=Path)
    run(**vars(p.parse_args()))
