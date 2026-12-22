#!/usr/bin/env python3
"""Boot a staged OzmaPack kernel twice on a private Ethernet segment."""

import argparse
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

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
if $b insmod /bad.ko secret=$($b cat /secret); then exit 1; fi
echo 'tampered module refused'
$b insmod /quic.ko
$b insmod /ozma.ko secret=$($b cat /secret)
$b rm /secret
/guest ROLE
$b sleep 1
$b rmmod ozma
echo 'native cleanup passed'
$b poweroff -f
"""


def run(out, sdk, busybox, work):
    if os.geteuid() == 0:
        raise PermissionError("use an unprivileged account")
    prepare((out / "source").resolve(strict=True), check_only=True)
    if TAG not in (out / "include/config/kernel.release").read_text():
        raise ValueError("unexpected kernel release")
    paths = {
        "release": out / "include/config/kernel.release",
        "bzImage": out / "arch/x86/boot/bzImage",
        "config": out / ".config",
        "ozma.ko": out / "ozma.ko",
        "uapi": sdk / "include/ozma/native_socket.h",
    }
    work.mkdir(mode=0o700)
    package = work / "kernel.pack"
    staged = work / "staged"
    with Package.create(package) as pack:
        head = capture(
            pack,
            tag=TAG,
            commit=COMMIT,
            paths=paths,
            signer_cert=out / "certs/signing_key.x509",
        )["head"]
    print("development kernel head:", head, flush=True)
    with Package.open(package) as pack:
        stage(pack, staged, tag=TAG, commit=COMMIT, head=head)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        for directory in ("bin", "sys", "proc", "dev", "ozma"):
            (root / directory).mkdir()
        shutil.copy(busybox, root / "bin/busybox")
        shutil.copy(staged / "uapi", root / "ozma/native_socket.h")
        shutil.copy(staged / "ozma.ko", root / "ozma.ko")
        # Negative capability probe only: no TLS helper for this upstream stub.
        shutil.copy(out / "quic.ko", root / "quic.ko")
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
                "-o",
                root / "guest",
            ],
            check=True,
        )
        (root / "secret").write_text(secrets.token_hex(32))
        processes = []
        hosts = []
        threads = []
        counts = [0, 0]

        def relay(index):
            with hosts[index].makefile("rb") as src:
                while prefix := src.read(4):
                    size = int.from_bytes(prefix, "big")
                    if not 14 <= size <= 65536:
                        return
                    frame = src.read(size)
                    if frame[12:14] != b"\x88\xb5":
                        continue
                    if (
                        len(frame) != 114
                        or frame[14:18] != b"OZD1"
                        or frame[94:98] in (b"ping", b"pong")
                    ):
                        return
                    try:
                        # First inject a corrupted tag, then a valid frame and a replay.
                        corrupt = frame[:-1] + bytes([frame[-1] ^ 1])
                        hosts[1 - index].sendall(
                            prefix + corrupt + (prefix + frame) * 2
                        )
                    except BrokenPipeError:
                        return
                    counts[index] += 1

        try:
            for role in (1, 2):
                (root / "init").write_text(INIT.replace("ROLE", str(role)))
                (root / "init").chmod(0o755)
                names = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
                host, link = socket.socketpair()
                hosts.append(host)
                with (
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
                            pass_fds=(link.fileno(), archive.fileno()),
                            stdout=log,
                            stderr=subprocess.STDOUT,
                        )
                    )
            deadline = time.monotonic() + 25
            for role in (1, 2):
                while b"native socket ready" not in (work / f"{role}.log").read_bytes():
                    if (
                        processes[role - 1].poll() is not None
                        or time.monotonic() > deadline
                    ):
                        raise RuntimeError(
                            f"guest {role} failed to bind; inspect serial log"
                        )
                    time.sleep(0.05)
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
            for host in hosts:
                host.close()
            for thread in threads:
                thread.join(2)
        for role in (1, 2):
            text = (work / f"{role}.log").read_text(errors="replace")
            for marker in (
                "Key was rejected by service",
                "tampered module refused",
                "QUIC BLOCKED:",
                f"AF_OZMA peer {role} verified",
                "native cleanup passed",
            ):
                if (
                    marker not in text
                    or "ozma fixture: rejected auth=1 sequence=1" not in text
                    or counts[role - 1] != 1
                    or any(e in text for e in ("BUG:", "WARNING:", "Kernel panic"))
                ):
                    raise RuntimeError(
                        f"peer {role}: check {marker} and serial log: {text[-1000:]}"
                    )
        print("native Ethernet passed:", counts, "QUIC blocked: EOPNOTSUPP")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "sdk", "busybox", "work"):
        p.add_argument(name, type=Path)
    run(**vars(p.parse_args()))
