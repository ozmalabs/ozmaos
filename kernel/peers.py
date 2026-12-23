"""One bound socket, two independently enrolled peers in isolated guests."""

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from identities import enroll, identity, provision

HERE = Path(__file__).resolve().parent
INIT = """#!/bin/busybox sh
set -e
b=/bin/busybox
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
$b ip link set eth0 up
/loader mapping >/mapping
start() {
    exec 3<>/dev/vport0p$1
    echo "channel ready $1"
    OZMA_SUPERVISE=1 /tls --role "$2" --cert local.der --key key.der --peer-cert peer.der --codec /mapping --revocations revoked --secret-out "$3/attachment" <&3 >&3 &
    owner=$!
    while ! test -f active; do $b kill -0 "$owner"; $b sleep 0.05; done
    exec 3>&-
}
if test ROLE = 0; then
    $b ip link set eth1 up
    start 1 initiator ''
    first=$owner
    cd /second
    export OZMA_SECOND_PEER=1 OZMA_MAPPING_POLICY=compact
    start 2 initiator /second
    cd /
else
    start 1 responder ''
fi
/peers ROLE
wait "$owner"
if test ROLE = 0; then wait "$first"; fi
$b sleep 0.2
$b rmmod ozma
echo 'route cleanup passed'
$b poweroff -f
"""


def bridge(src, dst):
    try:
        while data := src.recv(4096):
            dst.sendall(data)
    except OSError:
        pass


def run(staged, busybox, work):
    if os.geteuid() == 0:
        raise PermissionError("unprivileged guests only")
    work.mkdir(mode=0o700)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work)))
        for folder in ("bin", "sys", "proc", "dev", "ozma"):
            (root / folder).mkdir()
        for src, dest in [
            (busybox, "bin/busybox"),
            (staged / "mapping_loader", "loader"),
            (staged / "attachment", "tls"),
            (staged / "ozma.ko", "ozma.ko"),
            (staged / "uapi", "ozma/native_socket.h"),
        ]:
            shutil.copy(src, root / dest)
            (root / dest).chmod(0o700)
        subprocess.run(
            [
                "cc",
                "-static",
                "-Wall",
                "-Werror",
                "-I",
                root,
                HERE / "peers.c",
                "-o",
                root / "peers",
            ],
            check=True,
        )
        subprocess.run(["cc", HERE / "load.c", "-o", work / "local-loader"], check=True)
        mapping = subprocess.check_output([work / "local-loader", "mapping"])
        hub = identity(1)
        pairs = [{1: hub, 2: identity(i)} for i in (2, 3)]
        credentials = [enroll(pair, mapping) for pair in pairs]

        def pair():
            return [stack.enter_context(s) for s in socket.socketpair()]

        links = [[pair(), pair()] for _ in range(2)]
        ports = [[pair(), pair()] for _ in range(2)]
        processes = []

        def stop():
            for p in processes:
                if p.poll() is None:
                    p.kill()
                p.wait()

        stack.callback(stop)
        for role in (0, 1, 2):
            if not role:
                (root / "second").mkdir()
                provision(root / "second", pairs[1], 1, credentials[1])
            elif role == 1:
                shutil.rmtree(root / "second")
            idx = max(0, role - 1)
            provision(root, pairs[idx], 2 if role else 1, credentials[idx])
            (root / "init").write_text(INIT.replace("ROLE", str(role)))
            (root / "init").chmod(0o700)
            archive = stack.enter_context(tempfile.TemporaryFile(dir=work))
            files = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
            subprocess.run(
                ["cpio", "-oH", "newc", "--owner=0:0"],
                cwd=root,
                input=("\n".join(files) + "\n").encode(),
                stdout=archive,
                check=True,
            )
            archive.seek(0)
            args = [
                "qemu-system-x86_64",
                "-nodefaults",
                "-no-user-config",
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
                "-device",
                "virtio-serial-pci",
            ]
            fds = [archive.fileno()]
            for nr, i in enumerate([idx] if role else [0, 1], 1):
                side = int(bool(role))
                net = links[i][side][1].fileno()
                tls = ports[i][side][1].fileno()
                fds.extend([net, tls])
                args.extend(
                    [
                        "-netdev",
                        f"socket,id=n{nr},fd={net}",
                        "-device",
                        f"virtio-net-pci,netdev=n{nr},mac=02:00:00:00:00:0{side + 1}",
                        "-chardev",
                        f"socket,id=c{nr},fd={tls}",
                        "-device",
                        f"virtserialport,chardev=c{nr},name=org.ozma.peer{nr},nr={nr}",
                    ]
                )
            with (work / f"{role}.log").open("wb") as log:
                processes.append(
                    subprocess.Popen(
                        args, pass_fds=fds, stdout=log, stderr=subprocess.STDOUT
                    )
                )
        for i in range(2):
            for role, nr in [(0, i + 1), (i + 1, 1)]:
                deadline = time.monotonic() + 45
                while f"channel ready {nr}" not in (work / f"{role}.log").read_text(
                    errors="replace"
                ):
                    if (
                        processes[role].poll() is not None
                        or time.monotonic() > deadline
                    ):
                        raise RuntimeError(f"peer {role} channel {nr} failed")
                    time.sleep(0.05)
            for side in range(2):
                ports[i][side][1].close()
                threading.Thread(
                    target=bridge,
                    args=(ports[i][side][0], ports[i][1 - side][0]),
                    daemon=True,
                ).start()
        deadline = time.monotonic() + 15
        for role, p in enumerate(processes):
            while "peer socket ready" not in (work / f"{role}.log").read_text(
                errors="replace"
            ):
                if p.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(f"guest {role} did not bind")
                time.sleep(0.05)
        for link in links:
            for side in range(2):
                link[side][1].close()
                threading.Thread(
                    target=bridge, args=(link[side][0], link[1 - side][0]), daemon=True
                ).start()
        for role, p in enumerate(processes):
            rc = p.wait(timeout=32)
            log = (work / f"{role}.log").read_text(errors="replace")
            if (
                rc
                or "independent route retirement passed" not in log
                or "route cleanup passed" not in log
                or any(x in log for x in ("BUG:", "WARNING:", "Kernel panic"))
            ):
                raise RuntimeError(log[-1600:])
        print("two independent peers on one AF_OZMA socket passed")
