"""Three concurrent peers, one live route replacement, one hub socket."""

import hashlib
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
if test -f /ops-loader; then
    $b cat /ops-digests >>/mapping
    export OZMA_REQUIRE_OPS=1
fi
load_ops() {
    if test -f /ops-loader; then
        /ops-loader /$((1024 / ($($b cat active) + 1))).bpf.o &
        ops=$!
        while ! test -f ops-ready; do $b kill -0 "$ops"; $b sleep 0.05; done
    fi
}
stop_ops() {
    if test -f /ops-loader; then
        echo end >/ops-stop
        wait "$ops"
        if test ROLE = 0; then wait "$standard"; fi
        $b rm /ops-stop /ops-ready
        $b sleep 0.3
    fi
}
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
    $b ip link set eth2 up
    start 1 initiator ''
    first=$owner
    load_ops
    standard=$ops
    cd /second
    export OZMA_SECOND_PEER=1 OZMA_MAPPING_POLICY=compact
    start 2 initiator /second
    second=$owner
    load_ops
    unset OZMA_SECOND_PEER
    cd /third
    export OZMA_THIRD_PEER=1
    start 3 initiator /third
    third=$owner
    cd /
    /peers 0 &
    client=$!
    wait "$second"
    cd /second
    $b rm active retire
    $b sleep 0.3
    unset OZMA_THIRD_PEER
    export OZMA_SECOND_PEER=1
    start 4 initiator /second
    cd /
    $b sleep 0.4
    echo ready >/reconnected
    wait "$client"
    wait "$third"
else
    start 1 responder ''
    load_ops
    /peers ROLE
    if test ROLE = 2; then
        wait "$owner"
        stop_ops
        $b sleep 0.2
        $b rmmod ozma
        $b rm active
        start 2 responder ''
        load_ops
        /peers ROLE renewed
    fi
fi
wait "$owner"
if test ROLE = 0; then wait "$first"; fi
stop_ops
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


def replay_first_reply(src, dst):
    """Inject the old eth1 reply before its replacement's first reply."""

    def exact(n):
        data = bytearray()
        while len(data) < n:
            part = src.recv(n - len(data))
            if not part:
                raise EOFError
            data.extend(part)
        return bytes(data)

    previous = None
    try:
        while True:
            prefix = exact(4)
            size = int.from_bytes(prefix, "big")
            if not 14 <= size <= 65536:
                return
            frame = exact(size)
            if frame[12:14] == b"\x88\xb5":
                if previous is None:
                    previous = prefix + frame
                elif previous:
                    dst.sendall(previous)
                    previous = b""
            dst.sendall(prefix + frame)
    except (OSError, EOFError):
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
        if (staged / "ops_loader").exists():
            shutil.copy(staged / "ops_loader", root / "ops-loader")
            (root / "ops-loader").chmod(0o700)
            digests = b""
            for name, limit in [("ops_standard", 1024), ("ops_compact", 512)]:
                data = (staged / name).read_bytes()
                (root / f"{limit}.bpf.o").write_bytes(data)
                digests += hashlib.sha256(data).digest()
            (root / "ops-digests").write_bytes(digests)
            mapping += digests
        hub = identity(1)
        pairs = [{1: hub, 2: identity(i)} for i in (2, 3, 4)]
        credentials = [enroll(pair, mapping) for pair in pairs]

        def pair():
            return [stack.enter_context(s) for s in socket.socketpair()]

        links = [[pair(), pair()] for _ in range(3)]
        ports = [[pair(), pair()] for _ in range(4)]
        processes = []

        def stop():
            for p in processes:
                if p.poll() is None:
                    p.kill()
                p.wait()

        stack.callback(stop)
        for role in (0, 1, 2, 3):
            if not role:
                (root / "second").mkdir()
                provision(root / "second", pairs[1], 1, credentials[1])
                (root / "third").mkdir()
                provision(root / "third", pairs[2], 1, credentials[2])
            elif role == 1:
                shutil.rmtree(root / "second")
                shutil.rmtree(root / "third")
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
            for nr, i in enumerate([idx] if role else [0, 1, 2], 1):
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
            if role in (0, 2):
                tls = ports[3][int(bool(role))][1].fileno()
                fds.append(tls)
                args.extend(
                    [
                        "-chardev",
                        f"socket,id=refresh,fd={tls}",
                        "-device",
                        f"virtserialport,chardev=refresh,name=org.ozma.refresh,nr={2 if role else 4}",
                    ]
                )
            with (work / f"{role}.log").open("wb") as log:
                processes.append(
                    subprocess.Popen(
                        args, pass_fds=fds, stdout=log, stderr=subprocess.STDOUT
                    )
                )

        def connect(i):
            for role, nr in [(0, i + 1), (i + 1, 1) if i < 3 else (2, 2)]:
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

        for i in range(3):
            connect(i)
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
                    target=replay_first_reply if link is links[1] and side else bridge,
                    args=(link[side][0], link[1 - side][0]),
                    daemon=True,
                ).start()
        connect(3)
        for role, p in enumerate(processes):
            rc = p.wait(timeout=32)
            log = (work / f"{role}.log").read_text(errors="replace")
            if (
                rc
                or (not role and "route replacement passed" not in log)
                or (not role and "rejected auth=1 sequence=0 mapping=0" not in log)
                or "independent route retirement passed" not in log
                or "route cleanup passed" not in log
                or any(x in log for x in ("BUG:", "WARNING:", "Kernel panic"))
            ):
                raise RuntimeError(log[-1600:])
        print("three concurrent peers and live route replacement passed")
