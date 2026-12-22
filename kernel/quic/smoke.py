#!/usr/bin/env python3
"""Run the pinned func_test client/server in one isolated QEMU guest."""

import argparse
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    if os.geteuid() == 0:
        raise PermissionError("use an unprivileged account")
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--busybox", type=Path, required=True)
    ap.add_argument(
        "--qemu", default=os.environ.get("QEMU_SYSTEM_X86_64", "qemu-system-x86_64")
    )
    args = ap.parse_args()
    a, out = args.artifacts.resolve(), args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in ("quic.ko", "libquic.so.1.0.0", "func_test", "bzImage"):
        if not (a / name).is_file():
            raise SystemExit(f"missing artifact: {a / name}")
    if not args.busybox.is_file():
        raise SystemExit(f"missing static BusyBox: {args.busybox}")
    root = out / "root"
    for d in ("bin", "dev", "proc", "sys", "tmp", "libquic", "lib/x86_64-linux-gnu"):
        (root / d).mkdir(parents=True, exist_ok=True)
    shutil.copy2(args.busybox, root / "bin/busybox")
    (root / "bin/sh").symlink_to("busybox")
    shutil.copy2(a / "func_test", root / "bin/func_test")
    shutil.copy2(a / "quic.ko", root / "quic.ko")
    shutil.copy2(a / "libquic.so.1.0.0", root / "libquic/libquic.so.1.0.0")
    (root / "libquic/libquic.so.1").symlink_to("libquic.so.1.0.0")
    # Copy only dynamic libraries required by the supplied func_test/helper.
    deps = set()
    for binary in (root / "bin/func_test", root / "libquic/libquic.so.1.0.0"):
        res = subprocess.run(
            ["ldd", str(binary)],
            check=True,
            text=True,
            capture_output=True,
            env={**os.environ, "LD_LIBRARY_PATH": str(root / "libquic")},
        )
        for line in res.stdout.splitlines():
            fields = line.strip().split()
            if "=>" in fields:
                p = Path(fields[fields.index("=>") + 1])
                if p.is_absolute() and p.exists() and not p.is_relative_to(root):
                    deps.add(p)
                if not p.is_absolute():
                    raise RuntimeError("missing library: " + line)
            elif fields and fields[0].startswith("/"):
                deps.add(Path(fields[0]))
    for lib in deps:
        target = root / lib.relative_to("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lib, target)
    (root / "tests").mkdir()
    source_keys = a.parent / "build/source/tests/keys"
    keydir = out / "generated-keys"
    shutil.copytree(source_keys, keydir)
    subprocess.run(["bash", "./ca_cert_pkey_psk.sh"], cwd=keydir, check=True)
    for key in ("client-psk.txt", "server-psk.txt"):
        shutil.copy2(keydir / key, root / key)
    (root / "init").write_text("""#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "quic_guest_release=$(uname -r)"
/bin/busybox ifconfig lo 127.0.0.1 up || exit 10
/bin/busybox insmod /quic.ko || { /bin/busybox dmesg | tail -40; exit 11; }
echo quic_module_load=passed
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu /bin/func_test server 127.0.0.1 1234 /server-psk.txt >/server.log 2>&1 &
spid=$!
/bin/busybox sleep 1
LD_LIBRARY_PATH=/libquic:/lib/x86_64-linux-gnu /bin/func_test client 127.0.0.1 1234 /client-psk.txt >/client.log 2>&1
crc=$?
wait $spid
src=$?
cat /client.log; cat /server.log
echo "func_client_rc=$crc func_server_rc=$src"
if [ "$crc" = 0 ] && [ "$src" = 0 ]; then echo quic_func_test=passed; else echo quic_func_test=failed; fi
/bin/busybox poweroff -f
""")
    (root / "init").chmod(0o755)
    cpio = out / "initramfs.cpio"
    # cpio needs a NUL-delimited file list; create deterministic archive.
    names = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
    with cpio.open("wb") as f:
        subprocess.run(
            ["cpio", "--null", "-o", "--format=newc", "--reproducible", "--owner=0:0"],
            cwd=root,
            input=("\0".join(names) + "\0").encode(),
            stdout=f,
            check=True,
        )
    qemu = shutil.which(args.qemu) or args.qemu
    log = out / "qemu.log"
    with log.open("wb") as f:
        rc = subprocess.run(
            [
                "timeout",
                "120s",
                qemu,
                "-machine",
                "q35,accel=tcg",
                "-cpu",
                "max",
                "-m",
                "768",
                "-smp",
                "2",
                "-kernel",
                str(a / "bzImage"),
                "-initrd",
                str(cpio),
                "-append",
                "console=ttyS0 panic=-1 rdinit=/init",
                "-no-user-config",
                "-nodefaults",
                "-nic",
                "none",
                "-display",
                "none",
                "-serial",
                "stdio",
                "-sandbox",
                "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                "-no-reboot",
            ],
            stdout=f,
            stderr=subprocess.STDOUT,
            check=False,
        ).returncode
    text = log.read_text(errors="replace")
    if rc or any(x in text for x in ("WARNING:", "BUG:", "Kernel panic")):
        raise RuntimeError(f"guest failed: {log}")
    for marker in (
        "quic_module_load=passed",
        "test26: PASS (send and recv datagram)",
        "quic_func_test=passed",
    ):
        if marker not in text:
            raise SystemExit(
                f"guest missing marker {marker!r}; QEMU rc={rc}; log={log}"
            )
    print(f"guest_test=passed\nlog={log}")


if __name__ == "__main__":
    main()
