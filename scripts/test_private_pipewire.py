#!/usr/bin/env python3
"""Exercise appimage_audio.stream_channel against an isolated PipeWire graph.

Requires pipewire, pw-cat, and pw-link. No host PipeWire socket or devices are
consulted: all clients inherit a private runtime directory and private config.
"""

import hashlib
import importlib.util
import math
import os
import runpy
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

MODULE = Path(__file__).with_name("appimage_audio.py")
spec = importlib.util.spec_from_file_location("appimage_audio", MODULE)
audio = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audio)


def wait_for(predicate, timeout=8):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise TimeoutError("private PipeWire graph did not become ready")


class PrivatePipeWireRoundtrip(unittest.TestCase):
    def test_duplex_pcm_roundtrip(self):
        self.roundtrip(False)

    @unittest.skipUnless(os.getenv("OZMA_PRIVATE_AUDIO_QEMU") == "1", "requires approved QEMU fixtures")
    def test_qemu_duplex_pcm_roundtrip(self):
        self.roundtrip(True)

    def roundtrip(self, guest):
        for program in ("pipewire", "pw-cat", "pw-link"):
            if not shutil.which(program):
                self.skipTest(f"{program} is unavailable")
        with tempfile.TemporaryDirectory(prefix="ozma-private-pw-") as tmp:
            root = Path(tmp)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            cfg = root / "pipewire.conf"
            cfg.write_text("""
context.properties = {
    core.name = ozma-private-test
    core.daemon = true
    default.clock.rate = 16000
    default.clock.quantum = 256
    default.clock.min-quantum = 64
    default.clock.max-quantum = 1024
}
context.spa-libs = { support.* = support/libspa-support audio.convert.* = audioconvert/libspa-audioconvert }
context.modules = [
    { name = libpipewire-module-protocol-native }
    { name = libpipewire-module-spa-node-factory }
    { name = libpipewire-module-client-node }
    { name = libpipewire-module-metadata }
    { name = libpipewire-module-adapter }
    { name = libpipewire-module-link-factory }
    { name = libpipewire-module-session-manager }
    { name = libpipewire-module-access }
]
context.objects = [
    { factory = spa-node-factory args = { factory.name = support.node.driver node.name = Dummy-Driver node.group = pipewire.dummy priority.driver = 20000 } }
]
""")
            env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "XDG_CONFIG_HOME": str(root)}
            env.update(
                XDG_RUNTIME_DIR=str(runtime),
                PIPEWIRE_RUNTIME_DIR=str(runtime),
                PIPEWIRE_REMOTE="ozma-private-test",
                PIPEWIRE_PROPS="{ adapter.auto-port-config = { mode = dsp position = preserve } }",
            )
            daemon = subprocess.Popen(
                ["pipewire", "-c", str(cfg)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
            )
            try:
                # Prove the unique private socket is accepting clients.
                def socket_ready():
                    if daemon.poll() is not None:
                        raise RuntimeError(
                            "private PipeWire exited: " + daemon.stderr.read().decode(errors="replace")
                        )
                    return (runtime / "ozma-private-test").is_socket()

                wait_for(socket_ready)
                pcm = b"".join(
                    int(9000 * math.sin(2 * math.pi * 440 * i / audio.RATE)).to_bytes(
                        2, "little", signed=True
                    )
                    for i in range(audio.RATE * 2)
                )
                done = threading.Event()
                received = bytearray()
                errors = []

                def link(timeout):
                    def nodes(flag):
                        return subprocess.check_output(
                            ["pw-link", flag], env=env, text=True, timeout=2
                        ).strip()

                    source = wait_for(lambda: nodes("-o"), timeout).splitlines()[0].strip()
                    sink = wait_for(lambda: nodes("-i"), timeout).splitlines()[0].strip()
                    subprocess.run(["pw-link", source, sink], env=env, check=True, timeout=2)

                if guest:
                    from ozma_sdk.ozmapack_appimage import import_appimage

                    launch = runpy.run_path(str(MODULE.with_name("qemu-appimage-dev.py")))["run"]
                    inputs = os.environ["OZMA_KERNEL"], os.environ["OZMA_BUSYBOX"]
                    tree = root / "app"
                    tree.mkdir()
                    (tree / "tone").write_bytes(pcm)
                    (tree / "AppRun").write_text("""#!/bin/sh
set -eu
/bin/ozma-stream-play < "${0%/*}/tone" &
p=$!
/bin/ozma-stream-record | /bin/busybox head -c 16384 > /tmp/capture
test "$(/bin/busybox wc -c </tmp/capture)" -eq 16384 || exit 40
/bin/busybox od -An -v -td2 /tmp/capture | /bin/busybox awk '{for(i=1;i<=NF;i++) if ($i>1000 || $i< -1000) n++} END {exit !(n>1000)}'
wait "$p"
""")
                    (tree / "AppRun").chmod(0o755)
                    subprocess.run(
                        ["mksquashfs", tree, root / "fs", "-quiet", "-no-progress", "-processors", "1"],
                        check=True,
                    )
                    image = root / "app.AppImage"
                    image.write_bytes(
                        Path(os.environ["APPIMAGE_TEST_RUNTIME"]).read_bytes() + (root / "fs").read_bytes()
                    )
                    digest = hashlib.sha256(image.read_bytes()).hexdigest()
                    head = import_appimage(image, root / "pack", sha256=digest, architecture="x86_64")[
                        "generation"
                    ]
                    with patch.dict(os.environ, env, clear=True), ThreadPoolExecutor(1) as pool:
                        future = pool.submit(link, 55)
                        launch(root / "pack", head, digest, *inputs, stream_input=True, stream_output=True)
                        future.result(timeout=5)
                    return

                def socket_peer(path, direction):
                    try:
                        with socket.socket(socket.AF_UNIX) as s:
                            s.settimeout(10)
                            wait_for(lambda: path.exists())
                            s.connect(str(path))
                            if direction == "output":
                                s.sendall(b"ready\n")
                                for start in range(0, len(pcm), 2048):
                                    block = pcm[start : start + 2048]
                                    s.sendall(f"{len(block)}\n".encode() + block)
                                    self.assertEqual(read_exact(s, 3), b"ok\n")
                                done.wait(5)
                            else:
                                s.sendall(b"ready\n")
                                while True:
                                    line = read_line(s)
                                    if not line:
                                        break
                                    n = int(line)
                                    data = read_exact(s, n)
                                    received.extend(data)
                                    s.sendall(b"ok\n")
                                    if len(received) >= 32000:
                                        done.set()
                                        break
                    except (AssertionError, OSError, EOFError, ValueError) as exc:
                        errors.append(exc)

                with patch.dict(os.environ, env, clear=True), audio.stream_channel(root, True, True):
                    inp = threading.Thread(target=socket_peer, args=(root / "audio-input.sock", "input"))
                    out = threading.Thread(target=socket_peer, args=(root / "audio-stream.sock", "output"))
                    inp.start()
                    out.start()

                    # Wait until both pw-cat nodes exist, then wire only this daemon.
                    link(2)
                    out.join(8)
                    inp.join(8)
                    self.assertFalse(out.is_alive() or inp.is_alive(), "socket clients timed out")
                    self.assertFalse(errors, str(errors))
                # Scheduling/resampling can add/drop boundary samples; verify
                # real non-silent captured PCM with strong correlation.
                self.assertGreater(len(received), 1000)
                samples = [
                    int.from_bytes(received[i : i + 2], "little", signed=True)
                    for i in range(0, len(received) - 1, 2)
                ]
                # Both quadratures allow arbitrary scheduling delay.
                angle = 2 * math.pi * 440 / audio.RATE
                amplitude = (
                    2
                    * math.hypot(
                        *(sum(v * f(i * angle) for i, v in enumerate(samples)) for f in (math.sin, math.cos))
                    )
                    / len(samples)
                )
                self.assertGreater(amplitude, 1000)
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                daemon.stderr.close()


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError("unexpected socket EOF")
        data.extend(part)
    return bytes(data)


def read_line(sock):
    result = bytearray()
    while len(result) < 6:
        c = sock.recv(1)
        if not c:
            return bytes(result)
        if c == b"\n":
            return bytes(result)
        result.extend(c)
    raise ValueError("oversized frame header")


if __name__ == "__main__":
    unittest.main()
