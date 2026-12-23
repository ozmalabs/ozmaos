"""Verify a supplied signed QUIC candidate in an isolated, NIC-free guest."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

INIT = """#!/bin/busybox sh
set -ex
b=/bin/busybox
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
$b ip link set lo up
$b insmod /quic.ko
/probe server &
pid=$!
$b sleep 1
/probe CLIENT
if test CLIENT = client; then wait "$pid"; fi
echo pin-test-complete
$b poweroff -f
"""

CLOCK_ENV_VAR = "OZMA_QUIC_CLOCK"
CLOCK_GUEST = "guest"
CLOCK_WALL = "wall"
DEFAULT_CLOCK = CLOCK_GUEST
# "icount" is accepted as an alias for the default guest mode because
# the mode is implemented with QEMU's -icount option; it normalizes
# to CLOCK_GUEST so callers only ever see the canonical names.
CLOCK_ALIASES = {
    CLOCK_GUEST: CLOCK_GUEST,
    "icount": CLOCK_GUEST,
    CLOCK_WALL: CLOCK_WALL,
}


def _normalize_clock(value):
    try:
        return CLOCK_ALIASES[value]
    except (KeyError, TypeError):
        raise ValueError(
            f"unknown {CLOCK_ENV_VAR} value: {value!r} "
            f"(expected 'guest', 'icount', or 'wall')"
        ) from None


def select_clock(environ=None):
    """Return the selected clock mode, defaulting to guest instruction time.

    ``environ`` defaults to ``os.environ``. An unset variable selects
    the default guest mode; ``wall`` selects host wall time. Any other
    value is rejected so a mistyped setting fails before QEMU starts
    instead of silently changing guest timing.
    """
    if environ is None:
        environ = os.environ
    value = environ.get(CLOCK_ENV_VAR)
    if value is None:
        return DEFAULT_CLOCK
    return _normalize_clock(value)


def qemu_clock_args(clock):
    """Return QEMU clock arguments for ``clock``.

    Guest mode advances guest time with the instruction count so host
    scheduling stalls cannot consume a one-second authorization
    mid-instruction. Wall mode omits ``-icount`` so QEMU's virtual
    (and therefore RTC) clock follows host wall time instead.
    """
    if _normalize_clock(clock) == CLOCK_WALL:
        return ["-rtc", "clock=vm"]
    return ["-icount", "shift=0,sleep=off", "-rtc", "clock=vm"]


def format_role_elapsed(role, clock, elapsed):
    """Format the per-role report printed after required-marker checks."""
    return f"{role} passed clock={_normalize_clock(clock)} elapsed={elapsed:.3f}s"


def independent(root, build, lib):
    peers = Path(__file__).resolve().parents[2] / "scripts/quic-independent-peer"
    for role in ("client", "server"):
        subprocess.run(
            [
                "go",
                "build",
                "-mod=readonly",
                "-trimpath",
                "-ldflags=-s -w",
                "-o",
                (root / f"go-{role}").resolve(),
                f"go-{role}.go",
            ],
            cwd=peers,
            env={**os.environ, "CGO_ENABLED": "0", "GOARCH": "amd64", "GOOS": "linux"},
            check=True,
        )
        src = peers / f"kernel-{role}.c"
        subprocess.run(
            [
                "cc",
                "-Wall",
                "-Werror",
                "-I",
                root / "headers",
                "-I",
                build / "build/source/libquic",
                src,
                lib,
                "-lgnutls",
                "-o",
                root / f"kernel-{role}",
            ],
            check=True,
        )
    for target, source in [
        ("server-cert.pem", "cert.pem"),
        ("server-key.pem", "key.pem"),
        ("test-root.pem", "cert.pem"),
    ]:
        (root / target).symlink_to(source)


def status_init(root, role):
    pin = (root / "pin").read_bytes().hex()
    now = int(time.time() * 1000)
    policy = {
        "format": 1,
        "classification": "development-only",
        "qualification": "none",
        "mode": "development-kernel-quic-status",
        "endpoint_ipv4": "192.168.77.2",
        "endpoint_port": 4444,
        "profile": "org.ozma.indicators/1",
        "service_id": "status-peer-development",
        "trusted_peer_identity": "spki-sha256:" + pin,
        "trusted_server_name": "server.test",
        "trusted_peer_pin_sha256": pin,
        "revocation": {
            "mode": "development-test-fixture",
            "valid_from_ms": now - 60000,
            "valid_until_ms": now + 600000,
            "revoked_peer_pins_sha256": [pin] if role == "revoked" else [],
        },
    }
    directory = root / "etc/ozma"
    directory.mkdir(exist_ok=True, mode=0o700)
    path = directory / "kernel-quic-status.json"
    path.write_text(json.dumps(policy))
    path.chmod(0o600)
    if role in ("subscription", "push-revoked", "renew-revoked"):
        policy["revocation"]["revoked_peer_pins_sha256"] = [pin]
        revoked = root / "fixture-status-revoked"
        revoked.write_text(json.dumps(policy))
        revoked.chmod(0o600)
    return (
        INIT.split("/probe server")[0]
        + """$b ip addr add 192.168.77.2/32 dev lo
export OZMA_QUIC_STATUS_DEBUG=1
"""
        + ("export OZMA_STATUS_EXPECT_NO_REQUEST=1\n" if role == "revoked" else "")
        + ("export OZMA_STATUS_PUSH=1\n" if role.startswith(("push", "renew")) else "")
        + ("export OZMA_STATUS_REVOKE_AFTER_PUSH=1\n" if role == "push-revoked" else "")
        + ("export OZMA_STATUS_RENEW=1\n" if role.startswith("renew") else "")
        + (
            "export OZMA_STATUS_LOCAL=1 OZMA_STATUS_EXPIRE_MIDDLE=1\n"
            if role == "renew-local"
            else ""
        )
        + ("export OZMA_STATUS_STALE=1\n" if role == "renew-stale" else "")
        + ("export OZMA_STATUS_EXPIRE_FIRST=1\n" if role == "renew" else "")
        + (
            "export OZMA_STATUS_REVOKE_BETWEEN_SESSIONS=1\n"
            if role == "renew-revoked"
            else ""
        )
        + (
            "export OZMA_STATUS_MAX_REQUESTS=3 OZMA_STATUS_SUBSCRIPTION=1\n"
            if role == "subscription"
            else ""
        )
        + """/go-status-server >/status-peer.log 2>&1 &
pid=$!
$b sleep 2
rc=0
/status-probe || rc=$?
echo status_rc=$rc
peer_rc=0
wait "$pid" || peer_rc=$?
$b cat /status-peer.log
echo status_peer_rc=$peer_rc
echo pin-test-complete
$b poweroff -f
"""
    )


def run(build, staged, busybox, work):
    # Fail on an unknown clock before building or starting any guest,
    # and record which timing mode the rest of the run uses.
    clock = select_clock()
    print(f"quic_clock={clock}")
    if os.geteuid() == 0:
        raise RuntimeError("unprivileged tests only")
    if os.getenv("OZMA_STATUS_SUBSCRIPTION") == "1" and not os.getenv(
        "OZMA_STATUS_PROBE"
    ):
        raise ValueError("subscription requires OZMA_STATUS_PROBE")
    if os.getenv("OZMA_STATUS_PUSH") == "1" and not os.getenv("OZMA_STATUS_PROBE"):
        raise ValueError("push requires OZMA_STATUS_PROBE")
    if os.getenv("OZMA_STATUS_RENEW") == "1" and not os.getenv("OZMA_STATUS_PROBE"):
        raise ValueError("renewal requires OZMA_STATUS_PROBE")
    if os.getenv("OZMA_STATUS_PROBE") and os.getenv("OZMA_QUIC_INTEROP") != "1":
        raise ValueError("status tests require OZMA_QUIC_INTEROP=1")
    work.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp)
        for directory in (
            "dev",
            "sys",
            "proc",
            "tmp",
            "lib",
            "etc/ssl/certs",
            "bin",
            "headers/linux",
        ):
            (root / directory).mkdir(parents=True)
        shutil.copy(busybox, root / "bin/busybox")
        shutil.copy(staged / "quic.ko", root / "quic.ko")
        shutil.copy(staged / "quic_uapi", root / "headers/linux/quic.h")
        lib = root / "lib/libquic.so.1"
        shutil.copy(staged / "tls_helper", lib)
        subprocess.run(
            [
                "cc",
                "-Wall",
                "-Werror",
                "-I",
                root / "headers",
                "-I",
                build / "build/source/libquic",
                Path(__file__).with_name("pinned.c"),
                lib,
                "-lgnutls",
                "-o",
                root / "probe",
            ],
            check=True,
        )
        libs = subprocess.check_output(
            ["ldd", root / "probe"],
            env={**os.environ, "LD_LIBRARY_PATH": str(root / "lib")},
            text=True,
        )
        for path in re.findall(r"(/\S+) \(", libs):
            if Path(path) == lib:
                continue
            dest = root / path[1:]
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, dest)
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-keyout",
                root / "key.pem",
                "-out",
                root / "cert.pem",
                "-subj",
                "/CN=server.test",
                "-addext",
                "subjectAltName=DNS:server.test",
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        shutil.copy(root / "cert.pem", root / "etc/ssl/certs/ca-certificates.crt")
        cert = x509.load_pem_x509_certificate((root / "cert.pem").read_bytes())
        (root / "pin").write_bytes(
            hashlib.sha256(
                cert.public_key().public_bytes(
                    Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                )
            ).digest()
        )
        roles = ["client", "wrong-pin"]
        if os.getenv("OZMA_QUIC_INTEROP") == "1":
            independent(root, build, lib)
            roles.extend(["kernel-client", "kernel-server"])
            if os.getenv("OZMA_STATUS_PROBE"):
                peers = (
                    Path(__file__).resolve().parents[2]
                    / "scripts/quic-independent-peer"
                )
                subprocess.run(
                    [
                        "go",
                        "build",
                        "-mod=readonly",
                        "-trimpath",
                        "-ldflags=-s -w",
                        "-o",
                        (root / "go-status-server").resolve(),
                        "go-status-server.go",
                    ],
                    cwd=peers,
                    env={
                        **os.environ,
                        "CGO_ENABLED": "0",
                        "GOARCH": "amd64",
                        "GOOS": "linux",
                    },
                    check=True,
                )
                shutil.copy(os.environ["OZMA_STATUS_PROBE"], root / "status-probe")
                runtime = subprocess.check_output(
                    ["ldd", root / "status-probe"],
                    env={**os.environ, "LD_LIBRARY_PATH": str(root / "lib")},
                    text=True,
                )
                if "not found" in runtime:
                    raise RuntimeError(runtime)
                for path in re.findall(r"(/\S+) \(", runtime):
                    if Path(path) == lib:
                        continue
                    dest = root / path[1:]
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(path, dest)
                roles = ["status", "revoked"]
                if os.getenv("OZMA_STATUS_PUSH") == "1":
                    roles[:0] = ["push-revoked", "push"]
                if os.getenv("OZMA_STATUS_RENEW") == "1":
                    roles[:0] = ["renew-local", "renew-revoked", "renew-stale", "renew"]
                if os.getenv("OZMA_STATUS_SUBSCRIPTION") == "1":
                    roles.insert(0, "subscription")
                roles.extend(["client", "wrong-pin", "kernel-client", "kernel-server"])
        for role in roles:
            init = INIT.replace("CLIENT", role)
            if role in ("status", "revoked", "subscription") or role.startswith(
                ("push", "renew")
            ):
                init = status_init(root, role)
            if role.startswith("kernel-"):
                server, client = (
                    ("go-server", "kernel-client")
                    if role == "kernel-client"
                    else ("kernel-server", "go-client")
                )
                init = (
                    INIT.split("/probe server")[0]
                    + f"""$b ip addr add 192.168.77.1/32 dev lo
$b ip addr add 192.168.77.2/32 dev lo
/{server} &
pid=$!
$b sleep 2
/{client}
wait "$pid"
echo pin-test-complete
$b poweroff -f
"""
                )
            (root / "init").write_text(init)
            (root / "init").chmod(0o755)
            names = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
            log = work / f"{role}.log"
            with tempfile.TemporaryFile(dir=work) as archive, log.open("wb") as output:
                subprocess.run(
                    ["cpio", "-oH", "newc", "--owner=0:0"],
                    cwd=root,
                    input=("\n".join(names) + "\n").encode(),
                    stdout=archive,
                    check=True,
                )
                archive.seek(0)
                started = time.monotonic()
                subprocess.run(
                    [
                        "qemu-system-x86_64",
                        "-no-user-config",
                        "-nodefaults",
                        "-no-reboot",
                        "-nic",
                        "none",
                        "-machine",
                        "q35,accel=tcg",
                        # All peers run on guest loopback. In the default
                        # guest mode, advance guest time with emulation so
                        # host scheduling stalls cannot consume a one-second
                        # authorization mid-instruction. Wall mode omits
                        # -icount; see qemu_clock_args().
                        *qemu_clock_args(clock),
                        "-cpu",
                        "max",
                        "-m",
                        "512",
                        "-display",
                        "none",
                        "-serial",
                        "stdio",
                        "-sandbox",
                        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
                        "-kernel",
                        staged / "bzImage",
                        "-initrd",
                        f"/proc/self/fd/{archive.fileno()}",
                        "-append",
                        "console=ttyS0 panic=-1 rdinit=/init",
                    ],
                    pass_fds=(archive.fileno(),),
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    timeout=55,
                    check=True,
                )
                elapsed = time.monotonic() - started
            text = log.read_text(errors="replace")
            required = (
                [
                    "kernel client stream and datagram passed",
                    "kernel server stream and datagram passed",
                ]
                if role == "client"
                else ["wrong pin rejected"]
            )
            if role == "kernel-client":
                required = [
                    "kernel_client_stream=passed",
                    "kernel_client_datagram=passed",
                    "go_server_datagram=passed",
                ]
            elif role == "kernel-server":
                required = [
                    "kernel_server_stream_recv=passed",
                    "kernel_server_datagram_send=passed",
                    "go_client_datagram=passed",
                ]
            elif role == "subscription":
                required = [
                    "dashboard delivery 7:19",
                    "dashboard delivery 7:20",
                    "dashboard delivery 7:21",
                    "subscription cancelled after revocation",
                    "status_rc=0",
                    "status_peer_request_validated=passed request_index=3",
                    "subscription_revoked_no_stream=passed",
                    "kernel_quic_status_stage=authenticated_lease fault=BackendUnavailable",
                ]
            elif role == "status":
                required = [
                    "runtime-kernel-quic-status-read=passed",
                    "status_peer_request_validated=passed",
                    "status_rc=0",
                ]
            elif role == "push-revoked":
                if (
                    "dashboard delivery 7:21" in text
                    or text.count("dashboard delivery ") != 2
                ):
                    raise RuntimeError(
                        f"unexpected delivery after revocation, see {log}"
                    )
                required = [
                    "dashboard delivery 7:19",
                    "dashboard delivery 7:20",
                    "push cancelled after revocation",
                    "kernel_quic_status_stage=push_revocation fault=BackendUnavailable",
                    "status_rc=0",
                    "status_peer_push_deliveries=2",
                    "status_peer_client_closed=passed",
                ]
            elif role == "push":
                required = [
                    "dashboard delivery 7:19",
                    "dashboard delivery 7:20",
                    "dashboard delivery 7:21",
                    "runtime-kernel-quic-status-push=passed",
                    "status_rc=0",
                    "status_peer_push_deliveries=3",
                    "status_peer_client_closed=passed",
                ]
            elif role == "renew-local":
                required = [
                    "local dashboard admission renewal and withdrawal passed",
                    "kernel_quic_status_stage=push_resume_expired",
                    "resumed_after=7:19",
                    "status_peer_renewal_sessions=2",
                    "status_rc=0",
                ]
            elif role == "renew":
                required = [
                    "kernel_quic_status_stage=push_first_expired",
                    "status_peer_renewal_connection=3",
                    "dashboard delivery 7:19",
                    "dashboard delivery 7:20",
                    "dashboard delivery 7:21",
                    "dashboard delivery 7:22",
                    "dashboard delivery 7:23",
                    "dashboard delivery 7:24",
                    "runtime-kernel-quic-status-push=passed",
                    "status_peer_renewal_sessions=2",
                    "status_rc=0",
                ]
            elif role == "renew-stale":
                required = [
                    "stale renewal cursor denied",
                    "replayed_cursor=7:21",
                    "status_peer_renewal_sessions=2",
                    "status_rc=0",
                ]
            elif role == "renew-revoked":
                required = [
                    "dashboard delivery 7:19",
                    "dashboard delivery 7:20",
                    "dashboard delivery 7:21",
                    "renewal denied after revocation",
                    "status_peer_renewal_connection=2",
                    "revoked_renewal_no_stream=passed",
                    "kernel_quic_status_stage=authenticated_lease fault=BackendUnavailable",
                    "status_rc=0",
                ]
            elif role == "revoked":
                required = [
                    "status_peer_no_status_request=passed",
                    "kernel_quic_status_stage=authenticated_lease fault=BackendUnavailable",
                    "runtime_status_error=",
                    "status_rc=1",
                ]
            if (
                role in ("renew-revoked", "renew-stale")
                and text.count("dashboard delivery ") != 3
            ):
                raise RuntimeError(f"unexpected renewal delivery, see {log}")
            required_markers = required + ["pin-test-complete"]
            if role in ("status", "revoked", "subscription") or role.startswith(
                ("push", "renew")
            ):
                required_markers.append("status_peer_rc=0")
            if any(m not in text for m in required_markers) or any(
                m in text for m in ("WARNING:", "BUG:", "Kernel panic")
            ):
                raise RuntimeError(
                    f"failed {role} clock={clock} elapsed={elapsed:.3f}s, see {log}"
                )
            print(format_role_elapsed(role, clock, elapsed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "staged", "busybox", "work"):
        parser.add_argument(name, type=Path)
    run(**vars(parser.parse_args()))
