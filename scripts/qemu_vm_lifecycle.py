"""Development-only QMP lifecycle exercise for a generic Linux VM guest.

This exercises a QEMU process and its QMP lifecycle only. It is not an
ozmad-owned VM backend, Core hypervisor qualification, or hardware evidence.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
from typing import Any


REPORT_VERSION = 2
CLASSIFICATION = "development-only"
QUALIFICATION = "none"
CPU_MODEL = os.environ.get("OZMA_QEMU_CPU", "max")
EVENTS = ["booted", "paused", "resumed", "stopped", "reopened-stopped"]
ARTIFACTS = {
    "profile": "metadata/core-hypervisor-dev-probe.json",
    "capability_manifest": "metadata/core-hypervisor-dev-capabilities.json",
    "family_matrix": "metadata/build-families-matrix.json",
    "kernel": "inputs/provisional-kernel",
    "busybox": "inputs/busybox",
    "qemu_binary": "inputs/qemu-system-x86_64",
    "runner": "inputs/run-qemu-vm-lifecycle.py",
    "lifecycle_module": "inputs/qemu_vm_lifecycle.py",
    "guest_init": "inputs/guest-init",
    "initramfs": "guest/initramfs.cpio",
    "qemu_stderr": "guest/qemu.stderr.log",
    "serial_log": "guest/serial.log",
    "journal": "guest/lifecycle-journal.json",
}
REPORT_FIELDS = {
    "report_version", "family_id", "profile_id", "classification", "qualification", "result", "scope",
    "acceleration", "cpu_model", "qemu_version", "kernel_release", "events",
    "qmp_observations", "guest_markers", "limitations", "artifacts",
}
LIMITATIONS = [
    "QEMU directly launches an arbitrary Linux guest; ozmad does not own, adopt, or reconcile this VM process",
    "no Core soft node, QMP client arbitration, ozmad cgroup ownership, resource limits, or guest device leases are exercised",
    "no host workload admission, restart recovery after manager crash, production image, or hypervisor family qualification is established",
    "provisional kernel and BusyBox are development inputs; this run does not qualify a board, firmware, or hardware hypervisor capability",
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class LifecycleJournal:
    """Single-writer checksummed local process-state journal."""

    def __init__(self, path: Path):
        self.path = path

    def write(self, state: dict[str, Any]) -> None:
        envelope = {
            "journal_version": 1,
            "state": state,
            "sha256": hashlib.sha256(canonical_json(state)).hexdigest(),
        }
        temporary = self.path.with_suffix(".tmp")
        with temporary.open("wb") as stream:
            stream.write(json.dumps(envelope, indent=2, sort_keys=True).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.path)
        fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def reopen(self) -> dict[str, Any]:
        envelope = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(envelope, dict) or set(envelope) != {"journal_version", "state", "sha256"}:
            raise ValueError("lifecycle journal envelope is invalid")
        state = envelope["state"]
        if envelope["journal_version"] != 1 or not isinstance(state, dict):
            raise ValueError("lifecycle journal version or state is invalid")
        if hashlib.sha256(canonical_json(state)).hexdigest() != envelope["sha256"]:
            raise ValueError("lifecycle journal checksum mismatch")
        return state


class QmpClient:
    def __init__(self, path: Path, timeout: float = 2.0):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self.reader = self.sock.makefile("r", encoding="utf-8")
        greeting = json.loads(self.reader.readline())
        if "QMP" not in greeting:
            raise RuntimeError("QMP greeting missing")
        self.execute("qmp_capabilities")

    def execute(self, command: str) -> dict[str, Any]:
        self.sock.sendall(json.dumps({"execute": command}).encode() + b"\r\n")
        while True:
            line = self.reader.readline()
            if not line:
                raise RuntimeError(f"QMP closed while waiting for {command}")
            value = json.loads(line)
            if "event" in value:
                continue
            if "error" in value:
                raise RuntimeError(f"QMP {command}: {value['error']}")
            if "return" in value:
                return value["return"]

    def close(self) -> None:
        self.reader.close()
        self.sock.close()

    def __enter__(self) -> "QmpClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def qmp(path: Path, command: str) -> dict[str, Any]:
    with QmpClient(path) as client:
        return client.execute(command)


def proc_start_ticks(pid: int) -> str:
    text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    fields = text[text.rfind(")") + 2 :].split()
    return fields[19]  # field 22, starttime; remaining fields begin at field 3


def process_is_same(pid: int, start_ticks: str, executable: Path) -> bool:
    try:
        return (
            proc_start_ticks(pid) == start_ticks
            and Path(f"/proc/{pid}/exe").resolve() == executable.resolve()
        )
    except (OSError, IndexError):
        return False


def wait_for(predicate, process: subprocess.Popen, timeout: float, description: str) -> Any:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        code = process.poll()
        if code is not None:
            raise RuntimeError(f"QEMU exited early with status {code} while waiting for {description}")
        try:
            result = predicate()
            if result:
                return result
        except (OSError, RuntimeError, json.JSONDecodeError) as error:
            last_error = error
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {description}: {last_error}")


def wait_qmp_status(path: Path, process: subprocess.Popen, expected: str, timeout: float) -> str:
    def observe() -> str | None:
        status = qmp(path, "query-status").get("status")
        return status if status == expected else None

    return wait_for(observe, process, timeout, f"QMP {expected}")


def build_initramfs(output: Path, busybox: Path) -> None:
    root = output / "guest/root"
    (root / "bin").mkdir(parents=True)
    (root / "proc").mkdir()
    (root / "sys").mkdir()
    (root / "dev").mkdir()
    (root / "tmp").mkdir()
    shutil_busybox = root / "bin/busybox"
    shutil_busybox.write_bytes(busybox.read_bytes())
    shutil_busybox.chmod(0o755)
    for name in ("sh", "mount", "sleep"):
        (root / "bin" / name).symlink_to("busybox")
    init = root / "init"
    init.write_text(
        "#!/bin/sh\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sysfs /sys\n"
        "mount -t devtmpfs devtmpfs /dev 2>/dev/null || true\n"
        "echo 'hypervisor_guest_boot=passed'\n"
        "while true; do /bin/busybox sleep 1; done\n",
        encoding="utf-8",
    )
    init.chmod(0o755)
    q = subprocess.run(
        ["cpio", "--null", "-o", "--format=newc", "--reproducible", "--owner=0:0"],
        cwd=root,
        input=b"./bin\0./bin/busybox\0./bin/sh\0./bin/mount\0./bin/sleep\0./dev\0./init\0./proc\0./sys\0./tmp\0",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if q.returncode:
        raise RuntimeError(f"cpio failed: {q.stderr.decode(errors='replace')}")
    (output / "guest/initramfs.cpio").write_bytes(q.stdout)


def record_artifacts(output: Path) -> dict[str, Any]:
    return {
        name: {"path": relative, "sha256": sha256(output / relative), "size_bytes": (output / relative).stat().st_size}
        for name, relative in ARTIFACTS.items()
    }


def validate_report(report: Any, output: Path, verify_files: bool = True) -> dict[str, Any]:
    if not isinstance(report, dict) or set(report) != REPORT_FIELDS:
        raise ValueError("VM lifecycle report fields differ from closed schema")
    if report["report_version"] != REPORT_VERSION or report["classification"] != CLASSIFICATION:
        raise ValueError("VM lifecycle report identity is invalid")
    if report["qualification"] != QUALIFICATION or report["result"] != "passed":
        raise ValueError("VM lifecycle run must remain development-only and unqualified")
    if report["family_id"] != "family-core-hypervisor" or report["profile_id"] != "core-hypervisor-dev-probe-x86_64":
        raise ValueError("VM lifecycle family/profile identity is invalid")
    if report["scope"] != "generic-qemu-process-lifecycle" or report["acceleration"] not in {"kvm", "tcg"}:
        raise ValueError("VM lifecycle scope or acceleration is invalid")
    if not isinstance(report["cpu_model"], str) or not report["cpu_model"]:
        raise ValueError("VM lifecycle CPU model is missing")
    if report["events"] != EVENTS:
        raise ValueError("VM lifecycle event sequence differs from contract")
    if report["qmp_observations"] != ["running", "paused", "running"]:
        raise ValueError(f"QMP observations do not prove running/pause/resume: {report['qmp_observations']!r}")
    if report["guest_markers"] != ["hypervisor_guest_boot=passed"]:
        raise ValueError("guest boot marker set differs from contract")
    if report["limitations"] != LIMITATIONS:
        raise ValueError("VM lifecycle limitations differ from contract")
    artifacts = report["artifacts"]
    if not isinstance(artifacts, dict) or set(artifacts) != set(ARTIFACTS):
        raise ValueError("VM lifecycle artifact set differs from closed schema")
    for name, relative in ARTIFACTS.items():
        item = artifacts[name]
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "size_bytes"} or item["path"] != relative:
            raise ValueError(f"invalid {name} artifact record")
        minimum_size = 0 if name == "qemu_stderr" else 1
        digest = str(item["sha256"])
        if (
            len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or not isinstance(item["size_bytes"], int)
            or item["size_bytes"] < minimum_size
        ):
            raise ValueError(f"invalid {name} artifact digest/size")
        path = output / relative
        if verify_files and (not path.is_file() or path.stat().st_size != item["size_bytes"] or sha256(path) != item["sha256"]):
            raise ValueError(f"{name} artifact is missing or changed")
    if verify_files:
        profile = json.loads((output / ARTIFACTS["profile"]).read_text(encoding="utf-8"))
        capabilities = json.loads((output / ARTIFACTS["capability_manifest"]).read_text(encoding="utf-8"))
        if (
            profile.get("family_id") != report["family_id"]
            or profile.get("profile_id") != report["profile_id"]
            or profile.get("classification") != CLASSIFICATION
            or profile.get("qualification") != QUALIFICATION
            or profile.get("scope") != "generic-qemu-probe-and-ozmad-child-lifecycle-development-smoke"
        ):
            raise ValueError("hypervisor development probe profile does not match the report")
        if (
            capabilities.get("profile_id") != report["profile_id"]
            or capabilities.get("classification") != CLASSIFICATION
            or capabilities.get("qualification") != QUALIFICATION
        ):
            raise ValueError("hypervisor development probe capability manifest is invalid")
        capability_items = {item.get("id"): item for item in capabilities.get("capabilities", [])}
        if capability_items.get("ozmad-vm-workload-backend", {}).get("status") != "unsupported":
            raise ValueError("probe cannot claim an ozmad VM backend")
        if capability_items.get("external-qemu-guest-lifecycle-probe", {}).get("status") != "supported_with_limits":
            raise ValueError("external QEMU lifecycle evidence must remain limited")
        matrix = json.loads((output / ARTIFACTS["family_matrix"]).read_text(encoding="utf-8"))
        rows = [item for item in matrix.get("families", []) if item.get("id") == report["family_id"]]
        if len(rows) != 1:
            raise ValueError("family matrix must contain exactly one Core Hypervisor declaration")
        row = rows[0]
        if report["profile_id"] not in row.get("profile", ""):
            raise ValueError("family matrix does not name the probed Hypervisor development profile")
        if not {"guest-lifecycle-conformance", "profile-hardware-conformance"}.issubset(row.get("required_evidence", [])):
            raise ValueError("family matrix dropped required guest lifecycle or hardware evidence")
        declared_inputs = " ".join(row.get("inputs", [])).lower()
        if "external qemu" not in declared_inputs or "hypervisor backend" not in declared_inputs:
            raise ValueError("family matrix does not distinguish the external QEMU probe from a Core backend")
        serial = (output / ARTIFACTS["serial_log"]).read_text(encoding="utf-8", errors="replace")
        if "hypervisor_guest_boot=passed" not in serial:
            raise ValueError("serial log lacks guest boot marker")
        state = LifecycleJournal(output / ARTIFACTS["journal"]).reopen()
        if state.get("state") != "stopped" or state.get("events") != EVENTS:
            raise ValueError("reopened lifecycle journal does not prove stopped state")
    return report


def run_lifecycle(kernel: Path, busybox: Path, qemu_binary: Path, output: Path, timeout: float = 15.0) -> dict[str, Any]:
    for path in (kernel, busybox, qemu_binary):
        if not path.is_file() or not os.access(path, os.R_OK):
            raise ValueError(f"input is not a readable file: {path}")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError(f"output directory must be empty: {output}")
    (output / "inputs").mkdir()
    (output / "guest").mkdir()
    shutil_copy = __import__("shutil").copyfile
    root = Path(__file__).resolve().parents[1]
    (output / "metadata").mkdir()
    shutil_copy(root / "core/ozmad/profiles/core-hypervisor-dev-probe.json", output / ARTIFACTS["profile"])
    shutil_copy(root / "core/ozmad/profiles/core-hypervisor-dev-capabilities.json", output / ARTIFACTS["capability_manifest"])
    shutil_copy(root / "docs/build-families/matrix.json", output / ARTIFACTS["family_matrix"])
    shutil_copy(kernel, output / ARTIFACTS["kernel"])
    shutil_copy(busybox, output / ARTIFACTS["busybox"])
    shutil_copy(qemu_binary, output / ARTIFACTS["qemu_binary"])
    source = Path(__file__).resolve()
    runner = source.with_name("run-qemu-vm-lifecycle.py")
    shutil_copy(source, output / ARTIFACTS["lifecycle_module"])
    shutil_copy(runner, output / ARTIFACTS["runner"])
    (output / ARTIFACTS["runner"]).chmod(0o755)
    build_initramfs(output, output / ARTIFACTS["busybox"])
    init_copy = output / ARTIFACTS["guest_init"]
    shutil_copy(output / "guest/root/init", init_copy)
    init_copy.chmod(0o755)
    qmp_path = output / "guest/qmp.sock"
    qemu_stderr = output / ARTIFACTS["qemu_stderr"]
    serial_path = output / ARTIFACTS["serial_log"]
    journal = LifecycleJournal(output / ARTIFACTS["journal"])
    qemu_version = subprocess.run([str(qemu_binary), "--version"], check=True, capture_output=True, text=True).stdout.splitlines()[0]
    acceleration = "kvm" if Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    events: list[str] = []
    observations: list[str] = []
    with (output / "guest/vm.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state: dict[str, Any] = {"vm_id": "development-qemu-guest", "state": "starting", "events": []}
        journal.write(state)
        qemu_args = [
            str(qemu_binary), "-machine", f"q35,accel={acceleration}", "-cpu", CPU_MODEL, "-m", "256", "-smp", "1",
            "-kernel", str(output / ARTIFACTS["kernel"]), "-initrd", str(output / ARTIFACTS["initramfs"]),
            "-append", "console=ttyS0 panic=-1 rdinit=/init", "-display", "none", "-monitor", "none",
            "-serial", f"file:{serial_path}", "-qmp", f"unix:{qmp_path},server=on,wait=off", "-no-reboot",
        ]
        with qemu_stderr.open("wb") as error_log:
            process = subprocess.Popen(qemu_args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=error_log)
            start_ticks = proc_start_ticks(process.pid)
            state.update({"state": "running", "pid": process.pid, "start_ticks": start_ticks, "executable": str(qemu_binary.resolve()), "acceleration": acceleration})
            wait_qmp_status(qmp_path, process, "running", timeout)
            wait_for(lambda: "hypervisor_guest_boot=passed" in serial_path.read_text(encoding="utf-8", errors="replace"), process, timeout, "guest boot marker")
            observations.append(qmp(qmp_path, "query-status").get("status", "unknown"))
            events.append("booted")
            state.update({"state": "running", "events": list(events)})
            journal.write(state)

            qmp(qmp_path, "stop")
            status = wait_qmp_status(qmp_path, process, "paused", timeout)
            observations.append(status)
            events.append("paused")
            state.update({"state": "paused", "events": list(events)})
            journal.write(state)

            reopened = journal.reopen()
            if reopened.get("state") != "paused" or not process_is_same(process.pid, start_ticks, qemu_binary):
                raise RuntimeError("reopened paused VM does not match live process identity")
            qmp(qmp_path, "cont")
            status = wait_qmp_status(qmp_path, process, "running", timeout)
            observations.append(status)
            events.append("resumed")
            state.update({"state": "running", "events": list(events)})
            journal.write(state)

            reopened = journal.reopen()
            if reopened.get("state") != "running" or not process_is_same(process.pid, start_ticks, qemu_binary):
                raise RuntimeError("reopened running VM does not match live process identity")
            qmp(qmp_path, "quit")
            code = process.wait(timeout=timeout)
            if code != 0:
                raise RuntimeError(f"QEMU quit returned status {code}")
            events.append("stopped")
            state.update({"state": "stopped", "events": list(events), "exit_code": code})
            journal.write(state)
            if process.poll() is None:
                raise RuntimeError("QEMU is still running after quit")
            reopened = journal.reopen()
            if reopened.get("state") != "stopped":
                raise RuntimeError("stopped state did not survive journal reopen")
            events.append("reopened-stopped")
            state.update({"events": list(events)})
            journal.write(state)
            final_state = journal.reopen()
            if final_state.get("events") != EVENTS:
                raise RuntimeError("lifecycle event sequence did not survive final reopen")

    report = {
        "report_version": REPORT_VERSION,
        "family_id": "family-core-hypervisor",
        "profile_id": "core-hypervisor-dev-probe-x86_64",
        "classification": CLASSIFICATION,
        "qualification": QUALIFICATION,
        "result": "passed",
        "scope": "generic-qemu-process-lifecycle",
        "acceleration": acceleration,
        "cpu_model": CPU_MODEL,
        "qemu_version": qemu_version,
        "kernel_release": "provisional-input",
        "events": events,
        "qmp_observations": observations,
        "guest_markers": ["hypervisor_guest_boot=passed"],
        "limitations": LIMITATIONS,
        "artifacts": record_artifacts(output),
    }
    validate_report(report, output)
    path = output / "qemu-vm-lifecycle-report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate_report(json.loads(path.read_text(encoding="utf-8")), output)
    return report
