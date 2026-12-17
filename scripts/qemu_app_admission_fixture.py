#!/usr/bin/env python3
"""Validate the bounded hard-admission fixture used by the QEMU app smoke."""

from __future__ import annotations

import json
import hashlib
import math
import os
import shutil
import sys
from pathlib import Path


# Five catalog apps may autostart in the positive matrix case. Keep their
# combined declared hard limits below the explicit two-vCPU, 512 MiB guest
# workload budget and 64-process cgroup limit.
QEMU_APP_LIMITS = {
    "cpu_quota_us": 25_000,
    "cpu_period_us": 100_000,
    "memory_max_bytes": 64 * 1024 * 1024,
    "pids_max": 8,
}
QEMU_RESOURCE_BUDGET = {
    "cpu_quota_us": 2_000_000,
    "cpu_period_us": 1_000_000,
    "memory_max_bytes": 512 * 1024 * 1024,
    "pids_max": 64,
}
QEMU_UID_RANGE = {"start": 62_000, "end": 62_099}


def write_resource_budget(path: Path) -> None:
    path.write_text(
        json.dumps(QEMU_RESOURCE_BUDGET, sort_keys=True, separators=(",", ":"))
        + "\n",
        encoding="utf-8",
    )
    path.chmod(0o600)


REGISTERED_BUSYBOX = Path("/usr/lib/ozma/workload-artifacts/busybox")


def register_native_workload_artifact(rootfs: Path) -> Path:
    """Copy the shell BusyBox into a private immutable workload artifact."""
    busybox = rootfs / "bin/busybox"
    registered = rootfs / REGISTERED_BUSYBOX.relative_to("/")
    registered.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(busybox, registered)
    registered.chmod(0o555)
    return registered


def write_native_workload_backend(rootfs: Path) -> None:
    registered = register_native_workload_artifact(rootfs)
    digest = hashlib.sha256(registered.read_bytes()).hexdigest()
    config = {
        "format": 1,
        "enabled": True,
        "uid_range": QEMU_UID_RANGE,
        "limits": QEMU_APP_LIMITS,
        "artifacts": [
            {
                "digest": digest,
                "executable": str(REGISTERED_BUSYBOX),
                "arguments": ["sleep", "3600"],
                "environment": {},
            }
        ],
    }
    path = rootfs / "etc/ozma/workload-backend.json"
    path.write_text(
        json.dumps(config, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    path.chmod(0o600)


def validate_fixture(rootfs: Path) -> None:
    ozma = rootfs / "etc/ozma"
    budget_path = ozma / "resource-budget.json"
    backend_path = ozma / "workload-backend.json"
    catalog_path = ozma / "apps-v1.json"
    for path, label in (
        (budget_path, "resource budget"),
        (backend_path, "native workload backend"),
    ):
        if path.stat().st_mode & 0o777 != 0o600:
            raise ValueError(f"{label} fixture must be mode 0600")
    budget = json.loads(budget_path.read_text(encoding="utf-8"))
    backend = json.loads(backend_path.read_text(encoding="utf-8"))
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    busybox = rootfs / "bin/busybox"
    registered = rootfs / REGISTERED_BUSYBOX.relative_to("/")
    if not busybox.is_file() or not registered.is_file():
        raise ValueError("BusyBox workload input or its private registered copy is missing")
    if busybox.resolve() == registered.resolve() or os.path.samefile(busybox, registered):
        raise ValueError("registered BusyBox must be a private file copy")
    if registered.stat().st_nlink != 1 or registered.stat().st_mode & 0o777 != 0o555:
        raise ValueError("registered BusyBox must be a single-link mode-0555 artifact")
    if busybox.read_bytes() != registered.read_bytes():
        raise ValueError("registered BusyBox differs from the shell BusyBox bytes")
    if budget != QEMU_RESOURCE_BUDGET:
        raise ValueError("unexpected QEMU resource budget fixture")
    if catalog.get("limits") != QEMU_APP_LIMITS:
        raise ValueError("app catalog limits do not match the tested fixture")
    expected_backend = {
        "format": 1,
        "enabled": True,
        "uid_range": QEMU_UID_RANGE,
        "limits": QEMU_APP_LIMITS,
        "artifacts": [
            {
                "digest": hashlib.sha256(registered.read_bytes()).hexdigest(),
                "executable": str(REGISTERED_BUSYBOX),
                "arguments": ["sleep", "3600"],
                "environment": {},
            }
        ],
    }
    if backend != expected_backend:
        raise ValueError("native workload backend fixture does not match the tested artifact")

    active_count = sum(bool(app.get("autostart")) for app in catalog.get("apps", []))
    per_app_cpu = math.ceil(
        QEMU_APP_LIMITS["cpu_quota_us"]
        * 1_000
        / QEMU_APP_LIMITS["cpu_period_us"]
    )
    budget_cpu = math.floor(
        budget["cpu_quota_us"] * 1_000 / budget["cpu_period_us"]
    )
    if (
        per_app_cpu * active_count > budget_cpu
        or QEMU_APP_LIMITS["memory_max_bytes"] * active_count
        > budget["memory_max_bytes"]
        or QEMU_APP_LIMITS["pids_max"] * active_count > budget["pids_max"]
    ):
        raise ValueError("autostart catalog limits exceed the QEMU workload budget")

    # This fixture supplies app capacity only. Do not accidentally add O1 trust
    # inputs while repairing the unrelated signed-app route.
    for name in (
        "o1-runtime.json",
        "o1-control-grants.json",
        "o1-control-token-keys.json",
    ):
        if (ozma / name).exists():
            raise ValueError(f"QEMU app fixture must not synthesize {name}")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: qemu_app_admission_fixture.py ROOTFS", file=sys.stderr)
        return 2
    try:
        validate_fixture(Path(sys.argv[1]))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"QEMU app admission fixture invalid: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
