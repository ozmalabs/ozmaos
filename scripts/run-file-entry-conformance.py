#!/usr/bin/env python3
"""Run focused file-entry graph checks against local Rust providers.

This validates provider behavior in development tests. It does not expose the
file-entry API through the broker or qualify a host filesystem adapter.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COUNT = re.compile(
    r"^running (\d+) tests?$|^Ran (\d+) tests?(?:\s+in\b.*)?$",
    re.MULTILINE,
)


def run(label: str, command: list[str]) -> dict[str, object]:
    print(f"== {label}: {' '.join(command)} ==", flush=True)
    result = subprocess.run(
        command,
        cwd=ROOT,
        env={
            **os.environ,
            "PYTHONPATH": os.pathsep.join(
                part
                for part in (
                    str(ROOT / "providers"),
                    os.environ.get("PYTHONPATH", ""),
                )
                if part
            ),
        },
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode:
        raise SystemExit(f"{label}: command exited with {result.returncode}")
    selected = sum(int(count) for groups in COUNT.findall(result.stdout) for count in groups if count)
    if selected != 1:
        raise SystemExit(f"{label}: expected one selected test, got {selected}")
    return {
        "label": label,
        "command": command,
        "exit_code": result.returncode,
        "tests_selected": selected,
        "result": "passed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write a JSON run report")
    args = parser.parse_args()

    checks = [
        run(
            "local catalog file-entry graph persistence and migration",
            [
                "cargo", "test", "-p", "ozmad", "--lib",
                "local_file_entry_graph_persists_moves_replacements_and_old_catalogs",
            ],
        ),
        run(
            "SQLite file-entry graph owner scope and reopen",
            [
                "cargo", "test", "-p", "ozmad", "--features", "sqlite-provider",
                "--lib", "sqlite_file_entries_are_owner_scoped_revision_linked_and_replace_by_identity",
            ],
        ),
        run(
            "Shared move/replacement vector across LocalItemStore and SqliteItemStore",
            [
                "cargo", "test", "-p", "ozmad", "--features", "sqlite-provider",
                "--lib", "file_entry_move_matches_shared_vector_across_rust_stores_and_reopen",
            ],
        ),
        run(
            "Shared move/replacement vector across Python SQLite reference",
            [
                sys.executable, "-m", "unittest",
                "providers.test_sqlite_reference.SqliteReferenceTests.test_shared_file_entry_move_vector_matches_after_reopen",
                "-v",
            ],
        ),
    ]
    report: dict[str, object] = {
        "format": 1,
        "suite": "ozmafs-file-entry-graph-development-conformance",
        "qualification": "none",
        "environment": {
            "os": platform.system(),
            "architecture": platform.machine(),
            "python": platform.python_version(),
        },
        "checks": checks,
        "limitations": [
            "Exercises Rust provider tests only; file-entry APIs remain internal and are not broker or SDK routes",
            "Does not inspect or modify arbitrary host filesystem paths",
            "Does not qualify power-loss durability or production storage",
        ],
    }
    encoded = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(encoded, encoding="utf-8")
    else:
        sys.stdout.write(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
