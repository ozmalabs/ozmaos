#!/usr/bin/env python3
"""Build the guest migration utility against the trusted SQLite amalgamation."""

import argparse
import os
import subprocess
from pathlib import Path

DEFAULT = (
    Path.home()
    / ".cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libsqlite3-sys-0.35.0/sqlite3/sqlite3.c"
)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--amalgamation", type=Path, default=Path(os.environ.get("SQLITE_AMALGAMATION", DEFAULT)))
    p.add_argument(
        "--output", type=Path, default=Path(__file__).resolve().parents[1] / "target/release/sqlite-migrate"
    )
    a = p.parse_args()
    if not a.amalgamation.is_file() or a.amalgamation.name != "sqlite3.c":
        p.error("amalgamation must be the trusted sqlite3.c file")
    root = Path(__file__).resolve().parent.parent
    a.output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            os.environ.get("CC", "cc"),
            "-static",
            "-O2",
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-I",
            str(a.amalgamation.parent),
            str(root / "sdk/sqlite-migrate.c"),
            str(a.amalgamation),
            "-lpthread",
            "-ldl",
            "-o",
            str(a.output),
        ],
        check=True,
    )
    a.output.chmod(0o755)


if __name__ == "__main__":
    main()
