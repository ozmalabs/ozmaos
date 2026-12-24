"""Emit only allowlisted evidence after the locked Linux integration tests pass."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent
browser = Path(sys.argv[1]).resolve(strict=True)
data = browser.read_bytes()
if not data.startswith(b"\x7fELF") or not os.access(browser, os.X_OK):
    raise SystemExit("expected an executable Linux ELF browser artifact")
digest = hashlib.sha256(data).hexdigest()
groups = {
    "host_library": [
        "health_only_revocation_and_logout",
        "local_policy_intersection",
        "missing_session_and_display_fail_closed",
        "signed_browser_binding_and_replay",
    ],
    "simulated_backend": ["modeled_logout_holds_capacity_until_exact_owner_stop"],
}
result = subprocess.run(
    ["cargo", "test", "--locked", "--offline", "--tests", "--", "--format=pretty"],
    cwd=HERE,
    env={**os.environ, "B6_BROWSER": str(browser), "CARGO_TERM_COLOR": "never"},
    stdout=subprocess.PIPE,
    text=True,
)
if result.returncode:
    sys.exit(result.returncode)
passed = re.findall(r"^test (\w+) \.\.\. ok$", result.stdout, re.MULTILINE)
if sorted(passed) != sorted(name for group in groups.values() for name in group):
    raise SystemExit("unexpected integration test inventory")
if hashlib.sha256(browser.read_bytes()).hexdigest() != digest:
    raise SystemExit("browser changed during qualification")
print(json.dumps({
    "stage": "B6",
    "input_elf_sha256": digest,
    "manifest": "synthetic org.ozma.browser / reusable v3 / disposable ML-DSA-65",
    "passed": groups,
    "authorized_operations": ["Health"],
    "peer": "test process, in-memory registry",
    "graphical_admission": "blocked: no supported display/session grants or demonstrated isolation",
    "unverified": ["launcher logout orchestration", "process-tree teardown", "compositor", "hardware", "desktop image"],
}, indent=2))
