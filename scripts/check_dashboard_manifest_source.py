#!/usr/bin/env python3
"""Check deterministic Dashboard source/deployment metadata without SDK deps."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts/dashboard_portable_manifest.py"
SPEC = importlib.util.spec_from_file_location("dashboard_portable_manifest", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)

manifest = MODULE.load_json(MODULE.MANIFEST_PATH)
deployment = MODULE.load_json(MODULE.DEPLOYMENT_PATH)
if manifest.get("schema") != "org.ozma.portable-app/1" or manifest.get("sdk_contract") != "1":
    raise SystemExit("Dashboard manifest must use the public portable-app v1 envelope")
expected = MODULE.package_digest(manifest, deployment)
if manifest.get("package_digest") != expected:
    raise SystemExit(f"Dashboard source digest mismatch: expected {expected}")
runtime = MODULE.runtime_manifest(manifest, deployment)
report = MODULE.compatibility_report(manifest, deployment, runtime)
if report["native_windows_qualification"] or report["production_authority_claim"]:
    raise SystemExit("development report must not claim native qualification or authority")
print(json.dumps(report, sort_keys=True, separators=(",", ":")))
