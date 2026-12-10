#!/usr/bin/env python3
"""Tests for the appliance-family declaration provenance renderer."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "core/ozmad/profiles/core-appliance-dev.json"
REPORT = ROOT / "core/ozmad/profiles/core-appliance-dev-provenance.json"
RENDERER = ROOT / "scripts/render-family-provenance.py"


class FamilyProvenanceTests(unittest.TestCase):
    def test_checked_report_is_deterministic_and_unqualified(self) -> None:
        checked = subprocess.run(
            [sys.executable, str(RENDERER), str(PROFILE), "--check", str(REPORT)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(checked.returncode, 0, checked.stdout)
        rendered = subprocess.run(
            [sys.executable, str(RENDERER), str(PROFILE)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stdout)
        report = json.loads(rendered.stdout)
        self.assertEqual(report["qualification"], "none")
        self.assertFalse(report["build_executed"])
        self.assertFalse(report["boot_executed"])
        self.assertEqual(report["inputs"]["kernel"]["status"], "unknown")
        self.assertIsNone(report["inputs"]["image"]["sha256"])

    def test_board_qualification_claim_is_rejected(self) -> None:
        profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        profile["qualification"] = "physical-board-qualified"
        temporary = PROFILE.with_name(".core-appliance-invalid-test-profile.json")
        try:
            temporary.write_text(json.dumps(profile), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RENDERER), str(temporary)],
                cwd=ROOT,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
        finally:
            temporary.unlink(missing_ok=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("development profile must make no qualification claim", result.stdout)


if __name__ == "__main__":
    unittest.main()
