#!/usr/bin/env python3
"""Focused tests for render-capability-manifest.py."""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
RENDERER = ROOT / "scripts/render-capability-manifest.py"
SOURCE = ROOT / "core/ozmad/profiles/qemu-dev-capabilities.json"


class CapabilityManifestRendererTests(unittest.TestCase):
    def test_checked_in_report_matches_deterministic_rendering(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary) / "report.json"
            subprocess.run(
                [sys.executable, str(RENDERER), str(SOURCE), "--output", str(output)],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(output.read_bytes(), SOURCE.read_bytes())
            subprocess.run(
                [sys.executable, str(RENDERER), str(SOURCE), "--check", str(SOURCE)],
                check=True,
                capture_output=True,
                text=True,
            )

    def test_rejects_qualification_promotion_and_unsupported_mismatch(self):
        source = json.loads(SOURCE.read_text(encoding="utf-8"))
        cases = []
        promoted = json.loads(json.dumps(source))
        promoted["qualification"] = "kernel-path-security-qualified"
        cases.append(promoted)
        misleading = json.loads(json.dumps(source))
        misleading["capabilities"][0]["status"] = "unsupported"
        cases.append(misleading)

        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "invalid.json"
            for case in cases:
                path.write_text(json.dumps(case), encoding="utf-8")
                result = subprocess.run(
                    [sys.executable, str(RENDERER), str(path)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
