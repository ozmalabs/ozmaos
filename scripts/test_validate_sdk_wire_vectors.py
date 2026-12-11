"""Adversarial checks for the shared SDK wire-vector validator."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts/validate-sdk-wire-vectors.py"
VECTORS = ROOT / "sdk/c-abi/contracts/wire-vectors-v1.json"
HEADER = ROOT / "sdk/c-abi/include/ozmaos_wire_vectors_v1.h"


class WireVectorValidationTests(unittest.TestCase):
    def validate(self, source: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="ozma-wire-vectors-") as temporary:
            vector_path = Path(temporary) / "vectors.json"
            vector_path.write_text(source, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(VALIDATOR), "--vectors", str(vector_path), "--header", str(HEADER)],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
            )

    def test_checked_in_vectors_validate(self) -> None:
        result = self.validate(VECTORS.read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_duplicate_top_level_json_key_is_rejected(self) -> None:
        source = VECTORS.read_text(encoding="utf-8").replace(
            '"contract_version": 1,', '"contract_version": 1,\n  "contract_version": 1,', 1
        )
        result = self.validate(source)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate object key 'contract_version'", result.stdout)

    def test_duplicate_nested_payload_key_is_rejected(self) -> None:
        source = VECTORS.read_text(encoding="utf-8").replace(
            '\\"key\\":\\"theme\\"', '\\"key\\":\\"theme\\",\\"key\\":\\"other\\"', 1
        )
        result = self.validate(source)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate object key 'key'", result.stdout)

    def test_boolean_and_float_abi_versions_are_rejected(self) -> None:
        cases = (
            ('"current": 65551', '"current": true', "invalid current ABI version"),
            ('"requested": 65536', '"requested": true', "invalid requested ABI version"),
            ('"requested": 65536', '"requested": 65536.0', "invalid requested ABI version"),
        )
        original = VECTORS.read_text(encoding="utf-8")
        for old, new, expected in cases:
            with self.subTest(replacement=new):
                source = original.replace(old, new, 1)
                result = self.validate(source)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stdout)


if __name__ == "__main__":
    unittest.main()
