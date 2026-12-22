"""Tests for the development A/B authentication and trial state machine."""

import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from slots import _manifest, trusted_pin, verify_manifest


class SlotAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519PrivateKey.generate()
        self.pin = trusted_pin(self.signer)
        self.manifest = _manifest("a" * 64, "next-20261221", "1" * 40, "B", self.signer)

    def test_independent_manifest_validates(self):
        verify_manifest(self.manifest, self.pin, "B", "a" * 64)

    def test_tamper_rejected(self):
        changed = json.loads(json.dumps(self.manifest))
        changed["body"]["head"] = "b" * 64
        with self.assertRaises(ValueError):
            verify_manifest(changed, self.pin, "B", "b" * 64)

    def test_missing_and_stale_rejected(self):
        with self.assertRaises(ValueError):
            verify_manifest({}, self.pin, "B", "a" * 64)
        with self.assertRaises(ValueError):
            verify_manifest(self.manifest, self.pin, "B", "b" * 64)

    def test_wrong_trusted_pin_rejected(self):
        with self.assertRaises(ValueError):
            verify_manifest(
                self.manifest, trusted_pin(Ed25519PrivateKey.generate()), "B", "a" * 64
            )


if __name__ == "__main__":
    unittest.main()
