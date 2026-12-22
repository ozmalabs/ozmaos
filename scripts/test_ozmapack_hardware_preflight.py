import runpy
import tempfile
import unittest
from pathlib import Path

inventory = runpy.run_path(str(Path(__file__).with_name('ozmapack_hardware_preflight.py')))['inventory']


class HardwareTests(unittest.TestCase):
    def test_regular_files_and_missing_firmware_fail_closed(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            labels = ['a', 'b', 'recovery']
            for name in labels:
                (root / name).touch()
            result = inventory(labels, sys=root, partitions=root)
            self.assertFalse(result['prerequisites_present'])
            self.assertFalse(result['hardware_qualified'])
            self.assertIsNone(result['secure_boot'])
            self.assertIsNone(result['tpm_major'])

    def test_ambiguous_labels(self):
        for labels in (['a', 'a', 'b'], ['a', 'b', '../r'], ['a', 'b', '/dev/sda']):
            with self.assertRaises(ValueError):
                inventory(labels)
