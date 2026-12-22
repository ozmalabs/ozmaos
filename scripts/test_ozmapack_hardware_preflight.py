import runpy
import tempfile
import unittest
from pathlib import Path

inventory = runpy.run_path(str(Path(__file__).with_name('ozmapack_hardware_preflight.py')))['inventory']


class HardwareTests(unittest.TestCase):
    def test_audio_inventory_never_claims_qualification(self):
        audio = inventory.__globals__['audio_inventory']
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/'pcm'
            self.assertIsNone(audio(path)['capture'])
            path.write_text('00-03: HDMI : playback 1\n01-00: USB : playback 1 : capture 1\n')
            self.assertEqual(audio(path),dict(capture=['01-00'],playback=['00-03','01-00'],audio_qualified=False))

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
