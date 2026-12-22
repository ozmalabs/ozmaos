import runpy
import unittest
from pathlib import Path

validate = runpy.run_path(str(Path(__file__).with_name('appimage_metadata.py')))['validate']


class MetadataTests(unittest.TestCase):
    def test_values_are_unverified_and_bounded(self):
        value = validate({'name': 'Example', 'version': '1.2', 'publisher': 'Local'})
        self.assertEqual(value['name'], 'Example')
        self.assertIn('Unverified', value['verification'])

    def test_rejects_unknown_or_oversized_fields(self):
        with self.assertRaises(ValueError):
            validate({'name': 'Example', 'url': 'https://example.invalid'})
        with self.assertRaises(ValueError):
            validate({'publisher': 'x' * 161})

    def test_icon_requires_data_uri(self):
        with self.assertRaises(ValueError):
            validate({'icon': '/tmp/icon.png'})


if __name__ == '__main__':
    unittest.main()
