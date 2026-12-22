import runpy
import tempfile
import unittest
from pathlib import Path

from ozma_sdk.ozmapack_compat import capture

review = runpy.run_path(str(Path(__file__).with_name('review-compat-pack.py')))['review']


class CompatibilityReview(unittest.TestCase):
    def test_inventory_never_launches(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'snap'
            (src / 'meta/hooks').mkdir(parents=True)
            (src / 'meta/hooks/install').write_text('exit 99')
            (src / 'meta/snap.yaml').write_text(
                'name: viewer\nconfinement: classic\napps:\n  viewer:\n'
                '    daemon: simple\n    plugs: [network]\n    command: viewer\n')
            flat = Path(tmp) / 'flatpak'
            flat.mkdir()
            (flat / 'metadata').write_text('[Application]\nname=org.example.Viewer\n'
                                            '[Context]\nfilesystems=host;\n'
                                            '[Session Bus Policy]\norg.example.Bus=talk\n')
            for root, flags in [(src, {'lifecycle-hooks', 'interface-review', 'service-lifecycle',
                                      'strict-confinement-not-explicit'}),
                                (flat, {'sandbox-context', 'bus-policy', 'runtime-unspecified'})]:
                dest = root.with_suffix('.pack')
                inventory = capture(root, dest, root.name)
                result = review(dest, inventory['generation'], root.name)
                self.assertFalse(result['launch'])
                self.assertEqual(result['grants'], [])
                self.assertTrue(flags.issubset(result['review']))
