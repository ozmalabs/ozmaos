import json
import runpy
import tempfile
import unittest
from pathlib import Path

from ozma_sdk.ozmapack_compat import capture

review = runpy.run_path(str(Path(__file__).with_name('review-compat-pack.py')))['review']
import_approved = runpy.run_path(str(Path(__file__).with_name('import-flatpak.py')))['import_approved']


class CompatibilityReview(unittest.TestCase):
    def test_approval_rejects_missing_ambiguous_and_changed_keyring(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            source = work / 'repo'
            source.mkdir()
            approval = work / 'approval'
            keyring = work / 'keyring'
            keyring.write_bytes(b'wrong')
            dest = work / 'dest'
            pins = dict(ref='app/org.example.Editor/x86_64/stable', commit='0' * 64,
                        keyring_sha256='1' * 64)
            for data, error in [('{}', 'exact source'), ('{"ref":"a","ref":"b"}', 'duplicate'),
                                (json.dumps(pins), 'keyring changed')]:
                approval.write_text(data)
                with self.assertRaisesRegex(ValueError, error):
                    import_approved(source, dest, approval, keyring)
                self.assertFalse(dest.exists())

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
