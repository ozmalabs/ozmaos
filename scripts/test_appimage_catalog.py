import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ozma_sdk.ozmapack_appimage import import_appimage

api = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))
select = api['select']
launch = api['launch']


@unittest.skipUnless(os.getenv('APPIMAGE_TEST_RUNTIME'), 'needs x86-64 AppImage runtime')
class Catalog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work / 'catalog'
        self.first = self.fixture('one')
        self.second = self.fixture('two')
        self.key = select(self.root, **self.first)['id']

    def fixture(self, name):
        tree = self.work / name
        tree.mkdir()
        (tree / 'AppRun').write_text(f'#!/bin/sh\necho {name}\n')
        (tree / 'AppRun').chmod(0o755)
        fs = tree.with_suffix('.fs')
        subprocess.run(['mksquashfs', tree, fs, '-quiet', '-no-progress', '-processors', '1'], check=True)
        image = tree.with_suffix('.AppImage')
        image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes() + fs.read_bytes())
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        source = tree.with_suffix('.pack')
        report = import_appimage(image, source, sha256=digest, architecture='x86_64')
        return dict(source=source, generation=report['generation'], digest=digest)

    def test_selection(self):
        self.first['source'].unlink()
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            select(self.root, key=self.key, revision=1, **dict(self.second, digest='0' * 64))
        updated = select(self.root, key=self.key, revision=1, **self.second)
        self.assertEqual(updated['id'], self.key)
        self.assertEqual(updated['revision'], 2)
        with self.assertRaisesRegex(ValueError, 'stale revision'):
            launch(self.root, self.key, 1, None, None)
        with self.assertRaisesRegex(ValueError, 'rollback approval'):
            select(self.root, key=self.key, revision=2, generation=self.first['generation'], digest='0' * 64)
        restored = select(self.root, key=self.key, revision=2,
                          generation=self.first['generation'], digest=self.first['digest'])
        self.assertEqual((restored['id'], restored['revision'], restored['generation']),
                         (self.key, 3, self.first['generation']))

    def test_unknown_exit_retains_shared_budget(self):
        other = select(self.root, **self.second)['id']

        def interrupted(*args, reserve, **kwargs):
            reserve()
            raise RuntimeError('lost manager')

        with patch('runpy.run_path', return_value={'run': interrupted}):
            with self.assertRaisesRegex(RuntimeError, 'lost manager'):
                launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'budget occupied'):
                launch(self.root, other, 1, None, None)
        with self.assertRaisesRegex(RuntimeError, 'in use'):
            select(self.root, key=self.key, revision=1, **self.second)

    def test_update_during_preparation(self):
        def stale(*args, reserve, **kwargs):
            select(self.root, key=self.key, revision=1, **self.second)
            reserve()

        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(ValueError, 'stale revision'):
                launch(self.root, self.key, 1, None, None)
