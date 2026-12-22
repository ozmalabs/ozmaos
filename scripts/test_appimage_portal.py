import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

portal = runpy.run_path(str(Path(__file__).with_name('appimage_portal.py')))


class PortalFiles(unittest.TestCase):
    def test_read_regular_bounded_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'source'
            path.write_bytes(b'hello')
            self.assertEqual(portal['read_host_file'](path, 5), b'hello')
            with self.assertRaises(ValueError):
                portal['read_host_file'](path, 4)
            link = Path(tmp) / 'link'
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                portal['read_host_file'](link)

    def test_export_exclusive_and_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'out'
            root = Path(tmp) / 'catalog'
            root.mkdir()
            with patch.dict(portal['_catalog'], {
                    'catalog': lambda root: _Context(_DB()),
                    'selected': lambda db, key, revision: None,
                    'document_state': lambda db, key: {'current': 3},
                    'read_documents': lambda root, key, revision, db: {'note': b'private'} }):
                self.assertEqual(portal['export_document'](root, 'a' * 32, 1, 'note', file), 7)
                self.assertEqual(file.read_bytes(), b'private')
                self.assertEqual(file.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    portal['export_document'](root, 'a' * 32, 1, 'note', file)

    def test_import_persists_new_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'catalog'
            root.mkdir()
            source = Path(tmp) / 'source'
            source.write_bytes(b'data')
            db = _DB()
            published = []
            def execute(query, args=()):
                if query.startswith('INSERT INTO pending_restore'):
                    published.append(args[2])
                return _Empty()
            db.execute = execute
            db.cipher = None
            with patch.dict(portal['_catalog'], {
                    'catalog': lambda root: _Context(db),
                    'selected': lambda db, key, revision: None,
                    'document_state': lambda db, key: {'current': 2, 'latest': 2, 'version': 4},
                    'read_documents': lambda *args: {'old': b'kept'},
                    'check_capacity': lambda *args: None,
                    'seal': lambda cipher, data, *args: data}):
                result = portal['import_document'](root, 'a' * 32, 1, 'note', source)
            self.assertEqual(result['name'], 'note')
            self.assertEqual(published, [b'note:64617461\nold:6b657074\n'])


class _DB:
    pass


class _Empty:
    def fetchone(self):
        return None


class _Context:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self.value

    def __exit__(self, *args):
        return False


if __name__ == '__main__':
    unittest.main()
