import importlib.util
from pathlib import Path
import unittest
import os

MODULE = Path(__file__).with_name('appimage_data_migration.py')
spec = importlib.util.spec_from_file_location('appimage_data_migration', MODULE)
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)


class MigrationPlanTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv('APPIMAGE_TEST_RUNTIME'),'requires approved AppImage fixture')
    def test_real_private_roundtrip(self):
        import test_appimage_catalog as fixtures
        import appimage_portal
        fixture = fixtures.Catalog('test_selection')
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root,key = fixture.root,fixture.key
        seed = fixture.work/'seed'
        seed.write_bytes(b'original')
        appimage_portal.import_document(root,key,1,'a',seed)
        plan = {'from':0,'to':1,'moves':[{'op':'move','from':'a','to':'b'}]}
        from unittest.mock import patch
        migration.catalog_api = fixtures.api
        self.addCleanup(setattr,migration,'catalog_api',None)
        with patch.dict(fixtures.api['catalog'].__wrapped__.__globals__,finish_restore=lambda *args: (_ for _ in ()).throw(OSError('interrupted'))):
            with self.assertRaisesRegex(OSError,'interrupted'):
                migration.migrate(root,key,1,plan,expected_version=1)
        with self.assertRaisesRegex(ValueError,'stale'):
            migration.migrate(root,key,1,plan,expected_version=1)
        for version,reverse,name in [(1,False,'b'),(2,True,'a')]:
            if reverse:
                migration.migrate(root,key,1,plan,expected_version=version,reverse=True)
            with fixtures.api['catalog'](root) as db:
                state = fixtures.api['document_state'](db,key)
                self.assertEqual(state['version'],version+1)
                self.assertEqual(fixtures.api['read_documents'](root,key,state['current'],db),{name:b'original'})
    def test_bounded_move_and_reverse(self):
        plan = {'from': 0, 'to': 1, 'moves': [{'op': 'move', 'from': 'old/name', 'to': 'new/name'}]}
        changed = migration.transform({'old/name': b'secret'}, plan)
        self.assertEqual(changed, {'new/name': b'secret'})
        inverse = {'from': 0, 'to': 1, 'moves': [{'op': 'move', 'from': 'new/name', 'to': 'old/name'}]}
        self.assertEqual(migration.transform(changed, inverse), {'old/name': b'secret'})

    def test_rejects_arbitrary_operations_and_unsafe_paths(self):
        for op, src in [('exec', 'a'), ('move', '../escape')]:
            with self.subTest(op=op, src=src), self.assertRaises(ValueError):
                migration.validate({'from': 1, 'to': 2,
                                    'moves': [{'op': op, 'from': src, 'to': 'b'}]})

    def test_rejects_collisions_and_bad_version(self):
        with self.assertRaises(ValueError):
            migration.validate({'from': 3, 'to': 5, 'moves': [{'op': 'move', 'from': 'a', 'to': 'b'}]})
        with self.assertRaises(ValueError):
            migration.transform({'a': b'1', 'b': b'2'}, {'from': 0, 'to': 1,
                'moves': [{'op': 'move', 'from': 'a', 'to': 'b'}]})


if __name__ == '__main__':
    unittest.main()
