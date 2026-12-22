import hashlib
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ozma_sdk.ozmapack_appimage import import_appimage

api = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))
select = api['select']
launch = api['launch']
serve_saves = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['serve_saves']


class SaveProtocol(unittest.TestCase):
    def test_heartbeat_order_and_repeat(self):
        channel = serve_saves.__globals__['stop_channel']
        signals = []
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, channel(
                tmp, lambda: True, lambda: signals.append('ready'), lambda: signals.append('beat')), socket.socket(socket.AF_UNIX) as guest:
            guest.settimeout(2)
            guest.connect(str(Path(tmp) / 'stop.sock'))
            with guest.makefile('rb') as stream:
                guest.sendall(b'app-ready\nheartbeat\nheartbeat\nready\n')
                self.assertEqual([stream.readline() for _ in range(4)], [b'accepted\n'] * 3 + [b'stop\n'])
            self.assertEqual(signals, ['ready', 'beat', 'beat'])

    def test_readiness_then_stop_and_legacy_stop(self):
        channel = serve_saves.__globals__['stop_channel']
        for reports in (0, 2):
            notifications = []
            with tempfile.TemporaryDirectory(dir='/tmp') as tmp, channel(
                    tmp, lambda: True, lambda: notifications.append(True)), socket.socket(socket.AF_UNIX) as guest:
                guest.settimeout(2)
                guest.connect(str(Path(tmp) / 'stop.sock'))
                with guest.makefile('rb') as stream:
                    for _ in range(reports):
                        guest.sendall(b'app-ready\n')
                        self.assertEqual(stream.readline(), b'accepted\n')
                    guest.sendall(b'ready\n')
                    self.assertEqual(stream.readline(), b'stop\n')
                self.assertEqual(len(notifications), int(bool(reports)))

    def test_readiness_rejected_without_ack(self):
        channel = serve_saves.__globals__['stop_channel']
        def stale():
            raise RuntimeError('stale execution')
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, channel(
                tmp, lambda: False, stale), socket.socket(socket.AF_UNIX) as guest:
            guest.settimeout(2)
            guest.connect(str(Path(tmp) / 'stop.sock'))
            guest.sendall(b'app-ready\n')
            self.assertEqual(guest.recv(32), b'')

    def test_staging_refuses_disk_fallback(self):
        parent = serve_saves.__globals__['staging_parent']
        with patch.dict(os.environ, OZMA_GUEST_TMPFS='1'), patch.object(Path, 'read_text', return_value=''):
            with self.assertRaisesRegex(RuntimeError, 'tmpfs'):
                parent()
        with patch.dict(os.environ, OZMA_GUEST_TMPFS='invalid'):
            with self.assertRaises(ValueError):
                parent()

    def test_document_metadata_moves_and_rejects_invalid_values(self):
        apply = serve_saves.__globals__['apply_metadata']
        tree = {'a/': b'', 'a/b': b'x'}
        attributes = {'a/': '700:1', 'a/b': '400:1234567890'}
        moved, _, attrs = apply(b'1:rename:a/:c/\n', 1, tree, b'', attributes)
        self.assertEqual(attrs, {'c/': '700:1', 'c/b': '400:1234567890'})
        files, _, updated = apply(b'!600:2 2:attr:c/b\n', 2, moved, b'', attrs)
        self.assertEqual(files, moved)
        self.assertEqual(updated['c/b'], '600:2')
        for line in [b'!777:0 1:attr:a/b\n', b'!600:-1 1:attr:a/b\n',
                     b'!700:9223372036854775808 1:attr:a/b\n', b'!600:1 1:attr:missing\n',
                     b'!600:1 1:delete:a/b\n', b'1:attr:a/b\n']:
            with self.assertRaises(ValueError):
                apply(line, 1, tree, b'', attributes)

    def test_tree_mutations_preserve_structure(self):
        apply = serve_saves.__globals__['apply_delta']
        tree = {'a/': b'', 'a/b/': b'', 'a/b/file': b'x', 'c/': b'', 'c/f': b'z'}
        for operation in ['delete:a/', 'rename:a/:a/b/sub/', 'rename:a/:c/',
                          'create:a', 'create:a/../file', 'create:missing/file',
                          'patch:a/:1:0:ff', 'rename:a/b/file:c/', 'create:a//x']:
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                apply(f'1:{operation}\n'.encode(), 1, tree, b'')
        moved, _ = apply(b'1:rename:a/:c/nested/\n', 1, tree, b'')
        self.assertEqual(moved['c/nested/b/file'], b'x')
        self.assertEqual(moved['c/f'], b'z')

    def test_mount_frames_are_scoped_and_bounded(self):
        for request in [b'save\n.\n', b'sync\n@a\n.\n', b'1:patch:@:4097:0:\n',
                        b'1:create:../bad\n', b'1:delete:@\n', b'1:patch:a:1:0:0\n',
                        b'1:patch:a:1:1:ff\n', b'1:patch:a:65536:0:\n', b'1:create:extra\n',
                        b'1:rename:a:../b\n', b'1:rename:a:@\n', b'1:patch:missing:1:0:ff\n',
                        b'2:delete:a\n', b'1:delete:a']:
            server, client = socket.socketpair()
            with server, client:
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)
                with self.assertRaises(ValueError):
                    files = {'a': b'', **{str(i): b'x' for i in range(31)}}
                    serve_saves(server, lambda *_: self.fail('unexpected write'), True, files)

    def test_incremental_mount_reconstructs_and_rejects_replay(self):
        server, client = socket.socketpair()
        with server, client:
            client.sendall(b'1:patch:a:5:4:ff\n2:patch:@:1:0:00\n3:rename:a:b\n'
                           b'4:patch:b:1:0:\n5:delete:b\n5:create:replay\n')
            client.shutdown(socket.SHUT_WR)
            calls = []
            original = {'a': b'x', 'b': b'y'}
            with self.assertRaisesRegex(ValueError, 'sequence'):
                serve_saves(server, lambda *args: calls.append(args), True, original, b's')
            self.assertEqual(original, {'a': b'x', 'b': b'y'})
            self.assertEqual(calls, [(b'a:78000000ff\nb:79\n', b's'),
                                     (b'a:78000000ff\nb:79\n', b'\0'),
                                     (b'b:78000000ff\n', b'\0'), (b'b:78\n', b'\0'), (b'', b'\0')])
            server.shutdown(socket.SHUT_WR)
            with client.makefile('rb') as replies:
                self.assertEqual(replies.read(), b'committed\n' * 5)

    def test_invalid_or_unscoped_input_never_commits(self):
        for request in [b'save other\n.\n', b'save\n../other:00\n.\n', b'save\na:0\n.\n',
                        b'save\na:00\na:01\n.\n', b'save\na:ff\n',
                        b'save\na:' + b'ff' * 16385 + b'\n.\n']:
            server, client = socket.socketpair()
            with server, client:
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)
                with self.assertRaises(ValueError):
                    serve_saves(server, lambda _: self.fail('unexpected write'))

    def test_ack_after_commit_only(self):
        server, client = socket.socketpair()
        with server, client:
            client.sendall(b'save\nb:00\na:ff\n.\nsave\n.\n')
            client.shutdown(socket.SHUT_WR)
            calls = []

            def commit(snapshot):
                calls.append(snapshot)
                if not snapshot:
                    raise RuntimeError('write denied')

            with self.assertRaisesRegex(RuntimeError, 'denied'):
                serve_saves(server, commit)
            server.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(100), b'committed\n')
            self.assertEqual(calls, [b'a:ff\nb:00\n', b''])


@unittest.skipUnless(os.getenv('APPIMAGE_TEST_RUNTIME'), 'needs x86-64 AppImage runtime')
class Catalog(unittest.TestCase):
    @unittest.skipUnless(os.getenv('OZMA_NATIVE_SCHEDULER') == '1', 'requires sqlite-provider bridge')
    def test_simultaneous_native_claims(self):
        from concurrent.futures import ThreadPoolExecutor
        api['manage'](self.root, self.key, 1, enabled=True)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: api['claim_service'](self.root, ('host','boot')), range(4)))
        self.assertEqual([item['id'] for item in results if item], [self.key])

    def test_portal_roundtrip(self):
        portal = runpy.run_path(str(Path(__file__).with_name('appimage_portal.py')))
        source = self.work / 'input.txt'
        source.write_bytes(b'guest document')
        args = self.root, self.key, 1, 'note.txt'
        portal['import_document'](*args, source)
        with self.assertRaises(ValueError):
            portal['import_document'](*args, source)
        target = self.work / 'export.txt'
        portal['export_document'](*args, target)
        self.assertEqual(target.read_bytes(), source.read_bytes())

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

    def test_uninstall_retains_install_and_reinstall_requires_exact_approval(self):
        uninstall = api['uninstall']
        reinstall = api['reinstall']
        retained = api['retained']
        with api['catalog'](self.root) as db:
            api['write_settings'](db, self.key, b'private settings')

        removed = uninstall(self.root, self.key, 1)
        self.assertEqual(removed['revision'], 2)
        with api['catalog'](self.root) as db:
            self.assertIsNone(db.execute('SELECT 1 FROM installs WHERE id=?', (self.key,)).fetchone())
            self.assertEqual(api['private_settings'](db, self.key), (1, b'private settings'))
        rows = retained(self.root)
        self.assertTrue(any(row.get('id', row.get('key')) == self.key for row in rows))

        with self.assertRaisesRegex(ValueError, 'stale revision'):
            reinstall(self.root, self.key, 1, self.first['source'],
                      self.first['generation'], self.first['digest'])
        with self.assertRaisesRegex(ValueError, 'approval|generation|digest'):
            reinstall(self.root, self.key, 2, self.first['source'],
                      self.first['generation'], '0' * 64)
        installed = reinstall(self.root, self.key, 2, self.first['source'],
                              self.first['generation'], self.first['digest'])
        self.assertEqual(installed['revision'], 3)
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, self.key), (1, b'private settings'))
            self.assertIsNotNone(db.execute('SELECT 1 FROM installs WHERE id=?', (self.key,)).fetchone())
        self.assertFalse(any(row.get('id', row.get('key')) == self.key for row in retained(self.root)))

    def test_uninstall_busy_and_delete_data_isolated_purge(self):
        uninstall = api['uninstall']
        purge = api['purge']
        other = select(self.root, **self.first)['id']
        token = 'f' * 32
        with api['catalog'](self.root) as db:
            api['write_settings'](db, self.key, b'keep me')
            api['write_settings'](db, other, b'other')
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
        with self.assertRaisesRegex(RuntimeError, 'in use|busy'):
            uninstall(self.root, self.key, 1)
        with api['catalog'](self.root) as db:
            db.execute('DELETE FROM running')

        removed = uninstall(self.root, self.key, 1, delete_data=True)
        self.assertEqual(removed['revision'], 2)
        with self.assertRaisesRegex(ValueError, 'stale revision'):
            purge(self.root, self.key, 1)
        with self.assertRaisesRegex(ValueError, 'missing retained'):
            purge(self.root, self.key, 2)
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, other), (1, b'other'))
            self.assertEqual(api['private_settings'](db, self.key), (0, b''))

    def test_uninstall_and_shared_package_collection(self):
        other = select(self.root, **self.first)['id']
        third = self.fixture('three')
        select(self.root, key=self.key, revision=1, **self.second)
        select(self.root, key=other, revision=1, **self.second)
        select(self.root, key=self.key, revision=2, **third)
        select(self.root, key=other, revision=2, **third)

        api['uninstall'](self.root, self.key, 3)
        self.assertEqual(api['collect_packages'](self.root)['generations'], [self.first['generation']])
        api['uninstall'](self.root, other, 3)
        self.assertEqual(set(api['collect_packages'](self.root)['generations']),
                         {self.first['generation'], self.second['generation'], third['generation']})
        api['purge'](self.root, self.key, 4)
        api['purge'](self.root, other, 4)
        collected = api['collect_packages'](self.root)
        self.assertIn(third['generation'], collected['generations'])

    def test_collect_removed_retries_orphan_cleanup(self):
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32, b'note:00\n')
        store = self.root / ('documents-' + self.key)
        api['uninstall'](self.root, self.key, 1)
        collect = api['collect_removed']
        with patch('shutil.rmtree', side_effect=OSError('deferred')):
            with self.assertRaisesRegex(OSError, 'deferred'):
                api['purge'](self.root, self.key, 2)
        self.assertTrue(store.exists())
        self.assertEqual(api['retained'](self.root), [])
        original = self.work / 'moved'
        store.rename(original)
        store.mkdir()
        with self.assertRaisesRegex(RuntimeError, 'unsafe removed store'):
            collect(self.root)
        store.rmdir()
        original.rename(store)
        collect(self.root)
        self.assertFalse(store.exists())
        self.assertEqual(collect(self.root), {'removed': []})

    def test_purge_rotated_encrypted_store(self):
        self.key_dir()
        api['encrypt_catalog'](self.root)
        args = self.root, self.key, 1
        api['encrypt_documents'](*args)
        api['storage_usage'](*args, 0, 128)
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32, b'note:00\n')
            api['write_settings'](db, self.key, b'private')
        api['encrypt_documents'](*args, rotate_epoch=0)
        path = api['epoch_root'](self.root, self.key, 1)
        api['uninstall'](*args)
        self.assertTrue(path.exists())
        api['purge'](self.root, self.key, 2)
        self.assertFalse(path.exists())
        with api['catalog'](self.root) as db:
            for table in ('document_keys', 'document_heads', 'documents', 'settings', 'quotas', 'document_epochs'):
                self.assertIsNone(db.execute(f'SELECT 1 FROM {table} WHERE id=?', (self.key,)).fetchone())

    def test_package_collection_protects_shared_and_rollback_copies(self):
        collect = api['collect_packages']
        other = select(self.root, **self.first)['id']
        third = self.fixture('three')
        for key in (self.key, other):
            select(self.root, key=key, revision=1, **self.second)
            self.assertEqual(collect(self.root)['generations'], [])
            select(self.root, key=key, revision=2, **third)
        old = self.root / (self.first['generation'] + '.pack')
        foreign = self.root / ('a' * 64 + '.pack')
        foreign.write_bytes(b'unmanaged')
        self.assertEqual(collect(self.root)['generations'], [self.first['generation']])
        self.assertEqual(collect(self.root)['eligible_bytes'], old.stat().st_size)
        self.assertTrue(old.exists())
        link = self.work / 'alias'
        os.link(old, link)
        self.assertEqual(collect(self.root, True)['skipped'], [self.first['generation']])
        link.unlink()
        self.assertEqual(collect(self.root, True)['generations'], [self.first['generation']])
        self.assertFalse(old.exists())
        self.assertTrue(foreign.exists())
        self.assertEqual(collect(self.root, True)['generations'], [])
        select(self.root, key=other, revision=3, generation=self.second['generation'], digest=self.second['digest'])

    def key_dir(self):
        keys = self.work / 'keys'
        keys.mkdir(mode=0o700)
        env = patch.dict(os.environ, OZMA_CATALOG_KEYS=str(keys))
        env.start()
        self.addCleanup(env.stop)
        return keys

    def test_catalog_encryption_and_rotation(self):
        keys = self.key_dir()
        other = select(self.root, **self.first)['id']
        original = b'private-setting-' * 256
        backup = b'private-backup' * 100
        with api['catalog'](self.root) as db:
            api['write_settings'](db, self.key, original)
            api['write_settings'](db, other, b'other')
            db.execute('INSERT INTO backups VALUES (?,?,?,?)',
                       (self.key, 1, hashlib.sha256(backup).hexdigest(), backup))
        encrypt = api['encrypt_catalog']
        old = encrypt(self.root)['key_id']
        self.assertEqual((keys / old).stat().st_mode & 0o777, 0o600)
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, self.key), (1, original))
            encrypted = db.execute('SELECT data FROM backups').fetchone()[0]
            self.assertNotIn(backup, encrypted)
            self.assertNotIn(original, db.execute('SELECT value FROM settings WHERE id=?', (self.key,)).fetchone()[0])
        rotated = encrypt(self.root, rotate=True)
        self.assertEqual(rotated['previous'], old)
        current = keys / rotated['key_id']
        current.rename(keys / 'missing')
        with self.assertRaises(FileNotFoundError):
            api['backups'](self.root, self.key, 1)
        current.write_bytes((keys / old).read_bytes())
        current.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'wrong catalog key'):
            api['backups'](self.root, self.key, 1)
        (keys / 'missing').replace(current)
        with api['catalog'](self.root) as db:
            self.assertNotEqual(db.execute('SELECT data FROM backups').fetchone()[0], encrypted)
            self.assertEqual(api['private_settings'](db, self.key), (1, original))
            db.execute('UPDATE settings SET value=(SELECT value FROM settings WHERE id=?) WHERE id=?',
                       (self.key, other))
            with self.assertRaisesRegex(ValueError, 'authentication failed'):
                api['private_settings'](db, other)
        with self.assertRaisesRegex(ValueError, 'authentication failed'):
            encrypt(self.root, rotate=True)
        with api['catalog'](self.root) as db:
            self.assertEqual(db.key_id, rotated['key_id'])
            self.assertEqual(api['private_settings'](db, self.key), (1, original))
            db.execute('DELETE FROM encryption')
        with self.assertRaisesRegex(ValueError, 'inconsistent catalog'):
            api['backups'](self.root, self.key, 1)

    def test_catalog_key_directory_policy(self):
        keys = self.key_dir()
        keys.chmod(0o755)
        with self.assertRaises(PermissionError):
            api['encrypt_catalog'](self.root)
        with patch.dict(os.environ, OZMA_CATALOG_KEYS=str(self.root)):
            with self.assertRaisesRegex(ValueError, 'outside catalog'):
                api['encrypt_catalog'](self.root)

    def test_encrypted_history_migration_and_key_isolation(self):
        self.key_dir()
        key = self.key
        other = select(self.root, **self.first)['id']
        with self.assertRaisesRegex(ValueError, 'encrypt catalog first'):
            api['encrypt_documents'](self.root, key, 1)
        for n in range(5):
            with api['catalog'](self.root) as db:
                data = b'private-file:' + b'ff' * 2048 + f'{n:02x}\n'.encode()
                api['publish_documents'](db, self.root, key, f'{n:032x}', data)
        api['retain'](self.root, key, 1, 5, 4)
        api['restore'](self.root, key, 1, 5, 3)
        before = api['history'](self.root, key, 1)
        api['encrypt_catalog'](self.root)
        migrate = api['encrypt_documents']
        with patch.dict(migrate.__globals__, sync_directory=lambda _: self.fail_sync()):
            with self.assertRaises(OSError):
                migrate(self.root, key, 1)
        self.assertEqual(api['history'](self.root, key, 1), before)
        sync = api['sync_directory']
        def fail_after_rename(directory):
            if directory == self.root:
                raise OSError('after rename')
            sync(directory)
        with patch.dict(migrate.__globals__, sync_directory=fail_after_rename):
            with self.assertRaisesRegex(OSError, 'after rename'):
                migrate(self.root, key, 1)
        self.assertEqual(migrate(self.root, key, 1)['revisions'], 4)
        migrate(self.root, other, 1)
        self.assertFalse(api['store_root'](self.root, key, 1).exists())
        self.assertEqual(api['history'](self.root, key, 1), before)
        with api['catalog'](self.root) as db:
            location, secret = api['document_location'](db, self.root, key, 1)
            _, wrong = api['document_location'](db, self.root, other, 0)
        self.assertNotEqual(secret, wrong)
        blobs = [p.read_bytes() for p in (location / ('documents-' + key) / 'blobs').iterdir()]
        self.assertTrue(all(b'private-file' not in b and b'ff' * 100 not in b for b in blobs))
        self.assertEqual(sum(len(b) < 100 for b in blobs), 3)
        with self.assertRaises(subprocess.CalledProcessError):
            api['document_store']((location, wrong), key, 1)
        api['encrypt_catalog'](self.root, rotate=True)
        self.assertEqual(api['read_documents'](self.root, key, 3)['private-file'][-1], 2)
        api['retain'](self.root, key, 1, 6, 3)
        self.assertFalse(location.exists())
        self.assertEqual(api['read_documents'](self.root, key, 5)['private-file'][-1], 4)
        before = api['history'](self.root, key, 1)
        with api['catalog'](self.root) as db:
            old_path, old_key = api['document_location'](db, self.root, key, 2)
        with patch.dict(migrate.__globals__, sync_directory=fail_after_rename):
            with self.assertRaisesRegex(OSError, 'after rename'):
                migrate(self.root, key, 1, rotate_epoch=0)
        self.assertEqual(api['history'](self.root, key, 1), before)
        self.assertEqual(migrate(self.root, key, 1, rotate_epoch=0)['epoch'], 1)
        self.assertFalse(old_path.exists())
        with self.assertRaisesRegex(ValueError, 'stale document epoch'):
            migrate(self.root, key, 1, rotate_epoch=0)
        with api['catalog'](self.root) as db:
            _, new_key = api['document_location'](db, self.root, key, 2)
            self.assertNotEqual(old_key, new_key)
            self.assertEqual(api['document_location'](db, self.root, other, 0)[1], wrong)
        api['encrypt_catalog'](self.root, rotate=True)
        self.assertEqual(api['history'](self.root, key, 1), before)

    def fail_sync(self):
        raise OSError('interrupted migration')

    def test_interrupted_live_save_is_replayed_under_exact_hold(self):
        self.key_dir()
        api['encrypt_catalog'](self.root)
        api['encrypt_documents'](self.root, self.key, 1)
        token = 'e' * 32
        other = select(self.root, **self.first)['id']
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
        for key, revision, nonce in [(other, 1, token), (self.key, 2, token), (self.key, 1, 'f' * 32)]:
            with self.assertRaisesRegex(RuntimeError, 'ownership changed'):
                api['save_live'](self.root, key, revision, nonce, b'a:01\n')
        publish = api['publish_documents']

        def interrupt(*args):
            publish(*args)
            raise RuntimeError('interrupted after put')

        with patch.dict(api['save_live'].__globals__, publish_documents=interrupt):
            with self.assertRaisesRegex(RuntimeError, 'interrupted'):
                api['save_live'](self.root, self.key, 1, token, b'a:01\n', b'live')
        self.assertEqual(api['history'](self.root, self.key, 1)['entries'], [])
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, self.key), (0, b''))
            self.assertNotEqual(db.execute('SELECT value FROM pending_settings').fetchone()[0], b'live')
            self.assertNotEqual(db.execute('SELECT snapshot FROM pending_save').fetchone()[0], b'a:01\n')
        with self.assertRaisesRegex(RuntimeError, 'busy'):
            api['encrypt_catalog'](self.root, rotate=True)
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['read_documents'](self.root, self.key, 1), {'a': b'\x01'})
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, self.key), (1, b'live'))
        self.assertEqual(api['history'](self.root, other, 1)['entries'], [])
        with self.assertRaisesRegex(RuntimeError, 'ownership changed'):
            api['save_live'](self.root, self.key, 1, token, b'a:02\n')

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

    def test_guest_budget_multiple_reservations_and_per_installation_exclusion(self):
        other = select(self.root, **self.second)['id']
        def usage():
            state = api['budget'](self.root)
            return {k: state[k] for k in ('epoch', 'slots', 'used', 'memory_mib', 'cpu_millis')}
        self.assertEqual(usage(), {
            'epoch': 0, 'slots': 1, 'used': 0, 'memory_mib': 0, 'cpu_millis': 0,
        })
        self.assertEqual(api['set_budget'](self.root, 0, 2)['slots'], 2)
        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            lease, release = reserve()
            held[installation] = (lease, release)

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, self.key, 1, None, None)
            launch(self.root, other, 1, None, None)
            self.assertEqual(usage(), {
                'epoch': 1, 'slots': 2, 'used': 2,
                'memory_mib': 1024, 'cpu_millis': 2000,
            })
            with self.assertRaisesRegex(RuntimeError, 'in use|already running|reserved'):
                launch(self.root, self.key, 1, None, None)
            third_package = self.fixture('three')
            third = select(self.root, **third_package)['id']
            with self.assertRaisesRegex(RuntimeError, 'capacity|budget|occupied'):
                launch(self.root, third, 1, None, None)

        # Releasing one real reservation leaves the other guest accounted for.
        def stop(key):
            (_, _, token), release = held[key]
            receipt = self.root / (token + '.stopped')
            receipt.write_text(f'ozma-appimage-stopped-v1 {key} 1 {token}\n')
            receipt.chmod(0o600)
            release()
        stop(self.key)
        self.assertEqual(usage(), {
            'epoch': 1, 'slots': 2, 'used': 1,
            'memory_mib': 512, 'cpu_millis': 1000,
        })
        stop(other)
        self.assertEqual(api['budget'](self.root)['used'], 0)

    def test_execution_listing_and_stop_requests_are_bound_to_execution_id(self):
        executions = api['executions']
        request_stop = api['request_stop']
        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            lease, release = reserve()
            held[installation] = (lease, release)

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, self.key, 1, None, None)

        first = executions(self.root)
        self.assertEqual(len(first), 1)
        row = first[0]
        self.assertEqual(set(row), {
            'id', 'revision', 'slot', 'execution_id', 'constrained', 'supervised', 'stats',
            'stop_requested', 'deadline', 'overdue', 'started_at', 'ready_at', 'phase',
            'health', 'heartbeat_at',
        })
        self.assertEqual((row['id'], row['revision'], row['slot']), (self.key, 1, 1))
        self.assertRegex(row['execution_id'], r'^[0-9a-f]{32}$')
        token = held[self.key][0][2]
        self.assertNotEqual(row['execution_id'], token)
        self.assertIs(row['constrained'], False)
        self.assertIsNone(row['stats'])
        self.assertIs(row['stop_requested'], False)
        self.assertIsNone(row['deadline'])
        self.assertIs(row['overdue'], False)
        self.assertIsInstance(row['started_at'], (int, float))
        self.assertIsNone(row['ready_at'])
        self.assertEqual(row['phase'], 'running')
        self.assertEqual(row['health'], 'disabled')
        self.assertIsNone(row['heartbeat_at'])
        with self.assertRaisesRegex(RuntimeError, 'constrain|cgroup'):
            request_stop(self.root, self.key, 1, row['execution_id'])

        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        held[self.key][1]()
        self.assertEqual(api['recover'](self.root), 'idle')

        other = self.key
        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, other, 1, None, None)
        reused = executions(self.root)
        self.assertEqual(len(reused), 1)
        self.assertEqual(reused[0]['slot'], row['slot'])
        self.assertNotEqual(reused[0]['execution_id'], row['execution_id'])
        with self.assertRaisesRegex(ValueError, 'stale|execution'):
            request_stop(self.root, self.key, 1, row['execution_id'])

    def test_constrained_execution_accepts_stop_request(self):
        now = [100]
        def reserve_runner(*args, reserve, stop_requested, **kwargs):
            reserve()
            self.assertFalse(stop_requested())
            row, = api['executions'](self.root)
            self.assertTrue(row['constrained'] and row['supervised'])
            self.assertIsInstance(row['stats'], dict)
            with patch('time.time', side_effect=lambda: now[0]):
                result = api['request_stop'](self.root, self.key, 1, row['execution_id'])
                self.assertEqual(result['deadline'], 103)
                now[0] = 110
                repeated = api['request_stop'](self.root, self.key, 1, row['execution_id'])
                self.assertEqual(repeated['deadline'], 103)
                current, = api['executions'](self.root)
                self.assertEqual(current['deadline'], 103)
                self.assertIs(current['overdue'], True)
                self.assertIs(current['stop_requested'], True)
            for invalid in (0, 61, True, 1.5, '3'):
                with self.subTest(grace_seconds=invalid), self.assertRaises(ValueError):
                    api['request_stop'](self.root, self.key, 1, row['execution_id'], invalid)
            with self.assertRaisesRegex(ValueError, 'stale|execution'):
                api['request_stop'](self.root, self.key, 1, 'f' * 32)
            result = api['request_stop'](self.root, self.key, 1, row['execution_id'])
            self.assertEqual(result['deadline'], 103)
            for _ in range(2):
                result = api['request_stop'](self.root, self.key, 1, row['execution_id'])
                self.assertTrue(result['stop_requested'])
            self.assertTrue(stop_requested())
            self.assertTrue(api['executions'](self.root)[0]['stop_requested'])

        with patch('runpy.run_path', return_value={'run': reserve_runner}), patch.dict(
                api['groups'], create=lambda *args: (self.work, self.work.stat().st_ino), verify=lambda *args: None):
            launch(self.root, self.key, 1, None, None, cgroup_root=self.work)

    def test_execution_ready_notification_is_idempotent_and_lifecycle_bound(self):
        now = [100]
        held = {}

        def reserve_runner(*args, installation, reserve, ready_notify, **kwargs):
            with patch('time.time', return_value=100):
                lease, release = reserve()
            held[installation] = (lease, release, ready_notify)
            row, = api['executions'](self.root)
            self.assertEqual(row['phase'], 'starting')
            self.assertEqual(row['started_at'], 100)
            self.assertIsNone(row['ready_at'])
            args = self.root, self.key, 1, row['execution_id']
            self.assertEqual(api['wait_ready'](*args, timeout=0)['status'], 'timeout')
            with self.assertRaisesRegex(ValueError, 'stale'):
                api['wait_ready'](*args[:3], '0' * 32, timeout=0)
            with patch('time.time', side_effect=lambda: now[0]):
                ready_notify()
                row, = api['executions'](self.root)
                self.assertEqual((row['phase'], row['ready_at']), ('ready', 100))
                now[0] = 101
                ready_notify()
                row, = api['executions'](self.root)
                self.assertEqual((row['phase'], row['ready_at']), ('ready', 100))
                self.assertEqual(api['wait_ready'](*args, timeout=0)['status'], 'ready')
                api['request_stop'](self.root, self.key, 1, row['execution_id'])
                self.assertEqual(api['executions'](self.root)[0]['phase'], 'stopping')
                self.assertEqual(api['wait_ready'](*args, timeout=0)['status'], 'stopping')

        with patch('runpy.run_path', return_value={'run': reserve_runner}), patch.dict(
                api['groups'], create=lambda *args: (self.work, self.work.stat().st_ino), verify=lambda *args: None):
            launch(self.root, self.key, 1, None, None, cgroup_root=self.work)

        lease, release, ready_notify = held[self.key]
        token = lease[2]
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        events = self.work / 'cgroup.events'
        events.write_text('populated 0\n')
        with patch.dict(api['groups'], verify=lambda *args: None), patch.dict(
                api['recover'].__globals__, collect_groups=lambda root: None):
            release()
        sample, = api['telemetry_history'](self.root, self.key, 1)
        self.assertEqual((sample['started_at'], sample['ready_at']), (100, 100))
        with self.assertRaisesRegex(RuntimeError, 'released|execution|reservation'):
            ready_notify()

    def test_health_policy_and_execution_heartbeat_states(self):
        set_health = api['set_health']
        health_policy = api['health_policy']
        args = self.root, self.key, 1
        expected = {'epoch': 0, 'interval': 0, 'timeout': 0, 'restart': False}
        self.assertEqual(health_policy(*args), expected)
        self.assertEqual(set_health(*args, 0, 5, 10), {
            'epoch': 1, 'interval': 5, 'timeout': 10, 'restart': False,
        })
        self.assertEqual(health_policy(*args), {
            'epoch': 1, 'interval': 5, 'timeout': 10, 'restart': False,
        })
        for interval, timeout, restart in [(0, 0, True), (0, 10, False), (5, 5, False),
                                           (5, 61, False), (True, 10, False),
                                           (5, 10, 1), (1.5, 10, False)]:
            with self.subTest(interval=interval, timeout=timeout, restart=restart):
                with self.assertRaises(ValueError):
                    set_health(*args, 1, interval, timeout, restart)
        with self.assertRaisesRegex(ValueError, 'stale'):
            set_health(*args, 0, 5, 10)

        now = [100]
        held = {}

        def reserve_runner(*unused, installation, reserve, ready_notify, heartbeat_notify, **kwargs):
            lease, release = reserve()
            held[installation] = lease, release, ready_notify, heartbeat_notify
            with patch('time.time', side_effect=lambda: now[0]):
                row, = api['executions'](self.root)
                self.assertEqual((row['health'], row['heartbeat_at']), ('starting', None))
                with self.assertRaisesRegex(RuntimeError, 'ready'):
                    heartbeat_notify()
                ready_notify()
                row, = api['executions'](self.root)
                self.assertEqual((row['health'], row['heartbeat_at']), ('healthy', 100))
                now[0] = 105
                self.assertEqual(api['executions'](self.root)[0]['health'], 'degraded')
                now[0] = 110
                self.assertEqual(api['executions'](self.root)[0]['health'], 'unresponsive')
                heartbeat_notify()
                row, = api['executions'](self.root)
                self.assertEqual((row['health'], row['heartbeat_at']), ('healthy', 110))
                api['request_stop'](self.root, self.key, 1, row['execution_id'])
                self.assertEqual(api['executions'](self.root)[0]['health'], 'stopping')

        with patch('time.time', return_value=100), patch('runpy.run_path', return_value={'run': reserve_runner}), patch.dict(
                api['groups'], create=lambda *unused: (self.work, self.work.stat().st_ino), verify=lambda *unused: None):
            launch(*args, None, None, cgroup_root=self.work)

    def test_operator_stop_overrides_health_retry(self):
        args = self.root, self.key, 1
        api['set_health'](*args, 0, 1, 2, True)
        token, execution = 'd' * 32, 'e' * 32
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES(1,?,?,?)', (self.key, 1, token))
            db.execute('INSERT INTO guest_groups VALUES(?,?,?)', (token, str(self.work), self.work.stat().st_ino))
            db.execute('''INSERT INTO execution_control(token,execution_id,supervised,started_at,ready_at,heartbeat_at)
                          VALUES(?,?,1,10,11,12)''', (token, execution))
        self.assertTrue(api['stop_pending'](self.root, token, True))
        with patch.dict(api['groups'], verify=lambda *args: None):
            api['request_stop'](*args, execution)
        with api['catalog'](self.root) as db:
            self.assertEqual(db.execute('SELECT health_stop FROM execution_control').fetchone()[0], 0)
        self.assertEqual([r['event'] for r in api['lifecycle_log'](*args)], ['stop-requested', 'health-stop'])

    def test_pending_service_jobs_share_capacity(self):
        keys = [self.key] + [select(self.root, **self.second)['id'] for _ in range(2)]
        for key in keys:
            api['manage'](self.root, key, 1, enabled=True)
        api['set_budget'](self.root, 0, 3)
        api['set_resources'](self.root, min(keys), 1, 0, 768, 2)
        identity = ('host', 'first')
        first, second = [api['claim_service'](self.root, identity) for _ in range(2)]
        self.assertNotEqual(first['id'], second['id'])
        self.assertIsNone(api['claim_service'](self.root, identity))
        step = api['service_step']
        with patch.dict(step.__globals__, supervise=lambda *a, **kw: dict(status='success')):
            step(self.root, None, None, self.work, identity, first)
        self.assertEqual(api['claim_service'](self.root, identity)['id'], max(keys))

    def test_service_boot_queue_and_invalidation(self):
        args = self.root, self.key, 1
        api['manage'](*args, enabled=True)
        step = api['service_step']
        calls = []
        def run(*args, **kwargs):
            calls.append(kwargs['managed_identity'])
            return dict(status='success')
        with patch.dict(step.__globals__, supervise=run):
            for boot in ('first', 'second'):
                identity = ('host', boot)
                self.assertTrue(step(self.root, None, None, self.work, identity))
                self.assertFalse(step(self.root, None, None, self.work, identity))
        self.assertEqual(calls, [('host', 'first'), ('host', 'second')])
        self.assertEqual(api['managed'](self.root)[0]['state'], 'success')
        select(self.root, key=self.key, revision=1, **self.second)
        self.assertEqual(api['managed'](self.root), [])

    def test_managed_hold_only_reclaimed_after_same_machine_reboot(self):
        token = 'c' * 32
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES(1,?,?,?)', (self.key, 1, token))
            db.execute('INSERT INTO managed_holds VALUES(?,?,?)', (token, 'host', 'old'))
        for identity in [('host', 'old'), ('other', 'new')]:
            api['reconcile_boot'](self.root, identity)
            self.assertEqual(api['budget'](self.root)['used'], 1)
        api['reconcile_boot'](self.root, ('host', 'new'))
        self.assertEqual(api['budget'](self.root)['used'], 0)
        events = api['lifecycle_log'](self.root, self.key, 1)
        self.assertEqual([e['event'] for e in events], ['released', 'host-reboot'])

    def test_installation_resources_defaults_validation_and_stale_epoch(self):
        resources = api['resources']
        set_resources = api['set_resources']
        self.assertEqual(resources(self.root, self.key, 1), {
            'epoch': 0, 'memory_mib': 512, 'vcpus': 1,
        })
        updated = set_resources(self.root, self.key, 1, 0, 768, 2)
        self.assertEqual(updated, {'epoch': 1, 'memory_mib': 768, 'vcpus': 2})
        self.assertEqual(resources(self.root, self.key, 1), updated)
        with self.assertRaisesRegex(ValueError, 'stale'):
            set_resources(self.root, self.key, 1, 0, 1024, 1)
        for memory_mib, vcpus in [(256, 1), (1536, 1), (512, 0), (512, 3)]:
            with self.subTest(memory_mib=memory_mib, vcpus=vcpus):
                with self.assertRaisesRegex(ValueError, 'resource|memory|CPU|vCPU|invalid'):
                    set_resources(self.root, self.key, 1, 1, memory_mib, vcpus)

    def test_restart_policy_defaults_validation_stale_epoch_and_busy(self):
        restart_policy = api['restart_policy']
        set_restart = api['set_restart']
        expected = {'epoch': 0, 'attempts': 0, 'backoff_seconds': 1, 'suspended': False}
        self.assertEqual(restart_policy(self.root, self.key, 1), expected)

        updated = set_restart(self.root, self.key, 1, 0, 3, 30)
        self.assertEqual(updated, {'epoch': 1, 'attempts': 3, 'backoff_seconds': 30, 'suspended': False})
        self.assertEqual(restart_policy(self.root, self.key, 1), updated)
        with self.assertRaisesRegex(ValueError, 'stale'):
            set_restart(self.root, self.key, 1, 0, 1, 2)
        for attempts, backoff_seconds in [( -1, 1), (4, 1), (0, 0), (0, 31),
                                          (True, 1), (1, False), (1.5, 1), (1, '2')]:
            with self.subTest(attempts=attempts, backoff_seconds=backoff_seconds):
                with self.assertRaises(ValueError):
                    set_restart(self.root, self.key, 1, 1, attempts, backoff_seconds)

        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            held[installation] = reserve()

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'in use|busy|running'):
                set_restart(self.root, self.key, 1, 1, 2, 5)
        token = held[self.key][0][2]
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(set_restart(self.root, self.key, 1, 1, 2, 5),
                         {'epoch': 2, 'attempts': 2, 'backoff_seconds': 5, 'suspended': False})

    def test_restart_cancelled_by_policy_change_before_reservation(self):
        args = self.root, self.key, 1
        api['set_restart'](*args, 0, 2, 1)
        def stage(*unused, reserve, **kwargs):
            api['set_restart'](*args, 1, 0, 1)
            reserve()
        with patch('runpy.run_path', return_value={'run': stage, 'GuestExit': LookupError}):
            with self.assertRaisesRegex(RuntimeError, 'restart policy or execution changed'):
                api['supervise'](*args, None, None, cgroup_root=self.work)
        self.assertEqual(api['budget'](self.root)['used'], 0)

    def test_supervisor_backoff_suspension_and_stop(self):
        args = self.root, self.key, 1
        supervise = api['supervise']
        api['set_restart'](*args, 0, 3, 2)
        stopped, code = False, 42
        def completed(*unused, supervision, **kwargs):
            _, execution = supervision
            with api['catalog'](self.root) as db:
                db.execute('UPDATE restart_profiles SET last_execution=? WHERE id=?', (execution, self.key))
                db.execute('''INSERT INTO guest_history(id,revision,recovered,stats,controls,execution_id,
                               stop_requested_at,termination) VALUES (?,1,123,'{}','{}',?,?,'receipt')''',
                           (self.key, execution, 120 if stopped else None))
            return code
        delays = []
        with patch.dict(supervise.__globals__, launch=completed), patch('time.sleep', side_effect=delays.append):
            result = supervise(*args, None, None, cgroup_root=self.work)
            self.assertEqual((result['attempts'], result['status'], delays), (4, 'suspended', [2, 4, 8]))
            self.assertTrue(api['restart_policy'](*args)['suspended'])
            with self.assertRaisesRegex(RuntimeError, 'suspended'):
                supervise(*args, None, None, cgroup_root=self.work)
            api['set_restart'](*args, 1, 2, 1)
            stopped = True
            self.assertEqual(supervise(*args, None, None, cgroup_root=self.work)['status'], 'stopped')
            stopped, code = False, 137
            self.assertEqual(supervise(*args, None, None, cgroup_root=self.work)['status'], 'failed')
            self.assertEqual(delays, [2, 4, 8])

    def test_isolation_defaults_validation_busy_and_retention(self):
        isolation = api['isolation']
        set_isolation = api['set_isolation']
        expected = {'epoch': 0, 'priority': 'normal', 'swap_mib': None}
        self.assertEqual(isolation(self.root, self.key, 1), expected)

        updated = set_isolation(self.root, self.key, 1, 0, 'background', 128)
        self.assertEqual(updated, {'epoch': 1, 'priority': 'background', 'swap_mib': 128})
        self.assertEqual(isolation(self.root, self.key, 1), updated)
        for priority, swap_mib in [('invalid', None), ('normal', -1),
                                   ('normal', 64), ('normal', 512)]:
            with self.subTest(priority=priority, swap_mib=swap_mib):
                with self.assertRaisesRegex(ValueError, 'isolation|priority|swap|invalid'):
                    set_isolation(self.root, self.key, 1, 1, priority, swap_mib)
        with self.assertRaisesRegex(ValueError, 'stale'):
            set_isolation(self.root, self.key, 1, 0, 'interactive', None)

        with self.assertRaisesRegex(RuntimeError, 'requires --cgroup-root'):
            launch(self.root, self.key, 1, None, None)
        set_isolation(self.root, self.key, 1, 1, 'normal', None)

        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            held[installation] = reserve()

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'in use|busy|running'):
                set_isolation(self.root, self.key, 1, 2, 'interactive', 0)
        token = held[self.key][0][2]
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(set_isolation(self.root, self.key, 1, 2, 'interactive', 0),
                         {'epoch': 3, 'priority': 'interactive', 'swap_mib': 0})

        api['uninstall'](self.root, self.key, 1)
        api['reinstall'](self.root, self.key, 2, **self.first)
        self.assertEqual(isolation(self.root, self.key, 3),
                         {'epoch': 3, 'priority': 'interactive', 'swap_mib': 0})
        api['uninstall'](self.root, self.key, 3, delete_data=True)
        with api['catalog'](self.root) as db:
            self.assertEqual(api['isolation_state'](db, self.key), expected)

    def test_isolation_race_and_history_retention(self):
        def stale(*args, reserve, **kwargs):
            api['set_isolation'](self.root, self.key, 1, 0, 'normal', 0)
            reserve()
        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(RuntimeError, 'isolation policy changed'):
                launch(self.root, self.key, 1, None, None)
        with api['catalog'](self.root) as db:
            for n in range(34):
                (self.work / 'cpu.stat').write_text(f'usage_usec {n}\n')
                api['record_sample'](db, self.key, 1, self.work)
        history = api['telemetry_history'](self.root, self.key, 1)
        self.assertEqual([r['stats']['cpu_usage_usec'] for r in history], list(range(33, 1, -1)))
        api['uninstall'](self.root, self.key, 1, delete_data=True)
        with api['catalog'](self.root) as db:
            self.assertFalse(db.execute('SELECT 1 FROM guest_history').fetchone())

    def test_profile_staging_and_retained_reinstallation(self):
        args = self.root, self.key, 1
        def stale(*unused, reserve, **kwargs):
            api['set_resources'](*args, 0, 768, 1)
            reserve()
        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(RuntimeError, 'profile changed'):
                launch(*args, None, None)
        api['uninstall'](*args)
        api['reinstall'](self.root, self.key, 2, **self.first)
        self.assertEqual(api['resources'](self.root, self.key, 3)['memory_mib'], 768)
        api['uninstall'](self.root, self.key, 3, delete_data=True)
        with api['catalog'](self.root) as db:
            self.assertEqual(api['resource_profile'](db, self.key)['epoch'], 0)

    def test_memory_headroom_denial_and_exact_boundary(self):
        api['set_budget'](self.root, 0, 2, headroom_mib=256)
        def stage(*unused, reserve, **kwargs):
            reserve()
        with patch('runpy.run_path', return_value={'run': stage}):
            for available in (None, 767):
                with patch.dict(launch.__globals__, host_available_mib=lambda: available):
                    with self.assertRaisesRegex(RuntimeError, 'headroom'):
                        launch(self.root, self.key, 1, None, None)
                    self.assertEqual(api['budget'](self.root)['used'], 0)
            with patch.dict(launch.__globals__, host_available_mib=lambda: 768):
                launch(self.root, self.key, 1, None, None)
                other = select(self.root, **self.second)['id']
                with self.assertRaisesRegex(RuntimeError, 'headroom'):
                    launch(self.root, other, 1, None, None)
                self.assertEqual(api['budget'](self.root)['used'], 1)

    def test_resource_changes_require_idle_installation(self):
        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            held[installation] = reserve()

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'in use|busy|running'):
                api['set_resources'](self.root, self.key, 1, 0, 768, 2)
        token = held[self.key][0][2]
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['set_resources'](self.root, self.key, 1, 0, 768, 2), {
            'epoch': 1, 'memory_mib': 768, 'vcpus': 2,
        })

    def test_resource_admission_enforces_aggregate_cpu_and_memory(self):
        other = select(self.root, **self.second)['id']
        api['set_budget'](self.root, 0, 2)
        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            held[installation] = reserve()

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            # Two CPUs fill the aggregate CPU budget; the free second slot must
            # not permit another default guest.
            api['set_resources'](self.root, self.key, 1, 0, 512, 2)
            launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'capacity|budget|resource|CPU'):
                launch(self.root, other, 1, None, None)

        token = held[self.key][0][2]
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        api['recover'](self.root)
        held.clear()

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            # 1024 MiB exactly fills memory; CPU and a slot remain available.
            api['set_resources'](self.root, self.key, 1, 1, 1024, 1)
            launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'capacity|budget|resource|memory'):
                launch(self.root, other, 1, None, None)

    def test_guest_budget_change_requires_idle_and_token_recovery(self):
        other = select(self.root, **self.second)['id']
        held = {}
        api['set_budget'](self.root, 0, 2)

        def reserve_runner(*args, installation, reserve, **kwargs):
            lease, release = reserve()
            held[installation] = (lease, release)

        with patch('runpy.run_path', return_value={'run': reserve_runner}):
            launch(self.root, self.key, 1, None, None)
            with self.assertRaisesRegex(RuntimeError, 'busy'):
                api['set_budget'](self.root, 1, 3)
            launch(self.root, other, 1, None, None)

        token = held[self.key][0][2]
        self.assertEqual(api['recover'](self.root, token), 'held')
        receipt = self.root / (token + '.stopped')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root, token), 'released')
        self.assertEqual(api['budget'](self.root)['used'], 1)

        other_token = held[other][0][2]
        other_receipt = self.root / (other_token + '.stopped')
        other_receipt.write_text(f'ozma-appimage-stopped-v1 {other} 1 {other_token}\n')
        other_receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['budget'](self.root)['used'], 0)
        self.assertEqual(api['set_budget'](self.root, 1, 4)['slots'], 4)

    def test_cooperative_multi_catalog_admission(self):
        # A shared admission directory lets independent catalog databases
        # coordinate one aggregate resource budget.
        peer_root = self.work / 'peer-catalog'
        peer_key = select(peer_root, **self.first)['id']
        admission = self.work / 'admission'
        admission.mkdir(mode=0o700)
        admission.chmod(0o700)
        held = {}

        def reserve_runner(*args, installation, reserve, **kwargs):
            held[installation] = reserve()

        with patch.dict(os.environ, OZMA_ADMISSION_ROOT=str(admission)):
            self.assertEqual(api['set_pool'](0, 512, 1)['epoch'], 1)
            self.assertEqual(api['pool']()['used'], 0)
            with patch('runpy.run_path', return_value={'run': reserve_runner}):
                launch(self.root, self.key, 1, None, None)
                # The first admission consumes the only CPU and memory budget.
                with self.assertRaisesRegex(RuntimeError, 'capacity|budget|resource|CPU|memory'):
                    launch(peer_root, peer_key, 1, None, None)

            token = held[self.key][0][2]
            state = api['pool']()
            self.assertEqual((state['used'], state['memory_mib'], state['cpu_millis']), (1, 512, 1000))
            receipt = self.root / (token + '.stopped')
            receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
            receipt.chmod(0o600)
            with patch.dict(os.environ):
                del os.environ['OZMA_ADMISSION_ROOT']
                with self.assertRaisesRegex(RuntimeError, 'requires OZMA'):
                    api['recover'](self.root)
                wrong = self.work / 'wrong'
                wrong.mkdir(mode=0o700)
                os.environ['OZMA_ADMISSION_ROOT'] = str(wrong)
                api['set_pool'](0, 512, 1)
                with self.assertRaisesRegex(RuntimeError, 'wrong admission'):
                    api['recover'](self.root)
            self.assertTrue(receipt.exists())
            self.assertEqual(api['recover'](self.root), 'released')
            self.assertEqual(api['pool']()['used'], 0)

            with patch('runpy.run_path', return_value={'run': reserve_runner}):
                launch(peer_root, peer_key, 1, None, None)
                with self.assertRaisesRegex(RuntimeError, 'busy'):
                    api['set_pool'](1, 1024, 2)

    def test_pool_serializes_competing_catalogs(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        peer = self.work / 'peer'
        other = select(peer, **self.first)['id']
        directory = self.work / 'pool'
        directory.mkdir(mode=0o700)
        gate = Barrier(2, timeout=10)
        def stage(*args, reserve, **kw):
            gate.wait()
            reserve()
        def compete(pair):
            try:
                launch(*pair, 1, None, None)
                return 'reserved'
            except RuntimeError as error:
                return str(error)
        with patch.dict(os.environ, OZMA_ADMISSION_ROOT=str(directory)), patch('runpy.run_path', return_value={'run': stage}):
            api['set_pool'](0, 1024, 1)
            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(compete, [(self.root, self.key), (peer, other)]))
            self.assertCountEqual(results, ['reserved', 'shared admission capacity exceeded'])
            self.assertEqual(api['pool']()['used'], 1)
            self.assertEqual(sum(api['budget'](root)['used'] for root in (self.root, peer)), 1)

    def test_pressure_samples_and_ancestor_limits(self):
        proc, cg = self.work / 'proc', self.work / 'cg'
        (proc / 'pressure').mkdir(parents=True)
        (proc / 'self').mkdir()
        membership = proc / 'self/cgroup'
        membership.write_text('0::/parent/child\n')
        (proc / 'pressure/cpu').write_text('some avg10=12.34 avg60=0.00\n')
        (proc / 'pressure/io').write_text('some avg10=nan\n')
        (cg / 'parent/child').mkdir(parents=True)
        (cg / 'cgroup.controllers').touch()
        for path, size in [('parent', 800), ('parent/child', 1024)]:
            (cg / path / 'memory.max').write_text(str(size * 1024**2))
            (cg / path / 'memory.current').write_text(str(128 * 1024**2))
        sample = api['sample_pressure'](proc, cg)
        self.assertEqual(sample, dict(cpu_some_bp=1234, memory_some_bp=None, io_some_bp=None,
                                      cgroup_available_mib=672, cgroup_status='known'))
        membership.write_text('0::/../unsafe')
        self.assertEqual(api['sample_pressure'](proc, cg)['cgroup_status'], 'unknown')

    def test_pressure_admission(self):
        api['set_pressure'](self.root, 0, cpu=100, memory=100, io=100, cgroup_margin=128)
        readings = dict(cpu_some_bp=100, memory_some_bp=100, io_some_bp=100,
                        cgroup_available_mib=640, cgroup_status='known')
        with patch('runpy.run_path', return_value={'run': lambda *args, reserve, **kw: reserve()}), \
                patch.dict(launch.__globals__, sample_pressure=lambda: readings):
            for field, value in [('cpu_some_bp', 101), ('memory_some_bp', None), ('io_some_bp', 101),
                                 ('cgroup_available_mib', 639), ('cgroup_available_mib', None)]:
                with patch.dict(readings, {field: value}), self.assertRaisesRegex(RuntimeError, 'pressure|cgroup'):
                    launch(self.root, self.key, 1, None, None)
            self.assertEqual(api['budget'](self.root)['used'], 0)
            launch(self.root, self.key, 1, None, None)
            self.assertEqual(api['budget'](self.root)['used'], 1)

    def test_interrupted_force_intent_requires_empty_verified_group(self):
        token = 'b' * 32
        leaf = self.work / ('ozma-' + token)
        leaf.mkdir()
        events = leaf / 'cgroup.events'
        events.write_text('populated 1\n')
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
            db.execute('INSERT INTO guest_groups VALUES (?,?,?)', (token, str(leaf), leaf.stat().st_ino))
            db.execute('''INSERT INTO execution_control(token,execution_id,supervised,requested,deadline,force_intent)
                          VALUES (?,?,1,100,101,102)''', (token, 'a' * 32))
        with self.assertRaisesRegex(RuntimeError, 'identity changed'):
            api['recover'](self.root)
        with patch.dict(api['groups'], verify=lambda *args: None):
            self.assertEqual(api['recover'](self.root), 'held')
            events.write_text('populated 0\n')
            with patch.dict(api['recover'].__globals__, collect_groups=lambda root: None):
                self.assertEqual(api['recover'](self.root), 'released')
            events.unlink()
            self.assertEqual(api['recover'](self.root), 'idle')
        sample, = api['telemetry_history'](self.root, self.key, 1)
        self.assertEqual(sample['termination'], 'force-intent')

    def test_group_recovery_waits_for_empty_leaf(self):
        token = 'a' * 32
        leaf = self.work / ('ozma-' + token)
        leaf.mkdir()
        events = leaf / 'cgroup.events'
        events.write_text('populated 1\n')
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
            db.execute('INSERT INTO guest_groups VALUES (?,?,?)', (token, str(leaf), leaf.stat().st_ino))
        receipt = self.root / (token + '.stopped')
        (leaf / 'memory.events').write_text('oom_kill 1\n')
        events.write_text('populated 0\n')
        with patch.dict(api['groups'], verify=lambda *args: None):
            self.assertEqual(api['recover'](self.root), 'held')
            report = api['telemetry'](self.root, self.key, 1)
            self.assertEqual(report['active']['oom_kill'], 1)
            self.assertEqual(report['diagnostics'], dict(empty=True, receipt_present=False))
        (leaf / 'memory.events').unlink()
        events.write_text('populated 1\n')
        receipt.write_text(f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n')
        receipt.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'identity changed'):
            api['recover'](self.root)
        with patch.dict(api['groups'], verify=lambda *args: None):
            self.assertEqual(api['recover'](self.root), 'held')
            self.assertTrue(receipt.exists())
            self.assertEqual(api['budget'](self.root)['used'], 1)
            events.write_text('populated 0\n')
            # Ordinary fixture files block rmdir, unlike kernel controls.
            with self.assertRaises(OSError):
                api['recover'](self.root)
            self.assertEqual(api['budget'](self.root)['used'], 0)
            events.unlink()
            self.assertEqual(api['recover'](self.root), 'idle')
            self.assertFalse(leaf.exists())

    def test_group_setup_failure_does_not_consume_slot(self):
        def stage(*args, reserve, **kwargs):
            reserve()
        with patch('runpy.run_path', return_value={'run': stage}), self.assertRaises(PermissionError):
            launch(self.root, self.key, 1, None, None, cgroup_root=self.work)
        self.assertEqual(api['budget'](self.root)['used'], 0)

    def test_recovery_requires_exact_private_receipt(self):
        token = 'a' * 32
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
        path = self.root / (token + '.stopped')
        exact = f'ozma-appimage-stopped-v1 {self.key} 1 {token}\n'
        pending = self.root / ('.' + token + '.pending')
        pending.write_text(exact)
        self.assertEqual(api['recover'](self.root), 'held')
        path.symlink_to(pending)
        with self.assertRaises(OSError):
            api['recover'](self.root)
        path.unlink()
        for data in (exact.replace(self.key, 'other'), exact.replace(' 1 ', ' 2 '),
                     exact.replace(token, 'b' * 32), exact[:-1], exact + 'extra'):
            path.write_text(data)
            path.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, 'invalid stop receipt'):
                api['recover'](self.root)
        path.write_text(exact)
        path.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, 'invalid stop receipt'):
            api['recover'](self.root)
        path.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['recover'](self.root), 'idle')

        # A replay after catalog commit cannot release a fresh run.
        path.write_text(exact)
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, 'c' * 32))
        self.assertEqual(api['recover'](self.root), 'held')

    def test_budget_migrates_a_held_legacy_slot(self):
        with api['catalog'](self.root) as db:
            db.execute('DROP TABLE guest_budget')
            db.execute('DROP TABLE running')
            db.execute('CREATE TABLE running(slot INTEGER PRIMARY KEY CHECK(slot=1), id, revision, token)')
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, 'a' * 32))
        state = api['budget'](self.root)
        self.assertEqual((state['available'], state['used']), (0, 1))
        self.assertEqual(api['recover'](self.root, 'a' * 32), 'held')
        self.assertEqual(api['recover'](self.root, 'b' * 32), 'idle')
        self.assertEqual(api['budget'](self.root)['used'], 1)

    def test_bad_receipt_does_not_block_peer_release(self):
        other = select(self.root, **self.second)['id']
        api['set_budget'](self.root, 0, 2)
        with api['catalog'](self.root) as db:
            for slot, key in enumerate((self.key, other), 1):
                token = str(slot) * 32
                db.execute('INSERT INTO running VALUES (?,?,?,?)', (slot, key, 1, token))
                path = self.root / (token + '.stopped')
                path.write_text('invalid' if slot == 1 else f'ozma-appimage-stopped-v1 {key} 1 {token}\n')
                path.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'invalid stop receipt'):
            api['recover'](self.root)
        self.assertEqual(api['budget'](self.root)['guests'], [{'slot': 1, 'id': self.key, 'revision': 1}])

    def test_two_recipients_and_active_owner(self):
        api['set_budget'](self.root, 0, 3)
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32, b'note:00\n')
        writers = []
        for slot in (1, 2):
            recipient = select(self.root, **self.second)['id']
            grant = api['grant'](self.root, self.key, 1, recipient, 1, 'note', writable=True)
            token = str(slot) * 32
            with api['catalog'](self.root) as db:
                db.execute('INSERT INTO running VALUES (?,?,?,?)', (slot, recipient, 1, token))
            writers.append((self.root, recipient, 1, token, grant['grant_id']))
        self.assertEqual(api['save_shared'](*writers[0], 1, b'first'), 2)
        with self.assertRaisesRegex(ValueError, 'stale owner'):
            api['save_shared'](*writers[1], 1, b'stale')
        self.assertEqual(api['refresh_shared'](*writers[1]), (2, b'first'))
        self.assertEqual(api['save_shared'](*writers[1], 2, b'second'), 3)
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (3,?,?,?)', (self.key, 1, 'a' * 32))
        with self.assertRaisesRegex(RuntimeError, 'owner is running'):
            api['save_shared'](*writers[1], 3, b'overwrite')
        self.assertEqual(api['refresh_shared'](*writers[0]), (3, b'second'))

    def test_update_during_preparation(self):
        def stale(*args, reserve, **kwargs):
            select(self.root, key=self.key, revision=1, **self.second)
            reserve()

        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(ValueError, 'stale revision'):
                launch(self.root, self.key, 1, None, None)

    def test_next_launch_consumes_only_confirmed_prior_run(self):
        other = select(self.root, **self.second)['id']
        tokens = []

        def stopped(*args, installation, reserve, settings, documents, checkpoint):
            self.assertEqual(settings, b'')
            (root, revision, token), release = reserve()
            tokens.append(token)
            path = root / (token + '.stopped')
            path.write_text(f'ozma-appimage-stopped-v1 {installation} {revision} {token}\n')
            path.chmod(0o600)
            if len(tokens) == 1:
                raise ConnectionError('lost reply')
            release()

        with patch('runpy.run_path', return_value={'run': stopped}):
            with self.assertRaises(ConnectionError):
                launch(self.root, self.key, 1, None, None)
            launch(self.root, other, 1, None, None)
        self.assertEqual(len(set(tokens)), 2)
        self.assertEqual(api['recover'](self.root), 'idle')

    def test_private_settings_follow_installation_across_switches(self):
        other = select(self.root, **self.first)['id']
        value = bytes(range(256)) * 16
        token = 'd' * 32
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
        receipt = self.root / (token + '.stopped')
        prefix = f'ozma-appimage-stopped-v1 {self.key} 1 {token}\nsettings:'
        for invalid in ['xx', '0', value.hex() + 'ff', '00\nsettings:01']:
            receipt.write_text(prefix + invalid + '\n')
            receipt.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, 'invalid stop receipt'):
                api['recover'](self.root)
            with api['catalog'](self.root) as db:
                self.assertEqual(api['private_settings'](db, self.key), (0, b''))
                self.assertIsNotNone(db.execute('SELECT * FROM running').fetchone())
        receipt.write_text(prefix + value.hex() + '\n')
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['recover'](self.root), 'idle')
        select(self.root, key=self.key, revision=1, **self.second)
        for revision in (2, 3):
            with api['catalog'](self.root) as db:
                self.assertEqual(api['private_settings'](db, self.key), (1, value))
                self.assertEqual(api['private_settings'](db, other), (0, b''))
            if revision == 2:
                select(self.root, key=self.key, revision=2,
                       generation=self.first['generation'], digest=self.first['digest'])

    def test_stale_settings_block_launch(self):
        def stale(*args, reserve, **kwargs):
            with api['catalog'](self.root) as db:
                db.execute('INSERT INTO settings VALUES (?, 1, ?)', (self.key, b'newer'))
            reserve()

        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(RuntimeError, 'settings changed'):
                launch(self.root, self.key, 1, None, None)

    def test_document_replay_after_store_commit_before_catalog_commit(self):
        other = select(self.root, **self.first)['id']
        token = 'd' * 32
        snapshot = b'file.bin:00ff\n'
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, token))
        path = self.root / (token + '.stopped')
        header = f'ozma-appimage-stopped-v1 {self.key} 1 {token}\nsettings:61\ndocuments:{len(snapshot)}\n'.encode()
        path.write_bytes(header)
        path.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'invalid stop receipt'):
            api['recover'](self.root)
        path.write_bytes(header + snapshot)
        # Simulate the first write surviving a process exit before SQLite commit.
        self.assertEqual(int(api['document_store'](self.root, self.key, 0, token, snapshot)), 1)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['recover'](self.root), 'idle')
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, self.key), (1, b'a'))
            self.assertEqual(api['document_revision'](db, self.key), 1)
            self.assertEqual(api['document_revision'](db, other), 0)
        self.assertEqual(int(api['document_store'](self.root, other, 0, token, b'other:01\n')), 1)
        self.assertEqual(api['read_documents'](self.root, other, 1), {'other': b'\x01'})
        select(self.root, key=self.key, revision=1, **self.second)
        select(self.root, key=self.key, revision=2, generation=self.first['generation'], digest=self.first['digest'])
        self.assertEqual(api['read_documents'](self.root, self.key, 1), {'file.bin': b'\x00\xff'})

    def test_restore_preserves_history_and_replays_next_change(self):
        key = self.key
        for prior, data in enumerate([b'one:01\n', b'two:02\n']):
            api['document_store'](self.root, key, prior, str(prior) * 32, data)
        # A pre-history catalog has only the selected revision.
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO documents VALUES (?,2)', (key,))
            db.execute('DROP TABLE document_heads')
            db.execute('INSERT INTO settings VALUES (?,1,?)', (key, b'unchanged'))
        history = api['history'](self.root, key, 1)
        self.assertEqual(history['current'], 2)
        self.assertEqual(history['entries'][0]['sha256'], hashlib.sha256(b'one:01\n').hexdigest())
        self.assertEqual(api['history'](self.root, key, 1, 1)['entries'], history['entries'][1:])
        restore = api['restore']
        with self.assertRaisesRegex(ValueError, 'stale revision'):
            restore(self.root, key, 2, 2, 1)
        with self.assertRaisesRegex(ValueError, 'unknown document'):
            restore(self.root, key, 1, 2, 3)
        other = select(self.root, **self.first)['id']
        with self.assertRaisesRegex(ValueError, 'unknown document'):
            restore(self.root, other, 1, 0, 1)
        self.assertEqual(restore(self.root, key, 1, 2, 1), dict(current=1, latest=2, version=3))
        with self.assertRaisesRegex(ValueError, 'stale document'):
            restore(self.root, key, 1, 2, 2)
        with api['catalog'](self.root) as db:
            self.assertEqual(api['private_settings'](db, key), (1, b'unchanged'))
            token = 'b' * 32
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (key, 1, token))
        with self.assertRaisesRegex(RuntimeError, 'in use'):
            restore(self.root, key, 1, 3, 2)
        data = b'one:03\n'
        api['document_store'](self.root, key, 2, token, data)
        self.assertEqual(api['history'](self.root, key, 1)['entries'], history['entries'])
        receipt = self.root / (token + '.stopped')
        receipt.write_bytes(f'ozma-appimage-stopped-v1 {key} 1 {token}\nsettings:61\ndocuments:{len(data)}\n'.encode() + data)
        receipt.chmod(0o600)
        self.assertEqual(api['recover'](self.root), 'released')
        self.assertEqual(api['history'](self.root, key, 1)['version'], 4)
        self.assertEqual(api['read_documents'](self.root, key, 2), {'two': b'\x02'})
        self.assertEqual(api['read_documents'](self.root, key, 3), {'one': b'\x03'})

    def test_restore_during_staging_invalidates_even_round_trip(self):
        for prior in range(2):
            api['document_store'](self.root, self.key, prior, str(prior) * 32, f'a:0{prior}\n'.encode())
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO documents VALUES (?,2)', (self.key,))

        def stale(*args, reserve, **kwargs):
            api['restore'](self.root, self.key, 1, 2, 1)
            api['restore'](self.root, self.key, 1, 3, 2)
            reserve()

        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(RuntimeError, 'settings changed'):
                launch(self.root, self.key, 1, None, None)

    def test_document_deltas_checkpoint_replay_and_restore(self):
        store = api['document_store']
        snapshots = []
        for prior in range(18):
            data = b'file:' + b'ff' * 2048 + f'{prior:02x}'.encode() + b'ff' * 2048 + b'\n'
            snapshots.append(data)
            args = (self.root, self.key, prior, f'{prior:032x}', data)
            self.assertEqual(int(store(*args)), prior + 1)
            self.assertEqual(int(store(*args)), prior + 1)
        blobs = self.root / ('documents-' + self.key) / 'blobs'
        sizes = sorted(p.stat().st_size for p in blobs.iterdir())
        self.assertEqual(sizes[-2:], [len(snapshots[0])] * 2)
        self.assertEqual(len(sizes), 18)
        self.assertLessEqual(max(sizes[:-2]), 50)
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO documents VALUES (?,18)', (self.key,))
        history = api['history'](self.root, self.key, 1)
        for entry, expected in zip(history['entries'], snapshots, strict=True):
            self.assertEqual(entry['sha256'], hashlib.sha256(expected).hexdigest())
            self.assertEqual(entry['encoded_bytes'], len(expected))
        api['restore'](self.root, self.key, 1, 18, 16)
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'f' * 32, snapshots[4])
        self.assertEqual(store(self.root, self.key, 19), snapshots[4])
        self.assertEqual(store(self.root, self.key, 16), snapshots[15])

    def test_retention_compaction_recovery_and_automatic_reuse(self):
        key = self.key
        def append(n):
            with api['catalog'](self.root) as db:
                api['publish_documents'](db, self.root, key, f'{n:032x}',
                                         b'a:' + b'00' * 128 + f'{n:02x}\n'.encode())
        for n in range(1, 6):
            append(n)
        retain = api['retain']
        with self.assertRaisesRegex(ValueError, 'stale'):
            retain(self.root, key, 1, 4, 2)
        api['restore'](self.root, key, 1, 5, 1)
        self.assertTrue(retain(self.root, key, 1, 6, 2)['deferred'])
        api['restore'](self.root, key, 1, 6, 5)
        old = self.root / ('documents-' + key)
        original = api['document_store']
        def fail_verify(root, *args):
            if root != self.root and len(args) == 2:
                return b'wrong'
            return original(root, *args)
        with patch.dict(retain.__globals__, document_store=fail_verify):
            with self.assertRaisesRegex(RuntimeError, 'verification'):
                retain(self.root, key, 1, 7, 2)
        self.assertEqual(len(api['history'](self.root, key, 1)['entries']), 5)
        with patch.dict(retain.__globals__, collect_retired=lambda *_: (_ for _ in ()).throw(OSError())):
            with self.assertRaises(OSError):
                retain(self.root, key, 1, 7, 2)
        self.assertTrue(old.exists())
        history = api['history'](self.root, key, 1)
        self.assertEqual([e['revision'] for e in history['entries']], [4, 5])
        with self.assertRaisesRegex(ValueError, 'unknown document'):
            api['restore'](self.root, key, 1, 7, 3)
        append(6)
        with patch('runpy.run_path', return_value={'run': lambda *a, **kw: self.assertEqual(
                kw['documents']['a'], bytes(128) + b'\x06')}):
            launch(self.root, key, 1, None, None)
        self.assertFalse(old.exists())
        self.assertFalse(api['store_root'](self.root, key, 3).exists())
        self.assertEqual(api['history'](self.root, key, 1)['pruned_through'], 4)
        api['restore'](self.root, key, 1, 8, 5)
        self.assertEqual(api['read_documents'](self.root, key, 5)['a'][-1], 5)
        self.assertEqual(retain(self.root, key, 1, 9, 0)['keep'], 0)

    def test_retention_denied_during_recovery(self):
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, 'a' * 32))
        with self.assertRaisesRegex(RuntimeError, 'occupied'):
            api['retain'](self.root, self.key, 1, 0, 2)

    def test_document_quota_restore_and_accounting(self):
        args = self.root, self.key, 1
        usage = api['storage_usage']
        self.assertEqual(usage(*args)['quota_bytes'], 65536)
        for invalid in [15, 257]:
            with self.assertRaisesRegex(ValueError, 'invalid quota'):
                usage(*args, 0, invalid)
        usage(*args, 0, 256)
        self.assertEqual(usage(self.root, select(self.root, **self.first)['id'], 1)['quota_bytes'], 65536)
        with self.assertRaisesRegex(ValueError, 'stale quota'):
            usage(*args, 0, 32)
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '1' * 32, b'big:' + b'ff' * 262144 + b'\n')
        self.assertEqual(usage(*args)['available_bytes'], 0)
        with self.assertRaisesRegex(ValueError, 'below current'):
            usage(*args, 1, 16)
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '2' * 32, b'small:00\n')
            data = b'x' * 16384
            db.execute('INSERT INTO backups VALUES (?,?,?,?)',
                       (self.key, 1, hashlib.sha256(data).hexdigest(), data))
        report = usage(*args, 1, 16)
        self.assertEqual(report['retained_revisions'], 2)
        self.assertGreater(report['store_blob_bytes'], 524288)
        self.assertEqual(report['backup_storage_bytes'], 16384)
        with self.assertRaisesRegex(ValueError, 'quota exceeded'):
            api['restore'](*args, 2, 1)
        with self.assertRaisesRegex(ValueError, 'quota exceeded'):
            api['restore_backup'](*args, 2, 1)
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, 'a' * 32))
        with self.assertRaisesRegex(RuntimeError, 'in use'):
            usage(*args, 2, 128)
        with self.assertRaisesRegex(ValueError, 'quota exceeded'):
            api['save_live'](*args, 'a' * 32, b'big:' + b'00' * 16385 + b'\n')
        with api['catalog'](self.root) as db:
            self.assertIsNone(db.execute('SELECT 1 FROM pending_save').fetchone())
            self.assertIsNone(db.execute('SELECT 1 FROM pending_restore').fetchone())

    def test_quota_change_during_staging(self):
        args = self.root, self.key, 1
        def stale(*unused, reserve, quota, **kwargs):
            self.assertEqual(quota, 65536)
            api['storage_usage'](*args, 0, 128)
            api['storage_usage'](*args, 1, 64)
            reserve()
        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(RuntimeError, 'quota changed'):
                launch(*args, None, None, live_mount=True)

    def test_backup_policy_pins_and_pruning(self):
        args = (self.root, self.key, 1)
        configure = api['configure_backups']
        for name in ['../test.db', 'backup.db', 'backup-stage-journal', 'a/b', 'x' * 65]:
            with self.assertRaisesRegex(ValueError, 'source'):
                configure(*args, 0, keep=4, source=name)
        for count in [0, 33]:
            with self.assertRaisesRegex(ValueError, 'limit'):
                configure(*args, 0, keep=count)
        configure(*args, 0, keep=10, source='test.db')
        with api['catalog'](self.root) as db:
            for point in range(1, 11):
                db.execute('INSERT INTO backups VALUES (?,?,?,?)', (self.key, point, 'digest', b'data'))
        for point in range(1, 9):
            configure(*args, point, point=point, pin=True)
        with self.assertRaisesRegex(ValueError, 'pin limit'):
            configure(*args, 9, point=9, pin=True)
        with self.assertRaisesRegex(ValueError, 'stale'):
            configure(*args, 8, keep=1)
        configure(*args, 9, keep=1)
        listing = api['backups'](*args)
        self.assertIsNone(listing['source'])
        self.assertEqual([e['point'] for e in listing['entries']], [10,8,7,6,5,4,3,2,1])
        self.assertEqual(sum(e['pinned'] for e in listing['entries']), 8)
        configure(*args, 10, point=1, pin=False)
        self.assertEqual(len(api['backups'](*args)['entries']), 8)
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (self.key, 1, 'a' * 32))
        with self.assertRaisesRegex(RuntimeError, 'in use'):
            configure(*args, 11, keep=2)

    def test_backup_policy_staging_race(self):
        args = (self.root, self.key, 1)
        api['configure_backups'](*args, 0, keep=3, source='test.db')
        with self.assertRaisesRegex(ValueError, 'live-mount'):
            launch(*args, None, None)

        def stale(*unused, reserve, backup_source, **kwargs):
            self.assertEqual(backup_source, 'test.db')
            api['configure_backups'](*args, 1, keep=3)
            reserve()

        with patch('runpy.run_path', return_value={'run': stale}):
            with self.assertRaisesRegex(RuntimeError, 'backup policy changed'):
                launch(*args, None, None, live_mount=True)
        self.assertEqual(api['recover'](self.root), 'idle')

    def test_independent_backup_window_and_interrupted_restore(self):
        key = self.key
        other = select(self.root, **self.first)['id']
        def publish(files):
            data = ''.join(f'{name}:{value.hex()}:600:7\n' for name, value in sorted(files.items()))
            with api['catalog'](self.root) as db:
                api['publish_documents'](db, self.root, key, os.urandom(16).hex(), data.encode())
        files = {'note': b'unchanged'}
        copies = []
        with sqlite3.connect(':memory:') as db:
            db.execute('PRAGMA page_size=512')
            db.execute('CREATE TABLE t(n)')
            for i in range(10):
                db.execute('INSERT INTO t VALUES (?)', (i,))
                db.commit()
                copies.append(db.serialize())
                files['backup-stage'] = copies[-1]
                publish(files)
                files['backup.db'] = files.pop('backup-stage')
                publish(files)
        listing = api['backups'](self.root, key, 1)
        self.assertEqual([e['point'] for e in listing['entries']], list(range(20, 4, -2)))
        self.assertEqual(api['backups'](self.root, other, 1)['entries'], [])
        restore = api['restore_backup']
        with self.assertRaisesRegex(ValueError, 'stale'):
            restore(self.root, key, 1, 19, 6)
        with self.assertRaisesRegex(ValueError, 'missing'):
            restore(self.root, key, 1, 20, 4)
        with self.assertRaisesRegex(ValueError, 'missing'):
            restore(self.root, other, 1, 0, 6)
        publish_real = api['publish_documents']
        def fail(*args):
            publish_real(*args)
            raise RuntimeError('lost restore response')
        with patch.dict(restore.__globals__, publish_documents=fail):
            with self.assertRaisesRegex(RuntimeError, 'lost restore'):
                restore(self.root, key, 1, 20, 6)
        self.assertEqual(api['history'](self.root, key, 1)['latest'], 21)
        attrs = {}
        self.assertEqual(api['read_documents'](self.root, key, 21, metadata=attrs),
                         {'note': b'unchanged', 'backup.db': copies[2]})
        self.assertEqual(attrs['note'], '600:7')
        with api['catalog'](self.root) as db:
            self.assertIsNone(db.execute('SELECT 1 FROM pending_restore').fetchone())
            db.execute('UPDATE backups SET data=? WHERE point=6', (b'corrupt',))
        with self.assertRaisesRegex(ValueError, 'damaged'):
            restore(self.root, key, 1, 21, 6)
        files['backup.db-wal'] = b'busy'
        publish(files)
        with self.assertRaisesRegex(ValueError, 'sidecar'):
            restore(self.root, key, 1, 22, 8)

    def test_document_history_cursor(self):
        for prior in range(65):
            api['document_store'](self.root, self.key, prior, f'{prior:032x}', f'a:{prior:02x}\n'.encode())
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO documents VALUES (?,65)', (self.key,))
        first = api['history'](self.root, self.key, 1)
        self.assertEqual(len(first['entries']), 64)
        self.assertEqual(first['next_cursor'], 64)
        last = api['history'](self.root, self.key, 1, first['next_cursor'])
        self.assertEqual([entry['revision'] for entry in last['entries']], [65])
        self.assertIsNone(last['next_cursor'])
        with self.assertRaisesRegex(ValueError, 'invalid history cursor'):
            api['history'](self.root, self.key, 1, 66)

    def test_document_shares_follow_current_owner_revision(self):
        grant = api['grant']
        shares = api['shares']
        shared_files = api['shared_files']
        revoke = api['revoke']
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32,
                                     b'notes/:\nnotes/readme:0102\nprivate:ff\n')

        with self.assertRaises(ValueError):
            grant(self.root, self.key, 1, self.key, 1, 'notes/readme')
        with self.assertRaises(ValueError):
            grant(self.root, self.key, 1, recipient, 1, '../private')
        with self.assertRaises(ValueError):
            grant(self.root, self.key, 1, recipient, 1, 'missing')

        issued = grant(self.root, self.key, 1, recipient, 1, 'notes/readme')
        self.assertIn('grant_id', issued)
        grant_id = issued['grant_id']
        incoming = shares(self.root, recipient, 1)
        self.assertTrue(any(item.get('grant_id') == grant_id for item in incoming))
        self.assertEqual(shared_files(self.root, recipient, 1), {grant_id: b'\x01\x02'})
        with self.assertRaises(ValueError):
            revoke(self.root, recipient, 1, grant_id)

        # The grant identifies a path, not an old snapshot: its contents track
        # the owner's current document revision and disappear if the file does.
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'b' * 32,
                                     b'notes/:\nnotes/readme:0304\n')
        self.assertEqual(shared_files(self.root, recipient, 1), {grant_id: b'\x03\x04'})
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'c' * 32, b'other:05\n')
        self.assertEqual(shared_files(self.root, recipient, 1), {})
        revoke(self.root, self.key, 1, grant_id)
        self.assertFalse(any(item.get('grant_id') == grant_id for item in shares(self.root, recipient, 1)))

    def test_document_shares_expire_and_uninstall_invalidate(self):
        grant = api['grant']
        shares = api['shares']
        shared_files = api['shared_files']
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32, b'file:aa\n')
        with patch('time.time', return_value=100):
            expired = grant(self.root, self.key, 1, recipient, 1, 'file', expires=101)['grant_id']
        self.assertFalse(any(item.get('grant_id') == expired for item in shares(self.root, recipient, 1)))
        self.assertNotIn(expired, shared_files(self.root, recipient, 1))
        active = grant(self.root, self.key, 1, recipient, 1, 'file')['grant_id']
        api['uninstall'](self.root, recipient, 1)
        self.assertEqual(shares(self.root, self.key, 1, outgoing=True), [])
        api['reinstall'](self.root, recipient, 2, **self.second)
        self.assertNotIn(active, shared_files(self.root, recipient, 3))

    def test_grant_staging_and_update_invalidation(self):
        recipient = select(self.root, **self.first)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'f' * 32, b'note:ff\n')
        args = self.root, self.key, 1, recipient, 1, 'note'
        issued = api['grant'](*args)
        def changed(*unused, shared, reserve, **kwargs):
            self.assertEqual(shared, {issued['grant_id']: b'\xff'})
            api['revoke'](self.root, self.key, 1, issued['grant_id'])
            reserve()
        with patch('runpy.run_path', return_value={'run': changed}):
            with self.assertRaisesRegex(RuntimeError, 'shared documents changed'):
                launch(self.root, recipient, 1, None, None, live_mount=True)
        api['grant'](*args)
        select(self.root, key=self.key, revision=1, **self.second)
        self.assertEqual(api['shares'](self.root, recipient, 1), [])

    def test_shared_capacity_and_owner_uninstall(self):
        recipient = select(self.root, **self.second)['id']
        second = select(self.root, **self.first)['id']
        args = self.root, recipient, 1
        api['storage_usage'](self.root, second, 1, 0, 256)
        with api['catalog'](self.root) as db:
            rows = ''.join(f'f{i}:ff\n' for i in range(8)).encode()
            api['publish_documents'](db, self.root, self.key, 'a' * 32, rows)
            api['publish_documents'](db, self.root, second, 'b' * 32, b'large:01\n')
        for i in range(7):
            api['grant'](self.root, self.key, 1, recipient, 1, f'f{i}')
        api['grant'](self.root, second, 1, recipient, 1, 'large')
        with self.assertRaisesRegex(ValueError, 'quota'):
            api['grant'](self.root, self.key, 1, recipient, 1, 'f7')
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, second, 'c' * 32, b'large:' + b'00' * 262144 + b'\n')
        with self.assertRaisesRegex(ValueError, 'quota'):
            api['shared_files'](*args)
        usage = api['storage_usage'](*args)
        self.assertEqual((usage['used_bytes'], usage['shared_bytes']), (0, 262151))
        api['uninstall'](self.root, second, 1)
        self.assertEqual(len(api['shared_files'](*args)), 7)

    def test_writable_document_grants_save_under_recipient_hold(self):
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32,
                                     b'docs/:\ndocs/shared:0102:600:7\nother:ff:400:9\n')

        readonly = api['grant'](self.root, self.key, 1, recipient, 1, 'docs/shared')
        self.assertIn('grant_id', readonly)
        self.assertIn('document_version', readonly)
        token = 'e' * 32
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (recipient, 1, token))

        snapshot = b'\x03\x04'
        with self.assertRaises((ValueError, RuntimeError)):
            api['save_shared'](self.root, recipient, 1, token, readonly['grant_id'],
                               readonly['document_version'], snapshot)

        api['revoke'](self.root, self.key, 1, readonly['grant_id'])
        writable = api['grant'](self.root, self.key, 1, recipient, 1, 'docs/shared', writable=True)
        self.assertIn('grant_id', writable)
        self.assertIsInstance(writable['document_version'], int)
        with self.assertRaises((ValueError, RuntimeError)):
            api['save_shared'](self.root, recipient, 1, 'f' * 32, writable['grant_id'],
                               writable['document_version'], snapshot)
        with self.assertRaises((ValueError, RuntimeError)):
            api['save_shared'](self.root, recipient, 1, token, writable['grant_id'],
                               writable['document_version'] + 1, snapshot)

        # A successful shared write changes only the granted path and preserves
        # the unrelated file and its metadata.
        new_version = api['save_shared'](self.root, recipient, 1, token, writable['grant_id'],
                                         writable['document_version'], snapshot)
        self.assertIsInstance(new_version, int)
        self.assertGreater(new_version, writable['document_version'])
        metadata = {}
        self.assertEqual(api['read_documents'](self.root, self.key, 2, metadata=metadata),
                         {'docs/': b'', 'docs/shared': b'\x03\x04', 'other': b'\xff'})
        self.assertTrue(metadata['docs/shared'].startswith('600:'))
        self.assertEqual(metadata['other'], '400:9')

        # Owner quota is checked on the resulting owner snapshot.
        api['storage_usage'](self.root, self.key, 1, 0, 16)
        with self.assertRaises((ValueError, RuntimeError)):
            api['save_shared'](self.root, recipient, 1, token, writable['grant_id'],
                               new_version, bytes(16384))

        api['revoke'](self.root, self.key, 1, writable['grant_id'])
        with self.assertRaises((ValueError, RuntimeError)):
            api['save_shared'](self.root, recipient, 1, token, writable['grant_id'],
                               new_version, snapshot)

    def test_interrupted_encrypted_share_and_owner_restore_conflict(self):
        self.key_dir()
        api['encrypt_catalog'](self.root)
        api['encrypt_documents'](self.root, self.key, 1)
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32, b'file:00\n')
            api['publish_documents'](db, self.root, self.key, 'b' * 32, b'file:01\n')
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (recipient, 1, 'd' * 32))
        grant = api['grant'](self.root, self.key, 1, recipient, 1, 'file', writable=True)
        args = self.root, recipient, 1, 'd' * 32, grant['grant_id']
        save = api['save_shared']
        publish = api['publish_documents']

        def interrupted(*params):
            publish(*params)
            raise RuntimeError('lost response')

        with patch.dict(save.__globals__, publish_documents=interrupted):
            with self.assertRaisesRegex(RuntimeError, 'lost response'):
                save(*args, 2, b'published')
        self.assertEqual(api['history'](self.root, self.key, 1)['latest'], 3)
        self.assertEqual(api['read_documents'](self.root, self.key, 3), {'file': b'published'})
        events = api['share_log'](self.root, self.key, 1)
        self.assertEqual([event['action'] for event in events], ['save', 'grant-write'])
        api['restore'](self.root, self.key, 1, 3, 1)
        with self.assertRaisesRegex(ValueError, 'stale owner'):
            save(*args, 3, b'conflict')
        self.assertEqual(api['history'](self.root, self.key, 1)['current'], 1)
        self.assertEqual(api['history'](self.root, self.key, 1)['latest'], 3)

    def test_shared_file_version_tracks_file_not_owner_snapshot(self):
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '1' * 32,
                                     b'shared:01\nunrelated:aa\n')
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (recipient, 1, 'a' * 32))
        grant = api['grant'](self.root, self.key, 1, recipient, 1, 'shared', writable=True)
        self.assertIsInstance(grant['file_version'], int)
        args = self.root, recipient, 1, 'a' * 32, grant['grant_id']

        # Advancing the owner snapshot without changing the granted file is safe.
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '2' * 32,
                                     b'shared:01\nunrelated:bb\n')
        version = api['save_shared'](*args, grant['file_version'], b'\x02')
        self.assertGreater(version, grant['file_version'])

        # A same-file edit conflicts even when the file is subsequently restored
        # to byte-identical contents (ABA must not revive an old version).
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '3' * 32,
                                     b'shared:03\nunrelated:bb\n')
            api['publish_documents'](db, self.root, self.key, '4' * 32,
                                     b'shared:02\nunrelated:bb\n')
        with self.assertRaises((ValueError, RuntimeError)):
            api['save_shared'](*args, version, b'04')

    def test_refresh_shared_returns_current_file_version_and_allows_retry(self):
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '1' * 32, b'shared:01\n')
            db.execute('INSERT INTO running VALUES (1,?,?,?)', (recipient, 1, 'b' * 32))
        grant = api['grant'](self.root, self.key, 1, recipient, 1, 'shared', writable=True)
        args = self.root, recipient, 1, 'b' * 32, grant['grant_id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, '2' * 32, b'shared:02\n')
        version, data = api['refresh_shared'](*args)
        self.assertIsInstance(version, int)
        self.assertEqual(data, b'\x02')
        next_version = api['save_shared'](*args, version, b'03')
        self.assertGreater(next_version, version)
        api['revoke'](self.root, self.key, 1, grant['grant_id'])
        with self.assertRaises((ValueError, RuntimeError)):
            api['refresh_shared'](*args)
        events = api['share_log'](self.root, self.key, 1)
        self.assertEqual([e['action'] for e in events], ['revoke', 'save', 'refresh', 'grant-write'])
        self.assertEqual(api['share_log'](self.root, recipient, 1), events)

    def test_share_log_bound_migration_and_purge(self):
        recipient = select(self.root, **self.second)['id']
        with api['catalog'](self.root) as db:
            api['publish_documents'](db, self.root, self.key, 'a' * 32, b'file:aa\n')
            db.execute('ALTER TABLE grants DROP COLUMN file_version')
            db.execute('INSERT INTO grants VALUES (?,?,?,?,?,?,?,?)',
                       ('d' * 32, self.key, 1, recipient, 1, api['share_hash'](self.key, 'file'), None, 1))
        entry, = api['shares'](self.root, recipient, 1)
        self.assertEqual(entry['file_version'], 1)
        with api['catalog'](self.root) as db:
            for _ in range(514):
                api['audit_share'](db, 'refresh', entry)
        self.assertEqual(len(api['share_log'](self.root, recipient, 1)), 512)
        api['uninstall'](self.root, self.key, 1, delete_data=True)
        self.assertEqual(api['share_log'](self.root, recipient, 1), [])
