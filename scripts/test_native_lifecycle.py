"""Native lifecycle smoke tests against a private temporary catalog."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

api = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))
MANAGER = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'


class NativeLifecycle(unittest.TestCase):
    def test_additive_native_migration_is_repeatable(self):
        with api['catalog'](self.root) as db:
            db.execute('ALTER TABLE guest_budget DROP COLUMN headroom_mib')
            db.execute('ALTER TABLE execution_control DROP COLUMN deadline')
            db.execute("INSERT INTO execution_control(token,execution_id,requested) VALUES ('old','run',42)")
        for _ in range(2):
            subprocess.run([MANAGER,'catalog-migrate',self.root],check=True,timeout=10)
        with api['catalog'](self.root) as db:
            self.assertEqual(db.execute('SELECT headroom_mib FROM guest_budget').fetchone()[0],0)
            self.assertEqual(db.execute("SELECT deadline FROM execution_control WHERE token='old'").fetchone()[0],45)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'catalog'
        with api['catalog'](self.root):
            pass
        self.g1, self.g2 = 'a' * 64, 'b' * 64
        self.d1, self.d2 = hashlib.sha256(b'pack one').hexdigest(), hashlib.sha256(b'pack two').hexdigest()
        self.stage(self.g1, self.d1, b'pack one')
        self.stage(self.g2, self.d2, b'pack two')
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO installs VALUES(?,1,?,?,NULL,NULL)', ('1' * 32, self.g1, self.d1))
        self.key = '1' * 32

    def tearDown(self):
        self.tmp.cleanup()

    def stage(self, gen, digest, payload):
        path = self.root / (gen + '.pack')
        path.write_bytes(payload)
        path.chmod(0o400)
        st = path.stat()
        with api['catalog'](self.root) as db:
            db.execute('INSERT OR REPLACE INTO managed_packs VALUES(?,?,?,?)',
                       (gen, st.st_dev, st.st_ino, hashlib.sha256(payload).hexdigest()))

    def native(self, op, rev, generation, digest):
        return json.loads(subprocess.check_output(
            [MANAGER, 'lifecycle', self.root, op, self.key, str(rev), generation, digest], timeout=10))

    def test_retained_uninstall_reinstall_and_share_audit(self):
        with api['catalog'](self.root) as db:
            db.execute('INSERT INTO grants(grant_id,owner,owner_revision,recipient,recipient_revision,path_hash,expires,writable,file_version) VALUES(?,?,1,?,1,?,NULL,0,4)',
                       ('g', self.key, '2' * 32, 'x'))
        with patch.dict(os.environ, OZMA_NATIVE_INSTALL='1'):
            result = api['uninstall'](self.root, self.key, 1, delete_data=False)
            self.assertTrue(result['retained'])
            with api['catalog'](self.root) as db:
                self.assertEqual(tuple(db.execute("SELECT action,grant_id,file_version FROM share_events").fetchone()), ('invalidate', 'g', 4))
                self.assertEqual(db.execute('SELECT revision FROM retained_installs WHERE id=?', (self.key,)).fetchone()[0], 2)
            result = self.native('reinstall', 2, self.g1, self.d1)
        self.assertEqual(result['revision'], 3)
        with api['catalog'](self.root) as db:
            self.assertIsNone(db.execute('SELECT 1 FROM retained_installs WHERE id=?', (self.key,)).fetchone())
            self.assertEqual(db.execute('SELECT generation FROM installs WHERE id=?', (self.key,)).fetchone()[0], self.g1)

    def test_update_then_rollback(self):
        with patch.dict(os.environ, OZMA_NATIVE_INSTALL='1'):
            updated = self.native('update', 1, self.g2, self.d2)
            self.assertEqual(updated['revision'], 2)
            rolled = self.native('rollback', 2, self.g1, self.d1)
        self.assertEqual(rolled['revision'], 3)
        self.assertEqual(rolled['generation'], self.g1)

    def test_frozen_native_update_keeps_audit_and_grants_atomic(self):
        import appimage_update_gate as gate
        with api['catalog'](self.root) as db:
            db.execute("INSERT INTO grants VALUES ('g',?,1,?,1,'x',NULL,0,4)",(self.key,'2'*32))
        pins = {'current_generation':'c'*64,'target_generation':'d'*64}
        policy = dict(approved_generations=set(pins.values()),supported_runtime_profiles={self.g1:['all']})
        plans = self.root/'plans'
        token = gate.preflight(self.root, plans, runtime_profile='all', **pins, **policy)['plan_id']
        gate.freeze(self.root,plans,token,**policy)
        with self.assertRaises(subprocess.CalledProcessError):
            self.native('update',1,self.g2,self.d2)
        with api['catalog'](self.root) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM grants').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT count(*) FROM share_events').fetchone()[0],0)
        gate.reconcile(self.root,plans,token,confirmed_core=pins['current_generation'])
        self.assertEqual(self.native('update',1,self.g2,self.d2)['revision'],2)


if __name__ == '__main__':
    unittest.main()
