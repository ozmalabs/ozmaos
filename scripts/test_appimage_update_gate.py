from pathlib import Path
import runpy
import os
import tempfile
import unittest
import appimage_catalog

catalog = vars(appimage_catalog)
gate = runpy.run_path(str(Path(__file__).with_name('appimage_update_gate.py')))


class UpdateGateTests(unittest.TestCase):
    @unittest.skipUnless((Path(__file__).resolve().parents[1]/'target/release/examples/appimage-guest').exists(),'requires Rust bridge')
    def test_pinned_provider_rejects_replay_unsigned_and_wrong_signer(self):
        import io, json, socket
        from concurrent.futures import ThreadPoolExecutor
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        authority = Ed25519PrivateKey.generate()
        plan = gate['preflight'](self.root,self.plans,current_generation=self.a,target_generation=self.b,
              approved_generations={self.a,self.b},supported_runtime_profiles=self.policy,runtime_profile='runtime-v1',
              authority_key=authority.public_key().public_bytes_raw().hex())
        self.freeze(plan)
        identity = plan['plan_id']
        with self.assertRaises(PermissionError):
            gate['reconcile'](self.root,self.plans,identity,confirmed_core=self.b)
        with self.assertRaises(PermissionError):
            gate['reconcile_readback'](self.root,self.plans,identity,io.BytesIO(b'{}'))
        def generation(letter,index):
            return dict(generation_id=letter*64,rollback_index=index,artifact_sha256=letter*64,boot_entry_id=letter)
        a,b,c = [generation(k,i) for i,k in enumerate('abc',1)]
        def floor(g):
            return {k:v for k,v in g.items() if k!='boot_entry_id'}
        def snapshot(rev,active,trial=None):
            return dict(revision=rev,state=dict(active=active,trial=trial,recovery=c,trial_one_shot=False))
        payload = json.dumps(dict(appraised=snapshot(2,a,b),old=floor(a),observed=snapshot(3,b),protected=floor(b))).encode()
        endpoint = str(self.root/'authority.sock')
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as server, ThreadPoolExecutor(1) as executor:
            server.bind(endpoint)
            server.listen(1)
            server.settimeout(5)
            def serve():
                for i in range(3):
                    with server.accept()[0] as peer:
                        request = peer.recv(128)
                        self.assertEqual(request[:-32],b'ozma-core-readback-v1\0'+bytes.fromhex(identity))
                        if i==0:
                            stale = authority.sign(request+payload)
                            signature = Ed25519PrivateKey.generate().sign(request+payload)
                        else:
                            signature = stale if i==1 else authority.sign(request+payload)
                        peer.sendall(signature+payload)
            job = executor.submit(serve)
            for _ in range(2):
                with self.assertRaises(PermissionError):
                    gate['reconcile_provider'](self.root,self.plans,identity,endpoint)
                with appimage_catalog.catalog(self.root) as db, self.assertRaisesRegex(RuntimeError,'frozen'):
                    appimage_catalog.trial_epoch(db)
            result = gate['resume_frozen'](self.root,self.plans,endpoint)
            self.assertEqual(result['state'],'promoted')
            self.assertIsNone(gate['resume_frozen'](self.root,self.plans,endpoint))
            job.result(timeout=5)

    @unittest.skipUnless((Path(__file__).resolve().parents[1]/'target/release/examples/appimage-guest').exists(),'requires Rust bridge')
    def test_platform_readback_requires_floor(self):
        import io, json, subprocess
        plan = self.preflight()
        self.freeze(plan)
        def generation(key,index):
            return dict(generation_id=key,rollback_index=index,artifact_sha256=key,boot_entry_id=key[0])
        active, candidate, recovery = generation(self.a,1),generation(self.b,2),generation('c'*64,3)
        def floor(g):
            return {k:v for k,v in g.items() if k!='boot_entry_id'}
        def snapshot(revision,active,trial=None):
            return dict(revision=revision,state=dict(active=active,trial=trial,recovery=recovery,trial_one_shot=False))
        def read(protected):
            evidence = dict(appraised=snapshot(4,active,candidate),old=floor(active),
                            observed=snapshot(5,candidate),protected=floor(protected))
            return gate['reconcile_readback'](self.root,self.plans,plan['plan_id'],io.BytesIO(json.dumps(evidence).encode()))
        with self.assertRaises(subprocess.CalledProcessError):
            read(active)
        self.assertEqual(read(candidate)['state'],'promoted')

    @unittest.skipUnless(os.getenv('APPIMAGE_TEST_RUNTIME'), 'requires trusted AppImage runtime')
    def test_migration_recheck_rollback_and_atomic_promotion(self):
        import test_appimage_catalog as fixtures
        fixture = fixtures.Catalog('test_selection')
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root, key = fixture.root, fixture.key
        second = appimage_catalog.select(root, **fixture.second)
        change = {field:second[field] for field in ('generation','digest')}
        policy = dict(approved_generations={self.a,self.b},supported_runtime_profiles={second['generation']:['all']})
        with appimage_catalog.catalog(root) as db:
            appimage_catalog.write_settings(db,key,b'preserve')
            db.execute("INSERT INTO grants VALUES ('grant',?,1,?,1,'hash',12345,0,1)",(key,second['id']))
        for confirmed in (self.a,self.b):
            plan = gate['preflight'](root,self.plans,current_generation=self.a,target_generation=self.b,
                                     migrations={key:change},runtime_profile='all',**policy)['plan_id']
            gate['freeze'](root,self.plans,plan,**policy)
            if confirmed == self.b:
                path = root/(second['generation']+'.pack')
                path.chmod(0o600)
                with self.assertRaises(PermissionError):
                    gate['reconcile'](root,self.plans,plan,confirmed_core=confirmed)
                path.chmod(0o400)
                with appimage_catalog.catalog(root) as db:
                    with self.assertRaisesRegex(RuntimeError,'frozen'):
                        appimage_catalog.trial_epoch(db)
                    self.assertEqual(db.execute('SELECT count(*) FROM grants').fetchone()[0],1)
            gate['reconcile'](root,self.plans,plan,confirmed_core=confirmed)
            with appimage_catalog.catalog(root) as db:
                row = appimage_catalog.selected(db,key,1 if confirmed==self.a else 2)
                self.assertEqual(row['generation'],(fixture.first if confirmed==self.a else fixture.second)['generation'])
                self.assertEqual(db.execute('SELECT count(*) FROM grants').fetchone()[0],int(confirmed==self.a))
                self.assertEqual(appimage_catalog.private_settings(db,key)[1],b'preserve')
        rolled = appimage_catalog.select(root,key=key,revision=2,generation=fixture.first['generation'],digest=fixture.first['digest'])
        self.assertEqual(rolled['revision'],3)

    def freeze(self, plan):
        return gate['freeze'](self.root,self.plans,plan['plan_id'],approved_generations={self.a,self.b},
                              supported_runtime_profiles=self.policy)

    def test_freeze_blocks_late_reservation_and_mutation_across_reopen(self):
        import sqlite3
        plan = self.preflight()
        self.freeze(plan)
        self.freeze(plan)
        with appimage_catalog.catalog(self.root) as db:
            for sql in ("INSERT INTO running VALUES (1,'x',1,'token')",'DELETE FROM installs',
                        "INSERT INTO managed_apps VALUES ('x',1,NULL,'launching',0)"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'catalog frozen'):
                    db.execute(sql)
        with self.assertRaises(ValueError):
            gate['reconcile'](self.root,self.plans,plan['plan_id'],confirmed_core='9'*64)
        for _ in range(2):
            result = gate['reconcile'](self.root,self.plans,plan['plan_id'],confirmed_core=self.b)
            self.assertEqual(result['state'],'promoted')
        with appimage_catalog.catalog(self.root) as db:
            db.execute("INSERT INTO running VALUES (1,'x',1,'token')")

    def test_recovery_after_lost_release_receipt(self):
        from unittest.mock import patch
        plan = self.preflight()
        self.freeze(plan)
        reconcile = gate['reconcile']
        with patch.dict(reconcile.__globals__, _write_plan=lambda *a: (_ for _ in ()).throw(OSError())):
            with self.assertRaises(OSError):
                reconcile(self.root,self.plans,plan['plan_id'],confirmed_core=self.a)
        with self.assertRaises(RuntimeError):
            reconcile(self.root,self.plans,plan['plan_id'],confirmed_core=self.b)
        self.assertEqual(reconcile(self.root,self.plans,plan['plan_id'],confirmed_core=self.a)['state'],'rolled-back')

    def test_changed_install_blocks_freeze(self):
        plan = self.preflight()
        with appimage_catalog.catalog(self.root) as db:
            db.execute('UPDATE installs SET revision=revision+1')
        with self.assertRaisesRegex(RuntimeError,'state changed'):
            self.freeze(plan)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / 'catalog'
        self.plans = Path(self.tmp.name) / 'plans'
        self.root.mkdir(mode=0o700)
        self.plans.mkdir(mode=0o700)
        self.a = 'a' * 64
        self.b = 'b' * 64
        with catalog['catalog'](self.root) as db:
            db.execute('INSERT INTO installs VALUES (?,?,?,?,NULL,NULL)', ('1' * 32, 1, self.a, 'c' * 64))
        self.policy = {self.a: ['runtime-v1']}

    def tearDown(self):
        self.tmp.cleanup()

    def preflight(self):
        return gate['preflight'](self.root, self.plans, current_generation=self.a,
                                 target_generation=self.b, approved_generations={self.a, self.b},
                                 supported_runtime_profiles=self.policy, runtime_profile='runtime-v1')

    def test_durable_plan_verify_and_cancel_are_metadata_only(self):
        plan = self.preflight()
        allowed = gate['verify_before_commit'](self.root, self.plans, plan['plan_id'],
                                                approved_generations={self.a, self.b},
                                                supported_runtime_profiles=self.policy)
        self.assertTrue(allowed['authorized'])
        self.assertFalse(allowed['system_changed'])
        cancelled = gate['cancel'](self.plans, plan['plan_id'])
        self.assertEqual(cancelled['state'], 'cancelled')
        with self.assertRaisesRegex(RuntimeError, 'not pending'):
            gate['verify_before_commit'](self.root, self.plans, plan['plan_id'],
                                         approved_generations={self.a, self.b},
                                         supported_runtime_profiles=self.policy)

    def test_exact_approval_and_exact_profile_fail_closed(self):
        with self.assertRaisesRegex(ValueError, 'exact approval'):
            gate['preflight'](self.root, self.plans, current_generation=self.a,
                              target_generation=self.b, approved_generations={self.a},
                              supported_runtime_profiles=self.policy, runtime_profile='runtime-v1')
        with self.assertRaisesRegex(ValueError, 'exact installed generation'):
            gate['preflight'](self.root, self.plans, current_generation=self.a,
                              target_generation=self.b, approved_generations={self.a, self.b},
                              supported_runtime_profiles={self.b: ['runtime-v1']},
                              runtime_profile='runtime-v1')

    def test_core_is_independent_and_profile_must_cover_every_app_generation(self):
        other = 'e' * 64
        with catalog['catalog'](self.root) as db:
            db.execute('INSERT INTO installs VALUES (?,?,?,?,NULL,NULL)', ('2' * 32, 1, other, 'f' * 64))
        # Core IDs are approved inputs, not application catalog generations.
        with self.assertRaisesRegex(ValueError, 'every installed generation'):
            gate['preflight'](self.root, self.plans, current_generation=self.b,
                              target_generation='9' * 64,
                              approved_generations={self.b, '9' * 64},
                              supported_runtime_profiles={self.a: ['runtime-v1'], other: ['runtime-v2']},
                              runtime_profile='runtime-v1')

    def test_changed_catalog_or_policy_invalidates_fingerprint(self):
        plan = self.preflight()
        changed = {self.a: ['runtime-v2']}
        with self.assertRaisesRegex(RuntimeError, 'supported by every'):
            gate['verify_before_commit'](self.root, self.plans, plan['plan_id'],
                                         approved_generations={self.a, self.b},
                                         supported_runtime_profiles=changed)

    def test_running_or_pending_blocks_preflight(self):
        with catalog['catalog'](self.root) as db:
            db.execute('INSERT INTO running(slot,id,revision,token) VALUES (1,?,?,?)',
                       ('1' * 32, 1, 'd' * 32))
        with self.assertRaisesRegex(RuntimeError, 'running or pending'):
            self.preflight()

    def test_pending_settings_and_restore_block_preflight(self):
        with catalog['catalog'](self.root) as db:
            db.execute('INSERT INTO pending_settings VALUES (?,?)', ('a' * 32, b'x'))
        with self.assertRaisesRegex(RuntimeError, 'running or pending'):
            self.preflight()

    def test_launch_claim_blocks_preflight(self):
        with appimage_catalog.catalog(self.root) as db:
            db.execute("INSERT INTO managed_apps(id,revision,boot,state,live) VALUES (?,1,'boot','launching',0)", ('1' * 32,))
        with self.assertRaisesRegex(RuntimeError, 'running or pending'):
            self.preflight()

    def test_plan_identifier_authenticates_original_body(self):
        plan = self.preflight()
        path = self.plans / f"{plan['plan_id']}.json"
        body = __import__('json').loads(path.read_text())
        body['target_generation'] = '9' * 64
        path.write_text(__import__('json').dumps(body))
        with self.assertRaisesRegex(ValueError, 'identifier'):
            gate['_load'](self.plans, plan['plan_id'])

    def test_cancel_and_commit_are_serialized(self):
        plan = self.preflight()
        gate['cancel'](self.plans, plan['plan_id'])
        with self.assertRaisesRegex(RuntimeError, 'stale or consumed'):
            gate['commit_marker'](self.plans, plan['plan_id'], fingerprint=plan['fingerprint'])

    def test_commit_marker_consumes_without_system_changes(self):
        plan = self.preflight()
        result = gate['commit_marker'](self.plans, plan['plan_id'], fingerprint=plan['fingerprint'])
        self.assertEqual(result['state'], 'committed')
        self.assertFalse(result['system_changed'])
        with self.assertRaisesRegex(RuntimeError, 'pending'):
            gate['cancel'](self.plans, plan['plan_id'])


if __name__ == '__main__':
    unittest.main()
