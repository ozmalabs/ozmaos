from pathlib import Path
import runpy
import tempfile
import unittest
import appimage_catalog

catalog = vars(appimage_catalog)
gate = runpy.run_path(str(Path(__file__).with_name('appimage_update_gate.py')))


class UpdateGateTests(unittest.TestCase):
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
