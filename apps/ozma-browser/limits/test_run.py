import copy
import hashlib
import json
import unittest

import run


class Evidence(unittest.TestCase):
    def setUp(self):
        self.good = json.loads((run.HERE / 'results/4096.json').read_text())
        self.assertTrue(run.passed(self.good))

    def reject(self, path, value):
        record = copy.deepcopy(self.good)
        obj = record
        for key in path[:-1]:
            obj = obj[key]
        obj[path[-1]] = value
        self.assertFalse(run.passed(record), path)

    def test_limits_and_oom(self):
        for key in ('before', 'after'):
            for field in ('max_bytes', 'effective_bytes', 'swap_max_bytes', 'peak_bytes'):
                self.reject((key, field), 1)
            for event in run.OOM:
                self.reject((key, 'events', event), 1)

    def test_scope(self):
        for key in ('scope_exit', 'tabs_exit'):
            self.reject((key,), 1)
        self.reject(('error',), 'TimeoutError')
        self.reject(('joint_observations',), 0)
        self.reject(('roles',), ['browser'])
        self.reject(('joint_current_bytes',), 0)
        self.reject(('after', 'events'), {})
        self.reject(('drained',), False)

    def test_exercise(self):
        for field in ('gui_passed', 'memory_complete'):
            self.reject(('tabs', field), False)
        self.reject(('tabs', 'step'), 'closed to one')
        self.reject(('tabs', 'samples'), self.good['tabs']['samples'][:-1])
        for key, bad in [('complete', False), ('stage', 'three'), ('missing_rollups', 1),
                         ('pss_kib', 0), ('rss_kib', 0), ('processes', 0)]:
            self.reject(('tabs', 'samples', 0, key), bad)

    def test_records(self):
        self.assertEqual(run.ARMS, (4096, 2048, 1024, 512))
        app = run.HERE.parent
        artifact = json.loads((app / 'admission/report.json').read_bytes())['input_elf_sha256']
        display = json.loads((app / 'admission/display.json').read_bytes())
        self.assertEqual(display['input_elf_sha256'], artifact)
        self.assertIs(display['supervisor_graphical_grant'], False)
        self.assertIs(display['browser_mismatch_refused'], True)
        self.assertEqual(self.good['sha256']['ozma-browser'], artifact)
        self.assertEqual(self.good['sha256']['tabs.py'], hashlib.sha256((app / 'tests/tabs.py').read_bytes()).hexdigest())
        for mib in run.ARMS:
            r = json.loads((run.HERE / f'results/{mib}.json').read_text())
            self.assertEqual(r['sha256'], self.good['sha256'])
            self.assertEqual(r['mib'], mib)
            self.assertIs(r['passed'], bool(run.passed(r)))
            self.assertTrue(r['passed'])


if __name__ == '__main__':
    unittest.main()
