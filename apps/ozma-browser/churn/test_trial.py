"""Check the retained successful trial independently of the GUI runner."""
import json
from pathlib import Path
import unittest


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = sorted(Path(__file__).parent.glob('trial-*.json'))
        cls.run_data = json.loads(files[-1].read_text())
        cls.gui = cls.run_data['browser']

    def test_scope(self):
        r = self.run_data
        self.assertTrue(r['passed'] and r['cleanup'])
        self.assertEqual(r['memory.max'], 1 << 30)
        self.assertEqual(r['memory.swap.max'], 0)
        self.assertEqual(r['swap_peak_bytes'], 0)
        self.assertGreater(r['peak_bytes'], 0)
        for event in ('oom', 'oom_kill', 'oom_group_kill'):
            self.assertEqual(r['after'][event], 0)

    def test_cycles(self):
        g = self.gui
        n = len(g['cycles'])
        self.assertGreaterEqual(n, 5)
        self.assertEqual(n, self.run_data['cycles'])
        self.assertGreaterEqual(self.run_data['elapsed_seconds'], n * self.run_data['hold_seconds'])
        self.assertEqual(self.run_data['budget_mib'], 1)
        self.assertEqual(g['exit'], 0)
        self.assertEqual(g['requests'], dict(live=1, submit=1, receipt=1))
        self.assertEqual(g['transitions'], dict(suspended=n, restored=n))
        self.assertEqual([s['stage'] for s in g['samples']],
                         ['initial pair'] + ['inactive Home', 'after close'] * n)
        for sample in g['samples']:
            self.assertTrue(sample['complete'] and sample['in_scope'])
            self.assertEqual(sample['missing_rollups'], 0)
            self.assertGreater(sample['pss_kib'], 0)
            self.assertGreaterEqual(sample['rss_kib'], sample['pss_kib'])
        for cycle in g['cycles']:
            self.assertEqual(cycle['posts'], 1)
        for key in ('live_tick', 'receipt_tick'):
            ticks = [c[key] for c in g['cycles']]
            self.assertEqual(ticks, sorted(set(ticks)))


if __name__ == '__main__':
    unittest.main()
