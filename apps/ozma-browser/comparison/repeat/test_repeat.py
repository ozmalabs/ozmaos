from copy import deepcopy
from contextlib import redirect_stdout
import io
import json
import tempfile
import unittest
from unittest.mock import patch

import capture
from validate import HERE, summarize, validate


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = HERE/'raw.jsonl'
        cls.rows = [json.loads(line) for line in cls.path.read_text().splitlines()]

    def test_evidence(self):
        result = summarize(self.path)
        self.assertEqual(result, json.loads((HERE/'summary.json').read_text()))
        self.assertEqual(result['orders'], ['OFC', 'FCO', 'COF'])
        for key, group in result['pss_kib'].items():
            rows = [r['run']['samples'] for r in self.rows if r['build'] == key]
            changes = [s['3']['pss_kib'] - s['1']['pss_kib'] for s in rows]
            self.assertEqual(changes, [b['three_minus_one'] for b in group['blocks']])
            low, mid, high = sorted(changes)
            self.assertEqual(group['summary']['three_minus_one'], dict(min=low, median=mid, max=high))

    def test_schedule(self):
        for rows in (self.rows[:-1], self.rows + self.rows[:1], self.rows[::-1], self.rows[:8]+self.rows[:1]):
            with self.assertRaises(ValueError):
                validate(rows)

    def test_missing_binary(self):
        with patch('capture.os.access', return_value=False):
            self.assertEqual(summarize(self.path), json.loads((HERE/'summary.json').read_text()))
        with patch('capture.os.access', return_value=False), self.assertRaises(ValueError):
            capture.preflight()

    def test_preserve_capture(self):
        with patch('capture.preflight'), patch('capture.isolated') as launch:
            with self.assertRaises(FileExistsError):
                capture.capture(self.path)
            launch.assert_not_called()

    def test_failure_retained_without_retry(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            path = HERE/tmp/'simulated.jsonl'
            with patch('capture.preflight'), patch('capture.isolated', side_effect=OSError) as launch, \
                    redirect_stdout(io.StringIO()):
                with self.assertRaises(ValueError):
                    capture.capture(path)
            self.assertEqual(''.join(c.args[0] for c in launch.call_args_list), 'OFCFCOCOF')
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([r['run']['abstention'] for r in rows], ['OSError']*9)

    def test_invalid_controls(self):
        for path, value in [
            ('version', 'Google Chrome 159.0.8154.6'), ('engine', 'firefox'),
            ('binary_sha256', '0'*64), ('document_sha256', '0'*64),
            ('loads', [1, 3, 2]), ('results', []), ('title_checks', []),
            ('cleanup.exit_code', False), ('cleanup.descendants_remaining', 1),
            ('abstention', 'failed'), ('samples.1', None), ('samples.3.complete', False),
            ('samples.3.missing_rollups', 1), ('samples.1.pss_kib', None),
            ('samples.1.pss_kib', True), ('samples.3.rss_kib', 1),
            ('samples.3.renderer_probe', None), ('samples.1.renderer_probe.candidates', 0),
            ('samples.3.renderer_probe.seccomp_filter_and_no_new_privs', 0),
        ]:
            rows = deepcopy(self.rows)
            target = rows[2]['run']
            *parents, field = path.split('.')
            for parent in parents:
                target = target[parent]
            target[field] = value
            with self.subTest(path=path, value=value), self.assertRaises(ValueError):
                validate(rows)
            if field == 'abstention':
                continue
            del target[field]
            with self.subTest(missing=path), self.assertRaises(ValueError):
                validate(rows)


if __name__ == '__main__':
    unittest.main()
