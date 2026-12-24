import json
import unittest
from unittest.mock import patch

import attribute as a
import summary


def archive(arm):
    return json.loads((a.HERE / (arm+'.json')).read_text())


class Attribution(unittest.TestCase):
    def test_readme(self):
        self.assertIn('\n'.join(summary.compare()), (a.HERE/'README.md').read_text())

    def test_evidence(self):
        for arm in a.PIN:
            with self.subTest(arm=arm):
                self.assertTrue(a.valid(archive(arm), arm))

    def test_reject(self):
        for mutate in (
            lambda r: r.update(executable_sha256='changed'),
            lambda r: r.update(native_home=False),
            lambda r: r['results'].pop(),
            lambda r: r['loads'].append(1),
            lambda r: r['cleanup'].update(descendants_remaining=1),
            lambda r: r['samples']['1']['renderer_probe'].update(seccomp_filter_and_no_new_privs=0),
            lambda r: r['samples']['3']['roles'].pop('browser'),
            lambda r: r['samples']['5']['roles']['renderer'].update(processes=0),
            lambda r: r['samples']['8']['roles']['browser'].pop('pss_anon_kib'),
            lambda r: r['samples']['12'].update(private_dirty_kib=-1),
            lambda r: r['samples']['16'].update(shared_clean_kib=-1),
        ):
            data = archive('native')
            mutate(data)
            self.assertFalse(a.valid(data, 'native'))

    def test_rollup(self):
        text = '\n'.join(k+': 1 kB' for k in a.FIELDS)
        self.assertEqual(a.parse(text), dict.fromkeys(a.KEYS, 1))
        for broken in (text.replace('Pss:', 'Ignored:'), text.replace('kB', 'MB'),
                       text+'\nRss: 2 kB', text.replace('1', '-1')):
            with self.assertRaises(ValueError):
                a.parse(broken)

    @patch.object(a.time, 'sleep')
    @patch.object(a, 'PROBE', return_value={'candidates': 1})
    @patch.object(a.Path, 'read_text', return_value='\n'.join(k+': 1 kB' for k in a.FIELDS))
    @patch.object(a, 'snapshot')
    def test_pid_reuse(self, snapshot, *_):
        first = {1: (b'1', 'browser'), 2: (b'1', 'renderer')}
        second = {**first, 2: (b'2', 'renderer')}
        snapshot.side_effect = [first, second]*5
        with self.assertRaises(RuntimeError):
            a.measure(1, 'ozma')
        snapshot.side_effect = [first, second, second, second]
        self.assertEqual(a.measure(1, 'ozma')['attempt'], 2)


if __name__ == '__main__':
    unittest.main()
