import unittest
from copy import deepcopy

import diagnose as d


def fixture(name):
    size = 5760 if name == 'start' else 4096
    p = dict(source_sha256=d.PINS[name][0], order='alternating_jsc_first',
             batch_iterations=size, warmup_iterations=size)
    if name == 'start':
        p.update(parity_minutes=1440, iterations=46080, attribution_iterations=46080)
        for arm in d.ARMS:
            p[arm] = dict(batch_ns=[size * 100] * 8, batch_checksum_fnv1a64='1902af0e2390a665',
                          attribution=dict(output_bytes=576000,
                                           jsc_value_handles=92160 if arm == 'jsc' else 0))
    else:
        p.update(batches=8, checks=dict(parity_cases=4096, graph_sha256=d.PINS[name][1],
                                        batch_checksum_fnv1a64='692a24bae425684f'),
                 timing=dict(jsc_setup_ns=2500000, rust_batch_ns=[size * 10] * 8,
                             jsc_batch_ns=[size * 100, size * 200] * 4))
    return p


class Tests(unittest.TestCase):
    def test_units_and_order(self):
        d.verify_files(d.ROOT)
        for name in d.FLAGS:
            row = d.validate(name, fixture(name))
            result = d.summarize(name, [row] * d.PAIRS)
            if name == 'start':
                self.assertNotIn('jsc_setup_ms', result)
                self.assertEqual(result['warm_ns_per_call']['rust'], [100]*3)
            else:
                self.assertEqual(result['jsc_setup_ms'], [2.5]*3)
                self.assertEqual(result['warm_ns_per_call']['jsc'], [100, 150, 200])
                self.assertEqual(result['paired_ratio_by_first_arm']['rust'], [20]*3)
                self.assertEqual(result['paired_jsc_over_rust'], [10, 15, 20])
            with self.assertRaises(ValueError):
                d.summarize(name, [row])

    def test_bad_json(self):
        for bad in ('{"x":{"a":1,"a":2}}', 'NaN', '2.5', 'Infinity', '{}{}'):
            with self.assertRaises(ValueError):
                d.parse(bad)

    def test_mutations(self):
        for name in d.FLAGS:
            base = fixture(name)
            mutations = [('source_sha256', '0'*64), ('order', 'fixed'),
                         ('batch_iterations', 1), ('warmup_iterations', False)]
            if name == 'start':
                mutations += [('iterations', 46079), ('attribution_iterations', 1),
                              ('parity_minutes', 1), ('jsc.attribution.output_bytes', 1),
                              ('rust.attribution.jsc_value_handles', False),
                              ('jsc.attribution.jsc_value_handles', 0)]
                for arm in d.ARMS:
                    mutations.append((arm + '.batch_checksum_fnv1a64', '0'*16))
            else:
                mutations += [('checks.graph_sha256', '0'*64), ('checks.parity_cases', 0),
                              ('checks.batch_checksum_fnv1a64', '0'*16), ('batches', 7),
                              ('timing.jsc_setup_ns', 0), ('timing.jsc_setup_ns', 15_000_000_001)]
            for arm in d.ARMS:
                path = arm + '.batch_ns' if name == 'start' else 'timing.' + arm + '_batch_ns'
                for bad in ([1]*7, [1]*9, [True]*8, [-1]*8, [0]*8, ['1']*8, [1.0]*8):
                    mutations.append((path, bad))
            for path, bad in mutations:
                p = deepcopy(base)
                key, _, sub = path.partition('.')
                target = p
                while sub:
                    target = target[key]
                    key, _, sub = sub.partition('.')
                target[key] = bad
                with self.subTest(path=path, bad=bad), self.assertRaises(ValueError):
                    d.validate(name, p)


if __name__ == '__main__':
    unittest.main()
