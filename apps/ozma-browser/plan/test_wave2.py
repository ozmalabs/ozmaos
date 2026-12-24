"""Mutation checks for the archived wave 2 pressure controls."""
import json
import unittest

from verify_wave2 import ROOT, pressure, formatter


def archived(name):
    return json.loads((ROOT / 'plan/results' / name).read_bytes())


class Evidence(unittest.TestCase):
    def test_activation_observations(self):
        data = archived('pressure-ab.json')
        for arm in data['order']:
            data[arm]['activation_ns'] = [dict(switch_to_title=1, address_entry=2,
                                               return_to_probe=3) for _ in range(5)]
        pressure(data, data['order'], True)
        for invalid in (0, -1, True, '3'):
            data['budget']['activation_ns'][0]['return_to_probe'] = invalid
            with self.assertRaises(ValueError):
                pressure(data, data['order'], True)
        data['budget']['activation_ns'].pop(0)
        with self.assertRaises(ValueError):
            pressure(data, data['order'], True)

    def test_formatter_pin(self):
        data = archived('formatter.json')
        formatter(data)
        data['source_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            formatter(data)

    def test_pressure_refusals(self):
        for suffix, order in [('ab', ['default', 'budget']), ('ba', ['budget', 'default'])]:
            name = 'pressure-' + suffix + '.json'
            pressure(archived(name), order)
            for path, value in [
                (['order'], order[::-1]),
                (['default', 'posts'], 2),
                (['default', 'samples', 0, 'complete'], False),
                (['budget', 'residency', 'restored'], 0),
                (['budget', 'samples', 1, 'missing_rollups'], 1),
                (['budget', 'samples', 2, 'pss_kib'], 1),
            ]:
                with self.subTest(pair=suffix, path=path):
                    data = archived(name)
                    target = data
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    with self.assertRaises(ValueError):
                        pressure(data, order)


if __name__ == '__main__':
    unittest.main()
