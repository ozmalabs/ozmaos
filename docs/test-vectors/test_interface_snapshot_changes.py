import copy
import json
import unittest

from interface_snapshot_changes import compare, example, fixture


class SnapshotChanges(unittest.TestCase):
    def test_loss_is_host_scoped_and_non_mutating(self):
        before, after = example()
        original = copy.deepcopy((before, after))
        result = compare(before, after)
        self.assertEqual(original, (before, after))
        self.assertEqual(result['evidence'], 'simulated-fixture')
        self.assertEqual(result['changed_host_fields'], ['generation'])
        self.assertEqual(result['capability_changes'], {
            'input': {'lost': ['pointer'], 'added': []},
            'accessibility': {'lost': ['screen-reader'], 'added': []},
        })
        self.assertEqual(result['surface_changes'], [
            {'id': 'surface-b', 'before': 'available', 'after': 'unknown', 'changed_fields': []},
        ])

    def test_absent_unavailable_and_unknown_remain_distinct(self):
        for state in ('absent', 'unavailable', 'unknown'):
            with self.subTest(state=state):
                before, after = example()
                if state == 'absent':
                    after['topology'].clear()
                else:
                    after['topology'][0]['availability'] = state
                self.assertEqual(compare(before, after)['surface_changes'][0]['after'], state)

    def test_reordering_is_quiet_and_channels_are_independent(self):
        a = fixture()
        a['topology'].append(dict(a['topology'][0], id='surface-c'))
        b = copy.deepcopy(a)
        b['topology'].reverse()
        b['capabilities']['input'].reverse()
        self.assertEqual(compare(a, b)['surface_changes'], [])
        self.assertEqual(compare(a, b)['capability_changes'], {})
        b['capabilities']['input'].remove('keyboard')
        b['capabilities']['feedback'].append('keyboard')
        self.assertEqual(compare(a, b)['capability_changes'], {
            'input': {'lost': ['keyboard'], 'added': []},
            'feedback': {'lost': [], 'added': ['keyboard']},
        })

    def test_change_labels_do_not_echo_opaque_details(self):
        a, b = fixture(), fixture()
        b['topology'][0].update(geometry={'layout': 'opaque'}, trust='other')
        b['resources']['extra'] = 'opaque'
        b['capabilities']['device_evidence'] = ['opaque']
        report = compare(a, b)
        self.assertEqual(report['surface_changes'][0]['changed_fields'], ['trust', 'geometry'])
        self.assertEqual(report['changed_host_fields'], ['resources'])
        self.assertEqual(report['changed_evidence_fields'], ['device_evidence'])
        self.assertNotIn('opaque', json.dumps(report))

    def test_ambiguous_or_unrelated_snapshots_are_not_compared(self):
        a, b = example()
        for changes in ({'instance': 'other'}, {'generation': 0}, {'schema': 'other'},
                        {'topology': b['topology'] * 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                compare(a, {**b, **changes})


if __name__ == '__main__':
    unittest.main()
