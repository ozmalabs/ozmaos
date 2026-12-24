import copy
import json
import unittest

from native_home import ROOT, verify


class NativeEvidence(unittest.TestCase):
    def test_arms(self):
        data = json.loads((ROOT / 'plan/results/native-home.json').read_bytes())
        verify(data)
        admission = json.loads((ROOT / 'plan/results/native-admission.json').read_bytes())
        self.assertEqual(data['sha256'], admission['input_elf_sha256'])
        self.assertEqual(admission['authorized_operations'], ['Health'])
        for path, replacement in [
            ([2, 'mode'], 'budget'), ([1, 'residency', 'restored'], 4),
            ([2, 'residency', 'suspended'], False), ([3, 'residency', 'restored'], 1),
            ([4, 'clean_exit'], False), ([5, 'posts'], 2),
            ([2, 'activation_ns', 0, 'switch_to_title'], 0),
            ([2, 'samples', 1, 'missing_rollups'], 1), ([0, 'samples', 0, 'tabs'], 3),
        ]:
            with self.subTest(path=path):
                mutated = copy.deepcopy(data)
                obj = mutated['runs']
                for name in path[:-1]:
                    obj = obj[name]
                obj[path[-1]] = replacement
                with self.assertRaises(ValueError):
                    verify(mutated)


if __name__ == '__main__':
    unittest.main()
