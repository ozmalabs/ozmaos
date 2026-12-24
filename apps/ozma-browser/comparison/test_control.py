import hashlib
import json
import unittest

from control import DOC, HERE, expected


class Evidence(unittest.TestCase):
    def test_document(self):
        self.assertEqual([expected(i) for i in (1, 2, 3)], [
            'Done-1-2048-1399559695-ok', 'Done-2-2048-1395597926-ok',
            'Done-3-2048-1396965122-ok'])

    def test_capture(self):
        data = json.loads((HERE/'evidence.json').read_text())
        self.assertEqual(data['document_sha256'], hashlib.sha256(DOC).hexdigest())
        self.assertEqual([r['engine'] for r in data['runs']], ['ozma', 'firefox', 'chromium'])
        admission = json.loads((HERE.parent / 'admission/report.json').read_bytes())
        self.assertEqual(data['runs'][0]['release_sha256'], admission['input_elf_sha256'])
        self.assertEqual(data['runs'][2]['version'], 'Google Chrome for Testing 159.0.8154.6')
        for run in data['runs']:
            with self.subTest(engine=run['engine']):
                self.assertNotIn('abstention', run)
                self.assertTrue(run['version'])
                self.assertEqual(run['cleanup'], dict(exit_code=0, descendants_remaining=0))
                self.assertEqual(run['loads'], [1, 2, 3])
                self.assertEqual(run['results'], [expected(i) for i in (1, 2, 3)])
                self.assertEqual(set(run['samples']), {'1', '3'})
                for sample in run['samples'].values():
                    self.assertIs(sample['complete'], True)
                    self.assertEqual(sample['missing_rollups'], 0)
                    self.assertGreater(sample['pss_kib'], 0)
                    self.assertGreaterEqual(sample['rss_kib'], sample['pss_kib'])
                    probe = sample['renderer_probe']
                    self.assertGreater(probe['candidates'], 0)
                    self.assertLess(probe['candidates'], sample['processes'])
                    self.assertEqual(probe['seccomp_filter_and_no_new_privs'], probe['candidates'])


if __name__ == '__main__':
    unittest.main()
