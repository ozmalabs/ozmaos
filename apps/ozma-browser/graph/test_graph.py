import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

from extract import HERE, SRC, build, compute, facts, profile_id


class Review(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory(dir=HERE)
        cls.addClassCleanup(folder.cleanup)
        cls.binary = build(folder.name)
        cls.js = (SRC / 'start.js').read_bytes()
        cls.home = (SRC / 'home.html').read_bytes()
        cls.sha = hashlib.sha256(cls.js).hexdigest()

    def test_evidence(self):
        graph = compute(self.binary, facts(self.js, self.home))
        self.assertEqual(graph, json.loads((HERE / 'evidence.json').read_text()))
        self.assertIsNone(graph['profile_matched'])
        self.assertEqual(graph['home']['scripts'], 0)
        self.assertIn([7, 'false', 19], graph['edges'])
        self.assertIn([10, 'true', 13], graph['edges'])
        self.assertEqual(graph['potential_allocation_sites'], [1, 17, 29, 32])

    def test_changes(self):
        for js in [self.js.replace(b'300', b'301'), self.js.replace(b'>=', b'>'),
                   self.js + b' ', self.js + b'{', self.js + b'alert(1)']:
            with self.assertRaises(ValueError):
                facts(js, self.home)
        for suffix in [b'<script></script>', b'<p onclick="x">', b' ']:
            with self.assertRaises(ValueError):
                compute(self.binary, facts(self.js, self.home + suffix))
        stream = facts(self.js, self.home).replace(self.sha, '0' * 64)
        with self.assertRaises(ValueError):
            compute(self.binary, stream)

    def test_refusal(self):
        for raw in ['{', '[]', '{}', '{"source_sha256":1}',
                    json.dumps({'nested': {'source_sha256': self.sha}}),
                    '{"source_sha256":null,"source_sha256":"' + self.sha + '"}']:
            with self.assertRaises(ValueError):
                profile_id(raw)

    def test_cli_join_and_sanitizer(self):
        with tempfile.TemporaryDirectory(dir=HERE) as folder:
            path = HERE / folder / 'private-profile.json'
            for digest in [self.sha, '0' * 64]:
                path.write_text(json.dumps({'source_sha256': digest,
                    'url': 'https://private.invalid', 'nodes': ['secret'], 'source': self.js.decode()}))
                run = subprocess.run([sys.executable, '-B', HERE / 'extract.py', '--profile', path],
                                     capture_output=True, text=True)
                for private in ['private', 'secret', 'greeting', 'Good morning', 'github.com', folder]:
                    self.assertNotIn(private, run.stdout + run.stderr)
                if digest == self.sha:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    expected = json.loads((HERE / 'evidence.json').read_text())
                    expected['profile_matched'] = True
                    self.assertEqual(json.loads(run.stdout), expected)
                else:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertEqual(run.stdout, '')


if __name__ == '__main__':
    unittest.main()
