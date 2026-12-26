"""Exercise the real refresh CLI on synthetic documents only."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class RefreshDigests(unittest.TestCase):
    def test_shared_original_digest_is_updated_by_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / 'scripts/refresh-pinned-digests.py'
            tool.parent.mkdir()
            shutil.copyfile(Path(__file__).with_name(tool.name), tool)
            threat = root / 'docs/contracts/threat-contracts.json'
            threat.parent.mkdir(parents=True)
            mesh = root / 'docs/mesh-phase0-contract-map.json'
            original = hashlib.sha256(b'original').hexdigest()
            sources = {'a': b'changed', 'b': b'different', 'c': b'original'}
            for name, data in sources.items():
                (root / name).write_bytes(data)
            rows = [dict(id=str(i), normative_source=name, normative_source_sha256=original)
                    for i, name in enumerate(('a', 'a', 'b', 'c'))]
            threat.write_text(json.dumps({'contracts': rows}), encoding='utf-8')
            mesh.write_text(json.dumps(rows[0]), encoding='utf-8')

            def invoke(flag):
                return subprocess.run([sys.executable, '-B', tool, flag], capture_output=True)

            initial = threat.read_bytes(), mesh.read_bytes()
            self.assertEqual(invoke('--check').returncode, 1)
            self.assertEqual(initial, (threat.read_bytes(), mesh.read_bytes()))
            result = invoke('--write')
            self.assertEqual(result.returncode, 0, result.stderr)
            for row in rows:
                row['normative_source_sha256'] = hashlib.sha256(sources[row['normative_source']]).hexdigest()
            self.assertEqual(json.loads(threat.read_bytes()), {'contracts': rows})
            self.assertEqual(json.loads(mesh.read_bytes()), rows[0])
            final = threat.read_bytes(), mesh.read_bytes()
            self.assertEqual(invoke('--check').returncode, 0)
            self.assertEqual(invoke('--write').returncode, 0)
            self.assertEqual(final, (threat.read_bytes(), mesh.read_bytes()))


if __name__ == '__main__':
    unittest.main()
