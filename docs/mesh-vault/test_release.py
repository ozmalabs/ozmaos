import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from xml.etree import ElementTree as ET

from release import execute, graph, waves, snapshot, HERE
from unittest.mock import patch


class Release(unittest.TestCase):
    def test_dirty_sources_cannot_be_attested(self):
        with patch('release.sp.check_output', side_effect=['abc\n', b' M file']):
            with self.assertRaisesRegex(ValueError,'clean checkout'):
                snapshot({'trial':HERE})

    def test_schedule(self):
        self.assertEqual(list(waves(graph())), [['R0'], ['R1','R2','R3'], ['R4','R5','R6'],
                                              ['R7','R8'], ['R9'], ['R10']])

    def test_external_gates_never_run(self):
        calls = []
        result = execute(graph(), calls.append, 3)
        self.assertEqual(sorted(calls), [f'R{i}' for i in range(9)])
        self.assertEqual(result['R9'], 'external evidence required')
        self.assertEqual(result['R10'], 'blocked')

    def test_independent_work_survives_failure(self):
        def fail_identity(node):
            if node == 'R1':
                raise ValueError('test')
        with redirect_stderr(StringIO()):
            result = execute(graph(), fail_identity, 2)
        self.assertEqual(result['R1'], 'failed')
        self.assertEqual(result['R8'], 'passed')
        for node in ('R4','R7','R9','R10'):
            self.assertEqual(result[node], 'blocked')

    def test_reject_edits(self):
        with tempfile.TemporaryDirectory() as root:
            for target in ('R0','R2','R5','R11'):
                doc = ET.parse(HERE/'release.drawio')
                doc.find('.//mxCell[@id="e01"]').set('target',target)
                path = Path(root)/'plan.drawio'
                doc.write(path)
                with self.assertRaises(ValueError):
                    graph(path)


if __name__=='__main__':
    unittest.main()
