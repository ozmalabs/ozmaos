import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from execute import HERE, schedule


class Dag(unittest.TestCase):
    def test_waves(self):
        self.assertEqual(list(schedule(HERE/'plan.drawio')),
                         [['V0'], ['V1'], ['V2','V3'], ['V4'], ['V5'], ['V6'], ['V7']])

    def test_reject_changes(self):
        with tempfile.TemporaryDirectory() as d:
            for src, dst in [('V7','V0'),('V0','V1'),('V9','V4'),('V3','V7')]:
                doc = ET.parse(HERE/'plan.drawio')
                edge = doc.find('.//mxCell[@id="e24"]')
                edge.set('source',src)
                edge.set('target',dst)
                file = Path(d)/'bad.drawio'
                doc.write(file)
                with self.assertRaises(ValueError):
                    list(schedule(file))


if __name__ == '__main__':
    unittest.main()
