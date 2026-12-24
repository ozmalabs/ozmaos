from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import run

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'scaling'))
import test_scale as oracle

ORDER = ('baseline', 'candidate', 'candidate', 'baseline')
ARCHIVE = {
    'baseline': 'd2ff1cd7f42114eaf95727da8c7ae9303af1d0812b78e89d976069f5674fa527',
    'candidate': '8e65056e80ed06f4b04cb64102ca4ba6321eb50c17d700483cffb82b76b4cd06',
}


def valid(report, arm, builds):
    args = ['--compact-cache'] if arm == 'candidate' else []
    with patch.object(oracle.s, 'SHA', builds[arm]):
        return (report.get('arm') == arm and report.get('args') == args
                and report.get('runner_exit') == 0 and oracle.valid(report, 'ozma'))


def read(results, builds):
    reports = []
    for i, arm in enumerate(ORDER, 1):
        path = results/f'{i}-{arm}.json'
        report = json.loads(path.read_text())
        if not valid(report, arm, builds):
            raise ValueError(f'incomplete or invalid: {path.name}')
        reports.append(report)
    return reports


class Study(unittest.TestCase):
    def test_preserve_failures(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            root = Path(tmp)
            for arm in set(ORDER):
                (root/arm).write_text(arm)
            (root/'cache-study').mkdir()
            failure = run.sp.CompletedProcess([], 1, b'{"abstention":"timeout"}')
            with patch.object(run.sp, 'run', return_value=failure) as launch, redirect_stdout(StringIO()):
                self.assertEqual(run.measure(root), 1)
                self.assertEqual([c.args[0][-1].name for c in launch.call_args_list], list(ORDER))
                for i, arm in enumerate(ORDER, 1):
                    path = root/'cache-study/results'/f'{i}-{arm}.json'
                    self.assertEqual(json.loads(path.read_text()), {'abstention': 'timeout', 'runner_exit': 1})
                with self.assertRaises(FileExistsError):
                    run.measure(root)

    def test_archive(self):
        self.assertEqual(json.loads((HERE/'results/builds.json').read_text()), ARCHIVE)
        read(HERE/'results', ARCHIVE)

    def test_reject(self):
        for change in (
            lambda r: r.update(arm='baseline'),
            lambda r: r.update(args=[]),
            lambda r: r.update(release_sha256=ARCHIVE['baseline']),
            lambda r: r.update(abstention='timeout'),
            lambda r: r.update(runner_exit=1),
            lambda r: r['results'].pop(),
            lambda r: r['samples'].pop('16'),
            lambda r: r['samples']['16'].update(renderer_probe=None),
            lambda r: r['cleanup'].update(descendants_remaining=1),
        ):
            report = json.loads((HERE/'results/2-candidate.json').read_text())
            self.assertTrue(valid(report, 'candidate', ARCHIVE))
            change(report)
            self.assertFalse(valid(report, 'candidate', ARCHIVE))


if __name__ == '__main__':
    if len(sys.argv) == 1:
        unittest.main()
    results = Path(sys.argv[1])
    builds = json.loads((results/'builds.json').read_text())
    if builds != ARCHIVE:
        print('Different builds from archive; validating against replay manifest')
    if builds['baseline'] == builds['candidate']:
        sys.exit('identical builds')
    reports = read(results, builds)
    print('tabs B1 C1 C2 B2 delta1 delta2 mean_delta (KiB)')
    for n in oracle.s.POINTS:
        b, c, d, e = [r['samples'][str(n)]['pss_kib'] for r in reports]
        print(n, b, c, d, e, c-b, d-e, (c-b+d-e)/2)
