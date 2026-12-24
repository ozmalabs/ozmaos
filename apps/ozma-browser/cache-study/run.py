import hashlib
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys

ORDER = ('baseline', 'candidate', 'candidate', 'baseline')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(root):
    study = root/'cache-study'
    results = study/'results'
    results.mkdir()
    hashes = {arm: digest(root/arm) for arm in sorted(set(ORDER))}
    if len(set(hashes.values())) != 2:
        raise ValueError('identical builds')
    (results/'builds.json').write_text(json.dumps(hashes, indent=2)+'\n')
    failed = False
    for i, arm in enumerate(ORDER, 1):
        with (results/f'{i}-{arm}.json').open('x') as out:
            proc = sp.run(['/usr/bin/python3', '-B', 'scaling/scale.py', 'ozma', root/arm],
                          cwd=root, capture_output=True)
            try:
                report = json.loads(proc.stdout)
            except ValueError:
                report = {'abstention': 'no JSON from scale.py'}
            report['runner_exit'] = proc.returncode
            failed |= bool(proc.returncode or 'abstention' in report)
            print(json.dumps(report, indent=2), file=out)
            print(i, arm, report.get('abstention'), [v.get('pss_kib') for v in report.get('samples', {}).values()], flush=True)
    return int(failed)


def replay(root):
    app = Path(__file__).resolve().parents[1]
    if root.is_relative_to(app):
        raise ValueError('choose a fresh lab outside the app')
    def skip(directory, names):
        ignored = {'.git', 'target', '__pycache__'}
        if Path(directory) == app/'cache-study':
            ignored.add('results')
        return ignored

    shutil.copytree(app, root, ignore=skip)
    study = root/'cache-study'
    for arm in ('baseline', 'candidate'):
        if arm == 'candidate':
            sp.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', study/'lab.patch'], cwd=root, check=True)
        sp.run(['cargo', 'build', '--release', '--offline', '--locked'], cwd=root, check=True)
        shutil.copy2(root/'target/release/ozma-browser', root/arm)
    return measure(root)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: python3 -B run.py /fresh/lab')
    sys.exit(replay(Path(sys.argv[1]).resolve()))
