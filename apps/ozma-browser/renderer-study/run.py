"""Validate the four saved arms or replay them in an isolated source copy."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
APP = HERE.parent
sys.path.insert(0, str(APP/'scaling'))
from test_scale import valid, s

ORDER = ['default', 'pressure', 'pressure', 'default']
SHA = 'e005eb5f73bc1faa882ad840e48382ce31b2518696b9cedad6bb2e73292075ed'


def verify(folder):
    samples = []
    for i, mode in enumerate(ORDER):
        row = json.loads((folder/f'arm-{i}.json').read_bytes())
        record = row['result']
        if not (row['arm'] == mode and row['passed'] is True and row['elapsed_s'] > 0
                and record.get('native_home') is True and record['release_sha256'] == SHA):
            raise ValueError('schedule or renderer-study identity')
        # Share the ledger oracle but verify this lab build against its own pin.
        if not valid(record, 'ozma', True, expected_sha=SHA):
            raise ValueError('invalid trace, samples, sandbox or cleanup')
        samples.append(record['samples'])
    for point in s.POINTS:
        vals = [arm[str(point)]['pss_kib'] for arm in samples]
        print(point, vals, 'paired KiB deltas:', vals[1]-vals[0], vals[2]-vals[3])


def replay(folder):
    folder.mkdir()
    with tempfile.TemporaryDirectory() as temp:
        lab = Path(temp)
        for name in ('src', 'graph', 'scaling', 'tests', 'comparison'):
            shutil.copytree(APP/name, lab/name)
        for name in ('Cargo.toml', 'Cargo.lock'):
            shutil.copyfile(APP/name, lab/name)
        sp.run(['patch', '-p1', '--batch', '-i', HERE/'experiment.patch'], cwd=lab, check=True)
        sp.run(['cargo', 'build', '--release', '--locked', '--offline'], cwd=lab, check=True,
               env={**os.environ, 'CARGO_TARGET_DIR': str(lab/'target')})
        binary = lab/'target/release/ozma-browser'
        if hashlib.sha256(binary.read_bytes()).hexdigest() != SHA:
            raise ValueError('different lab binary')
        (lab/'plan/results').mkdir(parents=True)
        (lab/'plan/results/native-admission.json').write_text(json.dumps({'input_elf_sha256': SHA}))
        for i, arm in enumerate(ORDER):
            start = time.monotonic()
            result = sp.run([sys.executable, '-B', 'scaling/scale.py', 'native', binary],
                            cwd=lab, env={**os.environ, 'ARM': arm}, capture_output=True)
            record = json.loads(result.stdout)
            row = dict(arm=arm, passed=result.returncode == 0 and valid(record, 'ozma', True, expected_sha=SHA),
                       elapsed_s=round(time.monotonic()-start, 3), result=record)
            (folder/f'arm-{i}.json').write_text(json.dumps(row, indent=2)+'\n')


if __name__ == '__main__':
    if len(sys.argv) == 2:
        replay(Path(sys.argv[1]))
    verify(Path(sys.argv[1]) if len(sys.argv) == 2 else HERE)
    if len(sys.argv) == 1:
        verify(HERE/'replay')
