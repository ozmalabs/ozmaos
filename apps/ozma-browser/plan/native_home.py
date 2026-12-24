"""Three modes in both orders, with the same browser executable per experiment."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys

from verify import ROOT, require

sys.path.insert(0, str(ROOT / 'tests'))
from pressure import run, HOLD, STAGES, HOMES

ORDER = ['default', 'budget', 'native', 'native', 'budget', 'default']


def verify(data):
    require(data['hold_seconds'] == 12 and data['homes'] == 5, 'workload')
    require(len(bytes.fromhex(data['sha256'])) == 32, 'invalid build digest')
    require([r['mode'] for r in data['runs']] == ORDER, 'schedule')
    for row in data['runs']:
        mode = row['mode']
        require(all(row[k] is True for k in ('gui_passed', 'memory_complete', 'clean_exit'))
                and row['step'] == 'complete' and type(row['posts']) is int and row['posts'] == 1,
                'behavioral check failed')
        target = {'budget': 5, 'native': 0}.get(mode)
        expected = None if target is None else dict(suspended=target, restored=target)
        require(json.dumps(row['residency'], sort_keys=True) == json.dumps(expected, sort_keys=True),
                'unexpected suspensions')
        samples = row['samples']
        require([s['stage'] for s in samples] == list(STAGES) and
                [s['tabs'] for s in samples] == [2, 8, 8], 'milestones')
        for s in samples:
            require(s['complete'] is True and s['missing_rollups'] == 0 and
                    all(type(s[k]) is int and s[k] > 0 for k in ('processes', 'rss_kib', 'pss_kib'))
                    and s['rss_kib'] >= s['pss_kib'], 'rollups')
        timings = row['activation_ns']
        require(len(timings) == 5 and all(set(t) == {'switch_to_title', 'address_entry', 'return_to_probe'}
                and all(type(n) is int and n > 0 for n in t.values()) for t in timings), 'timings')


def capture(binary, output):
    binary = binary.resolve(strict=True)
    digest = sha256(binary.read_bytes()).hexdigest()
    data = dict(sha256=digest, homes=HOMES, hold_seconds=HOLD, runs=[])
    with output.open('x') as stream:
        for mode in ORDER:
            require(sha256(binary.read_bytes()).hexdigest() == digest, 'changed build')
            try:
                row = run(binary, mode)
            except Exception as exc:
                row = dict(error=type(exc).__name__, gui_passed=False)
            data['runs'].append(dict(mode=mode, **row))
            stream.seek(0)
            json.dump(data, stream, indent=2)
            stream.write('\n')
            stream.truncate()
            stream.flush()
            print(mode, row.get('step'), row.get('error', ''), flush=True)
    return data


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    data = capture(args.binary, args.output) if args.binary else json.loads(args.output.read_bytes())
    verify(data)
    for row in data['runs']:
        print(row['mode'], 'PSS MiB:', [round(s['pss_kib']/1024, 1) for s in row['samples']],
              'median ms:', {k: round(median(t[k] for t in row['activation_ns'])/1e6, 1)
                             for k in row['activation_ns'][0]})
