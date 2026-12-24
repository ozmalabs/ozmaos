"""Offline B7.4 diagnostics for the two fixed release profiles."""
import hashlib
import json
from pathlib import Path
from statistics import median
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / 'target/release/ozma-browser'
FLAGS = {'start': '--profile-js', 'memory': '--profile-memory-format'}
ARMS = ('jsc', 'rust')
PAIRS = 6
BATCHES = 8
PINS = {
    'start': ('9771263a74981476244c6a5d63462daeb0589cf66aa5c9a8b8c214bd7645b55f',
              'aa548f8b0616d10e4170c04a511ea622da5fe36c2392fc49d83f2b6371aa22a8'),
    'memory': ('d589128ced457b5d645289af63209b83c3bad14398e25e2c65203acabf4a148a',
               'b38a54df5b8c0e14c52a68fd08f07609669e52e601d4298d16380a34d87a16dd'),
}


def require(ok):
    if not ok:
        raise ValueError('invalid evidence')


def parse(data):
    def unique(items):
        obj = dict(items)
        require(len(obj) == len(items))
        return obj

    def reject(_):
        raise ValueError('expected integer JSON')

    return json.loads(data, object_pairs_hook=unique, parse_constant=reject, parse_float=reject)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_files(root):
    for name, (source, tree) in PINS.items():
        require(digest((root / f'src/{name}.js').read_bytes()) == source)
        if name == 'memory':
            header, graph = (root / 'graph/memory/memory.graph').read_bytes().split(b'\n', 1)
            require(header == source.encode())
        else:
            graph = (root / 'src/start.graph').read_bytes()
            evidence = (root / 'graph/evidence.json').read_bytes()
            require(digest(evidence) == '9fd439fc2b558e2f889d682fa8ac1bb620f19e2029d995c4180da21f6f172bad')
            require(parse(evidence)['source_sha256'] == source)
        require(digest(graph) == tree)


def reference(name):
    if name == 'start':
        outputs = ['Good evening'] * 300 + ['Good morning'] * 420
        outputs += ['Good afternoon'] * 360 + ['Good evening'] * 360
        outputs *= 4
    else:
        outputs = []
        for n in range(1024):
            for kib in (n, 2**32-1-n, 2**31-512+n, n*2654435761 % 2**32):
                whole, frac = divmod((10*kib + 512) // 1024, 10)
                outputs.append(f'{whole}.{frac} MiB')
    payload = ''.join(outputs).encode('utf-8')
    h = 0xcbf29ce484222325
    for byte in payload:
        h = (h ^ byte) * 0x100000001b3 % 2**64
    return len(outputs), len(payload), f'{h:016x}'


def exact(value, expected):
    require(type(value) is type(expected) and value == expected)


def ns(value):
    require(type(value) is int and 0 < value <= 15_000_000_000)
    return value


def validate(name, p):
    size, payload, checksum = reference(name)
    source, tree = PINS[name]
    exact(p['source_sha256'], source)
    exact(p['order'], 'alternating_jsc_first')
    for key in ('batch_iterations', 'warmup_iterations'):
        exact(p[key], size)
    row = {}
    if name == 'start':
        exact(p['parity_minutes'], 1440)
        for key in ('iterations', 'attribution_iterations'):
            exact(p[key], size * BATCHES)
        for arm in ARMS:
            exact(p[arm]['batch_checksum_fnv1a64'], checksum)
            counts = p[arm]['attribution']
            exact(counts['output_bytes'], payload * BATCHES)
            exact(counts['jsc_value_handles'], 2 * size * BATCHES if arm == 'jsc' else 0)
            row[arm] = p[arm]['batch_ns']
    else:
        exact(p['batches'], BATCHES)
        exact(p['checks']['parity_cases'], size)
        exact(p['checks']['graph_sha256'], tree)
        exact(p['checks']['batch_checksum_fnv1a64'], checksum)
        row['setup'] = ns(p['timing']['jsc_setup_ns'])
        for arm in ARMS:
            row[arm] = p['timing'][arm + '_batch_ns']
    for arm in ARMS:
        require(type(row[arm]) is list and len(row[arm]) == BATCHES)
        for value in row[arm]:
            ns(value)
    return row


def spread(values):
    return [round(x, 3) for x in (min(values), median(values), max(values))]


def summarize(name, rows):
    require(len(rows) == PAIRS)
    size, payload, checksum = reference(name)
    calls = {arm: [v / size for r in rows for v in r[arm]] for arm in ARMS}
    ratios = [j / r for j, r in zip(calls['jsc'], calls['rust'])]
    result = {
        'source_sha256': PINS[name][0], 'tree_sha256': PINS[name][1],
        'batch_checksum_fnv1a64': checksum, 'calls_per_batch': size,
        'movement_per_arm_per_process': {
            'basis': 'observed separate pass' if name == 'start' else 'derived for timed batches',
            'calls': size * BATCHES, 'utf8_output_bytes': payload * BATCHES,
            'jsc_value_handles': {'jsc': 2 * size * BATCHES, 'rust': 0}},
        'warm_ns_per_call': {a: spread(calls[a]) for a in ARMS},
        'paired_jsc_over_rust': spread(ratios),
        'paired_ratio_by_first_arm': {a: spread(ratios[i::2]) for i, a in enumerate(ARMS)},
        'process_medians_ns_per_call': {
            a: [round(median(r[a]) / size, 3) for r in rows] for a in ARMS},
    }
    if name == 'memory':
        result['jsc_setup_ms'] = spread([r['setup'] / 1_000_000 for r in rows])
    return result


def main():
    verify_files(ROOT)
    rows = {name: [] for name in FLAGS}
    for i in range(PAIRS):
        for name in (reversed(FLAGS) if i % 2 else FLAGS):
            raw = subprocess.run([EXE, FLAGS[name]], cwd=ROOT, timeout=15, check=True,
                                 capture_output=True, stdin=subprocess.DEVNULL).stdout
            rows[name].append(validate(name, parse(raw)))
    report = {'scope': 'offline release microprofiles under shared load',
              'fresh_process_pairs': PAIRS, 'alternating_batches_per_arm': BATCHES,
              'spread_order': ['min', 'median', 'max'],
              **{name: summarize(name, group) for name, group in rows.items()}}
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError):
        sys.exit('Profile collection or evidence validation failed; no report.')
