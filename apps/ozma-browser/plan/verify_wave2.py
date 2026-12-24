"""Verify recorded paired observations. No browser launch or speed ranking."""
import hashlib
import json
from pathlib import Path
import sys

from verify import ROOT, require


def formatter(report):
    digest = hashlib.sha256((ROOT / 'src/memory.js').read_bytes()).hexdigest()
    pin, graph = (ROOT / 'graph/memory/memory.graph').read_bytes().split(b'\n', 1)
    require(pin.decode() == report['source_sha256'] == digest, 'memory source identity')
    checks = report['checks']
    require(hashlib.sha256(graph).hexdigest() == checks['graph_sha256'], 'memory graph identity')
    require(checks['parity_cases'] == 4096 and report['batch_iterations'] == 4096, 'coverage')
    require(checks['batch_checksum_fnv1a64'] == '692a24bae425684f', 'memory checksum')
    require(report['order'] == 'alternating_jsc_first' and report['batches'] == 8, 'order')
    for arm in ('jsc', 'rust'):
        times = report['timing'][arm + '_batch_ns']
        require(len(times) == 8 and all(type(t) is int and t > 0 for t in times), 'invalid times')


def pressure(report, order, require_timing=False):
    require(report['order'] == order and report['passed'] is True, 'pair order or outcome')
    require((report['budget_mib'], report['inactive_homes'], report['hold_seconds']) == (1, 5, 12), 'workload')
    stages = ['live pair', 'inactive Homes', 'revisited pair']
    for name in order:
        arm = report[name]
        if require_timing or 'activation_ns' in arm:
            rows = arm['activation_ns']
            require(len(rows) == 5, 'activation coverage')
            for row in rows:
                require(set(row) == {'switch_to_title', 'address_entry', 'return_to_probe'} and
                        all(type(t) is int and t > 0 for t in row.values()), 'activation timing')
        for key in ('clean_exit', 'memory_complete', 'gui_passed'):
            require(arm[key] is True, name + ': ' + key)
        require(type(arm['posts']) is int and arm['posts'] == 1 and arm['step'] == 'complete', 'POST or incomplete GUI')
        counts = arm['residency']
        if name == 'budget':
            require(all(type(counts[k]) is int for k in ['suspended', 'restored']), 'invalid transition counts')
            require(0 < counts['suspended'] == counts['restored'] <= 5, 'unbalanced transitions')
        else:
            require(counts is None, 'unexpected default telemetry')
        require([s['stage'] for s in arm['samples']] == stages, 'stages')
        require([s['tabs'] for s in arm['samples']] == [2, 8, 8], 'tab counts')
        for row in arm['samples']:
            require(all(type(row[k]) is int for k in ['processes', 'rss_kib', 'pss_kib', 'missing_rollups']), 'invalid sample')
            require(row['complete'] is True and row['missing_rollups'] == 0, 'missing sample')
            require(row['processes'] > 0 and row['rss_kib'] >= row['pss_kib'] > 0, 'invalid totals')
    deltas = {stage: report['budget']['samples'][i]['pss_kib'] - report['default']['samples'][i]['pss_kib']
              for i, stage in enumerate(stages)}
    require(report['budget_minus_default_pss_kib'] == deltas, 'mismatched deltas')
    return deltas


if __name__ == '__main__':
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'plan/results'
    formatter(json.loads((folder / 'formatter.json').read_bytes()))
    for key, order in [('ab', ['default', 'budget']), ('ba', ['budget', 'default'])]:
        print(key, pressure(json.loads((folder / f'pressure-{key}.json').read_bytes()), order,
                            require_timing=len(sys.argv) > 1))
