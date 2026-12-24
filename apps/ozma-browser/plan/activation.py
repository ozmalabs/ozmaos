"""Report XTest observations separately for each order; no threshold or ranking."""
import json
from pathlib import Path
from statistics import median
import sys

from verify import ROOT, require
from verify_wave2 import pressure


def summarize(folder):
    for suffix, order in [('ab', ['default', 'budget']), ('ba', ['budget', 'default'])]:
        report = json.loads((folder / f'pressure-{suffix}.json').read_bytes())
        deltas = pressure(report, order, require_timing=True)
        require(report['budget']['residency'] == {'suspended': 5, 'restored': 5},
                'all five activations must have followed suspension')
        print(suffix, 'inactive PSS delta (KiB):', deltas['inactive Homes'])
        for arm in order:
            rows = report[arm]['activation_ns']
            for field in ('switch_to_title', 'address_entry', 'return_to_probe'):
                values = [row[field] / 1e6 for row in rows]
                print(f'{arm} {field}: {median(values):.1f} ms median '
                      f'({min(values):.1f}–{max(values):.1f}, n={len(values)})')


if __name__ == '__main__':
    summarize(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'plan/results/activation')
