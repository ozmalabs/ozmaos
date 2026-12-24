"""Cross-check a captured tab session and owned JS profile against the release inputs."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def require(value, reason):
    if not value:
        raise ValueError(reason)


def verify(folder):
    profile = json.loads((folder / 'profile.json').read_bytes())
    tabs = json.loads((folder / 'tabs.json').read_bytes())
    graph = json.loads((ROOT / 'graph/evidence.json').read_bytes())
    digest = hashlib.sha256((ROOT / 'src/start.js').read_bytes()).hexdigest()
    require(profile['source_sha256'] == digest == graph['source_sha256'], 'source mismatch')
    require(profile['parity_minutes'] == 1440, 'minute coverage')
    require(profile['iterations'] == profile['attribution_iterations'] == 46080, 'loop size')
    require(profile['batch_iterations'] == 5760, 'batch size')
    for name, handles in [('rust', 0), ('jsc', 92160)]:
        arm = profile[name]
        require(len(arm['batch_ns']) == 8 and all(type(t) is int and t > 0 for t in arm['batch_ns']), 'timings')
        require(arm['batch_checksum_fnv1a64'] == '1902af0e2390a665', 'checksum')
        require(arm['attribution']['output_bytes'] == 576000, 'UTF-8 output')
        require(arm['attribution']['jsc_value_handles'] == handles, 'JSC handles')
    require(tabs['gui_passed'] is True and tabs['memory_complete'] is True, 'tab test')
    samples = tabs['samples']
    require([s['tabs'] for s in samples] == [1, 2, 3, 2, 1], 'tab sequence')
    previous = samples[0]
    for sample in samples:
        require(sample['complete'] is True and sample['missing_rollups'] == 0, 'missing rollup')
        require(sample['rss_kib'] >= sample['pss_kib'], 'memory totals')
        for key in ['processes', 'pss_kib', 'rss_kib']:
            require(type(sample[key]) is int and sample[key] > 0, key)
            require(sample['delta_from_previous'][key] == sample[key] - previous[key], 'delta ' + key)
        previous = sample


if __name__ == '__main__':
    verify(Path(sys.argv[1]) if len(sys.argv) == 2 else ROOT / 'plan/results')
    print('PASS: owned JS profile, graph identity and five complete tab samples')
