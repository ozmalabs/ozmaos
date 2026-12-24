"""Cross-check the scope of the saved Linux evidence without promoting hardware."""
import hashlib
import json
from verify import ROOT, require


def read(relative):
    return json.loads((ROOT / relative).read_bytes())


def verify():
    admission = read('admission/report.json')
    digest = admission['input_elf_sha256']
    require(admission['authorized_operations'] == ['Health'], 'unexpected grant')
    display = read('admission/display.json')
    require(display['input_elf_sha256'] == digest, 'display executable')
    require(display['supervisor_graphical_grant'] is False and
            display['compositor_isolation_proven'] is False, 'unsupported desktop claim')
    require(display['crossed_display_denials'] == display['missing_cookie_denials'] == 2,
            'display denial')
    for mib in (4096, 2048, 1024, 512):
        r = read(f'limits/results/{mib}.json')
        require(r['sha256']['ozma-browser'] == digest and r['passed'] is True, 'limit provenance')
        require(r['after']['effective_bytes'] == mib * 1024**2 and
                r['after']['swap_max_bytes'] == 0, 'effective limit')
    for attempt in ('01', '02'):
        r = read(f'churn/trial-{attempt}.json')
        b = r['browser']
        require(r['sha256'] == digest and r['passed'] is True and r['cleanup'] is True,
                'churn provenance or cleanup')
        require(r['memory.max'] == 1024**3 and r['memory.swap.max'] == r['swap_peak_bytes'] == 0,
                'churn memory bounds')
        require(r['after']['oom'] == r['after']['oom_kill'] == 0, 'churn OOM')
        require(b['requests'] == {'live': 1, 'submit': 1, 'receipt': 1}, 'unexpected replay')
        require(r['cycles'] == 6 and b['transitions'] == {'suspended': 6, 'restored': 6}, 'transitions')
        require(len(b['samples']) == 13 and all(s['complete'] and s['in_scope'] for s in b['samples']),
                'incomplete sample set')
    teardown = read('teardown/evidence.json')
    require(teardown['binary_sha256'] == digest and teardown['private_home_removed'] is True,
            'teardown scope')
    require([a['exit_code'] for a in teardown['arms']] == [0, -9], 'teardown status')
    for arm in teardown['arms']:
        require(arm['passed'] and arm['tracked_absent'] and arm['subtree_empty'] and
                arm['sentinel_before'] == arm['sentinel_after'], 'teardown isolation')
    costs = read('costs/report.json')
    for name in ('start', 'memory'):
        source = (ROOT / f'src/{name}.js').read_bytes()
        require(costs[name]['source_sha256'] == hashlib.sha256(source).hexdigest(), 'profile source')
    print('Verified archived Linux host observations. Device and graphical admission gates remain open.')


if __name__ == '__main__':
    verify()
