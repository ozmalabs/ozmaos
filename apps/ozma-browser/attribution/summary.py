"""Render a matched comparison from validated archives (KiB)."""
import json
import attribute as a


def compare():
    samples = []
    for arm in ('native', 'firefox'):
        report = json.loads((a.HERE / (arm+'.json')).read_text())
        if not a.valid(report, arm):
            raise ValueError('invalid '+arm+' evidence')
        samples.append(report['samples'])
    yield '| Tabs | Ozma tree | Firefox tree | Δ tree PSS | Ozma renderers | Firefox renderers | Δ renderer PSS | Δ renderer anon PSS |'
    yield '| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |'
    for point in map(str, a.scale.POINTS):
        left, right = (arm[point] for arm in samples)
        rows = [point]
        for x, y in ((left, right), (left['roles']['renderer'], right['roles']['renderer'])):
            rows.extend(f"{r['processes']} / {r['pss_kib']}" for r in (x, y))
            rows.append(f"{x['pss_kib']-y['pss_kib']:+}")
        rows.append(f"{left['roles']['renderer']['pss_anon_kib']-right['roles']['renderer']['pss_anon_kib']:+}")
        yield '| '+' | '.join(rows)+' |'


if __name__ == '__main__':
    print(*compare(), sep='\n')
