import json
from statistics import median
import sys

from capture import BUILDS, DOC, HERE, ORDERS, control, digest, check_sources

RESULTS = ['Done-1-2048-1399559695-ok', 'Done-2-2048-1395597926-ok',
           'Done-3-2048-1396965122-ok']


def require(condition, field):
    if not condition:
        raise ValueError(field)


def exact(actual, expected, field):
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), field)


def sample(s):
    probe = s['renderer_probe']
    for value in (s['pss_kib'], s['rss_kib'], s['processes'], probe['candidates']):
        require(type(value) is int and value > 0, 'invalid count')
    require(s['rss_kib'] >= s['pss_kib'], 'RSS')
    require(probe['candidates'] < s['processes'], 'renderer count')
    exact(probe, dict(candidates=probe['candidates'],
                      seccomp_filter_and_no_new_privs=probe['candidates']), 'sandbox')
    exact(s, dict(complete=True, missing_rollups=0, processes=s['processes'],
                  pss_kib=s['pss_kib'], rss_kib=s['rss_kib'], renderer_probe=probe), 'rollups')
    return s['pss_kib']


def arm(row, block, order, pos, key):
    r = row['run']
    exact(row, dict(block=block, order=order, position=pos, build=key, run=r), 'schedule')
    engine, _, version, sha = BUILDS[key]
    expected = dict(engine=engine, version=version, binary_sha256=sha, document_sha256=DOC,
                    loads=[1, 2, 3], results=RESULTS, title_checks=RESULTS + RESULTS[1::-1] + RESULTS[2:],
                    cleanup=dict(exit_code=0, descendants_remaining=0), samples=r['samples'])
    if key == 'O':
        expected['release_sha256'] = sha
    exact(r, expected, 'identity, callbacks, titles, cleanup or abstention')
    require(set(r['samples']) == {'1', '3'}, 'milestones')
    one, three = (sample(r['samples'][n]) for n in ('1', '3'))
    return dict(block=block, one=one, three=three, three_minus_one=three-one)


def stats(values):
    return dict(median=median(values), min=min(values), max=max(values))


def validate(rows):
    exact([control.expected(i) for i in (1, 2, 3)], RESULTS, 'callback calculation')
    require(len(rows) == 9, 'nine arms required')
    groups = {key: [] for key in BUILDS}
    errors = []
    for block, order in enumerate(ORDERS, 1):
        for pos, key in enumerate(order, 1):
            try:
                row = rows[3*(block-1)+pos-1]
                groups[key].append(arm(row, block, order, pos, key))
            except (KeyError, TypeError, ValueError) as exc:
                errors.append(f'{block}/{pos}/{key}: {exc}')
    require(not errors, '; '.join(errors))
    return {key: dict(version=BUILDS[key][2], blocks=values,
                      summary={field: stats([v[field] for v in values])
                               for field in ('one', 'three', 'three_minus_one')})
            for key, values in groups.items()}


def summarize(path):
    check_sources()
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    return dict(raw_sha256=digest(path), orders=list(ORDERS), pss_kib=validate(rows))


if __name__ == '__main__':
    print(json.dumps(summarize(HERE/sys.argv[1]), indent=2))
