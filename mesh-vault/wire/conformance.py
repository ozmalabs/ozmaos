"""Validate synthetic raw frames independently and emit them for Rust."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator

HERE = Path(__file__).parent
schema = json.loads((HERE / 'v1.schema.json').read_text())
Draft202012Validator.check_schema(schema)
validators = {k: Draft202012Validator({'$defs': schema['$defs'], '$ref': '#/$defs/' + k})
              for k in ('request', 'error')}


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError('duplicate')
    return dict(pairs)


def reject(_):
    raise ValueError('non-integer')


def check(direction, data, expected):
    raw = data if isinstance(data, str) else json.dumps(data)
    try:
        frame = json.loads(raw, object_pairs_hook=unique, parse_float=reject, parse_constant=reject)
        valid = len(raw.encode()) <= 16384 and validators[direction].is_valid(frame)
    except (ValueError, RecursionError):
        valid = False
    if valid != expected:
        raise AssertionError((direction, data, expected))
    print(json.dumps([direction, expected, raw]))


requests = json.loads((HERE / 'examples.json').read_text())
errors = [{'version': 1, 'error': e} for e in schema['$defs']['error']['properties']['error']['enum']]
for direction, frames in [('request', requests), ('error', errors)]:
    for frame in frames:
        check(direction, frame, True)
        check(direction, dict(frame, extra='x'), False)
        for key in frame:
            copy = frame.copy()
            del copy[key]
            check(direction, copy, False)
            check(direction, dict(frame, **{key: True}), False)
            check(direction, dict(frame, **{key: 1 if isinstance(frame[key], str) else '1'}), False)
            check(direction, '{' + json.dumps(key) + ':' + json.dumps(frame[key]) + ',' + json.dumps(frame)[1:], False)
    base = json.dumps(frames[0])
    check(direction, base.ljust(16384), True)
    check(direction, base.ljust(16385), False)
    for raw in ['[]', 'null', base + '{}', base.replace('1', '1.0'), base.replace('1', '1e0'),
                '{"\\u0076ersion":1,' + base[1:], base.replace('1', '2')]:
        check(direction, raw, False)

auth = requests[5]
for key, values in {
    'reference': ['vault://v/*', 'vault://v/..', 'vault://v/i\n', 'vault://v/i?x', 'vault://v/' + 'x'*129],
    'destination_id': ['https://example.invalid', 'example.invalid', '/tmp/file', '127.0.0.1', 'a'*33],
    'request_id': ['x'*129, '', 'x..y', 1, None, [], {}],
    'action': ['export', 0], 'revision': [0, -1, 9007199254740992, '1'],
    'ttl_seconds': [0, 31], 'op': ['unlock', 'list'],
    'principal': ['p'], 'tenant': ['t'], 'consent': [True], 'secret': ['x'], 'url': ['x'],
}.items():
    for value in values:
        check('request', dict(auth, **{key: value}), False)
check('request', dict(auth, action='sign', revision=9007199254740991), True)
check('request', dict(auth, action='delegate', request_id='x'*128), True)
check('request', dict(requests[2], kind='ssh-key'), True)
check('request', dict(requests[2], kind='unknown'), False)
check('error', dict(errors[0], error='spent'), False)
check('error', dict(errors[0], message='x'), False)
