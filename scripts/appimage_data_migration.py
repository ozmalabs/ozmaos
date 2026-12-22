#!/usr/bin/env python3
"""Versioned, declarative migrations for private AppImage documents.

Plans contain only bounded ``move`` operations; they are data, never Python.
"""
import argparse
import hashlib
import json
import re
import runpy
from pathlib import Path

catalog_api = None

MAX_MOVES = 32
MAX_PATH = 240
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,239}\Z')


def _path(value):
    if (not isinstance(value, str) or len(value) > MAX_PATH or not NAME.fullmatch(value)
            or value.endswith('/') or any(p in ('', '.', '..') or len(p)>64 for p in value.split('/'))):
        raise ValueError('invalid document path')
    return value


def validate(plan):
    if not isinstance(plan, dict) or set(plan) != {'from', 'to', 'moves'}:
        raise ValueError('migration must contain from, to, and moves')
    start, end, moves = plan['from'], plan['to'], plan['moves']
    if type(start) is not int or type(end) is not int or not 0 <= start < 2**31 or end != start + 1:
        raise ValueError('migration versions must advance by one')
    if not isinstance(moves, list) or not 1 <= len(moves) <= MAX_MOVES:
        raise ValueError('invalid migration move count')
    parsed, sources, targets = [], set(), set()
    for move in moves:
        if not isinstance(move, dict) or set(move) != {'op', 'from', 'to'} or move['op'] != 'move':
            raise ValueError('only declarative move operations are supported')
        src, dst = _path(move['from']), _path(move['to'])
        if src == dst or src in sources or dst in targets:
            raise ValueError('duplicate or identity move')
        sources.add(src); targets.add(dst); parsed.append((src, dst))
    return start, end, parsed


def transform(files, plan):
    _, _, moves = validate(plan)
    result = dict(files)
    for src, dst in moves:
        if src not in result or dst in result:
            raise ValueError('migration source missing or destination exists')
        result[dst] = result.pop(src)
    if len(result) > 32:
        raise ValueError('document entry limit exceeded')
    return result


def migrate(root, key, revision, source, *, expected_version, reverse=False):
    """Apply one step with optimistic revision checks and durable catalog restore."""
    if isinstance(source,(str,Path)):
        with Path(source).open('rb') as stream:
            raw = stream.read(65537)
        if len(raw)>65536:
            raise ValueError('oversized migration plan')
        plan = json.loads(raw)
    else:
        plan = source
    start, end, _ = validate(plan)
    global catalog_api
    if catalog_api is None:
        catalog_api = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))
    api = catalog_api
    with api['catalog'](Path(root)) as db:
        api['selected'](db, key, revision)
        state = api['document_state'](db, key)
        if state['version'] != expected_version:
            raise ValueError('stale document version')
        current = end if reverse else start
        target = start if reverse else end
        latest = db.execute('SELECT version,digest FROM document_schema_steps WHERE id=? ORDER BY version DESC LIMIT 1',(key,)).fetchone()
        digest = hashlib.sha256(json.dumps(plan,sort_keys=True).encode()).hexdigest()
        if (latest[0] if latest else 0) != current or (reverse and latest[1] != digest):
            raise ValueError('migration version conflict')
        api['trial_epoch'](db)
        api['require_idle'](db,key)
        if db.execute('SELECT 1 FROM grants WHERE owner=? OR recipient=?',(key,key)).fetchone():
            raise ValueError('revoke shares before migration')
        if api['backup_policy'](db,key)['source']:
            raise ValueError('disable automatic database backups before migration')
        attrs = {}
        files = api['read_documents'](Path(root), key, state['current'], db,attrs)
        moves = [(dst,src) for src,dst in reversed(_moves(plan))] if reverse else _moves(plan)
        transformed = transform(files, {'from':start,'to':end,'moves':[{'op':'move','from':a,'to':b} for a,b in moves]})
        for src,dst in moves:
            if src in attrs:
                attrs[dst] = attrs.pop(src)
        runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['validate_tree'](transformed,262144)
        snapshot = ''.join(f'{name}:{transformed[name].hex()}' + (':'+attrs[name] if name in attrs else '') + '\n' for name in sorted(transformed)).encode('ascii')
        api['check_capacity'](db, key, sum(map(len, transformed.values())))
        request = api['secrets'].token_hex(16)
        if reverse:
            db.execute('DELETE FROM document_schema_steps WHERE id=? AND version=?',(key,current))
        else:
            db.execute('INSERT INTO document_schema_steps VALUES (?,?,?,?)',(key,target,state['current'],digest))
        db.execute('INSERT INTO pending_restore VALUES (?,?,?)',
                   (key, request, api['seal'](db.cipher, snapshot, 'restore', key, request)))
        # This commit is the durable transaction boundary: startup resolves the
        # existing pending_restore journal before accepting another operation.
    with api['catalog'](Path(root)) as db:
        return dict(api['document_state'](db, key),schema_version=target)


def _moves(plan):
    return validate(plan)[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path); parser.add_argument('key'); parser.add_argument('revision', type=int)
    parser.add_argument('version', type=int); parser.add_argument('plan', type=Path)
    parser.add_argument('--reverse', action='store_true')
    args = parser.parse_args()
    print(json.dumps(migrate(args.root, args.key, args.revision, args.plan,
                             expected_version=args.version, reverse=args.reverse)))


if __name__ == '__main__':
    main()
