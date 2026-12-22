#!/usr/bin/env python3
"""Operator preflight and durable plan for catalog-backed OS updates.

This module deliberately records intent only. It never selects a boot target or
changes the operating system. Approval data and runtime-profile policy are
explicit inputs so missing or stale operator configuration fails closed.
"""
import hashlib
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import fcntl

import appimage_catalog


FORMAT = 1
_GENERATION = re.compile(r'[0-9a-f]{64}\Z')


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def _private_dir(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError('plan directory must be absolute')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError('plan directory must be private and locally owned')
    return path


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _catalog_snapshot(db):
    """Capture catalog state used to establish idleness and installed identity."""
    installs = [dict(row) for row in db.execute('SELECT id,revision,generation,digest FROM installs ORDER BY id')]
    retained = [dict(row) for row in db.execute(
        'SELECT id,revision,generation,digest FROM retained_installs ORDER BY id')]
    running = [tuple(row) for row in db.execute('SELECT slot,id,revision,token FROM running ORDER BY slot')]
    busy = {'launching': bool(db.execute("SELECT 1 FROM managed_apps WHERE state='launching'").fetchone())}
    for table in ('pending_save', 'pending_settings', 'pending_restore', 'pending_share'):
        # These tables exist in current catalogs. A missing/unknown schema is
        # intentionally an error, not an assumption that recovery is idle.
        busy[table] = bool(db.execute(f'SELECT 1 FROM {table} LIMIT 1').fetchone())
    return {'installs': installs, 'retained': retained, 'running': running, 'pending': busy}


def _validate_profile_policy(profiles, exact_generation):
    """Validate a generation-indexed supported profile map and return exact entry."""
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError('supported runtime profiles must be explicitly configured')
    for generation, supported in profiles.items():
        if not isinstance(generation, str) or not _GENERATION.fullmatch(generation):
            raise ValueError('invalid runtime-profile generation key')
        if (not isinstance(supported, (list, tuple)) or not supported
                or any(not isinstance(v, str) or not v or len(v) > 128 for v in supported)
                or len(set(supported)) != len(supported)):
            raise ValueError('invalid supported runtime-profile list')
    if exact_generation not in profiles:
        raise ValueError('runtime profiles not approved for exact installed generation')
    return sorted(profiles[exact_generation])


def _fingerprint(snapshot, approved, target, profile_map, current_profile):
    return _digest({'catalog': snapshot, 'approved_generations': sorted(approved),
                    'target_generation': target, 'runtime_profiles': profile_map,
                    'current_runtime_profile': current_profile})


def preflight(root, plan_dir, *, current_generation, target_generation,
              approved_generations, supported_runtime_profiles, runtime_profile):
    """Validate exact approvals, installed generations, profile support and idle state.

    Returns a durable plan identifier and fingerprint. Both current and target
    Core generations must be approved; each installed generation must have its
    own exact runtime-profile policy entry.
    """
    for value in (current_generation, target_generation):
        if not isinstance(value, str) or not _GENERATION.fullmatch(value):
            raise ValueError('invalid Core generation')
    if current_generation == target_generation or not isinstance(runtime_profile, str) or not runtime_profile:
        raise ValueError('expected distinct Core generations and a runtime profile')
    approved = set(approved_generations)
    if current_generation not in approved or target_generation not in approved:
        raise ValueError('current and target Core generations require exact approval')
    with appimage_catalog.catalog(Path(root)) as db:
        snapshot = _catalog_snapshot(db)
    if snapshot['running'] or any(snapshot['pending'].values()):
        raise RuntimeError('catalog has running or pending operations')
    installed = {row['generation'] for row in snapshot['installs']}
    profile_map = {}
    for generation in sorted(installed):
        profile_map[generation] = _validate_profile_policy(supported_runtime_profiles, generation)
    if any(runtime_profile not in profiles for profiles in profile_map.values()):
        raise ValueError('runtime profile is not supported by every installed generation')
    fingerprint = _fingerprint(snapshot, approved, target_generation, profile_map, runtime_profile)
    plan = {'format': FORMAT, 'nonce': os.urandom(16).hex(), 'current_generation': current_generation,
            'target_generation': target_generation, 'approved_generations': sorted(approved),
            'runtime_profiles': profile_map, 'runtime_profile': runtime_profile,
            'catalog': snapshot, 'fingerprint': fingerprint, 'state': 'planned'}
    directory = _private_dir(plan_dir)
    token = hashlib.sha256(_canonical(plan)).hexdigest()
    _write_plan(directory / f'{token}.json', plan, create=True)
    return {'plan_id': token, 'fingerprint': fingerprint, 'state': 'planned'}


def _read_plan(path):
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
            raise PermissionError('unsafe durable update plan')
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError('update plan too large')
    plan = json.loads(raw)
    if plan.get('format') != FORMAT or plan.get('state') not in ('planned', 'committed', 'cancelled'):
        raise ValueError('invalid update plan')
    plan_id = path.stem
    original = dict(plan)
    original['state'] = 'planned'
    if hashlib.sha256(_canonical(original)).hexdigest() != plan_id:
        raise ValueError('plan identifier does not match original plan body')
    return path, plan


@contextmanager
def _plan_lock(path):
    lock_path = Path(path).with_suffix('.lock')
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PermissionError('unsafe plan lock')
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _write_plan(path, plan, *, create=False):
    path = Path(path)
    directory = _private_dir(path.parent)
    fd, temp_name = tempfile.mkstemp(prefix='.update-plan-', dir=directory)
    temp = Path(temp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(_canonical(plan))
            stream.flush()
            os.fsync(stream.fileno())
        if create:
            # Atomic no-replace publication using a hard link in the same dir.
            os.link(temp, path, follow_symlinks=False)
            temp.unlink()
        else:
            os.replace(temp, path)
        appimage_catalog.sync_directory(directory)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _load(plan_dir, plan_id):
    if not isinstance(plan_id, str) or not re.fullmatch('[0-9a-f]{64}', plan_id):
        raise ValueError('invalid plan identifier')
    return _read_plan(_private_dir(plan_dir) / f'{plan_id}.json')


def verify_before_commit(root, plan_dir, plan_id, *, approved_generations,
                         supported_runtime_profiles):
    """Recheck the plan fingerprint and return metadata-only commit authorization."""
    path, plan = _load(plan_dir, plan_id)
    with _plan_lock(path):
        path, plan = _load(plan_dir, plan_id)
        if plan['state'] != 'planned':
            raise RuntimeError('plan is not pending')
        approved = set(approved_generations)
        with appimage_catalog.catalog(Path(root)) as db:
            snapshot = _catalog_snapshot(db)
        if snapshot['running'] or any(snapshot['pending'].values()):
            raise RuntimeError('catalog has running or pending operations')
        profiles = {generation: _validate_profile_policy(supported_runtime_profiles, generation)
                    for generation in sorted({row['generation'] for row in snapshot['installs']})}
        if any(plan['runtime_profile'] not in supported for supported in profiles.values()):
            raise RuntimeError('runtime profile no longer supported by every installed generation')
        fingerprint = _fingerprint(snapshot, approved, plan['target_generation'], profiles,
                                   plan['runtime_profile'])
        if (plan['current_generation'] not in approved or plan['target_generation'] not in approved
                or fingerprint != plan['fingerprint']):
            raise RuntimeError('preflight state changed; refusing commit')
        return {'plan_id': plan_id, 'fingerprint': fingerprint, 'authorized': True,
                'system_changed': False}


def commit_marker(plan_dir, plan_id, *, fingerprint):
    """Durably mark authorization consumed; this does not perform a system update."""
    path, _ = _load(plan_dir, plan_id)
    with _plan_lock(path):
        path, plan = _load(plan_dir, plan_id)
        if plan['state'] != 'planned' or fingerprint != plan['fingerprint']:
            raise RuntimeError('stale or consumed update plan')
        plan['state'] = 'committed'
        _write_plan(path, plan)
        return {'plan_id': plan_id, 'state': 'committed', 'system_changed': False}


def cancel(plan_dir, plan_id):
    """Reversibly cancel a plan by changing only its durable plan state."""
    path, _ = _load(plan_dir, plan_id)
    with _plan_lock(path):
        path, plan = _load(plan_dir, plan_id)
        if plan['state'] != 'planned':
            raise RuntimeError('only a pending plan can be cancelled')
        plan['state'] = 'cancelled'
        _write_plan(path, plan)
        return {'plan_id': plan_id, 'state': 'cancelled', 'system_changed': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    pre = sub.add_parser('preflight')
    pre.add_argument('--catalog', required=True)
    pre.add_argument('--plans', required=True)
    pre.add_argument('--current', required=True)
    pre.add_argument('--target', required=True)
    pre.add_argument('--approved-json', required=True, help='JSON file containing a list of approved Core generation IDs')
    pre.add_argument('--profiles-json', required=True, help='JSON mapping exact installed generation IDs to supported profile lists')
    pre.add_argument('--runtime-profile', required=True)
    verify = sub.add_parser('verify')
    verify.add_argument('--catalog', required=True); verify.add_argument('--plans', required=True)
    verify.add_argument('--plan-id', required=True); verify.add_argument('--approved-json', required=True)
    verify.add_argument('--profiles-json', required=True)
    commit = sub.add_parser('commit-marker')
    commit.add_argument('--plans', required=True); commit.add_argument('--plan-id', required=True)
    commit.add_argument('--fingerprint', required=True)
    cancel_cmd = sub.add_parser('cancel')
    cancel_cmd.add_argument('--plans', required=True); cancel_cmd.add_argument('--plan-id', required=True)
    args = parser.parse_args(argv)
    def read_json(name):
        with Path(name).open(encoding='utf-8') as stream:
            return json.load(stream)
    if args.command == 'preflight':
        result = preflight(args.catalog, args.plans, current_generation=args.current,
                           target_generation=args.target, approved_generations=read_json(args.approved_json),
                           supported_runtime_profiles=read_json(args.profiles_json),
                           runtime_profile=args.runtime_profile)
    elif args.command == 'verify':
        result = verify_before_commit(args.catalog, args.plans, args.plan_id,
                                      approved_generations=read_json(args.approved_json),
                                      supported_runtime_profiles=read_json(args.profiles_json))
    elif args.command == 'commit-marker':
        result = commit_marker(args.plans, args.plan_id, fingerprint=args.fingerprint)
    else:
        result = cancel(args.plans, args.plan_id)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
