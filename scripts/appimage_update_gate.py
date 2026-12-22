#!/usr/bin/env python3
"""Operator preflight and durable plan for catalog-backed OS updates.

This module can freeze catalog admissions and migrate selected applications.
It never selects a boot target. Approval data and runtime-profile policy are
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
import subprocess
import sys
import fcntl
import io
import socket
import struct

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
    for table in ('pending_save', 'pending_settings', 'pending_restore', 'pending_share', 'document_builds'):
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
              approved_generations, supported_runtime_profiles, runtime_profile, migrations=None,
              authority_key=None):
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
    migrations = {} if migrations is None else migrations
    if not isinstance(migrations, dict) or set(migrations) - {row['id'] for row in snapshot['installs']}:
        raise ValueError('unknown application migration')
    installed = set()
    for row in snapshot['installs']:
        change = migrations.get(row['id'])
        if row['id'] not in migrations:
            installed.add(row['generation'])
            continue
        if (not isinstance(change, dict) or set(change) != {'generation','digest'} or
                any(not isinstance(v,str) or not _GENERATION.fullmatch(v) for v in change.values()) or
                change['generation'] == row['generation']):
            raise ValueError('invalid application migration')
        installed.add(change['generation'])
    profile_map = {}
    for generation in sorted(installed):
        profile_map[generation] = _validate_profile_policy(supported_runtime_profiles, generation)
    if any(runtime_profile not in profiles for profiles in profile_map.values()):
        raise ValueError('runtime profile is not supported by every installed generation')
    fingerprint = _fingerprint(snapshot, approved, target_generation, profile_map, runtime_profile)
    plan = {'format': FORMAT, 'nonce': os.urandom(16).hex(), 'current_generation': current_generation,
            'migrations':migrations,
            'catalog_path':str(Path(root).resolve()),
            'target_generation': target_generation, 'approved_generations': sorted(approved),
            'runtime_profiles': profile_map, 'runtime_profile': runtime_profile,
            'catalog': snapshot, 'fingerprint': fingerprint, 'state': 'planned'}
    if authority_key is not None:
        if not isinstance(authority_key,str) or not _GENERATION.fullmatch(authority_key):
            raise ValueError('expected independently pinned Ed25519 public key hex')
        plan['authority_key'] = authority_key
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
    if plan.get('format') != FORMAT or plan.get('state') not in ('planned', 'committed', 'cancelled', 'frozen', 'promoted', 'rolled-back'):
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


def _targets(plan, snapshot):
    changes = plan.get('migrations', {})
    return {changes.get(row['id'], row)['generation'] for row in snapshot['installs']}

def _check_packages(db, root, plan):
    for change in plan.get('migrations', {}).values():
        head = change['generation']
        path = Path(root)/(head+'.pack')
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o222:
            raise PermissionError('unsafe migration pack')
        row = db.execute('SELECT digest FROM managed_packs WHERE generation=? AND device=? AND inode=?',
                         (head,st.st_dev,st.st_ino)).fetchone()
        with path.open('rb') as stream:
            if not row or hashlib.file_digest(stream,'sha256').hexdigest() != row[0]:
                raise ValueError('untracked or changed migration pack')
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            appimage_catalog.verify(path, head, change['digest'], Path(tmp))

def verify_before_commit(root, plan_dir, plan_id, *, approved_generations,
                         supported_runtime_profiles):
    """Recheck the plan fingerprint and return metadata-only commit authorization."""
    path, plan = _load(plan_dir, plan_id)
    with _plan_lock(path):
        path, plan = _load(plan_dir, plan_id)
        if plan.get('catalog_path') != str(Path(root).resolve()):
            raise ValueError('wrong trial catalog')
        if plan['state'] != 'planned':
            raise RuntimeError('plan is not pending')
        approved = set(approved_generations)
        with appimage_catalog.catalog(Path(root)) as db:
            snapshot = _catalog_snapshot(db)
            _check_packages(db,root,plan)
        if snapshot['running'] or any(snapshot['pending'].values()):
            raise RuntimeError('catalog has running or pending operations')
        profiles = {generation: _validate_profile_policy(supported_runtime_profiles, generation)
                    for generation in sorted(_targets(plan,snapshot))}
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


def _trial_schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS core_trials(
        plan TEXT PRIMARY KEY, current_core TEXT NOT NULL, target_core TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('frozen','promoted','rolled-back')),
        profile TEXT NOT NULL)''')
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_core_trial ON core_trials(state) WHERE state='frozen'")
    # Persist enforcement across process death. Both the native SQLite bridge
    # and the Python catalog must pass the same checks, including late reserves.
    for table in ('installs','retained_installs','running','managed_apps','pending_restore',
                  'pending_save','pending_share','pending_settings','documents','settings','managed_packs','grants'):
        for op in ('INSERT','UPDATE','DELETE'):
            db.execute(f'''CREATE TRIGGER IF NOT EXISTS freeze_{table}_{op} BEFORE {op} ON {table}
                WHEN EXISTS(SELECT 1 FROM core_trials WHERE state='frozen')
                BEGIN SELECT RAISE(ABORT,'Core trial: catalog frozen'); END''')

def freeze(root, plan_dir, plan_id, *, approved_generations, supported_runtime_profiles):
    """Take the catalog write lock before the final snapshot and keep a durable fence."""
    path, _ = _load(plan_dir, plan_id)
    with _plan_lock(path):
        _, plan = _load(plan_dir, plan_id)
        if plan.get('catalog_path') != str(Path(root).resolve()):
            raise ValueError('wrong trial catalog')
        if plan['state'] not in ('planned','frozen'):
            raise RuntimeError('trial already disposed')
        with appimage_catalog.catalog(Path(root)) as db:
            _trial_schema(db)
            snapshot = _catalog_snapshot(db)
            if snapshot['running'] or any(snapshot['pending'].values()):
                raise RuntimeError('catalog has running or pending operations')
            profiles = {head: _validate_profile_policy(supported_runtime_profiles,head)
                        for head in _targets(plan,snapshot)}
            _check_packages(db,root,plan)
            if _fingerprint(snapshot, set(approved_generations), plan['target_generation'], profiles,
                            plan['runtime_profile']) != plan['fingerprint']:
                raise RuntimeError('preflight state changed')
            existing = db.execute('SELECT state FROM core_trials WHERE plan=?', (plan_id,)).fetchone()
            if existing is None:
                if plan['state'] != 'planned':
                    raise RuntimeError('missing trial journal')
                db.execute('INSERT INTO core_trials VALUES (?,?,?,?,?)', (plan_id, plan['current_generation'],
                           plan['target_generation'], 'frozen', plan['runtime_profile']))
            elif existing[0] != 'frozen':
                raise RuntimeError('trial already disposed')
            # Plan first: if the SQLite commit is interrupted, reconcile detects
            # the absent row. No caller gets success until both are durable.
            plan['state'] = 'frozen'
            _write_plan(path, plan)
    return {'plan_id':plan_id, 'state':'frozen'}

def reconcile(root, plan_dir, plan_id, *, confirmed_core=None, endpoint=None):
    """Operator supplies the independently confirmed committed Core, never a mere trial boot."""
    path, _ = _load(plan_dir, plan_id)
    with _plan_lock(path):
        _, plan = _load(plan_dir, plan_id)
        if plan.get('catalog_path') != str(Path(root).resolve()):
            raise ValueError('wrong trial catalog')
        if 'authority_key' in plan:
            if confirmed_core is not None or not endpoint:
                raise PermissionError('requires authenticated platform readback')
            confirmed_core = _query_provider(plan,plan_id,endpoint)
        elif endpoint is not None:
            raise PermissionError('provider requires pinned trial')
        if confirmed_core not in (plan['current_generation'], plan['target_generation']):
            raise ValueError('unrelated Core generation')
        outcome = 'promoted' if confirmed_core == plan['target_generation'] else 'rolled-back'
        if plan['state'] not in ('frozen', outcome):
            raise RuntimeError('trial state conflict')
        with appimage_catalog.catalog(Path(root)) as db:
            _trial_schema(db)
            row = db.execute('SELECT state FROM core_trials WHERE plan=?', (plan_id,)).fetchone()
            if row is None:
                if outcome != 'rolled-back' or plan['state'] != 'frozen':
                    raise RuntimeError('missing trial journal')
                db.execute('INSERT INTO core_trials VALUES (?,?,?,?,?)', (plan_id, plan['current_generation'],
                           plan['target_generation'], outcome, plan['runtime_profile']))
            elif row[0] == 'frozen':
                db.execute('UPDATE core_trials SET state=? WHERE plan=?', (outcome, plan_id))
                if outcome == 'promoted':
                    if _catalog_snapshot(db) != plan['catalog']:
                        raise RuntimeError('frozen application selections changed')
                    _check_packages(db,root,plan)
                    for key, change in plan.get('migrations',{}).items():
                        appimage_catalog.audit_invalidations(db,key)
                        db.execute('DELETE FROM grants WHERE owner=? OR recipient=?',(key,key))
                        db.execute('DELETE FROM managed_apps WHERE id=?',(key,))
                        db.execute('''UPDATE installs SET revision=revision+1, previous_generation=generation,
                                      previous_digest=digest, generation=?, digest=? WHERE id=?''',
                                   (change['generation'],change['digest'],key))
            elif row[0] != outcome:
                raise RuntimeError('conflicting confirmed Core')
        plan['state'] = outcome
        _write_plan(path, plan)
    return {'plan_id':plan_id, 'state':outcome, 'system_changed':False}

def reconcile_readback(root, plan_dir, plan_id, stream):
    """Consume trusted platform-provider output; this adapter does not authenticate stdin."""
    _,plan = _load(plan_dir,plan_id)
    if 'authority_key' in plan:
        raise PermissionError('unsigned readback disabled for pinned trial')
    return reconcile(root,plan_dir,plan_id,confirmed_core=_outcome(plan,stream))

def _outcome(plan,stream):
    evidence = stream.read(65537)
    if not 0 < len(evidence) <= 65536:
        raise ValueError('invalid boot evidence length')
    helper = Path(__file__).resolve().parents[1]/'target/release/examples/appimage-guest'
    core = subprocess.check_output([helper,'catalog-boot-outcome',plan['current_generation'],plan['target_generation']],
                                   input=evidence,timeout=5).decode('ascii').strip()
    return core

def _verify_reply(plan,plan_id,reply,challenge):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    if not isinstance(reply,bytes) or not 64 < len(reply) <= 65600:
        raise ValueError('invalid authority reply length')
    message = b'ozma-core-readback-v1\0'+bytes.fromhex(plan_id)+challenge+reply[64:]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(plan['authority_key'])).verify(reply[:64],message)
    except InvalidSignature as exc:
        raise PermissionError('unauthenticated platform evidence') from exc
    return _outcome(plan,io.BytesIO(reply[64:]))

def reconcile_provider(root,plan_dir,plan_id,endpoint):
    """Request a fresh signed readback from a privileged local authority."""
    return reconcile(root,plan_dir,plan_id,endpoint=endpoint)

def resume_frozen(root,plan_dir,endpoint):
    """Read the durable fence at service startup, before claiming any work."""
    with appimage_catalog.catalog(Path(root)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='core_trials'").fetchone():
            return None
        row = db.execute("SELECT plan FROM core_trials WHERE state='frozen'").fetchone()
    if row:
        return reconcile_provider(root,plan_dir,row[0],endpoint)

def _query_provider(plan,plan_id,endpoint):
    if 'authority_key' not in plan or plan['state'] not in ('frozen','promoted','rolled-back'):
        raise ValueError('expected pinned trial')
    if not Path(endpoint).is_absolute():
        raise ValueError('expected absolute authority socket')
    challenge = os.urandom(32)
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(5)
        peer.connect(str(endpoint))
        _,uid,_ = struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid not in (0,os.geteuid()):
            raise PermissionError('unexpected authority account')
        peer.sendall(b'ozma-core-readback-v1\0'+bytes.fromhex(plan_id)+challenge)
        reply = peer.recv(65601)
    return _verify_reply(plan,plan_id,reply,challenge)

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
    pre.add_argument('--authority-key',help='pin the platform readback public key (64 hex digits)')
    pre.add_argument('--migrations-json',help='installation ID to approved managed generation and digest')
    verify = sub.add_parser('verify')
    verify.add_argument('--catalog', required=True); verify.add_argument('--plans', required=True)
    verify.add_argument('--plan-id', required=True); verify.add_argument('--approved-json', required=True)
    verify.add_argument('--profiles-json', required=True)
    hold = sub.add_parser('freeze')
    for option in ('catalog','plans','plan-id','approved-json','profiles-json'):
        hold.add_argument('--' + option, required=True)
    release = sub.add_parser('reconcile')
    automatic = sub.add_parser('reconcile-readback')
    provider = sub.add_parser('reconcile-provider')
    provider.add_argument('--endpoint',required=True)
    for option in ('catalog','plans','plan-id'):
        automatic.add_argument('--'+option,required=True)
        provider.add_argument('--'+option,required=True)
    for option in ('catalog','plans','plan-id','confirmed-core'):
        release.add_argument('--' + option, required=True)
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
                           runtime_profile=args.runtime_profile,authority_key=args.authority_key,
                           migrations=read_json(args.migrations_json) if args.migrations_json else None)
    elif args.command == 'reconcile-provider':
        result = reconcile_provider(args.catalog,args.plans,args.plan_id,args.endpoint)
    elif args.command == 'reconcile-readback':
        result = reconcile_readback(args.catalog,args.plans,args.plan_id,sys.stdin.buffer)
    elif args.command == 'reconcile':
        result = reconcile(args.catalog, args.plans, args.plan_id, confirmed_core=args.confirmed_core)
    elif args.command in ('verify','freeze'):
        operation = freeze if args.command == 'freeze' else verify_before_commit
        result = operation(args.catalog, args.plans, args.plan_id,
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
