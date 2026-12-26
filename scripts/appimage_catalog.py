#!/usr/bin/env python3
"""Host-local development catalog for approved OzmaPack AppImages."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import signal
import threading
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager

from ozma_sdk import Package
from ozma_sdk.ozmapack_appimage import stage_guest_image

sample_pressure = runpy.run_path(str(Path(__file__).with_name('appimage_pressure.py')))['sample']
groups = runpy.run_path(str(Path(__file__).with_name('appimage_cgroup.py')))
read_stats = runpy.run_path(str(Path(__file__).with_name('appimage_cgroup_stats.py')))['read_stats']


def pool_path():
    root = Path(os.environ.get('OZMA_ADMISSION_ROOT', ''))
    if not root.is_absolute():
        raise ValueError('set OZMA_ADMISSION_ROOT to an absolute private directory')
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError('unsafe admission directory')
    path = root.resolve() / 'admission.sqlite'
    if path.is_symlink():
        raise PermissionError('unsafe admission database')
    return path


def pool_state(db, *, attached=False):
    schema = 'ledger' if attached else 'main'
    row = db.execute(f'SELECT identity,epoch,memory_mib,vcpus FROM {schema}.policy WHERE singleton=1').fetchone()
    if not row:
        raise RuntimeError('unconfigured admission pool')
    used, memory, cpu = db.execute(f'SELECT count(*),coalesce(sum(memory_mib),0),coalesce(sum(vcpus),0) FROM {schema}.claims').fetchone()
    return dict(identity=row[0], epoch=row[1], max_memory_mib=row[2], max_cpu_millis=row[3]*1000,
                used=used, memory_mib=memory, cpu_millis=cpu*1000)


def pool():
    with sqlite3.connect(pool_path().as_uri() + '?mode=rw', uri=True) as db:
        db.execute('BEGIN')
        return pool_state(db)


def set_pool(epoch, memory_mib, vcpus):
    if not 512 <= memory_mib <= 1048576 or not 1 <= vcpus <= 1024:
        raise ValueError('invalid pool capacity')
    with sqlite3.connect(pool_path()) as db:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE')
        db.execute('''CREATE TABLE IF NOT EXISTS policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                      identity TEXT NOT NULL, epoch INTEGER NOT NULL, memory_mib INTEGER NOT NULL, vcpus INTEGER NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS claims(catalog TEXT NOT NULL, token TEXT PRIMARY KEY,
                      installation TEXT NOT NULL, memory_mib INTEGER NOT NULL, vcpus INTEGER NOT NULL,
                      UNIQUE(catalog,installation))''')
        db.execute('INSERT OR IGNORE INTO policy VALUES(1,?,0,?,?)', (secrets.token_hex(16), memory_mib, vcpus))
        state = pool_state(db)
        if state['epoch'] != epoch:
            raise ValueError('stale pool epoch')
        if state['used']:
            raise RuntimeError('admission pool busy')
        db.execute('UPDATE policy SET epoch=epoch+1,memory_mib=?,vcpus=?', (memory_mib, vcpus))
        return pool_state(db)


def bind_pool(db, attached):
    binding = db.execute('SELECT identity,catalog FROM pool_binding').fetchone()
    if not attached:
        if binding:
            raise RuntimeError('catalog requires OZMA_ADMISSION_ROOT')
        return None
    identity = db.execute('SELECT identity FROM ledger.policy WHERE singleton=1').fetchone()[0]
    if not binding:
        if db.execute('SELECT 1 FROM running').fetchone():
            raise RuntimeError('recover unpooled guests before joining pool')
        db.execute('INSERT INTO pool_binding VALUES (1,?,?)', (identity, secrets.token_hex(16)))
        binding = db.execute('SELECT identity,catalog FROM pool_binding').fetchone()
    if binding[0] != identity:
        raise RuntimeError('wrong admission pool')
    return binding[1]


class CatalogConnection(sqlite3.Connection):
    cipher = None
    key_id = None


def key_directory(root):
    path = os.environ.get('OZMA_CATALOG_KEYS')
    if not path or not Path(path).is_absolute():
        raise ValueError('set OZMA_CATALOG_KEYS to an absolute private directory')
    directory = Path(path)
    if directory.resolve().is_relative_to(root.resolve()):
        raise ValueError('key directory must be outside catalog')
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError('requires private locally owned key directory')
    return directory


def unlock(db, root):
    row = db.execute('SELECT key_id FROM encryption WHERE slot=1').fetchone()
    # Keep an independent format marker in the SQLite header. Never interpret
    # encrypted settings as plaintext after losing the key selection row.
    marker = db.execute('PRAGMA application_id').fetchone()[0]
    if marker != (0x4F5A4331 if row else 0):
        raise ValueError('inconsistent catalog encryption state')
    if row is None:
        return
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    ident = row[0]
    if not re.fullmatch('[0-9a-f]{64}', ident):
        raise ValueError('invalid catalog key identifier')
    fd = os.open(key_directory(root) / ident, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PermissionError('unsafe catalog key')
        secret = stream.read(33)
    if len(secret) != 32 or hashlib.sha256(secret).hexdigest() != ident:
        raise ValueError('wrong catalog key')
    db.cipher, db.key_id = AESGCM(secret), ident


def seal(cipher, data, *context):
    if cipher is None:
        return data
    nonce = secrets.token_bytes(12)
    return nonce + cipher.encrypt(nonce, data, json.dumps(context).encode())


def unseal(db, data, *context):
    if db.cipher is None:
        return data
    from cryptography.exceptions import InvalidTag
    try:
        return db.cipher.decrypt(data[:12], data[12:], json.dumps(context).encode())
    except (InvalidTag, ValueError) as exc:
        raise ValueError('catalog authentication failed') from exc


def trial_epoch(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='core_trials'").fetchone():
        return 0
    if db.execute("SELECT 1 FROM core_trials WHERE state='frozen'").fetchone():
        raise RuntimeError('Core trial: catalog frozen')
    return db.execute('SELECT count(*) FROM core_trials').fetchone()[0]

def encrypt_catalog(root, rotate=False):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    with catalog(root) as db:
        trial_epoch(db)
        if rotate != bool(db.cipher):
            raise ValueError('unexpected catalog encryption state')
        if any(db.execute(f'SELECT 1 FROM {table} LIMIT 1').fetchone()
               for table in ('running', 'pending_save', 'pending_settings', 'pending_restore')):
            raise RuntimeError('catalog busy')
        directory = key_directory(root)
        secret = AESGCM.generate_key(bit_length=256)
        ident = hashlib.sha256(secret).hexdigest()
        # Persist the new key before switching rows. Keep old keys for offline copies.
        fd = os.open(directory / ident, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(secret)
            stream.flush()
            os.fsync(fd)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        cipher = AESGCM(secret)
        for key, wrapped in db.execute('SELECT id,wrapped FROM document_keys').fetchall():
            context = document_context(key, document_epoch(db, key))
            data = unseal(db, wrapped, *context)
            db.execute('UPDATE document_keys SET wrapped=? WHERE id=?', (seal(cipher, data, *context), key))
        db.execute('''CREATE TABLE new_settings (id TEXT PRIMARY KEY, version INTEGER NOT NULL,
                      value BLOB NOT NULL CHECK(length(value) BETWEEN 28 AND 4124))''')
        for key, version, value in db.execute('SELECT id,version,value FROM settings'):
            context = ('settings', key, version)
            data = unseal(db, value, *context)
            db.execute('INSERT INTO new_settings VALUES (?,?,?)', (key, version, seal(cipher, data, *context)))
        db.execute('DROP TABLE settings')
        db.execute('ALTER TABLE new_settings RENAME TO settings')
        for key, point, digest, value in db.execute('SELECT id,point,digest,data FROM backups ORDER BY id,point'):
            context = ('backup', key, point, digest)
            data = unseal(db, value, *context)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError('damaged backup')
            db.execute('UPDATE backups SET data=? WHERE id=? AND point=?',
                       (seal(cipher, data, *context), key, point))
        db.execute('INSERT OR REPLACE INTO encryption VALUES (1,?)', (ident,))
        db.execute('PRAGMA application_id=0x4F5A4331')
        return dict(key_id=ident, previous=db.key_id)


@contextmanager
def catalog(root, *, admission=False):
    root.mkdir(mode=0o700, exist_ok=True)
    st = root.lstat()
    if root.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError('requires private locally owned catalog')
    db = sqlite3.connect(root / 'catalog.sqlite', timeout=3, factory=CatalogConnection)
    db.row_factory = sqlite3.Row
    try:
        attached = admission and 'OZMA_ADMISSION_ROOT' in os.environ
        if attached:
            path = pool_path()
            if not path.is_file():
                raise RuntimeError('initialize admission pool first')
            db.execute('ATTACH DATABASE ? AS ledger', (str(path),))
            for schema in ('main', 'ledger'):
                if db.execute(f'PRAGMA {schema}.journal_mode').fetchone()[0] != 'delete':
                    raise RuntimeError('shared admission requires SQLite DELETE journals')
            db.execute('PRAGMA ledger.synchronous=FULL')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA secure_delete=ON')
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS encryption (slot INTEGER PRIMARY KEY CHECK(slot=1), key_id TEXT NOT NULL)')
        unlock(db, root)
        db.execute('''CREATE TABLE IF NOT EXISTS installs (
            id TEXT PRIMARY KEY, revision INTEGER NOT NULL, generation TEXT NOT NULL,
            digest TEXT NOT NULL, previous_generation TEXT, previous_digest TEXT)''')
        db.execute('''CREATE TABLE IF NOT EXISTS retained_installs (
            id TEXT PRIMARY KEY, revision INTEGER NOT NULL, generation TEXT NOT NULL,
            digest TEXT NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS grants (
            grant_id TEXT PRIMARY KEY, owner TEXT NOT NULL, owner_revision INTEGER NOT NULL,
            recipient TEXT NOT NULL, recipient_revision INTEGER NOT NULL,
            path_hash TEXT NOT NULL, expires INTEGER, UNIQUE(owner, recipient, path_hash))''')
        if 'writable' not in {r['name'] for r in db.execute('PRAGMA table_info(grants)')}:
            db.execute('ALTER TABLE grants ADD COLUMN writable INTEGER NOT NULL DEFAULT 0 CHECK(writable IN (0,1))')
        if 'file_version' not in {r['name'] for r in db.execute('PRAGMA table_info(grants)')}:
            db.execute('ALTER TABLE grants ADD COLUMN file_version INTEGER NOT NULL DEFAULT 0')
            if db.execute('SELECT 1 FROM grants').fetchone():
                db.execute('UPDATE grants SET file_version=(SELECT version FROM document_heads WHERE id=owner)')
        db.execute('''CREATE TABLE IF NOT EXISTS share_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER, action TEXT,
            grant_id TEXT, owner TEXT, recipient TEXT, file_version INTEGER)''')
        db.execute('CREATE TABLE IF NOT EXISTS pending_share (request TEXT PRIMARY KEY, grant_id TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS guest_groups(token TEXT PRIMARY KEY, leaf TEXT, inode INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS guest_stats(id TEXT PRIMARY KEY, revision INTEGER, stats TEXT)')
        db.execute('''CREATE TABLE IF NOT EXISTS isolation_profiles(
                      id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, priority TEXT NOT NULL, swap_mib INTEGER)''')
        db.execute('''CREATE TABLE IF NOT EXISTS guest_history(
                      seq INTEGER PRIMARY KEY, id TEXT NOT NULL, revision INTEGER NOT NULL,
                      recovered INTEGER NOT NULL, stats TEXT NOT NULL, controls TEXT NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS guest_history_id ON guest_history(id,seq)')
        db.execute('''CREATE TABLE IF NOT EXISTS display_metadata(id TEXT, generation TEXT, details TEXT,
                      PRIMARY KEY(id,generation))''')
        db.execute('''CREATE TABLE IF NOT EXISTS health_profiles(id TEXT PRIMARY KEY, epoch INTEGER,
                      interval INTEGER, timeout INTEGER, restart INTEGER)''')
        db.execute('''CREATE TABLE IF NOT EXISTS lifecycle_events(seq INTEGER PRIMARY KEY, id TEXT,
                      execution_id TEXT, stamp REAL, event TEXT)''')
        db.execute('CREATE INDEX IF NOT EXISTS life_id ON lifecycle_events(id,seq)')
        db.execute('''CREATE TABLE IF NOT EXISTS managed_apps(id TEXT PRIMARY KEY, revision INTEGER,
                      boot TEXT, state TEXT, live INTEGER)''')
        db.execute('CREATE TABLE IF NOT EXISTS managed_holds(token TEXT PRIMARY KEY, machine TEXT, boot TEXT)')
        db.execute('''CREATE TABLE IF NOT EXISTS restart_profiles(
                      id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, attempts INTEGER NOT NULL,
                      backoff_seconds INTEGER NOT NULL, suspended INTEGER NOT NULL DEFAULT 0,
                      last_execution TEXT)''')
        if 'exit_code' not in {r['name'] for r in db.execute('PRAGMA table_info(guest_history)')}:
            db.execute('ALTER TABLE guest_history ADD COLUMN exit_code INTEGER')
        if 'execution_id' not in {r['name'] for r in db.execute('PRAGMA table_info(guest_history)')}:
            db.execute('ALTER TABLE guest_history ADD COLUMN execution_id TEXT')
            db.execute('ALTER TABLE guest_history ADD COLUMN stop_requested_at INTEGER')
        db.execute('CREATE TABLE IF NOT EXISTS pool_binding (singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT, catalog TEXT)')
        db.execute('''CREATE TABLE IF NOT EXISTS pressure_policy (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                      cpu INTEGER, memory INTEGER, io INTEGER, cgroup_margin INTEGER)''')
        db.execute('''CREATE TABLE IF NOT EXISTS removed_stores (
            id TEXT NOT NULL, name TEXT NOT NULL, device INTEGER NOT NULL, inode INTEGER NOT NULL,
            PRIMARY KEY(id,name))''')
        db.execute('''CREATE TABLE IF NOT EXISTS guest_budget (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch INTEGER NOT NULL,
            slots INTEGER NOT NULL CHECK(slots BETWEEN 1 AND 4))''')
        db.execute('''CREATE TABLE IF NOT EXISTS resource_profiles (
            id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, memory_mib INTEGER NOT NULL CHECK(memory_mib IN (512,768,1024)),
            vcpus INTEGER NOT NULL CHECK(vcpus IN (1,2)))''')
        if 'headroom_mib' not in {r['name'] for r in db.execute('PRAGMA table_info(guest_budget)')}:
            db.execute('ALTER TABLE guest_budget ADD COLUMN headroom_mib INTEGER NOT NULL DEFAULT 0')
        if not db.execute('SELECT 1 FROM guest_budget').fetchone():
            # Rebuild the legacy CHECK(slot=1) table in the same transaction.
            db.execute('''CREATE TABLE new_running (
                slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 4), id TEXT NOT NULL UNIQUE,
                revision INTEGER NOT NULL, token TEXT NOT NULL UNIQUE)''')
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='running'").fetchone():
                db.execute('INSERT INTO new_running SELECT slot,id,revision,token FROM running')
                db.execute('DROP TABLE running')
            db.execute('ALTER TABLE new_running RENAME TO running')
            db.execute('INSERT INTO guest_budget(singleton,epoch,slots) VALUES (1,0,1)')
        db.execute('''CREATE TABLE IF NOT EXISTS execution_control(
                      token TEXT PRIMARY KEY, execution_id TEXT UNIQUE NOT NULL,
                      supervised INTEGER NOT NULL DEFAULT 0, requested INTEGER)''')
        if 'deadline' not in {r['name'] for r in db.execute('PRAGMA table_info(execution_control)')}:
            db.execute('ALTER TABLE execution_control ADD COLUMN deadline REAL')
            db.execute('ALTER TABLE execution_control ADD COLUMN force_intent INTEGER')
            db.execute('ALTER TABLE execution_control ADD COLUMN forced INTEGER')
            db.execute('UPDATE execution_control SET deadline=requested+3 WHERE requested IS NOT NULL')
        if 'termination' not in {r['name'] for r in db.execute('PRAGMA table_info(guest_history)')}:
            db.execute('ALTER TABLE guest_history ADD COLUMN termination TEXT')
        for table in ('execution_control', 'guest_history'):
            if 'heartbeat_at' not in {r['name'] for r in db.execute(f'PRAGMA table_info({table})')}:
                db.execute(f'ALTER TABLE {table} ADD COLUMN heartbeat_at REAL')
                db.execute(f'ALTER TABLE {table} ADD COLUMN health_stop INTEGER DEFAULT 0')
            if 'started_at' not in {r['name'] for r in db.execute(f'PRAGMA table_info({table})')}:
                db.execute(f'ALTER TABLE {table} ADD COLUMN started_at REAL')
                db.execute(f'ALTER TABLE {table} ADD COLUMN ready_at REAL')
        # Existing holds predate the guest stop listener. Expose them without enabling requests.
        db.execute('''INSERT INTO execution_control(token,execution_id)
                      SELECT token,lower(hex(randomblob(16))) FROM running
                      WHERE token NOT IN (SELECT token FROM execution_control)''')
        db.execute('''CREATE TABLE IF NOT EXISTS settings (
            id TEXT PRIMARY KEY, version INTEGER NOT NULL,
            value BLOB NOT NULL CHECK(length(value) <= 4096))''')
        db.execute('CREATE TABLE IF NOT EXISTS documents (id TEXT PRIMARY KEY, revision INTEGER NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS quotas (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
                      kib INTEGER NOT NULL CHECK(kib BETWEEN 16 AND 256))''')
        db.execute('''CREATE TABLE IF NOT EXISTS document_keys (
            id TEXT PRIMARY KEY, wrapped BLOB NOT NULL, retired_base INTEGER)''')
        db.execute('CREATE TABLE IF NOT EXISTS document_builds (id TEXT PRIMARY KEY)')
        db.execute('''CREATE TABLE IF NOT EXISTS document_epochs (
            id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, retired INTEGER, building INTEGER)''')
        db.execute('''CREATE TABLE IF NOT EXISTS managed_packs (
            generation TEXT PRIMARY KEY, device INTEGER, inode INTEGER, digest TEXT)''')
        # Existing catalogs selected the latest materialized OzmaFS revision.
        db.execute('''CREATE TABLE IF NOT EXISTS document_heads (
            id TEXT PRIMARY KEY, latest INTEGER NOT NULL, version INTEGER NOT NULL)''')
        db.execute('INSERT OR IGNORE INTO document_heads SELECT id,revision,revision FROM documents')
        db.execute('''CREATE TABLE IF NOT EXISTS retention (
            id TEXT PRIMARY KEY, base INTEGER NOT NULL, keep INTEGER NOT NULL)''')
        db.execute('''CREATE TABLE IF NOT EXISTS retired_stores (
            id TEXT NOT NULL, base INTEGER NOT NULL, PRIMARY KEY(id, base))''')
        db.execute('''CREATE TABLE IF NOT EXISTS pending_save (
            token TEXT PRIMARY KEY, request TEXT NOT NULL, snapshot BLOB NOT NULL)''')
        db.execute('CREATE TABLE IF NOT EXISTS pending_settings (token TEXT PRIMARY KEY, value BLOB NOT NULL)')
        db.execute('''CREATE TABLE IF NOT EXISTS backups (
            id TEXT NOT NULL, point INTEGER NOT NULL, digest TEXT NOT NULL, data BLOB NOT NULL,
            PRIMARY KEY(id, point))''')
        db.execute('''CREATE TABLE IF NOT EXISTS backup_policy (
            id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, keep INTEGER NOT NULL, source TEXT)''')
        db.execute('''CREATE TABLE IF NOT EXISTS backup_pins (
            id TEXT NOT NULL, point INTEGER NOT NULL, PRIMARY KEY(id, point))''')
        db.execute('''CREATE TABLE IF NOT EXISTS document_schema_steps(
            id TEXT, version INTEGER, source_revision INTEGER, digest TEXT, PRIMARY KEY(id,version))''')
        db.execute('''CREATE TABLE IF NOT EXISTS pending_restore (
            id TEXT PRIMARY KEY, request TEXT NOT NULL, snapshot BLOB NOT NULL)''')
        # A restore put may have survived a catalog rollback. Resolve it before
        # any other operation can advance the head or compact its store.
        while pending := db.execute('SELECT * FROM pending_restore LIMIT 1').fetchone():
            finish_restore(db, root, pending)
            # A subsequent stale command must not roll back completed recovery.
            db.commit()
            db.execute('BEGIN IMMEDIATE')
            unlock(db, root)
        db.pool_id = bind_pool(db, attached) if admission else None
        yield db
        db.commit()
    finally:
        db.close()


def selected(db, key, revision):
    row = db.execute('SELECT * FROM installs WHERE id=?', (key,)).fetchone()
    if not row or row['revision'] != revision:
        raise ValueError('missing installation or stale revision')
    return row


def verify(path, generation, digest, tmp):
    if not re.fullmatch('[0-9a-f]{64}', generation):
        raise ValueError('invalid generation')
    with Package.open(path) as pack:
        stage_guest_image(pack, tmp / 'check', generation=generation, sha256=digest,
                          architecture='x86_64', max_bytes=64 * 1024 * 1024)


def retained(root):
    with catalog(root) as db:
        return [dict(row) for row in db.execute('SELECT * FROM retained_installs ORDER BY id')]


def retained_install(db, key, revision):
    row = db.execute('SELECT * FROM retained_installs WHERE id=? AND revision=?', (key, revision)).fetchone()
    if not row:
        raise ValueError('missing retained installation or stale revision')
    return row


def require_idle(db, key):
    if not re.fullmatch('[0-9a-f]{32}', key):
        raise ValueError('invalid installation identity')
    if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
        raise RuntimeError('installation in use')
    if any(db.execute(f'SELECT 1 FROM {table} LIMIT 1').fetchone()
           for table in ('pending_save', 'pending_settings')):
        raise RuntimeError('guest recovery pending')


def queue_removal(db, root, key):
    db.execute('DELETE FROM display_metadata WHERE id=?', (key,))
    db.execute('DELETE FROM share_events WHERE owner=? OR recipient=?', (key, key))
    # Capture only paths owned by this installation before dropping the keys
    # and policy rows that identify them. Never sweep by filename prefix.
    bases = {policy(db, key)[0]} if document_state(db, key)['latest'] else set()
    bases.update(r[0] for r in db.execute('SELECT base FROM retired_stores WHERE id=?', (key,)))
    protected = db.execute('SELECT retired_base FROM document_keys WHERE id=?', (key,)).fetchone()
    epochs = set()
    if protected:
        epochs.add(document_epoch(db, key))
        bases = {protected[0]} if protected[0] is not None else set()
    if db.execute('SELECT 1 FROM document_builds WHERE id=?', (key,)).fetchone():
        epochs.add(0)
    row = db.execute('SELECT retired,building FROM document_epochs WHERE id=?', (key,)).fetchone()
    if row:
        epochs.update(n for n in row if n is not None)
    names = {epoch_root(Path('.'), key, e).name for e in epochs}
    names.update(store_root(Path('.'), key, b).name if b else 'documents-' + key for b in bases)
    for name in names:
        path = root / name
        try:
            st = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or path.is_mount():
            raise RuntimeError('unsafe removal target')
        db.execute('INSERT INTO removed_stores VALUES (?,?,?,?)', (key, name, st.st_dev, st.st_ino))
    for table in ('settings', 'documents', 'quotas', 'resource_profiles', 'guest_stats', 'isolation_profiles',
                  'guest_history', 'restart_profiles', 'health_profiles', 'lifecycle_events', 'managed_apps', 'document_keys', 'document_builds', 'document_epochs',
                  'document_heads', 'document_schema_steps', 'retention', 'retired_stores', 'backups', 'backup_policy', 'backup_pins'):
        db.execute(f'DELETE FROM {table} WHERE id=?', (key,))


def collect_removed(root, key=None):
    removed = []
    with catalog(root) as db:
        rows = db.execute('SELECT * FROM removed_stores WHERE ? IS NULL OR id=?', (key, key)).fetchall()
        for owner, name, device, inode in rows:
            require_idle(db, owner)
            if (db.execute('SELECT id FROM installs WHERE id=? UNION SELECT id FROM retained_installs WHERE id=?',
                           (owner, owner)).fetchone() or not re.fullmatch(
                    rf'(?:documents-{owner}|history-{owner}-[0-9]+|sealed-{owner}(?:-[0-9]+)?)', name)):
                raise RuntimeError('unsafe removal record')
            path = root / name
            try:
                st = path.lstat()
            except FileNotFoundError:
                pass
            else:
                if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or path.is_mount()
                        or (st.st_dev, st.st_ino) != (device, inode)):
                    raise RuntimeError('unsafe removed store')
                shutil.rmtree(path)
                removed.append(name)
            sync_directory(root)
            db.execute('DELETE FROM removed_stores WHERE id=? AND name=?', (owner, name))
    return dict(removed=removed)


def uninstall(root, key, revision, *, delete_data=False):
    with catalog(root) as db:
        row = selected(db, key, revision)
        require_idle(db, key)
        if os.getenv('OZMA_NATIVE_INSTALL') == '1' and not delete_data:
            db.commit()
            manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
            return json.loads(subprocess.check_output(
                [manager, 'lifecycle', root, 'uninstall-retain', key, str(revision), row['generation'], row['digest']], timeout=10))
        db.execute('DELETE FROM managed_apps WHERE id=?', (key,))
        if delete_data:
            queue_removal(db, root, key)
        else:
            audit_invalidations(db, key)
            db.execute('INSERT INTO retained_installs VALUES (?,?,?,?)',
                       (key, revision + 1, row['generation'], row['digest']))
        db.execute('DELETE FROM grants WHERE owner=? OR recipient=?', (key, key))
        db.execute('DELETE FROM installs WHERE id=?', (key,))
    if delete_data:
        collect_removed(root, key)
    return dict(id=key, revision=revision + 1, retained=not delete_data)


def purge(root, key, revision):
    with catalog(root) as db:
        retained_install(db, key, revision)
        require_idle(db, key)
        queue_removal(db, root, key)
        db.execute('DELETE FROM retained_installs WHERE id=?', (key,))
    return collect_removed(root, key)


def reinstall(root, key, revision, source, generation, digest):
    return select(root, key=key, revision=revision, source=source, generation=generation,
                  digest=digest, reattach=True)


def select(root, *, source=None, generation=None, digest=None, key=None, revision=None, reattach=False, metadata=None):
    """Install, update or explicitly reapprove the retained previous generation."""
    with catalog(root) as db, tempfile.TemporaryDirectory(dir=root) as tmp:
        trial_epoch(db)
        if metadata is not None:
            if key or reattach:
                raise ValueError('metadata requires fresh install')
            validator = runpy.run_path(str(Path(__file__).with_name('appimage_metadata.py')))
            with Path(metadata).open('rb') as stream:
                details = validator['validate'](stream.read(validator['MAX_SIDECAR']+1))
        if reattach:
            saved = retained_install(db, key, revision)
            require_idle(db, key)
            if source is None or (generation, digest) != (saved['generation'], saved['digest']):
                raise ValueError('reinstall approval mismatch')
            if (root / (generation + '.pack')).exists():
                with tempfile.TemporaryDirectory(dir=tmp) as check:
                    verify(source, generation, digest, Path(check))
            prior = None
        else:
            prior = selected(db, key, revision) if key else None
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        if not re.fullmatch('[0-9a-f]{64}', generation or ''):
            raise ValueError('invalid generation')
        path = root / (generation + '.pack')
        if source is None:
            if not prior or (generation, digest) != (prior['previous_generation'], prior['previous_digest']):
                raise ValueError('rollback approval mismatch')
        elif not path.exists():
            with Package.open(source) as pack:
                if pack.head != generation:
                    raise ValueError('source generation mismatch')
                pack.standalone(Path(tmp) / 'snapshot')
            stage = Path(tmp) / 'snapshot'
            verify(stage, generation, digest, Path(tmp))
            stage.chmod(0o400)
            with stage.open('rb') as f:
                os.fsync(f.fileno())
            os.link(stage, path)
            st = path.stat()
            with path.open('rb') as stream:
                fingerprint = hashlib.file_digest(stream, 'sha256').hexdigest()
            db.execute('INSERT OR REPLACE INTO managed_packs VALUES (?,?,?,?)',
                       (generation, st.st_dev, st.st_ino, fingerprint))
        if not (Path(tmp) / 'snapshot').exists():
            verify(path, generation, digest, Path(tmp))
        fd = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        if (reattach or prior) and os.getenv('OZMA_NATIVE_INSTALL') == '1':
            if prior and generation == prior['generation']:
                raise ValueError('already selected')
            # Publish only the verified pack here. All grant and selection changes
            # belong to the same Rust transaction, including the audit events.
            db.commit()
            manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
            operation = 'reinstall' if reattach else ('rollback' if source is None else 'update')
            return json.loads(subprocess.check_output(
                [manager, 'lifecycle', root, operation, key, str(revision), generation, digest], timeout=10))
        if reattach:
            db.execute('INSERT INTO installs VALUES (?,?,?,?,NULL,NULL)', (key, revision + 1, generation, digest))
            db.execute('DELETE FROM retained_installs WHERE id=?', (key,))
        elif prior:
            if generation == prior['generation']:
                raise ValueError('already selected')
            audit_invalidations(db, key)
            db.execute('DELETE FROM managed_apps WHERE id=?', (key,))
            db.execute('DELETE FROM grants WHERE owner=? OR recipient=?', (key, key))
            db.execute('''UPDATE installs SET revision=revision+1, previous_generation=generation,
                          previous_digest=digest, generation=?, digest=? WHERE id=?''',
                       (generation, digest, key))
        elif os.getenv('OZMA_NATIVE_INSTALL') == '1':
            # Publish the verified package first. Rust checks it again under the
            # catalog lock before making a new installation visible.
            db.commit()
            manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
            body = json.dumps(details).encode() if metadata is not None else None
            return json.loads(subprocess.check_output(
                [manager, 'select-fresh', root, generation, digest, *(['-'] if body else [])],
                input=body, timeout=10))
        else:
            key = secrets.token_hex(16)
            if metadata is not None:
                db.execute('INSERT INTO display_metadata VALUES(?,?,?)', (key, generation, json.dumps(details)))
            db.execute('INSERT INTO installs VALUES (?,1,?,?,NULL,NULL)', (key, generation, digest))
        return dict(db.execute('SELECT * FROM installs WHERE id=?', (key,)).fetchone())


def collect_packages(root, apply=False):
    with catalog(root) as db:
        if apply:
            trial_epoch(db)
        if apply and db.execute('SELECT 1 FROM running').fetchone():
            raise RuntimeError('catalog busy')
        candidates = db.execute('''SELECT * FROM managed_packs AS p WHERE NOT EXISTS (
            SELECT 1 FROM installs AS i WHERE p.generation=i.generation OR p.generation=i.previous_generation)
            ORDER BY generation''').fetchall()
        eligible, skipped = [], []
        eligible_bytes = 0
        for generation, device, inode, digest in candidates:
            if not re.fullmatch('[0-9a-f]{64}', generation):
                raise ValueError('invalid managed generation')
            path = root / (generation + '.pack')
            try:
                st = path.lstat()
            except FileNotFoundError:
                if apply:
                    db.execute('DELETE FROM managed_packs WHERE generation=?', (generation,))
                continue
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid()
                    or (st.st_dev, st.st_ino) != (device, inode)):
                skipped.append(generation)
                continue
            with path.open('rb') as stream:
                if hashlib.file_digest(stream, 'sha256').hexdigest() != digest:
                    skipped.append(generation)
                    continue
            eligible.append(generation)
            eligible_bytes += st.st_size
            if apply:
                path.unlink()
                db.execute('DELETE FROM managed_packs WHERE generation=?', (generation,))
        if apply:
            sync_directory(root)
        return dict(applied=apply, generations=eligible, eligible_bytes=eligible_bytes, skipped=skipped)


def document_revision(db, key):
    row = db.execute('SELECT revision FROM documents WHERE id=?', (key,)).fetchone()
    return row[0] if row else 0


def document_state(db, key):
    head = db.execute('SELECT latest,version FROM document_heads WHERE id=?', (key,)).fetchone()
    return dict(current=document_revision(db, key), latest=head[0] if head else 0,
                version=head[1] if head else 0)


def policy(db, key):
    row = db.execute('SELECT base,keep FROM retention WHERE id=?', (key,)).fetchone()
    return tuple(row) if row else (0, 0)


def store_root(root, key, base):
    if not re.fullmatch('[0-9a-f]{32}', key) or base < 0:
        raise ValueError('invalid store identity')
    return root / f'history-{key}-{base}' if base else root


def epoch_root(root, key, epoch):
    store_root(root, key, 0)
    if epoch < 0:
        raise ValueError('invalid document epoch')
    return root / (f'sealed-{key}-{epoch}' if epoch else f'sealed-{key}')


def document_epoch(db, key):
    row = db.execute('SELECT epoch FROM document_epochs WHERE id=?', (key,)).fetchone()
    return row[0] if row else 0


def document_context(key, epoch):
    # Epoch zero preserves the wrapping format of existing encrypted stores.
    return ('document-key', key, epoch) if epoch else ('document-key', key)


def document_location(db, root, key, base):
    path = store_root(root, key, base)
    row = db.execute('SELECT wrapped FROM document_keys WHERE id=?', (key,)).fetchone()
    if not row:
        if document_epoch(db, key) or (root / ('sealed-' + key)).exists():
            raise RuntimeError('missing document key selection')
        return path
    if not db.cipher:
        raise ValueError('encrypted catalog required')
    epoch = document_epoch(db, key)
    secret = unseal(db, row[0], *document_context(key, epoch))
    return (store_root(epoch_root(root, key, epoch), key, base), store_key(secret, base))


def store_key(secret, base):
    # Local revision numbers restart after compaction. Scope keys to that range.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f'ozma-documents-v1:{base}'.encode()).derive(secret)


def encrypt_documents(root, key, revision, *, rotate_epoch=None):
    # Drain any prior plaintext compaction retirements before changing roots.
    with catalog(root) as db:
        selected(db, key, revision)
        store_root(root, key, 0)
    collect_retired(root, key)
    parent = root / ('sealed-' + key)
    # Mark an unselected output before creating it. Only these marked builds
    # can be discarded if rename succeeded but SQLite publication did not.
    with catalog(root) as db:
        selected(db, key, revision)
        if not db.cipher:
            raise ValueError('encrypt catalog first')
        encrypted = db.execute('SELECT 1 FROM document_keys WHERE id=?', (key,)).fetchone()
        if rotate_epoch is not None:
            if not encrypted or document_epoch(db, key) != rotate_epoch:
                raise ValueError('missing encryption or stale document epoch')
            parent = epoch_root(root, key, rotate_epoch + 1)
            db.execute('INSERT OR IGNORE INTO document_epochs VALUES (?,?,NULL,NULL)', (key, rotate_epoch))
            if parent.exists() and not db.execute('SELECT 1 FROM document_epochs WHERE id=? AND building=?',
                                                  (key, rotate_epoch + 1)).fetchone():
                raise RuntimeError('unexpected rotation destination')
            db.execute('UPDATE document_epochs SET building=? WHERE id=?', (rotate_epoch + 1, key))
        elif not encrypted:
            if parent.exists() and not db.execute('SELECT 1 FROM document_builds WHERE id=?', (key,)).fetchone():
                raise RuntimeError('unselected sealed store; inspect before migration')
            db.execute('INSERT OR IGNORE INTO document_builds VALUES (?)', (key,))
    with catalog(root) as db:
        selected(db, key, revision)
        if not db.cipher:
            raise ValueError('encrypt catalog first')
        if db.execute('SELECT 1 FROM retired_stores WHERE id=?', (key,)).fetchone():
            raise RuntimeError('retry after compaction')
        if db.execute('SELECT 1 FROM running').fetchone() or db.execute('SELECT 1 FROM pending_save').fetchone():
            raise RuntimeError('catalog busy')
        state = document_state(db, key)
        base, _ = policy(db, key)
        source = store_root(root, key, base)
        if rotate_epoch is not None:
            if document_epoch(db, key) != rotate_epoch:
                raise ValueError('stale document epoch')
            source = document_location(db, root, key, base)
        if rotate_epoch is None and db.execute('SELECT 1 FROM document_keys WHERE id=?', (key,)).fetchone():
            location = document_location(db, root, key, base)
            if state['latest']:
                document_store(location, key, state['latest'] - base)
        else:
            secret = secrets.token_bytes(32)
            derived = store_key(secret, base)
            if parent.exists():
                if rotate_epoch is None and not db.execute('SELECT 1 FROM document_builds WHERE id=?', (key,)).fetchone():
                    raise RuntimeError('missing migration marker')
                shutil.rmtree(parent)
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                dest = store_root(Path(tmp), key, base)
                dest.mkdir(mode=0o700, exist_ok=True)
                for local in range(1, state['latest'] - base + 1):
                    data = document_store(source, key, local)
                    written = int(document_store((dest, derived), key, local - 1, secrets.token_hex(16), data))
                    if written != local or document_store((dest, derived), key, local) != data:
                        raise RuntimeError('document encryption verification failed')
                for directory in (dest, Path(tmp)):
                    sync_directory(directory)
                os.rename(tmp, parent)
                sync_directory(root)
            context = document_context(key, 0 if rotate_epoch is None else rotate_epoch + 1)
            db.execute('INSERT OR REPLACE INTO document_keys VALUES (?,?,?)',
                       (key, seal(db.cipher, secret, *context), base if rotate_epoch is None else None))
            if rotate_epoch is not None:
                db.execute('UPDATE document_epochs SET retired=epoch, epoch=epoch+1, building=NULL WHERE id=?', (key,))
            db.execute('DELETE FROM document_builds WHERE id=?', (key,))
        epoch = document_epoch(db, key)
    collect_retired(root, key)
    return dict(encrypted=True, epoch=epoch, revisions=state['latest'] - base)


def sync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def collect_retired(root, key):
    # Only committed retirements can be removed. Interrupted deletion is retryable.
    with catalog(root) as db:
        active, _ = policy(db, key)
        protected = db.execute('SELECT retired_base FROM document_keys WHERE id=?', (key,)).fetchone()
        if protected and protected[0] is not None:
            base = protected[0]
            location = document_location(db, root, key, active)
            latest = document_state(db, key)['latest']
            if latest:
                document_store(location, key, latest - active)
            path = store_root(root, key, base) if base else root / f'documents-{key}'
            if path.exists():
                shutil.rmtree(path)
            db.execute('UPDATE document_keys SET retired_base=NULL WHERE id=?', (key,))
        if protected:
            epoch = document_epoch(db, key)
            retired = db.execute('SELECT retired FROM document_epochs WHERE id=?', (key,)).fetchone()
            if retired and retired[0] is not None:
                if retired[0] != epoch - 1:
                    raise RuntimeError('invalid retired epoch')
                location = document_location(db, root, key, active)
                latest = document_state(db, key)['latest']
                if latest:
                    document_store(location, key, latest - active)
                old = epoch_root(root, key, retired[0])
                if old.exists():
                    shutil.rmtree(old)
                    sync_directory(root)
                db.execute('UPDATE document_epochs SET retired=NULL WHERE id=?', (key,))
            root = epoch_root(root, key, epoch)
        for (base,) in db.execute('SELECT base FROM retired_stores WHERE id=?', (key,)).fetchall():
            if base >= active:
                raise RuntimeError('invalid retired store')
            path = store_root(root, key, base) if base else root / f'documents-{key}'
            try:
                shutil.rmtree(path)
            except FileNotFoundError:
                pass
            db.execute('DELETE FROM retired_stores WHERE id=? AND base=?', (key, base))


def retain(root, key, revision, version=None, keep=None):
    with catalog(root) as db:
        selected(db, key, revision)
        state = document_state(db, key)
        base, limit = policy(db, key)
        if keep is not None:
            if version != state['version'] or not 0 <= keep <= 64:
                raise ValueError('stale version or invalid retention limit')
            limit = keep
        if db.execute('SELECT 1 FROM running').fetchone() or db.execute('SELECT 1 FROM pending_save').fetchone():
            raise RuntimeError('catalog guest budget occupied or recovery pending')
        latest = state['latest']
        target = latest - limit if limit else base
        deferred = target > base and state['current'] <= target
        if target > base and not deferred:
            source = document_location(db, root, key, base)
            destination = document_location(db, root, key, target)
            dest = destination[0] if isinstance(destination, tuple) else destination
            # A failed build is never selected. Discard its private staging tree on retry.
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(mode=0o700)
            for local in range(1, limit + 1):
                data = document_store(source, key, target + local - base)
                written = int(document_store(destination, key, local - 1, secrets.token_hex(16), data))
                if written != local or document_store(destination, key, local) != data:
                    raise RuntimeError('document compaction verification failed')
            for directory in (dest, dest.parent):
                sync_directory(directory)
            db.execute('INSERT INTO retired_stores VALUES (?,?)', (key, base))
            base = target
        db.execute('INSERT OR REPLACE INTO retention VALUES (?,?,?)', (key, base, limit))
    collect_retired(root, key)
    return dict(keep=limit, pruned_through=base, deferred=deferred)


def history(root, key, revision, after=0):
    with catalog(root) as db:
        selected(db, key, revision)
        state = document_state(db, key)
        base, keep = policy(db, key)
        if after == 0:
            after = base
        if not base <= after <= state['latest']:
            raise ValueError('invalid history cursor')
        entries = []
        if after < state['latest']:
            page = json.loads(document_store(document_location(db, root, key, base), key, after - base, 'history'))
            # A put can survive a crash before catalog publication. Only expose
            # revisions already committed in SQLite. Each store has one item.
            for entry in page['entries']:
                entry['revision'] += base
                if entry['revision'] > state['latest']:
                    break
                if entry['item'] != 'documents' or entry['revision'] != after + 1:
                    raise RuntimeError('unexpected document history')
                entries.append(dict(revision=entry['revision'], sha256=entry['digest'],
                                    encoded_bytes=entry['bytes']))
                after += 1
            if not entries:
                raise RuntimeError('missing document history')
        return dict(**state, keep=keep, pruned_through=base, entries=entries,
                    next_cursor=after if after < state['latest'] else None)


def quota_policy(db, key):
    row = db.execute('SELECT epoch,kib FROM quotas WHERE id=?', (key,)).fetchone()
    return (row[0], row[1] * 1024) if row else (0, 65536)


def check_capacity(db, key, used):
    if used > quota_policy(db, key)[1]:
        raise ValueError('document quota exceeded')


def storage_usage(root, key, revision, epoch=None, kib=None):
    with catalog(root) as db:
        selected(db, key, revision)
        state = document_state(db, key)
        base, keep = policy(db, key)
        current_epoch, limit = quota_policy(db, key)
        files = read_documents(root, key, state['current'], db)
        used = sum(map(len, files.values()))
        if kib is not None:
            if epoch != current_epoch:
                raise ValueError('stale quota epoch')
            if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
                raise RuntimeError('installation in use')
            if not 16 <= kib <= 256 or kib * 1024 < used:
                raise ValueError('invalid quota or below current usage')
            current_epoch += 1
            limit = kib * 1024
            db.execute('INSERT OR REPLACE INTO quotas VALUES (?,?,?)', (key, current_epoch, kib))
        location = document_location(db, root, key, base)
        encrypted = isinstance(location, tuple)
        directory = (location[0] if encrypted else location) / ('documents-' + key) / 'blobs'
        blob_bytes = 0
        if directory.exists():
            with os.scandir(directory) as blobs:
                blob_bytes = sum(entry.stat(follow_symlinks=False).st_size for entry in blobs
                                 if entry.is_file(follow_symlinks=False))
        backups, stored = db.execute('SELECT count(*),coalesce(sum(length(data)),0) FROM backups WHERE id=?',
                                     (key,)).fetchone()
        incoming, shared = resolve_shares(db, root, key, revision, enforce=False)
        return dict(epoch=current_epoch, quota_bytes=limit, used_bytes=used, available_bytes=limit-used,
                    incoming_grants=len(incoming), shared_bytes=sum(map(len, shared.values())),
                    shared_limit_bytes=SHARED_LIMIT,
                    entries=len(files), entry_limit=32, settings_bytes=len(private_settings(db, key)[1]),
                    current=state['current'], retained_revisions=state['latest']-base, keep=keep,
                    store_blob_bytes=blob_bytes, encrypted_documents=encrypted,
                    backup_count=backups, backup_storage_bytes=stored)


def restore(root, key, revision, version, target):
    with catalog(root) as db:
        selected(db, key, revision)
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        state = document_state(db, key)
        if version != state['version']:
            raise ValueError('stale document version')
        if not policy(db, key)[0] < target <= state['latest']:
            raise ValueError('unknown document revision')
        # Verify the exact blob and snapshot structure before changing selection.
        files = read_documents(root, key, target, db)
        check_capacity(db, key, sum(map(len, files.values())))
        if target != state['current']:
            base, _ = policy(db, key)
            location = document_location(db, root, key, base)
            advance_grants(db, key, document_store(location, key, state['current'] - base),
                           document_store(location, key, target - base))
            db.execute('UPDATE documents SET revision=? WHERE id=?', (target, key))
            db.execute('UPDATE document_heads SET version=version+1 WHERE id=?', (key,))
        return document_state(db, key)


def document_store(root, key, revision, token='read', data=b''):
    manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
    operation = 'documents'
    if isinstance(root, tuple):
        root, secret = root
        operation = 'sealed-documents'
        data = secret + data
    return subprocess.check_output([manager, operation, root, key, str(revision), token], input=data)


def read_documents(root, key, revision, db=None, metadata=None):
    if not revision:
        return {}
    if db is None:
        with sqlite3.connect(root / 'catalog.sqlite', factory=CatalogConnection) as reader:
            reader.execute('BEGIN')
            unlock(reader, root)
            return read_documents(root, key, revision, reader, metadata)
    base, _ = policy(db, key)
    if revision <= base:
        raise ValueError('document revision pruned')
    files = {}
    for line in document_store(document_location(db, root, key, base), key, revision - base).decode('ascii').splitlines():
        name, data, *attrs = line.split(':')
        if attrs and metadata is not None:
            metadata[name] = ':'.join(attrs)
        files[name] = bytes.fromhex(data)
    return files


BACKUP_LIMIT = 8


def remember_backup(db, key, revision, previous, snapshot):
    # Detect the helper's final rename. Never open guest databases on the host.
    def rows(data):
        return dict(line.split(b':', 1) for line in data.splitlines())
    if b'backup-stage:' not in previous or b'backup.db:' not in snapshot:
        return
    before, after = rows(previous), rows(snapshot)
    stage = before.pop(b'backup-stage', None)
    if not stage:
        return
    before[b'backup.db'] = stage
    if before != after or any(name + suffix in after for name in (b'backup-stage', b'backup.db')
                              for suffix in (b'-journal', b'-wal', b'-shm')):
        return
    data = bytes.fromhex(stage.split(b':', 1)[0].decode('ascii'))
    if len(data) < 512 or not data.startswith(b'SQLite format 3\0') or data[18:20] != b'\x01\x01':
        return
    page = int.from_bytes(data[16:18], 'big')
    if page == 1:
        page = 65536
    if page < 512 or page & (page - 1) or len(data) % page:
        return
    digest = hashlib.sha256(data).hexdigest()
    protected = seal(db.cipher, data, 'backup', key, revision, digest)
    db.execute('INSERT INTO backups VALUES (?,?,?,?)', (key, revision, digest, protected))
    prune_backups(db, key, backup_policy(db, key)['keep'])


def backup_policy(db, key):
    row = db.execute('SELECT epoch,keep,source FROM backup_policy WHERE id=?', (key,)).fetchone()
    return dict(row) if row else dict(epoch=0, keep=BACKUP_LIMIT, source=None)


def prune_backups(db, key, keep):
    db.execute('''DELETE FROM backups WHERE id=? AND point NOT IN
                  (SELECT point FROM backups WHERE id=? ORDER BY point DESC LIMIT ?)
                  AND point NOT IN (SELECT point FROM backup_pins WHERE id=?)''',
               (key, key, keep, key))


def configure_backups(root, key, revision, epoch, *, keep=None, source=None, point=None, pin=False):
    with catalog(root) as db:
        selected(db, key, revision)
        policy = backup_policy(db, key)
        if policy['epoch'] != epoch:
            raise ValueError('stale backup policy')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        if point is None:
            if keep is None or not 1 <= keep <= 32:
                raise ValueError('invalid backup limit')
            if source is not None and (not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', source)
                                       or source.startswith(('backup.db', 'backup-stage'))):
                raise ValueError('invalid backup source')
            policy.update(keep=keep, source=source)
        else:
            if not db.execute('SELECT 1 FROM backups WHERE id=? AND point=?', (key, point)).fetchone():
                raise ValueError('unknown backup')
            if pin:
                db.execute('INSERT OR IGNORE INTO backup_pins VALUES (?,?)', (key, point))
                if db.execute('SELECT count(*) FROM backup_pins WHERE id=?', (key,)).fetchone()[0] > 8:
                    raise ValueError('backup pin limit')
            else:
                db.execute('DELETE FROM backup_pins WHERE id=? AND point=?', (key, point))
        policy['epoch'] += 1
        db.execute('INSERT OR REPLACE INTO backup_policy VALUES (?,?,?,?)',
                   (key, policy['epoch'], policy['keep'], policy['source']))
        prune_backups(db, key, policy['keep'])
        return policy


def backups(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        entries = db.execute('''SELECT point, digest AS sha256, length(data)-? AS bytes,
                                point IN (SELECT point FROM backup_pins WHERE id=?) AS pinned
                                FROM backups WHERE id=? ORDER BY point DESC''', (28 if db.cipher else 0, key, key))
        return dict(version=document_state(db, key)['version'], **backup_policy(db, key),
                    entries=[dict(row) for row in entries])


def finish_restore(db, root, pending):
    key = pending['id']
    snapshot = unseal(db, pending['snapshot'], 'restore', key, pending['request'])
    publish_documents(db, root, key, pending['request'], snapshot)
    grant_row = db.execute('''SELECT g.* FROM pending_share p JOIN grants g USING(grant_id)
                              WHERE p.request=?''', (pending['request'],)).fetchone()
    if grant_row:
        audit_share(db, 'save', grant_row)
        db.execute('DELETE FROM pending_share WHERE request=?', (pending['request'],))
    db.execute('DELETE FROM pending_restore WHERE id=?', (key,))


def restore_backup(root, key, revision, version, target):
    with catalog(root) as db:
        selected(db, key, revision)
        state = document_state(db, key)
        if state['version'] != version:
            raise ValueError('stale document version')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        row = db.execute('SELECT * FROM backups WHERE id=? AND point=?', (key, target)).fetchone()
        data = unseal(db, row['data'], 'backup', key, target, row['digest']) if row else None
        if not row or hashlib.sha256(data).hexdigest() != row['digest']:
            raise ValueError('missing or damaged backup')
        attrs = {}
        files = read_documents(root, key, state['current'], db, attrs)
        if any(name in files for name in ('backup.db/', 'backup.db-wal', 'backup.db-shm',
                                          'backup.db-journal', 'backup-stage', 'backup-stage-wal',
                                          'backup-stage-shm', 'backup-stage-journal')):
            raise ValueError('backup path or sidecar conflict')
        files['backup.db'] = data
        check_capacity(db, key, sum(map(len, files.values())))
        if len(files) > 32:
            raise ValueError('document quota exceeded')
        snapshot = ''.join(f'{k}:{files[k].hex()}' + (':' + attrs[k] if k in attrs else '')
                           + '\n' for k in sorted(files)).encode('ascii')
        request = secrets.token_hex(16)
        db.execute('INSERT INTO pending_restore VALUES (?,?,?)',
                   (key, request, seal(db.cipher, snapshot, 'restore', key, request)))
    # Opening the catalog completes the durable request, including after a restart.
    with catalog(root) as db:
        return document_state(db, key)


def publish_documents(db, root, key, request, snapshot):
    check_capacity(db, key, snapshot_bytes(snapshot))
    state = document_state(db, key)
    prior = state['current']
    base, _ = policy(db, key)
    root = document_location(db, root, key, base)
    previous = document_store(root, key, prior - base) if prior else b''
    if snapshot != previous:
        new = base + int(document_store(root, key, state['latest'] - base, request, snapshot))
        if new != state['latest'] + 1:
            raise RuntimeError('unexpected document revision')
        remember_backup(db, key, new, previous, snapshot)
        advance_grants(db, key, previous, snapshot)
        db.execute('INSERT OR REPLACE INTO documents VALUES (?,?)', (key, new))
        db.execute('INSERT OR REPLACE INTO document_heads VALUES (?,?,?)',
                   (key, new, state['version'] + 1))


def finish_save(db, root, key, token):
    pending = db.execute('SELECT * FROM pending_save WHERE token=?', (token,)).fetchone()
    if pending:
        snapshot = unseal(db, pending['snapshot'], 'save', key, token, pending['request'])
        publish_documents(db, root, key, pending['request'], snapshot)
        value = db.execute('SELECT value FROM pending_settings WHERE token=?', (token,)).fetchone()
        if value:
            data = unseal(db, value[0], 'pending', key, token, pending['request'])
            if private_settings(db, key)[1] != data:
                write_settings(db, key, data)
        db.execute('DELETE FROM pending_settings WHERE token=?', (token,))
        db.execute('DELETE FROM pending_save WHERE token=?', (token,))


def snapshot_bytes(snapshot):
    return sum(len(line.split(b':', 2)[1]) // 2 for line in snapshot.splitlines())


def save_live(root, key, revision, token, snapshot, settings=None):
    if settings is not None and len(settings) > 4096:
        raise ValueError('settings over budget')
    # Persist the exact replay request before crossing the SQLite/OzmaFS boundary.
    for prepare in (True, False):
        with catalog(root) as db:
            if not db.execute('SELECT 1 FROM running WHERE id=? AND revision=? AND token=?',
                              (key, revision, token)).fetchone():
                raise RuntimeError('guest ownership changed')
            selected(db, key, revision)
            if prepare:
                check_capacity(db, key, snapshot_bytes(snapshot))
                request = secrets.token_hex(16)
                db.execute('INSERT INTO pending_save VALUES (?,?,?)',
                           (token, request, seal(db.cipher, snapshot, 'save', key, token, request)))
                if settings is not None:
                    db.execute('INSERT INTO pending_settings VALUES (?,?)',
                               (token, seal(db.cipher, settings, 'pending', key, token, request)))
            else:
                finish_save(db, root, key, token)


def isolation_state(db, key):
    row = db.execute('SELECT epoch,priority,swap_mib FROM isolation_profiles WHERE id=?', (key,)).fetchone()
    return dict(row) if row else dict(epoch=0, priority='normal', swap_mib=None)


def isolation(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return isolation_state(db, key)


def set_isolation(root, key, revision, epoch, priority, swap_mib):
    with catalog(root) as db:
        selected(db, key, revision)
        if type(epoch) is not int or epoch != isolation_state(db, key)['epoch']:
            raise ValueError('stale isolation epoch')
        if not isinstance(priority, str) or priority not in groups['WEIGHTS']:
            raise ValueError('invalid priority')
        if swap_mib is not None and (type(swap_mib) is not int or swap_mib not in (0, 128, 256)):
            raise ValueError('invalid swap limit')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        db.execute('INSERT OR REPLACE INTO isolation_profiles VALUES (?,?,?,?)', (key, epoch+1, priority, swap_mib))
        return isolation_state(db, key)


def resource_profile(db, key):
    row = db.execute('SELECT epoch,memory_mib,vcpus FROM resource_profiles WHERE id=?', (key,)).fetchone()
    return dict(row) if row else dict(epoch=0, memory_mib=512, vcpus=1)


def resources(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return resource_profile(db, key)


def set_resources(root, key, revision, epoch, memory_mib, vcpus):
    with catalog(root) as db:
        selected(db, key, revision)
        if epoch != resource_profile(db, key)['epoch']:
            raise ValueError('stale resource epoch')
        if type(memory_mib) is not int or memory_mib not in (512, 768, 1024) or type(vcpus) is not int or vcpus not in (1, 2):
            raise ValueError('invalid resource profile')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        db.execute('INSERT OR REPLACE INTO resource_profiles VALUES (?,?,?,?)', (key, epoch+1, memory_mib, vcpus))
        return resource_profile(db, key)


def host_available_mib():
    try:
        text = Path('/proc/meminfo').read_text(encoding='ascii')
    except (OSError, UnicodeError):
        return None
    match = re.search(r'^MemAvailable:[ \t]+([0-9]+)[ \t]+kB$', text, re.MULTILINE)
    return int(match[1]) // 1024 if match else None


def set_pressure(root, epoch, cpu=None, memory=None, io=None, cgroup_margin=None):
    for value in (cpu, memory, io):
        if value is not None and (type(value) is not int or not 0 <= value <= 10000):
            raise ValueError('invalid pressure limit')
    if cgroup_margin is not None and (type(cgroup_margin) is not int or not 0 <= cgroup_margin < 2**31):
        raise ValueError('invalid cgroup margin')
    with catalog(root) as db:
        state = budget_state(db)
        if epoch != state['epoch']:
            raise ValueError('stale budget epoch')
        if state['used']:
            raise RuntimeError('catalog busy')
        db.execute('INSERT OR REPLACE INTO pressure_policy VALUES(1,?,?,?,?)', (cpu, memory, io, cgroup_margin))
        db.execute('UPDATE guest_budget SET epoch=epoch+1')
        return budget_state(db)


def check_pressure(state, memory_mib):
    limits, sample = state['pressure_limits'], state['pressure']
    for name in ('cpu', 'memory', 'io'):
        value = sample[name + '_some_bp']
        if limits.get(name) is not None and (value is None or value > limits[name]):
            raise RuntimeError(f'excessive or unknown {name} pressure')
    margin = limits.get('cgroup_margin')
    if margin is not None and sample['cgroup_status'] != 'unlimited':
        available = sample['cgroup_available_mib']
        if available is None or available < state['memory_mib'] + memory_mib + margin:
            raise RuntimeError('insufficient or unknown cgroup memory')


def budget_state(db):
    limits = db.execute('SELECT cpu,memory,io,cgroup_margin FROM pressure_policy').fetchone()
    epoch, slots, headroom = db.execute('SELECT epoch,slots,headroom_mib FROM guest_budget WHERE singleton=1').fetchone()
    held = [dict(row) for row in db.execute('SELECT slot,id,revision FROM running ORDER BY slot')]
    used = len(held)
    # Active profiles are immutable until exact stop recovery releases the hold.
    profiles = [resource_profile(db, row['id']) for row in held]
    return dict(epoch=epoch, slots=slots, used=used, available=slots-used, guests=held,
                headroom_mib=headroom, host_available_mib=host_available_mib(),
                pressure_limits=dict(limits) if limits else {}, pressure=sample_pressure(),
                memory_mib=sum(p['memory_mib'] for p in profiles), cpu_millis=sum(p['vcpus']*1000 for p in profiles),
                max_memory_mib=512*slots, max_cpu_millis=1000*slots)


def budget(root):
    with catalog(root) as db:
        return budget_state(db)


def set_budget(root, epoch, slots, headroom_mib=None):
    with catalog(root) as db:
        state = budget_state(db)
        if epoch != state['epoch']:
            raise ValueError('stale budget epoch')
        if type(slots) is not int or not 1 <= slots <= 4:
            raise ValueError('guest budget requires 1 to 4 slots')
        if state['used'] or db.execute('SELECT 1 FROM pending_save').fetchone():
            raise RuntimeError('catalog busy')
        if headroom_mib is None:
            headroom_mib = state['headroom_mib']
        if type(headroom_mib) is not int or not 0 <= headroom_mib < 2**31:
            raise ValueError('invalid host memory headroom')
        db.execute('UPDATE guest_budget SET epoch=epoch+1, slots=?, headroom_mib=?', (slots, headroom_mib))
        return budget_state(db)


def record_sample(db, key, revision, leaf, termination='receipt'):
    stats = json.dumps(read_stats(leaf))
    controls = {}
    for name in ('cpu.max', 'cpu.weight', 'memory.high', 'memory.max', 'memory.swap.max', 'pids.max'):
        try:
            controls[name] = (leaf / name).read_text().strip()
        except OSError:
            controls[name] = None
    db.execute('INSERT OR REPLACE INTO guest_stats VALUES (?,?,?)', (key, revision, stats))
    control = db.execute('''SELECT execution_id,requested,started_at,ready_at,heartbeat_at,health_stop FROM running JOIN execution_control USING(token)
                            WHERE id=? AND revision=?''', (key, revision)).fetchone()
    db.execute('''INSERT INTO guest_history(id,revision,recovered,stats,controls,execution_id,stop_requested_at,
                                           started_at,ready_at,heartbeat_at,health_stop,termination) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
               (key, revision, int(time.time()), stats, json.dumps(controls), *(control or (None,) * 6), termination))
    db.execute('''DELETE FROM guest_history WHERE id=? AND seq IN
                  (SELECT seq FROM guest_history WHERE id=? ORDER BY seq DESC LIMIT -1 OFFSET 32)''', (key, key))


def telemetry_history(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return [dict(seq=row['seq'], revision=row['revision'], recovered=row['recovered'],
                     execution_id=row['execution_id'], stop_requested_at=row['stop_requested_at'],
                     started_at=row['started_at'], ready_at=row['ready_at'],
                     heartbeat_at=row['heartbeat_at'], health_stop=bool(row['health_stop']),
                     termination=row['termination'],
                     exit_code=row['exit_code'],
                     stats=json.loads(row['stats']), controls=json.loads(row['controls']))
                for row in db.execute('SELECT * FROM guest_history WHERE id=? ORDER BY seq DESC', (key,))]


def execution_phase(row):
    if row['requested'] is not None:
        return 'stopping'
    if row['ready_at'] is not None:
        return 'ready'
    return 'starting' if row['supervised'] and row['started_at'] is not None else 'running'


def event(db, key, execution, name):
    db.execute('INSERT INTO lifecycle_events VALUES(NULL,?,?,?,?)', (key, execution, time.time(), name))
    db.execute('''DELETE FROM lifecycle_events WHERE seq IN (SELECT seq FROM lifecycle_events
                  WHERE id=? ORDER BY seq DESC LIMIT -1 OFFSET 128)''', (key,))


def lifecycle_log(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return [dict(row) for row in db.execute('SELECT * FROM lifecycle_events WHERE id=? ORDER BY seq DESC', (key,))]


def health_state(db, key):
    row = db.execute('SELECT * FROM health_profiles WHERE id=?', (key,)).fetchone()
    if not row:
        return dict(epoch=0, interval=0, timeout=0, restart=False)
    return dict(epoch=row['epoch'], interval=row['interval'], timeout=row['timeout'], restart=bool(row['restart']))


def health_policy(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return health_state(db, key)


def set_health(root, key, revision, epoch, interval, timeout, restart=False):
    if (any(type(n) is not int for n in (epoch, interval, timeout)) or type(restart) is not bool or
            not (1 <= interval < timeout <= 60 or (interval == timeout == 0 and not restart))):
        raise ValueError('invalid heartbeat policy')
    with catalog(root) as db:
        selected(db, key, revision)
        if health_state(db, key)['epoch'] != epoch:
            raise ValueError('stale health epoch')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        db.execute('INSERT OR REPLACE INTO health_profiles VALUES(?,?,?,?,?)', (key, epoch+1, interval, timeout, restart))
        return health_state(db, key)


def health_status(row, policy):
    if not policy['interval']:
        return 'disabled'
    if row['requested'] is not None:
        return 'stopping'
    if row['heartbeat_at'] is None:
        return 'starting'
    age = time.time() - row['heartbeat_at']
    if age >= policy['timeout']:
        return 'unresponsive'
    return 'degraded' if age >= policy['interval'] else 'healthy'


def notify_heartbeat(root, key, token):
    with catalog(root) as db:
        row = db.execute('''SELECT * FROM running JOIN execution_control USING(token)
                            WHERE id=? AND token=? AND ready_at IS NOT NULL''', (key, token)).fetchone()
        if not row:
            raise RuntimeError('execution not ready')
        if health_status(row, health_state(db, key)) in ('degraded', 'unresponsive'):
            event(db, key, row['execution_id'], 'heartbeat-resumed')
        db.execute('UPDATE execution_control SET heartbeat_at=? WHERE token=?', (time.time(), token))


def notify_ready(root, key, revision, token):
    with catalog(root) as db:
        row = db.execute('SELECT execution_id,ready_at FROM execution_control WHERE token=?', (token,)).fetchone()
        now = time.time()
        changed = db.execute('''UPDATE execution_control SET ready_at=coalesce(ready_at,?),heartbeat_at=coalesce(heartbeat_at,?)
                                WHERE token=? AND supervised=1 AND started_at IS NOT NULL
                                AND token IN (SELECT token FROM running WHERE id=? AND revision=?)''',
                             (now, now, token, key, revision))
        if not changed.rowcount:
            raise RuntimeError('stale execution readiness notification')
        if row['ready_at'] is None:
            event(db, key, row['execution_id'], 'ready')


def wait_ready(root, key, revision, execution_id, timeout=10):
    if type(timeout) is not int or not 0 <= timeout <= 60:
        raise ValueError('timeout must be 0 to 60 seconds')
    deadline = time.monotonic() + timeout
    # Read fresh snapshots without retaining a lock while the guest publishes readiness.
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError('requires private locally owned catalog')
    db = sqlite3.connect((root / 'catalog.sqlite').resolve().as_uri() + '?mode=ro', uri=True,
                         timeout=0, factory=CatalogConnection)
    db.row_factory = sqlite3.Row
    try:
        while True:
            try:
                db.execute('BEGIN')
                unlock(db, root)
                row = db.execute('''SELECT requested,supervised,started_at,ready_at FROM running
                                    JOIN execution_control USING(token) WHERE id=? AND revision=? AND execution_id=?''',
                                 (key, revision, execution_id)).fetchone()
                if not row:
                    raise ValueError('stale execution')
                phase = execution_phase(row)
                if phase != 'starting':
                    return dict(execution_id=execution_id, status=phase, ready_at=row['ready_at'])
            except sqlite3.OperationalError as exc:
                if exc.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise
            finally:
                db.rollback()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return dict(execution_id=execution_id, status='timeout', ready_at=None)
            time.sleep(min(0.1, remaining))
    finally:
        db.close()


def executions(root, *, details=False):
    with catalog(root) as db:
        result = []
        for row in db.execute('''SELECT slot,id,revision,execution_id,requested,deadline,supervised,leaf,inode,started_at,ready_at,heartbeat_at,running.token
                                 FROM running JOIN execution_control USING(token)
                                 LEFT JOIN guest_groups USING(token) ORDER BY slot'''):
            stats = None
            if row['leaf']:
                leaf = Path(row['leaf'])
                try:
                    groups['verify'](leaf, row['inode'])
                    stats = read_stats(leaf)
                except (OSError, RuntimeError):
                    # A missing or replaced leaf must not hide other reservations.
                    pass
            result.append(dict(id=row['id'], revision=row['revision'], slot=row['slot'],
                               execution_id=row['execution_id'], constrained=bool(row['leaf']),
                               supervised=bool(row['supervised']), stats=stats,
                               started_at=row['started_at'], ready_at=row['ready_at'], phase=execution_phase(row),
                               health=health_status(row, health_state(db, row['id'])), heartbeat_at=row['heartbeat_at'],
                               deadline=row['deadline'], overdue=row['deadline'] is not None and time.time() >= row['deadline'],
                               stop_requested=row['requested'] is not None))
            if details:
                # Viewer mapping belongs to the desktop, independent of this hold.
                pending = db.execute('SELECT 1 FROM pending_save WHERE token=?', (row['token'],)).fetchone()
                result[-1].update(reservation='held', viewer_visibility='unknown', private_documents=dict(
                    guest_path='$HOME/Documents', selected_revision=document_revision(db, row['id']),
                    pending_save=pending is not None))
        return result


def request_stop(root, key, revision, execution_id, grace_seconds=3):
    if type(grace_seconds) is not int or not 1 <= grace_seconds <= 60:
        raise ValueError('grace period must be 1 to 60 seconds')
    with catalog(root) as db:
        row = db.execute('''SELECT supervised,leaf,inode FROM running JOIN execution_control USING(token)
                            LEFT JOIN guest_groups USING(token) WHERE id=? AND revision=? AND execution_id=?''',
                         (key, revision, execution_id)).fetchone()
        if not row:
            raise ValueError('stale execution')
        if not row['supervised'] or not row['leaf']:
            raise RuntimeError('requires supervised cgroup execution')
        groups['verify'](Path(row['leaf']), row['inode'])
        now = time.time()
        if db.execute('''UPDATE execution_control SET requested=coalesce(requested,?),deadline=coalesce(deadline,?),health_stop=0
                         WHERE execution_id=? AND (requested IS NULL OR health_stop=1)''',
                      (int(now), now + grace_seconds, execution_id)).rowcount:
            event(db, key, execution_id, 'stop-requested')
        deadline = db.execute('SELECT deadline FROM execution_control WHERE execution_id=?', (execution_id,)).fetchone()[0]
        return dict(execution_id=execution_id, stop_requested=True, deadline=deadline)


def force_stop(root, key, revision, execution_id):
    target = None
    try:
        with catalog(root, admission=True) as db:
            row = db.execute('''SELECT token,deadline,supervised,forced,leaf,inode FROM running
                                JOIN execution_control USING(token) LEFT JOIN guest_groups USING(token)
                                WHERE id=? AND revision=? AND execution_id=?''', (key, revision, execution_id)).fetchone()
            if not row:
                raise ValueError('stale execution')
            if not row['supervised'] or not row['leaf']:
                raise RuntimeError('requires supervised cgroup execution')
            if row['deadline'] is None or time.time() < row['deadline']:
                raise RuntimeError('stop deadline has not elapsed')
            if row['forced'] is not None:
                return dict(execution_id=execution_id, forced=True)
            token = row['token']
            if (root / (token + '.stopped')).exists():
                raise RuntimeError('stop receipt already present; recover instead')
            target = groups['kill_target'](Path(row['leaf']), row['inode'], token)
            # Persist authorization and evidence that the manager entered the group before
            # the irreversible write. Recovery can distinguish a lost reply from startup.
            db.execute('UPDATE execution_control SET force_intent=? WHERE token=?', (int(time.time()), token))
        with catalog(root, admission=True) as db:
            if not db.execute('SELECT 1 FROM running WHERE token=?', (token,)).fetchone():
                raise ValueError('stale execution')
            if os.write(target, b'1') != 1:
                raise RuntimeError('incomplete cgroup kill')
            db.execute('UPDATE execution_control SET forced=? WHERE token=?', (int(time.time()), token))
        return dict(execution_id=execution_id, forced=True)
    finally:
        if target is not None:
            os.close(target)


def stop_pending(root, token, monitor=False):
    # Poll read-only until an overdue heartbeat needs transactional confirmation.
    db = sqlite3.connect((root / 'catalog.sqlite').resolve().as_uri() + '?mode=ro', uri=True, timeout=0.2)
    try:
        db.row_factory = sqlite3.Row
        row = db.execute('''SELECT requested,heartbeat_at,timeout FROM execution_control JOIN running USING(token)
                            LEFT JOIN health_profiles USING(id) WHERE token=?''', (token,)).fetchone()
        if not row or row['requested'] is not None:
            return bool(row)
        if monitor and row['heartbeat_at'] is not None and time.time() >= row['heartbeat_at'] + row['timeout']:
            with catalog(root) as writer:
                active = writer.execute('SELECT * FROM running JOIN execution_control USING(token) WHERE token=?',
                                        (token,)).fetchone()
                if active and health_status(active, health_state(writer, active['id'])) == 'unresponsive':
                    now = time.time()
                    writer.execute('UPDATE execution_control SET requested=?,deadline=?,health_stop=1 WHERE token=?',
                                   (int(now), now+3, token))
                    event(writer, active['id'], active['execution_id'], 'health-stop')
                    return True
        return False
    except sqlite3.OperationalError as exc:
        if exc.sqlite_errorcode in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            return False
        raise
    finally:
        db.close()


def telemetry(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        active = db.execute('SELECT leaf,inode,token FROM running JOIN guest_groups USING(token) WHERE id=?', (key,)).fetchone()
        previous = db.execute('SELECT revision,stats FROM guest_stats WHERE id=?', (key,)).fetchone()
        result = dict(active=None, last=None, diagnostics=None)
        if previous:
            result['last'] = dict(revision=previous['revision'], **json.loads(previous['stats']))
        if active:
            leaf = Path(active['leaf'])
            groups['verify'](leaf, active['inode'])
            result['active'] = read_stats(leaf)
            events = (leaf / 'cgroup.events').read_text().splitlines()
            # These observations are diagnostic only. Recovery validates the actual receipt.
            result['diagnostics'] = dict(empty='populated 0' in events,
                                         receipt_present=(root / (active['token'] + '.stopped')).is_file())
        return result


def collect_groups(root):
    with catalog(root) as db:
        rows = db.execute('SELECT * FROM guest_groups WHERE token NOT IN (SELECT token FROM running)').fetchall()
        for row in rows:
            leaf = Path(row['leaf'])
            if leaf.name != 'ozma-' + row['token']:
                raise RuntimeError('invalid guest cgroup path')
            try:
                groups['verify'](leaf, row['inode'])
                leaf.rmdir()
            except FileNotFoundError:
                pass
            db.execute('DELETE FROM guest_groups WHERE token=?', (row['token'],))


def recover(root, expected_token=None):
    collect_groups(root)
    if expected_token is not None:
        return recover_one(root, expected_token)
    with catalog(root) as db:
        tokens = [row[0] for row in db.execute('SELECT token FROM running ORDER BY slot')]
    # Each release commits independently. A bad receipt cannot roll back a
    # valid peer's release or cause a newly reused slot to be reclaimed.
    results, errors = [], []
    for token in tokens:
        try:
            results.append(recover_one(root, token))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            errors.append(error)
    if errors:
        raise errors[0]
    if 'held' in results:
        return 'held'
    return 'released' if 'released' in results else 'idle'


def recover_one(root, expected_token):
    with catalog(root, admission=True) as db:
        held = db.execute('SELECT * FROM running WHERE token=?', (expected_token,)).fetchone()
        if held is None:
            return 'idle'
        key, revision, token = held['id'], held['revision'], held['token']
        selected(db, key, revision)
        if not re.fullmatch('[0-9a-f]{32}', token):
            raise RuntimeError('invalid run token')
        path = root / (token + '.stopped')
        if os.getenv('OZMA_NATIVE_INSTALL') == '1':
            helper = Path(__file__).resolve().parents[1]/'target/release/examples/appimage-guest'
            if subprocess.check_output([helper,'catalog-idle',root,key,str(revision),token],timeout=5).strip() != b'held':
                raise RuntimeError('native recovery binding changed')
        expected = f'ozma-appimage-stopped-v1 {key} {revision} {token}\n'.encode()
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            group = db.execute('''SELECT leaf,inode,forced FROM guest_groups JOIN execution_control USING(token)
                                  WHERE token=? AND supervised=1 AND force_intent IS NOT NULL''', (token,)).fetchone()
            if not group:
                return 'held'
            leaf = Path(group['leaf'])
            groups['verify'](leaf, group['inode'])
            if 'populated 0' not in (leaf / 'cgroup.events').read_text().splitlines():
                return 'held'
            if path.exists():
                return 'held'  # The manager published a receipt during the empty check. Retry normally.
            record_sample(db, key, revision, leaf, 'forced' if group['forced'] is not None else 'force-intent')
            finish_save(db, root, key, token)
            fd = None
        if fd is not None:
            with os.fdopen(fd, 'rb') as stream:
                if recover_receipt(db, root, key, revision, token, stream, expected) == 'held':
                    return 'held'
            group = db.execute('SELECT 1 FROM guest_groups WHERE token=?', (token,)).fetchone()
        release_hold(db, held)
    path.unlink(missing_ok=True)
    if group:
        collect_groups(root)
    return 'released'


def recover_receipt(db, root, key, revision, token, stream, expected):
    st = os.fstat(stream.fileno())
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077
            or stream.read(len(expected)) != expected):
        raise RuntimeError('invalid stop receipt')
    group = db.execute('SELECT leaf,inode FROM guest_groups WHERE token=?', (token,)).fetchone()
    if group:
        leaf = Path(group['leaf'])
        groups['verify'](leaf, group['inode'])
        if 'populated 0' not in (leaf / 'cgroup.events').read_text().splitlines():
            return 'held'
        record_sample(db, key, revision, leaf)
    finish_save(db, root, key, token)
    extra = stream.readline(8203)
    if extra:
        if not re.fullmatch(rb'settings:(?:[a-f0-9]{2}){0,4096}\n', extra):
            raise RuntimeError('invalid stop receipt')
        value = bytes.fromhex(extra[9:-1].decode('ascii'))
        trailing = stream.read(136 * 1024)
        if trailing:
            header, newline, snapshot = trailing.partition(b'\n')
            if (not newline or len(trailing) >= 136 * 1024
                    or header != f'documents:{len(snapshot)}'.encode()):
                raise RuntimeError('invalid stop receipt')
            publish_documents(db, root, key, token, snapshot)
        write_settings(db, key, value)


def release_hold(db, held):
    key, token = held['id'], held['token']
    execution = db.execute('SELECT execution_id FROM execution_control WHERE token=?', (token,)).fetchone()
    event(db, key, execution[0], 'released')
    if db.pool_id and not db.execute('DELETE FROM ledger.claims WHERE catalog=? AND token=? AND installation=?',
                                     (db.pool_id, token, key)).rowcount:
        raise RuntimeError('missing admission claim')
    db.execute('DELETE FROM running WHERE slot=? AND token=?', (held['slot'], token))
    db.execute('DELETE FROM execution_control WHERE token=?', (token,))
    db.execute('DELETE FROM managed_holds WHERE token=?', (token,))


def private_settings(db, key):
    row = db.execute('SELECT version,value FROM settings WHERE id=?', (key,)).fetchone()
    return (row[0], unseal(db, row[1], 'settings', key, row[0])) if row else (0, b'')


def write_settings(db, key, data):
    version = private_settings(db, key)[0] + 1
    db.execute('INSERT OR REPLACE INTO settings VALUES (?,?,?)',
               (key, version, seal(db.cipher, data, 'settings', key, version)))


SHARED_LIMIT = 256 * 1024


def share_hash(owner, path):
    return hashlib.sha256(f'{owner}:{path}'.encode()).hexdigest()


def advance_grants(db, owner, previous, snapshot):
    if not db.execute('SELECT 1 FROM grants WHERE owner=?', (owner,)).fetchone():
        return
    def records(data):
        return {share_hash(owner, line.split(b':', 1)[0].decode('ascii')): line for line in data.splitlines()}
    before, after = records(previous), records(snapshot)
    for path in before.keys() | after.keys():
        if before.get(path) != after.get(path):
            db.execute('UPDATE grants SET file_version=file_version+1 WHERE owner=? AND path_hash=?', (owner, path))


def audit_share(db, action, row):
    db.execute('INSERT INTO share_events VALUES (NULL,?,?,?,?,?,?)',
               (int(time.time()), action, row['grant_id'], row['owner'], row['recipient'], row['file_version']))
    db.execute('DELETE FROM share_events WHERE seq <= (SELECT max(seq)-512 FROM share_events)')


def audit_invalidations(db, key):
    for row in db.execute('SELECT * FROM grants WHERE owner=? OR recipient=?', (key, key)):
        audit_share(db, 'invalidate', row)


def share_log(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return [dict(row) for row in db.execute('''SELECT * FROM share_events WHERE owner=? OR recipient=?
                                                  ORDER BY seq DESC''', (key, key))]


def active_grants(db, key, revision, outgoing=False):
    now = int(time.time())
    for row in db.execute('SELECT * FROM grants WHERE expires<=?', (now,)):
        audit_share(db, 'expire', row)
    db.execute('DELETE FROM grants WHERE expires<=?', (now,))
    side = 'owner' if outgoing else 'recipient'
    return db.execute(f'''SELECT g.* FROM grants g
        JOIN installs o ON o.id=g.owner AND o.revision=g.owner_revision
        JOIN installs r ON r.id=g.recipient AND r.revision=g.recipient_revision
        WHERE g.{side}=? AND g.{side}_revision=? ORDER BY g.grant_id''', (key, revision)).fetchall()


def resolve_shares(db, root, key, revision, outgoing=False, *, enforce=True):
    cache, entries, files = {}, [], {}
    for row in active_grants(db, key, revision, outgoing):
        owner = row['owner']
        if owner not in cache:
            state = document_state(db, owner)
            tree = read_documents(root, owner, state['current'], db)
            cache[owner] = (state['version'], {share_hash(owner, p): (p, v)
                                              for p, v in tree.items() if not p.endswith('/')})
        version, tree = cache[owner]
        path, data = tree.get(row['path_hash'], (None, None))
        entry = dict(row)
        del entry['path_hash']
        entry.update(path=path, document_version=version, bytes=len(data) if data is not None else None)
        entries.append(entry)
        if data is not None:
            files[row['grant_id']] = data
    if enforce and not outgoing and (len(entries) > 8 or sum(map(len, files.values())) > SHARED_LIMIT):
        raise ValueError('shared document quota exceeded')
    return entries, files


def grant(root, key, revision, recipient, recipient_revision, path, *, expires=None, writable=False):
    with catalog(root) as db:
        selected(db, key, revision)
        selected(db, recipient, recipient_revision)
        if key == recipient or path.endswith('/'):
            raise ValueError('invalid grant')
        if expires is not None and (type(expires) is not int or not int(time.time()) < expires < 2**63):
            raise ValueError('invalid expiration')
        if path not in read_documents(root, key, document_revision(db, key), db):
            raise ValueError('missing document')
        active_grants(db, recipient, recipient_revision)
        grant_id = secrets.token_hex(16)
        try:
            db.execute('INSERT INTO grants VALUES (?,?,?,?,?,?,?,?,?)',
                       (grant_id, key, revision, recipient, recipient_revision, share_hash(key, path), expires,
                        writable, document_state(db, key)['version']))
        except sqlite3.IntegrityError as exc:
            raise ValueError('duplicate grant') from exc
        entries, _ = resolve_shares(db, root, recipient, recipient_revision)
        for entry in entries:
            if entry['grant_id'] == grant_id:
                audit_share(db, 'grant-write' if writable else 'grant-read', entry)
                return entry
        raise ValueError('grant expired during approval')


def writable_share(db, root, recipient, recipient_revision, token, grant_id):
    selected(db, recipient, recipient_revision)
    if not db.execute('SELECT 1 FROM running WHERE id=? AND revision=? AND token=?',
                      (recipient, recipient_revision, token)).fetchone():
        raise RuntimeError('guest ownership changed')
    entries, shared = resolve_shares(db, root, recipient, recipient_revision)
    entry = next((e for e in entries if e['grant_id'] == grant_id), None)
    if not entry or not entry['writable'] or grant_id not in shared:
        raise ValueError('shared write denied')
    return entry, shared


def refresh_shared(root, recipient, recipient_revision, token, grant_id):
    with catalog(root) as db:
        entry, shared = writable_share(db, root, recipient, recipient_revision, token, grant_id)
        audit_share(db, 'refresh', entry)
        return entry['file_version'], shared[grant_id]


def save_shared(root, recipient, recipient_revision, token, grant_id, version, data):
    if not isinstance(data, bytes) or len(data) > SHARED_LIMIT:
        raise ValueError('invalid shared payload')
    with catalog(root) as db:
        entry, shared = writable_share(db, root, recipient, recipient_revision, token, grant_id)
        if entry['file_version'] != version:
            raise ValueError('stale owner version')
        if shared[grant_id] == data:
            return version
        shared[grant_id] = data
        if sum(map(len, shared.values())) > SHARED_LIMIT:
            raise ValueError('shared document quota exceeded')
        owner, path = entry['owner'], entry['path']
        # Each owner guest publishes a full private view. An external write
        # during its hold could be silently lost on the next private save.
        if db.execute('SELECT 1 FROM running WHERE id=?', (owner,)).fetchone():
            raise RuntimeError('shared document owner is running')
        attrs = {}
        files = read_documents(root, owner, document_revision(db, owner), db, attrs)
        files[path] = data
        check_capacity(db, owner, sum(map(len, files.values())))
        if path in attrs:
            attrs[path] = attrs[path].split(':')[0] + ':' + str(time.time_ns())
        snapshot = ''.join(f'{k}:{files[k].hex()}' + (':' + attrs[k] if k in attrs else '')
                           + '\n' for k in sorted(files)).encode('ascii')
        # The durable intent is the authorization boundary. All catalog users
        # replay it before accepting a later revocation or document change.
        request = secrets.token_hex(16)
        db.execute('INSERT INTO pending_restore VALUES (?,?,?)',
                   (owner, request, seal(db.cipher, snapshot, 'restore', owner, request)))
        db.execute('INSERT INTO pending_share VALUES (?,?)', (request, grant_id))
    with catalog(root):
        # Return only the version produced by this request. Later changes
        # must cause a conflict even if another caller completed replay.
        return version + 1


def revoke(root, key, revision, grant_id):
    with catalog(root) as db:
        selected(db, key, revision)
        row = db.execute('SELECT * FROM grants WHERE grant_id=?', (grant_id,)).fetchone()
        if not db.execute('DELETE FROM grants WHERE owner=? AND owner_revision=? AND grant_id=?',
                          (key, revision, grant_id)).rowcount:
            raise ValueError('unknown owner grant')
        audit_share(db, 'revoke', row)
        return dict(revoked=grant_id)


def shares(root, key, revision, outgoing=False):
    with catalog(root) as db:
        selected(db, key, revision)
        return resolve_shares(db, root, key, revision, outgoing, enforce=False)[0]


def shared_files(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        return resolve_shares(db, root, key, revision)[1]


def restart_state(db, key):
    row = db.execute('SELECT * FROM restart_profiles WHERE id=?', (key,)).fetchone()
    return dict(row) if row else dict(epoch=0, attempts=0, backoff_seconds=1, suspended=0, last_execution=None)


def restart_policy(root, key, revision):
    with catalog(root) as db:
        selected(db, key, revision)
        state = restart_state(db, key)
        return dict(epoch=state['epoch'], attempts=state['attempts'], backoff_seconds=state['backoff_seconds'],
                    suspended=bool(state['suspended']))


def set_restart(root, key, revision, epoch, attempts, backoff_seconds):
    if (type(attempts) is not int or not 0 <= attempts <= 3 or
            type(backoff_seconds) is not int or not 1 <= backoff_seconds <= 30):
        raise ValueError('invalid restart policy')
    with catalog(root) as db:
        selected(db, key, revision)
        if type(epoch) is not int or epoch != restart_state(db, key)['epoch']:
            raise ValueError('stale restart epoch')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        db.execute('INSERT OR REPLACE INTO restart_profiles(id,epoch,attempts,backoff_seconds) VALUES (?,?,?,?)',
                   (key, epoch + 1, attempts, backoff_seconds))
        return dict(epoch=epoch + 1, attempts=attempts, backoff_seconds=backoff_seconds, suspended=False)


def boot_identity():
    machine = Path('/etc/machine-id').read_text().strip()
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not re.fullmatch('[a-f0-9]{32}', machine) or not re.fullmatch('[a-f0-9-]{36}', boot):
        raise RuntimeError('missing host identity')
    return machine, boot


def manage(root, key, revision, *, enabled, live_mount=False):
    with catalog(root) as db:
        selected(db, key, revision)
        if enabled:
            require_idle(db, key)
            if db.execute("SELECT 1 FROM managed_apps WHERE id=? AND state='launching'", (key,)).fetchone():
                raise RuntimeError('managed launch already pending')
            db.execute('INSERT OR REPLACE INTO managed_apps VALUES (?,?,NULL,?,?)',
                       (key, revision, 'queued', live_mount))
        else:
            db.execute('DELETE FROM managed_apps WHERE id=?', (key,))
        return dict(id=key, enabled=enabled)


def managed(root):
    with catalog(root) as db:
        return [dict(r) for r in db.execute('SELECT * FROM managed_apps ORDER BY id')]


def reconcile_boot(root, identity):
    machine, boot = identity
    with catalog(root, admission=True) as db:
        for held in db.execute('''SELECT running.* FROM running JOIN managed_holds USING(token)
                                  WHERE machine=? AND boot<>?''', (machine, boot)).fetchall():
            token, key = held['token'], held['id']
            if (root / (token + '.stopped')).exists():
                # Preserve a valid final publication even though the old kernel group is gone.
                db.execute('DELETE FROM guest_groups WHERE token=?', (token,))
                continue
            finish_save(db, root, key, token)
            execution = db.execute('SELECT execution_id FROM execution_control WHERE token=?', (token,)).fetchone()[0]
            event(db, key, execution, 'host-reboot')
            db.execute('DELETE FROM guest_groups WHERE token=?', (token,))
            release_hold(db, held)
        db.execute("UPDATE managed_apps SET state='interrupted' WHERE state='launching' AND boot=?", (boot,))
    recover(root)


def claim_service(root, identity, busy=()):
    with catalog(root) as db:
        if (db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='core_trials'").fetchone()
                and db.execute("SELECT 1 FROM core_trials WHERE state='frozen'").fetchone()):
            return None
    if os.environ.get('OZMA_NATIVE_SCHEDULER') == '1':
        manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
        return json.loads(subprocess.check_output([manager, 'scheduler-claim', root, identity[1], *busy], timeout=6))
    boot = identity[1]
    with catalog(root) as db:
        state = budget_state(db)
        # Include jobs staging or backing off, without counting their live holds twice.
        pending = db.execute('''SELECT id FROM managed_apps WHERE boot=? AND state='launching'
                                AND id NOT IN (SELECT id FROM running)''', (boot,)).fetchall()
        if state['available'] <= len(pending):
            return None
        remaining_ram = state['max_memory_mib'] - state['memory_mib']
        remaining_cpu = state['max_cpu_millis'] - state['cpu_millis']
        for row in pending:
            profile = resource_profile(db, row['id'])
            remaining_ram -= profile['memory_mib']
            remaining_cpu -= profile['vcpus'] * 1000
        candidates = db.execute('''SELECT m.* FROM managed_apps m JOIN installs i USING(id)
                             WHERE i.revision=m.revision AND (m.boot IS NULL OR m.boot<>?)
                             AND m.id NOT IN (SELECT id FROM running) ORDER BY m.id''', (boot,))
        for work in candidates:
            if work['id'] in busy:
                continue
            profile = resource_profile(db, work['id'])
            if profile['memory_mib'] <= remaining_ram and profile['vcpus'] * 1000 <= remaining_cpu:
                db.execute("UPDATE managed_apps SET boot=?,state='launching' WHERE id=?", (boot, work['id']))
                return dict(work)
    return None


def service_step(root, kernel, busybox, cgroup_root, identity, work=None):
    work = work or claim_service(root, identity)
    if not work:
        return False
    key, boot = work['id'], identity[1]
    try:
        result = supervise(root, key, work['revision'], kernel, busybox, cgroup_root=cgroup_root,
                           live_mount=bool(work['live']), managed_identity=identity)
        state = result['status']
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, sqlite3.Error) as error:
        print(f'{key}: {error}', flush=True)
        state = 'error'
    with catalog(root) as db:
        db.execute('UPDATE managed_apps SET state=? WHERE id=? AND revision=? AND boot=?',
                   (state, key, work['revision'], boot))
    return True


def serve(root, kernel, busybox, cgroup_root, boot_provider=None):
    if os.geteuid() == 0:
        raise PermissionError('use an unprivileged development account')
    if str(cgroup_root) == 'auto':
        # Only for a dedicated systemd service with Delegate=yes, never a shared scope.
        relative = Path('/proc/self/cgroup').read_text().strip().removeprefix('0::/')
        cgroup_root = (Path('/sys/fs/cgroup') / relative).resolve(strict=True)
        if (not cgroup_root.is_relative_to('/sys/fs/cgroup') or not cgroup_root.name.endswith('.service')
                or cgroup_root.stat().st_uid != os.geteuid()
                or (cgroup_root / 'cgroup.procs').read_text().split() != [str(os.getpid())]):
            raise RuntimeError('auto requires a dedicated delegated user service')
        launcher = cgroup_root / 'launcher'
        launcher.mkdir(exist_ok=True)
        (launcher / 'cgroup.procs').write_text('0')
        (cgroup_root / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    with catalog(root):
        pass
    identity = boot_identity()
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    with os.fdopen(os.open(root / 'service.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if boot_provider:
            from appimage_update_gate import resume_frozen
            resume_frozen(root,*boot_provider)
        reconcile_boot(root, identity)
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix='managed') as workers:
            jobs = {}
            while not done.is_set():
                for future in list(jobs):
                    if future.done():
                        future.result()
                        del jobs[future]
                work = claim_service(root, identity, jobs.values()) if len(jobs) < 4 else None
                if work:
                    future = workers.submit(service_step, root, kernel, busybox, cgroup_root, identity, work)
                    jobs[future] = work['id']
                else:
                    done.wait(0.5)


def supervise(root, key, revision, kernel, busybox, *, cgroup_root, live_mount=False, display_dir=None, managed_identity=None, wayland=False, session_seconds=None):
    if cgroup_root is None:
        raise ValueError('supervision requires --cgroup-root')
    with catalog(root) as db:
        selected(db, key, revision)
        policy = restart_state(db, key)
    if policy['suspended']:
        raise RuntimeError('restart suspended; reset with set-restart')
    manager = Path(__file__).resolve().parents[1] / 'target/release/examples/appimage-guest'
    def decide(operation, *values):
        return json.loads(subprocess.check_output([manager, operation, *(str(v).lower() for v in values)], timeout=5))
    for index in range(policy['attempts'] + 1):
        if index:
            time.sleep(decide('restart-delay', policy['backoff_seconds'], index)['delay_seconds'])
        execution_id = secrets.token_hex(16)
        code = launch(root, key, revision, kernel, busybox, cgroup_root=cgroup_root, live_mount=live_mount,
                      **({'session_seconds': session_seconds} if session_seconds is not None else {}),
                      **({'wayland': True} if wayland else {}),
                      **({'managed_identity': managed_identity} if managed_identity else {}),
                      **({'display_dir': display_dir} if display_dir is not None else {}),
                      supervision=(policy, execution_id))
        with catalog(root) as db:
            selected(db, key, revision)
            current = restart_state(db, key)
            if current['epoch'] != policy['epoch'] or current['last_execution'] != execution_id:
                raise RuntimeError('supervised execution superseded')
            sample = db.execute('SELECT * FROM guest_history WHERE id=? AND execution_id=?',
                                (key, execution_id)).fetchone()
            if not sample or sample['termination'] != 'receipt':
                raise RuntimeError('missing confirmed guest completion')
            db.execute('UPDATE guest_history SET exit_code=? WHERE seq=?', (code, sample['seq']))
            result = dict(attempts=index+1, exit_code=code, execution_id=execution_id)
            status = decide('restart-decision', policy['attempts'], index, code, bool(sample['health_stop']),
                            sample['stop_requested_at'] is not None, bool(json.loads(sample['stats']).get('oom_kill')))['status']
            if status != 'retry-scheduled':
                if status == 'suspended':
                    db.execute('UPDATE restart_profiles SET suspended=1 WHERE id=?', (key,))
                    event(db, key, execution_id, 'suspended')
                return dict(result, status=status)
            event(db, key, execution_id, 'retry-scheduled')
            policy = current


def launch(root, key, revision, kernel, busybox, *, live_mount=False, cgroup_root=None, supervision=None, display_dir=None, managed_identity=None, wayland=False, paste_file=None, copy_to=None, session_seconds=None, wayland_clipboard=False, microphone=None, speaker=None, stream_input=False, stream_output=False, revoke_path=None, trusted_virgl=None, portal_document=None, isolated_virgl=False, sqlite_migration=None):
    module = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))
    runner = module['run']
    execution_id = supervision[1] if supervision else secrets.token_hex(16)
    token = secrets.token_hex(16)
    recover(root)
    with catalog(root) as db:
        original_epoch = trial_epoch(db)
        base, keep = policy(db, key)
        compact = (keep and document_state(db, key)['latest'] - base > keep
                   and not db.execute('SELECT 1 FROM running').fetchone())
        cleanup = db.execute('SELECT 1 FROM retired_stores WHERE id=?', (key,)).fetchone()
        cleanup = cleanup or db.execute('SELECT 1 FROM document_keys WHERE id=? AND retired_base IS NOT NULL',
                                        (key,)).fetchone()
        cleanup = cleanup or db.execute('SELECT 1 FROM document_epochs WHERE id=? AND retired IS NOT NULL',
                                        (key,)).fetchone()
    if compact:
        retain(root, key, revision)
    elif cleanup:
        collect_retired(root, key)
    with catalog(root) as db:
        row = selected(db, key, revision)
        snapshot = private_settings(db, key)
        admission_epoch = budget_state(db)['epoch']
        profile = resource_profile(db, key)
        isolation_policy = isolation_state(db, key)
        health = health_state(db, key)
        if health['interval'] and cgroup_root is None:
            raise RuntimeError('health monitoring requires --cgroup-root')
        monitor = bool(supervision and supervision[0]['attempts'] and health['restart'])
        if cgroup_root is None and (isolation_policy['priority'] != 'normal' or isolation_policy['swap_mib'] is not None):
            raise RuntimeError('configured isolation requires --cgroup-root')
        sharing = resolve_shares(db, root, key, revision) if live_mount else None
        document_selection = document_state(db, key)
        if sqlite_migration is not None:
            if document_selection['version'] != sqlite_migration[0]:
                raise ValueError('stale migration document version')
            if db.execute('SELECT 1 FROM grants WHERE owner=? OR recipient=?',(key,key)).fetchone():
                raise ValueError('revoke shares before migration')
        quota = quota_policy(db, key)
        backup = backup_policy(db, key)
        if backup['source'] and not live_mount:
            raise ValueError('automatic backup requires --live-mount')
        metadata = {}
        files = read_documents(root, key, document_selection['current'], db, metadata)
        if metadata and not live_mount:
            raise ValueError('document metadata requires --live-mount')

    def reserve():
        nonlocal admitted
        # Reconcile a lost completion reply before competing for the slot.
        # Recheck occupancy under the write transaction below: another caller
        # may have taken the slot after recovery committed.
        recover(root)
        with catalog(root, admission=True) as db:
            if trial_epoch(db) != original_epoch:
                raise RuntimeError('Core trial during guest staging')
            if sqlite_migration is not None and db.execute('SELECT 1 FROM grants WHERE owner=? OR recipient=?',(key,key)).fetchone():
                raise ValueError('sharing changed during migration staging')
            if selected(db, key, revision) != row:
                raise RuntimeError('installation changed')
            if supervision and restart_state(db, key) != supervision[0]:
                raise RuntimeError('restart policy or execution changed during staging')
            if backup_policy(db, key) != backup:
                raise RuntimeError('backup policy changed during staging')
            if quota_policy(db, key) != quota:
                raise RuntimeError('quota changed during staging')
            if live_mount:
                current = resolve_shares(db, root, key, revision)
                if current[1] != sharing[1] or share_versions(current) != share_versions(sharing):
                    raise RuntimeError('shared documents changed during staging')
            if private_settings(db, key) != snapshot or document_state(db, key) != document_selection:
                raise RuntimeError('settings changed during staging')
            state = budget_state(db)
            if state['epoch'] != admission_epoch:
                raise RuntimeError('guest budget changed during staging')
            if resource_profile(db, key) != profile:
                raise RuntimeError('resource profile changed during staging')
            if isolation_state(db, key) != isolation_policy:
                raise RuntimeError('isolation policy changed during staging')
            if health_state(db, key) != health:
                raise RuntimeError('health policy changed during staging')
            if any(guest['id'] == key for guest in state['guests']):
                raise RuntimeError('installation in use; catalog guest budget occupied')
            occupied = {guest['slot'] for guest in state['guests']}
            slot = next((n for n in range(1, state['slots'] + 1) if n not in occupied), None)
            if slot is None:
                raise RuntimeError('catalog guest budget occupied')
            if state['memory_mib'] + profile['memory_mib'] > state['max_memory_mib']:
                raise RuntimeError('catalog memory budget exceeded')
            if state['cpu_millis'] + profile['vcpus'] * 1000 > state['max_cpu_millis']:
                raise RuntimeError('catalog CPU budget exceeded')
            if state['headroom_mib']:
                # Include held guests that may not yet have faulted in their RAM.
                required = state['headroom_mib'] + state['memory_mib'] + profile['memory_mib']
                if state['host_available_mib'] is None or state['host_available_mib'] < required:
                    raise RuntimeError('insufficient or unknown host memory headroom')
            check_pressure(state, profile['memory_mib'])
            if db.pool_id:
                shared = pool_state(db, attached=True)
                if (shared['memory_mib'] + profile['memory_mib'] > shared['max_memory_mib'] or
                        shared['cpu_millis'] + profile['vcpus'] * 1000 > shared['max_cpu_millis']):
                    raise RuntimeError('shared admission capacity exceeded')
                db.execute('INSERT INTO ledger.claims VALUES (?,?,?,?,?)',
                           (db.pool_id, token, key, profile['memory_mib'], profile['vcpus']))
            db.execute('INSERT INTO running VALUES (?,?,?,?)', (slot, key, revision, token))
            if managed_identity:
                if not db.execute('''SELECT 1 FROM managed_apps WHERE id=? AND revision=? AND boot=?
                                     AND state='launching' AND live=?''', (key, revision, managed_identity[1], live_mount)).fetchone():
                    raise RuntimeError('service authorization changed')
                db.execute('INSERT INTO managed_holds VALUES (?,?,?)', (token, *managed_identity))
            db.execute('INSERT INTO execution_control(token,execution_id,supervised,started_at) VALUES (?,?,?,?)',
                       (token, execution_id, cgroup_root is not None, time.time()))
            db.execute('INSERT OR IGNORE INTO restart_profiles(id,epoch,attempts,backoff_seconds) VALUES (?,0,0,1)', (key,))
            db.execute('UPDATE restart_profiles SET last_execution=? WHERE id=?', (execution_id, key))
            event(db, key, execution_id, 'reserved')
            if cgroup_root is not None:
                guest_group.extend(groups['create'](cgroup_root, token, profile, isolation_policy))
                db.execute('INSERT INTO guest_groups VALUES (?,?,?)', (token, str(guest_group[0]), guest_group[1]))
        admitted = True
        return [root.resolve(), str(revision), token], release
    # A crash or uncertain manager outcome leaves the slot held. Never expire a
    # potentially live guest merely because the launcher is gone.
    def release():
        if recover(root, token) == 'held':
            raise RuntimeError('missing stop receipt')
    def share_versions(view):
        return {entry['grant_id']: entry['file_version'] for entry in view[0]}

    writers = {entry['grant_id'] for entry in sharing[0]
               if entry['writable'] and entry['path'] is not None} if sharing else set()
    versions = share_versions(sharing) if sharing else {}

    def commit_shared(grant_id, data):
        versions[grant_id] = save_shared(root, key, revision, token, grant_id, versions[grant_id], data)

    def refresh(grant_id):
        version, data = refresh_shared(root, key, revision, token, grant_id)
        def accept():
            versions[grant_id] = version
        return data, accept

    # Populated by reserve only after admission checks, before manager spawn.
    guest_group = []
    admitted = False

    try:
        runner(root / (row['generation'] + '.pack'), row['generation'], row['digest'],
               kernel, busybox, installation=key, reserve=reserve, settings=snapshot[1], documents=files,
               **({k:v for k,v in dict(session_seconds=session_seconds, microphone=microphone, speaker=speaker).items() if v is not None}),
               **({'stream_input': stream_input, 'stream_output': stream_output, 'revoke_path': revoke_path}
                  if stream_input or stream_output else {}),
               **({'wayland_clipboard': True} if wayland_clipboard else {}),
               **({'paste_file': paste_file} if paste_file is not None else {}),
               **({'copy_to': copy_to} if copy_to is not None else {}),
               **({'wayland': True} if wayland else {}),
               **({'trusted_virgl': trusted_virgl} if trusted_virgl else {}),
               **({'isolated_virgl': True} if isolated_virgl else {}),
               **({'sqlite_migration': sqlite_migration} if sqlite_migration is not None else {}),
               **({'portal_document': portal_document} if portal_document else {}),
               checkpoint=lambda data, settings=None: save_live(root, key, revision, token, data, settings),
               **({'display_dir': display_dir} if display_dir is not None else {}),
               **({'heartbeat_notify': lambda: notify_heartbeat(root, key, token)} if health['interval'] else {}),
               **({'guest_group': guest_group, 'stop_requested': lambda: stop_pending(root, token, monitor),
                   'ready_notify': lambda: notify_ready(root, key, revision, token)}
                  if cgroup_root is not None else {}),
               **({'memory_mib': profile['memory_mib'], 'vcpus': profile['vcpus']} if profile['epoch'] else {}),
               **({'live_mount': True, 'metadata': metadata, 'backup_source': backup['source'],
                   'quota': quota[1], 'shared': sharing[1], 'writable': writers,
                   'shared_commit': commit_shared, 'shared_refresh': refresh} if live_mount else {}))
        if supervision:
            return 0
    except RuntimeError as error:
        if supervision and isinstance(error, module['GuestExit']):
            return error.code
        raise
    finally:
        if guest_group and not admitted:
            guest_group[0].rmdir()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('budget')
    commands.add_parser('executions').add_argument(
        '--details', action='store_true', help='include held reservation and private document save state')
    commands.add_parser('managed')
    service = commands.add_parser('serve')
    service.add_argument('--boot-provider',nargs=2,type=Path,metavar=('PLANS','SOCKET'))
    for name in ('kernel', 'busybox', 'cgroup_root'):
        service.add_argument(name, type=Path)
    for action in ('enable-service', 'disable-service'):
        cmd = commands.add_parser(action)
        cmd.add_argument('key')
        cmd.add_argument('revision', type=int)
        if action == 'enable-service':
            cmd.add_argument('--approve-dev-guest', required=True, action='store_true')
            cmd.add_argument('--live-mount', action='store_true')
    for action in ('health-policy', 'set-health', 'lifecycle-log'):
        cmd = commands.add_parser(action)
        cmd.add_argument('key')
        cmd.add_argument('revision', type=int)
        if action == 'set-health':
            cmd.add_argument('epoch', type=int)
            cmd.add_argument('interval', type=int)
            cmd.add_argument('timeout', type=int)
            cmd.add_argument('--restart', action='store_true')
    wait = commands.add_parser('wait-ready')
    wait.add_argument('key')
    wait.add_argument('revision', type=int)
    wait.add_argument('execution_id')
    wait.add_argument('--timeout', type=int, default=10)
    stop = commands.add_parser('request-stop')
    stop.add_argument('key')
    stop.add_argument('revision', type=int)
    stop.add_argument('execution_id')
    stop.add_argument('--grace-seconds', type=int, default=3)
    force = commands.add_parser('force-stop')
    force.add_argument('key')
    force.add_argument('revision', type=int)
    force.add_argument('execution_id')
    force.add_argument('--confirm-data-loss', action='store_true', required=True)
    stats = commands.add_parser('telemetry')
    stats.add_argument('key')
    stats.add_argument('revision', type=int)
    commands.add_parser('pool')
    configure_pool = commands.add_parser('set-pool')
    for field in ('epoch', 'memory_mib', 'vcpus'):
        configure_pool.add_argument(field, type=int)
    pressure = commands.add_parser('set-pressure')
    pressure.add_argument('epoch', type=int)
    for field in ('cpu', 'memory', 'io', 'cgroup-margin'):
        pressure.add_argument('--' + field, type=int)
    for action in ('resources', 'set-resources', 'isolation', 'set-isolation', 'telemetry-history', 'restart-policy', 'set-restart'):
        cmd = commands.add_parser(action)
        cmd.add_argument('key')
        cmd.add_argument('revision', type=int)
        if action == 'set-restart':
            cmd.add_argument('epoch', type=int)
            cmd.add_argument('attempts', type=int)
            cmd.add_argument('backoff_seconds', type=int)
        elif action == 'set-resources':
            cmd.add_argument('epoch', type=int)
            cmd.add_argument('memory_mib', type=int)
            cmd.add_argument('vcpus', type=int)
        elif action == 'set-isolation':
            cmd.add_argument('epoch', type=int)
            cmd.add_argument('priority', choices=groups['WEIGHTS'])
            cmd.add_argument('swap_mib', type=lambda value: None if value == 'inherit' else int(value))
    configure_budget = commands.add_parser('set-budget')
    configure_budget.add_argument('epoch', type=int)
    configure_budget.add_argument('slots', type=int)
    configure_budget.add_argument('--headroom-mib', type=int)
    for action in ('grant', 'shares', 'revoke', 'share-log'):
        cmd = commands.add_parser(action)
        cmd.add_argument('key')
        cmd.add_argument('revision', type=int)
        if action == 'grant':
            cmd.add_argument('recipient')
            cmd.add_argument('recipient_revision', type=int)
            cmd.add_argument('path')
            cmd.add_argument('--expires', type=int)
            cmd.add_argument('--writable', action='store_true')
        elif action == 'shares':
            cmd.add_argument('--outgoing', action='store_true')
        elif action == 'revoke':
            cmd.add_argument('grant_id')
    commands.add_parser('retained')
    commands.add_parser('collect-removed')
    for action in ('uninstall', 'purge', 'reinstall'):
        cmd = commands.add_parser(action)
        cmd.add_argument('key')
        cmd.add_argument('revision', type=int)
        if action == 'uninstall':
            cmd.add_argument('--delete-data', action='store_true')
        elif action == 'reinstall':
            cmd.add_argument('source', type=Path)
            cmd.add_argument('generation')
            cmd.add_argument('digest')
    for action in ('usage', 'set-quota'):
        cmd = commands.add_parser(action)
        cmd.add_argument('key')
        cmd.add_argument('revision', type=int)
        if action == 'set-quota':
            cmd.add_argument('epoch', type=int)
            cmd.add_argument('kib', type=int)
    commands.add_parser('collect-packages').add_argument('--apply', action='store_true')
    commands.add_parser('desktop-list')
    migrate = commands.add_parser('migrate-sqlite',help='run an offline guest column rename on a private document')
    migrate.add_argument('key')
    migrate.add_argument('revision',type=int)
    migrate.add_argument('version',type=int)
    migrate.add_argument('database')
    migrate.add_argument('table')
    migrate.add_argument('before')
    migrate.add_argument('after')
    migrate.add_argument('base_version',type=int)
    migrate.add_argument('direction',choices=('up','down'))
    migrate.add_argument('kernel')
    migrate.add_argument('busybox')
    migrate.add_argument('--approve-dev-guest',action='store_true',required=True)
    rotate = commands.add_parser('rotate-documents')
    rotate.add_argument('key')
    rotate.add_argument('revision', type=int)
    rotate.add_argument('rotate_epoch', type=int)
    for action in ('encrypt-catalog', 'rotate-key', 'key-status'):
        commands.add_parser(action)
    for action in ('install', 'update', 'rollback', 'run', 'supervise', 'list', 'recover', 'history', 'restore', 'retain', 'backups', 'restore-backup', 'backup-policy', 'pin-backup', 'unpin-backup', 'encrypt-documents'):
        cmd = commands.add_parser(action)
        if action in ('update', 'rollback', 'run', 'supervise', 'history', 'restore', 'retain', 'backups', 'restore-backup', 'backup-policy', 'pin-backup', 'unpin-backup', 'encrypt-documents'):
            cmd.add_argument('key')
            cmd.add_argument('revision', type=int)
        if action == 'history':
            cmd.add_argument('--after', type=int, default=0)
        if action in ('backup-policy', 'pin-backup', 'unpin-backup'):
            cmd.add_argument('epoch', type=int)
            if action == 'backup-policy':
                cmd.add_argument('keep', type=int)
                cmd.add_argument('--source')
            else:
                cmd.add_argument('point', type=int)
        if action == 'retain':
            cmd.add_argument('version', type=int)
            cmd.add_argument('keep', type=int)
        if action in ('restore', 'restore-backup'):
            cmd.add_argument('version', type=int)
            cmd.add_argument('target', type=int)
        if action in ('install', 'update'):
            cmd.add_argument('source', type=Path)
        if action == 'install':
            cmd.add_argument('--metadata', type=Path)
        if action in ('install', 'update', 'rollback'):
            cmd.add_argument('generation')
            cmd.add_argument('digest')
        if action in ('run', 'supervise'):
            cmd.add_argument('--display-dir', type=Path)
            cmd.add_argument('--wayland', action='store_true')
            cmd.add_argument('--session-seconds', type=int)
            cmd.add_argument('--live-mount', action='store_true')
            if action == 'run':
                cmd.add_argument('--wayland-clipboard', action='store_true')
                cmd.add_argument('--portal-document', help='expose an existing private basename through the guest FileChooser')
                cmd.add_argument('--trusted-virgl', nargs=2, metavar=('RENDER_NODE','MODULE_ROOT'),
                                 help='grant this trusted development guest a virtual GPU')
                cmd.add_argument('--isolated-virgl',action='store_true',help='require a separate renderer with --trusted-virgl')
                cmd.add_argument('--microphone', type=Path)
                cmd.add_argument('--speaker', type=Path)
                cmd.add_argument('--stream-input', action='store_true', help='grant live PipeWire microphone for up to 60s')
                cmd.add_argument('--stream-output', action='store_true', help='grant live PipeWire playback for up to 60s')
                cmd.add_argument('--revoke-path', type=Path, help='create this file to revoke the live streams')
                cmd.add_argument('--record-microphone-seconds', type=int)
                cmd.add_argument('--play-on-speakers', action='store_true')
                cmd.add_argument('--paste-file', type=Path)
                cmd.add_argument('--copy-to', type=Path)
            cmd.add_argument('--cgroup-root', type=Path, required=action == 'supervise')
            cmd.add_argument('kernel')
            cmd.add_argument('busybox')
            cmd.add_argument('--approve-dev-guest', action='store_true', required=True)
    args = vars(parser.parse_args())
    action = args.pop('action')
    lifecycle = {'budget': budget, 'set-budget': set_budget,
                 'managed': managed,
                 'health-policy': health_policy, 'set-health': set_health, 'lifecycle-log': lifecycle_log,
                 'restart-policy': restart_policy, 'set-restart': set_restart,
                 'executions': executions, 'request-stop': request_stop,
                 'telemetry': telemetry,
                 'telemetry-history': telemetry_history, 'isolation': isolation, 'set-isolation': set_isolation,
                 'resources': resources, 'set-resources': set_resources,
                 'grant': grant, 'shares': shares, 'revoke': revoke, 'share-log': share_log,
                 'retained': retained, 'collect-removed': collect_removed, 'uninstall': uninstall,
                 'purge': purge, 'reinstall': reinstall}
    if action == 'serve':
        serve(**args)
    elif action in ('enable-service', 'disable-service'):
        args.pop('approve_dev_guest', None)
        print(json.dumps(manage(**args, enabled=action == 'enable-service')))
    elif action == 'wait-ready':
        result = wait_ready(**args)
        print(json.dumps(result))
        raise SystemExit(0 if result['status'] == 'ready' else 1)
    elif action == 'force-stop':
        args.pop('confirm_data_loss')
        print(json.dumps(force_stop(**args)))
    elif action in ('pool', 'set-pool'):
        args.pop('root')
        print(json.dumps(pool() if action == 'pool' else set_pool(**args)))
    elif action == 'set-pressure':
        print(json.dumps(set_pressure(**args)))
    elif action in lifecycle:
        print(json.dumps(lifecycle[action](**args)))
    elif action in ('usage', 'set-quota'):
        print(json.dumps(storage_usage(**args)))
    elif action == 'key-status':
        with catalog(args['root']) as db:
            protected = [row[0] for row in db.execute('SELECT id FROM document_keys ORDER BY id')]
            print(json.dumps(dict(key_id=db.key_id, encrypted_documents=protected,
                                  epochs={k: document_epoch(db, k) for k in protected})))
    elif action == 'collect-packages':
        print(json.dumps(collect_packages(**args)))
    elif action == 'rotate-documents':
        print(json.dumps(encrypt_documents(**args)))
    elif action in ('encrypt-catalog', 'rotate-key'):
        print(json.dumps(encrypt_catalog(args['root'], rotate=action == 'rotate-key')))
    elif action == 'list':
        with catalog(args['root']) as db:
            print(json.dumps([dict(row) for row in db.execute('''SELECT installs.*, running.slot IS NOT NULL AS held,
                display_metadata.details FROM installs LEFT JOIN running USING(id)
                LEFT JOIN display_metadata USING(id,generation) ORDER BY installs.id''')]))
    elif action == 'migrate-sqlite':
        del args['approve_dev_guest']
        migration = tuple(args.pop(field) for field in ('version','database','table','before','after','base_version','direction'))
        launch(**args,sqlite_migration=migration)
    elif action == 'desktop-list':
        with catalog(args['root']) as db:
            print(json.dumps([dict(row) for row in db.execute('SELECT id,revision FROM installs ORDER BY id LIMIT 256')]))
    elif action == 'history':
        print(json.dumps(history(**args)))
    elif action == 'restore':
        print(json.dumps(restore(**args)))
    elif action == 'backups':
        print(json.dumps(backups(**args)))
    elif action == 'encrypt-documents':
        print(json.dumps(encrypt_documents(**args)))
    elif action in ('backup-policy', 'pin-backup', 'unpin-backup'):
        print(json.dumps(configure_backups(**args, pin=action == 'pin-backup')))
    elif action == 'restore-backup':
        print(json.dumps(restore_backup(**args)))
    elif action == 'retain':
        print(json.dumps(retain(**args)))
    elif action == 'recover':
        print(json.dumps({'status': recover(args['root'])}))
    elif action == 'supervise':
        del args['approve_dev_guest']
        result = supervise(**args)
        print(json.dumps(result))
        raise SystemExit(0 if result['status'] in ('success', 'stopped') else 1)
    elif action == 'run':
        del args['approve_dev_guest']
        audio = runpy.run_path(str(Path(__file__).with_name('appimage_audio.py')))
        with catalog(args['root']) as db:
            trial_epoch(db)
            selected(db, args['key'], args['revision'])
        with audio['devices'](args.pop('microphone'), args.pop('speaker'),
                              args.pop('record_microphone_seconds'), args.pop('play_on_speakers')) as (mic, out):
            launch(**args, microphone=mic, speaker=out)
    else:
        print(json.dumps(select(**args)))
