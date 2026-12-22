"""Explicit, bounded host file exchange for private AppImage documents.

The manager can call ``choose_import`` / ``choose_export`` from its Tk UI.
All document access remains bound to the selected installation revision.
"""
import os
import re
import secrets
import subprocess
from pathlib import Path
import runpy
import stat
from tkinter import filedialog, messagebox


MAX_DOCUMENT_BYTES = 256 * 1024
_catalog = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))


def _identity(path, *, must_exist):
    path = Path(path)
    if must_exist:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            raise ValueError('selection must be a locally owned regular file')
        return st
    parent = path.parent
    pst = parent.stat()
    if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.geteuid():
        raise ValueError('destination directory must be locally owned')
    try:
        path.lstat()
    except FileNotFoundError:
        return pst
    raise FileExistsError('destination already exists')


def read_host_file(path, limit=MAX_DOCUMENT_BYTES):
    """Read one explicitly selected regular file without following races."""
    path = Path(path)
    before = _identity(path, must_exist=True)
    if before.st_size > limit:
        raise ValueError('selected file exceeds the document size limit')
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        actual = os.fstat(fd)
        if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1 or actual.st_uid != os.geteuid()
                or (actual.st_dev, actual.st_ino) != (before.st_dev, before.st_ino)):
            raise ValueError('selected file changed during import')
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        if len(data) > limit or (actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or len(data) != after.st_size:
            raise ValueError('selected file changed or exceeds the document size limit')
        return bytes(data)
    finally:
        os.close(fd)


def import_document(root, key, install_revision, name, source, *, limit=MAX_DOCUMENT_BYTES):
    """Persist a selected host file as a new private document snapshot."""
    if not isinstance(name, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name):
        raise ValueError('invalid document name')
    with _catalog['catalog'](Path(root)) as db:
        _catalog['selected'](db, key, install_revision)
        before = _catalog['document_state'](db, key)
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        if db.execute('SELECT 1 FROM pending_save').fetchone():
            raise RuntimeError('guest recovery pending')
    data = read_host_file(source, limit)
    with _catalog['catalog'](Path(root)) as db:
        _catalog['selected'](db, key, install_revision)
        if _catalog['document_state'](db, key) != before:
            raise ValueError('document revision changed during import')
        if db.execute('SELECT 1 FROM running WHERE id=?', (key,)).fetchone():
            raise RuntimeError('installation in use')
        if db.execute('SELECT 1 FROM pending_save').fetchone():
            raise RuntimeError('guest recovery pending')
        attrs = {}
        files = _catalog['read_documents'](Path(root), key, before['current'], db, attrs)
        if name in files or name + '/' in files:
            raise ValueError('document name already exists')
        files[name] = data
        _catalog['check_capacity'](db, key, sum(map(len, files.values())))
        if len(files) > 32:
            raise ValueError('document quota exceeded')
        snapshot = ''.join(f'{n}:{files[n].hex()}' + (':' + attrs[n] if n in attrs else '') + '\n'
                           for n in sorted(files)).encode('ascii')
        # Persist replay intent before crossing from SQLite into OzmaFS.
        request = secrets.token_hex(16)
        db.execute('INSERT INTO pending_restore VALUES (?,?,?)',
                   (key, request, _catalog['seal'](db.cipher, snapshot, 'restore', key, request)))
    with _catalog['catalog'](Path(root)):
        return {'name': name, 'document_revision': before['latest'] + 1}


def export_document(root, key, install_revision, name, destination, *, limit=MAX_DOCUMENT_BYTES):
    """Export a single named private document once; never replace a host file."""
    if not isinstance(name, str) or not name or name.endswith('/'):
        raise ValueError('invalid document name')
    with _catalog['catalog'](Path(root)) as db:
        _catalog['selected'](db, key, install_revision)
        state = _catalog['document_state'](db, key)
        if state['current'] == 0:
            raise ValueError('no selected private document revision')
        files = _catalog['read_documents'](Path(root), key, state['current'], db)
    if name not in files:
        raise ValueError('private document does not exist')
    data = files[name]
    if len(data) > limit:
        raise ValueError('private document exceeds export size limit')
    destination = Path(destination)
    parent_identity = _identity(destination, must_exist=False)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    dir_flags = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    dir_fd = os.open(destination.parent, dir_flags)
    fd = None
    try:
        parent_now = os.fstat(dir_fd)
        if (parent_now.st_dev, parent_now.st_ino) != (parent_identity.st_dev, parent_identity.st_ino):
            raise ValueError('destination directory changed during export')
        fd = os.open(destination.name, flags, 0o600, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid():
            raise ValueError('unsafe export destination')
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            if not count:
                raise OSError('short export write')
            view = view[count:]
        os.fsync(fd)
    except BaseException:
        try:
            if fd is not None:
                os.close(fd)
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    finally:
        os.close(dir_fd)
    return len(data)


def choose_import(parent, root, key, install_revision, name):
    """Tk picker integration: prompt for one source and return an import record."""
    path = filedialog.askopenfilename(parent=parent, title='Import a document')
    if not path:
        return None
    try:
        return import_document(root, key, install_revision, name, path)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        messagebox.showerror('Document import failed', str(error), parent=parent)
        return None


def choose_export(parent, root, key, install_revision, name):
    """Tk picker integration: prompt for a new destination and export once."""
    path = filedialog.asksaveasfilename(parent=parent, title='Export a private document',
                                        confirmoverwrite=False)
    if not path:
        return False
    try:
        export_document(root, key, install_revision, name, path)
        return True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        messagebox.showerror('Document export failed', str(error), parent=parent)
        return False
