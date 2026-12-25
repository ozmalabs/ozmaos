"""Disposable two-generation package exercise. Never starts a service."""

import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from contextlib import ExitStack
from dataclasses import dataclass


FILES = {
    'usr/bin/mesh-vault-broker': 0o755,
    'usr/bin/mesh-vault-ctl': 0o755,
    'usr/lib/systemd/user/mesh-vault-synthetic.service': 0o644,
}
DIRS = {str(parent) for name in FILES for parent in Path(name).parents} - {'.'}


class Rejected(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Rejected(message)


def openssl(*args):
    return subprocess.run(['openssl', *args], check=True, stdout=subprocess.PIPE).stdout


def sign(key, data):
    return subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key],
                          input=data, stdout=subprocess.PIPE, check=True).stdout


def authenticate(pin, data, signature):
    result = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', pin,
                             '-signature', signature], input=data, capture_output=True)
    require(result.returncode == 0, 'signature')


def manifest(root, generation):
    require(stat.S_ISDIR(root.lstat().st_mode), 'stage root')
    lines = ['mesh-vault-synthetic-v1', f'generation {generation}']
    # Enumerate only the expected directories, checking each before descent.
    for directory in ['.', *sorted(DIRS)]:
        folder = root / directory
        require(stat.S_ISDIR(folder.lstat().st_mode), 'directory type')
        expected = {Path(p).name for p in DIRS.union(FILES) if Path(p).parent == Path(directory)}
        require({p.name for p in folder.iterdir()} == expected, 'inventory')
    for path, mode in FILES.items():
        file = root / path
        info = file.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                stat.S_IMODE(info.st_mode) == mode, 'file type or mode')
        digest = hashlib.sha256(file.read_bytes()).hexdigest()
        lines.append(f'{digest} {mode:04o} {path}')
    return ('\n'.join(lines) + '\n').encode('ascii')


@dataclass(frozen=True)
class Release:
    generation: int
    root: Path
    document: Path
    signature: Path

    def verify(self, pin):
        data = self.document.read_bytes()
        authenticate(pin, data, self.signature)
        require(data == manifest(self.root, self.generation), 'manifest mismatch')
        return f'{self.generation} {hashlib.sha256(data).hexdigest()}'


def stage(work, cleanup, generation, key):
    root = Path(subprocess.check_output(['sh', '../service/stage.sh'], text=True).strip())
    require(root.parent == Path('../service/target').resolve() and
            root.name.startswith('stage.') and not root.is_symlink(), 'stage path')
    cleanup.callback(shutil.rmtree, root)
    document = work / f'release-{generation}'
    signature = work / f'release-{generation}.sig'
    data = manifest(root, generation)
    document.write_bytes(data)
    signature.write_bytes(sign(key, data))
    return Release(generation, root, document, signature)


def rollback_request(current, previous):
    return f'mesh-vault-synthetic-rollback-v1\nfrom {current}\nto {previous}\n'.encode('ascii')


def activate(state, pin, candidate, approval=None):
    identity = candidate.verify(pin)
    current, previous = state.read_text().splitlines() if state.exists() else ('', '')
    if approval is None:
        require(candidate.generation == (int(current.split()[0]) + 1 if current else 1),
                'generation order')
    else:
        require(identity == previous and candidate.generation < int(current.split()[0]),
                'rollback target')
        authenticate(pin, rollback_request(current, previous), approval)
    pending = state.with_suffix('.pending')
    with pending.open('x') as file:
        file.write(f'{identity}\n{current}\n')
    os.replace(pending, state)


def exercise(work, cleanup):
    key, other, pin = (work / name for name in ('signer', 'other', 'pinned.pem'))
    for private in (key, other):
        openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256',
                '-out', private)
    openssl('pkey', '-in', key, '-pubout', '-out', pin)
    first, second = (stage(work, cleanup, n, key) for n in (1, 2))
    state = work / 'active'
    activate(state, pin, first)
    old = first.verify(pin)
    require(state.read_text() == old + '\n\n', 'initial activation')

    def reject(reason, candidate=second, approval=None, error=Rejected):
        before = state.read_bytes()
        try:
            activate(state, pin, candidate, approval)
        except error as exc:
            if error is Rejected and str(exc) != reason:
                raise
        else:
            raise AssertionError(f'accepted: {reason}')
        require(state.read_bytes() == before, 'failed activation changed state')

    data = second.document.read_bytes()
    second.signature.write_bytes(sign(other, data))
    reject('signature')
    second.signature.write_bytes(sign(key, data))
    second.document.write_bytes(data + b'\n')
    reject('signature')
    entries = data.splitlines(keepends=True)
    for malformed in (data[:-1], data + entries[-1], b''.join(entries[:-1]),
                      data.replace(b'usr/bin/', b'../bin/'), data.replace(b'\n', b'\r\n'),
                      first.document.read_bytes(), data + b'\x00'):
        second.document.write_bytes(malformed)
        second.signature.write_bytes(sign(key, malformed))
        reject('manifest mismatch')
    second.document.write_bytes(data)
    second.signature.write_bytes(sign(key, data))
    print('PASS wrong signer, changed signed bytes and signed malformed manifests')

    for name in FILES:
        path = second.root / name
        original = path.read_bytes()
        path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        reject('manifest mismatch')
        path.write_bytes(original)
    extra = second.root / 'extra'
    extra.touch()
    reject('inventory')
    extra.unlink()
    name = 'usr/bin/mesh-vault-ctl'
    path = second.root / name
    original = path.read_bytes()
    path.unlink()
    reject('inventory')
    path.symlink_to(first.root / name)
    reject('file type or mode')
    path.unlink()
    path.write_bytes(original)
    path.chmod(0o777)
    reject('file type or mode')
    path.chmod(FILES[name])
    print('PASS altered binaries and unit, unexpected/missing files, symlink and mode')

    pending = state.with_suffix('.pending')
    pending.touch()
    reject('blocked state write', error=FileExistsError)
    pending.unlink()
    activate(state, pin, second)
    new = second.verify(pin)
    require(state.read_text().splitlines() == [new, old], 'upgrade')
    print('PASS failed activation preserved generation 1; upgrade to 2')

    reject('generation order', first)
    approval = work / 'rollback.sig'
    request = rollback_request(new, old)
    approval.write_bytes(sign(other, request))
    reject('signature', first, approval)
    approval.write_bytes(sign(key, rollback_request(old, new)))
    reject('signature', first, approval)
    approval.write_bytes(sign(key, request))
    broker = first.root / 'usr/bin/mesh-vault-broker'
    original = broker.read_bytes()
    broker.write_bytes(b'changed')
    reject('manifest mismatch', first, approval)
    broker.write_bytes(original)
    activate(state, pin, first, approval)
    require(state.read_text().splitlines() == [old, new], 'rollback')
    reject('rollback target', first, approval)
    print('PASS explicit signed rollback 2 -> 1 and rejection of invalid rollbacks')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='mesh-qualification-') as directory, ExitStack() as stack:
        exercise(Path(directory), stack)
