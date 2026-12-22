#!/usr/bin/env python3
"""Build an explicit local x86-64 guest runtime from trusted system libraries."""
import ctypes as ct
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

project = Path(__file__).resolve().parents[1]
protocol = Path(os.getenv('XDG_SHELL_XML', '/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml'))
target = project / 'target/wayland-runtime'
target.parent.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=target.parent) as work:
    tmp = Path(work)
    root = tmp / 'runtime'
    (root / 'bin').mkdir(parents=True)
    (root / 'etc').mkdir()
    for kind, name in [('server-header', 'xdg-shell-server.h'), ('client-header', 'xdg-shell-client.h'),
                       ('private-code', 'xdg-shell.c')]:
        subprocess.run(['wayland-scanner', kind, protocol, tmp / name], check=True)
    binary = root / 'bin/ozma-wayland'
    subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Werror', '-I', tmp, project / 'sdk/wayland-input-test.c',
                    tmp / 'xdg-shell.c', '-lwayland-client', '-o', target.parent / 'wayland-input-test'], check=True)
    subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Werror', '-I', tmp, project / 'sdk/wayland-guest.c',
                    tmp / 'xdg-shell.c', '-lwayland-server', '-lz', '-o', binary], check=True)
    # Never invoke ldd on the imported application.
    for trusted in (binary, Path('/lib/x86_64-linux-gnu/libwayland-client.so.0')):
        paths = [Path(p) for p in re.findall(r'(/[^\s]+) \(0x', subprocess.check_output(['ldd', trusted], text=True))]
        if trusted != binary:
            paths.append(trusted)
        for path in paths:
            dest = root / path.relative_to('/')
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
            dest.chmod(0o755)
    font = Path(subprocess.check_output(['fc-match', '-f', '%{file}', 'sans'], text=True))
    (root / 'usr/share/fonts').mkdir(parents=True)
    shutil.copyfile(font, root / 'usr/share/fonts' / font.name)
    xkb = ct.CDLL('libxkbcommon.so.0')
    xkb.xkb_context_new.restype = xkb.xkb_keymap_new_from_names.restype = ct.c_void_p
    xkb.xkb_keymap_get_as_string.restype = ct.c_char_p
    context = xkb.xkb_context_new(2)  # ignore environment names
    if not context:
        raise RuntimeError('cannot initialize xkb')
    keymap = xkb.xkb_keymap_new_from_names(ct.c_void_p(context), None, 0)
    if not keymap:
        raise RuntimeError('cannot generate keymap')
    (root / 'etc/ozma-keymap').write_bytes(xkb.xkb_keymap_get_as_string(ct.c_void_p(keymap), 1) + b'\0')
    if target.exists():
        shutil.rmtree(target)
    root.rename(target)
    print(target)
