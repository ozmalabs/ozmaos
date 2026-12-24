"""Assemble a local test-only initramfs from allowlisted Ubuntu host files."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
APP = HERE.parent
LIB = Path('/usr/lib/x86_64-linux-gnu')


def build(root, supervisor):
    for name in ['bin', 'dev', 'proc', 'sys', 'etc', 'usr/lib', 'usr/bin', 'usr/sbin']:
        (root/name).mkdir(exist_ok=True, parents=True)
    (root/'lib').symlink_to('usr/lib')
    (root/'lib64').symlink_to('usr/lib64')
    (root/'usr/lib64').mkdir()

    def copy(path, dest=None):
        src = Path(path)
        target = root/str(dest or src).lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            shutil.copyfile(src, target)
            target.chmod(0o755 if src.stat().st_mode & 0o111 else 0o644)

    for path in ('init', 'probe.py'):
        copy(HERE/path, path)
    (root/'init').chmod(0o755)
    copy('/usr/bin/busybox', 'bin/busybox')
    if 'INTERP' in sp.check_output(['readelf','-l', supervisor], text=True):
        raise ValueError('expected a static Core build')
    copy(supervisor, 'bin/ozmad')
    copy(HERE/'core-probe', 'bin/core-probe')
    (root/'bin/core-probe').chmod(0o755)
    copy(APP/'comparison/bus.conf', 'bus.conf')
    for name in ['verify_sandbox.py', 'tests/fixture.py', 'tests/home_probe.py', 'tests/smoke.py',
                 'tests/tabs.py', 'tests/xdriver.py']:
        copy(APP/name, Path(name).name)
    files = [Path('/usr/bin')/name for name in ('Xvfb', 'xauth', 'xkbcomp', 'dbus-daemon',
             'dbus-run-session', 'setpriv', 'bwrap', 'xdg-dbus-proxy', 'python3.12')]
    files += [LIB/name for name in ('libXtst.so.6', 'libX11.so.6', 'libnss_files.so.2',
              'gio/modules/libgiognutls.so', 'libEGL_mesa.so.0', 'libGLX_mesa.so.0', 'libGLESv2.so.2',
              'libGL.so.1','dri/swrast_dri.so')]
    files += list((LIB/'webkit2gtk-4.1').glob('WebKit*Process'))
    files += list((LIB/'webkit2gtk-4.1/injected-bundle').glob('*.so'))
    files += list(Path('/usr/lib/python3.12/lib-dynload').glob('*.so'))
    for path in files:
        copy(path)
    browser = APP/'target/release/ozma-browser'
    copy(browser, 'usr/bin/ozma-browser')
    for path in [browser, *files]:
        deps = sp.check_output(['ldd', path], text=True, env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        if 'not found' in deps:
            raise ValueError(deps)
        for lib in re.findall(r'\s(/[^\s]+) \(0x', deps):
            copy(lib)
    for folder in ['/usr/lib/python3.12', '/usr/share/X11/xkb', '/usr/share/X11/locale',
                   '/usr/share/fonts/truetype/dejavu', '/usr/lib/locale/C.utf8',
                   '/usr/share/glvnd/egl_vendor.d']:
        for path in Path(folder).rglob('*'):
            if path.is_file() and not path.is_symlink() and '__pycache__' not in path.parts:
                copy(path)
    copy('/usr/share/glib-2.0/schemas/gschemas.compiled')
    if Path('/usr/share/X11/XKeysymDB').exists():
        copy('/usr/share/X11/XKeysymDB')
    (root/'etc/fonts').mkdir()
    (root/'etc/fonts/fonts.conf').write_text('<fontconfig><dir>/usr/share/fonts</dir><cachedir>/mnt/fonts</cachedir></fontconfig>')
    (root/'etc/passwd').write_text('root:x:0:0:root:/:/bin/sh\nprobe:x:1000:1000:probe:/mnt:/bin/sh\n')
    (root/'etc/group').write_text('root:x:0:\nprobe:x:1000:\n')
    (root/'etc/hosts').write_text('127.0.0.1 localhost\n')
    (root/'etc/os-release').write_text('NAME="Ozma browser test guest"\nID=ozma-probe\n')
    for p in sorted(root.rglob('*'), reverse=True):
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o755)
        os.utime(p, (0,0), follow_symlinks=False)


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit('usage: build.py NEW_IMAGE STATIC_OZMAD')
    dest = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root = Path(tmp)
        build(root, Path(sys.argv[2]))
        paths = ''.join(str(p.relative_to(root))+'\0' for p in sorted(root.rglob('*')))
        with dest.open('xb') as output:
            sp.run(['cpio','--null','-o','-H','newc','--reproducible','--owner=0:0'],
                   input=paths.encode(), stdout=output, cwd=root, check=True)
    with dest.open('rb') as stream:
        print(hashlib.file_digest(stream, 'sha256').hexdigest())
