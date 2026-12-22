#!/usr/bin/env python3
"""Safely qualify a virtio-gpu guest render/readback benchmark.

Guest kernel/modules and utilities are extracted from apt-downloaded Ubuntu
packages (never installed); the guest Mesa driver is copied from the host.
Use only independently trusted kernel, module tree and static BusyBox inputs.
"""
import argparse
import json
from pathlib import Path
import re
import stat
import subprocess
import os
import shutil
import tempfile

def stage_gpu(root, kernel, modules):
    """Install only trusted Mesa and the matching kernel module closure."""
    from wayland_profiles import _closure, _copy
    release = kernel.name.removeprefix('vmlinuz-')
    if not re.fullmatch(r'[0-9][a-zA-Z0-9.-]+', release):
        raise ValueError('expected vmlinuz-RELEASE')
    program = root/'bin/ozma-virgl'
    subprocess.run(['cc','-O2','-Wall','-Werror',Path(__file__).resolve().parents[1]/'sdk/virgl-readback.c',
                    '-o',program,'-lgbm','-lGL','-lEGL'],check=True)
    lib = Path('/usr/lib/x86_64-linux-gnu')
    seeds = [lib/p for p in ('libGLX_mesa.so.0','libEGL_mesa.so.0','dri/virtio_gpu_dri.so','gbm/dri_gbm.so')]
    paths = set(seeds)
    for seed in [program,*seeds]:
        paths.update(_closure(seed.resolve()))
    for path in paths:
        if not (root/path.relative_to('/')).exists():
            _copy(path, root)
    _copy(Path('/usr/share/glvnd/egl_vendor.d/50_mesa.json'),root)
    (root/'sys').mkdir(exist_ok=True)
    init = '$bb mount -t sysfs sysfs /sys\n'
    deps = subprocess.check_output(['modprobe','-d',modules,'-S',release,'--show-depends','virtio_gpu'],text=True)
    for i,line in enumerate(deps.splitlines()):
        if line.startswith('insmod '):
            with (root/f'{i}.ko').open('xb') as out:
                subprocess.run(['zstd','-dc',line.split()[1]],stdout=out,check=True)
            init += f'$bb insmod /{i}.ko\n'
    return init + '$bb sleep 2\n$bb chmod 600 /dev/dri/renderD128\n$bb chown 65534:65534 /dev/dri/renderD128\n'

def benchmark(node, kernel, modules, busybox):
    from wayland_profiles import _closure, _copy
    if os.geteuid() == 0:
        raise PermissionError('run unprivileged')
    result = probe(node)
    release = kernel.name.removeprefix('vmlinuz-')
    if not re.fullmatch(r'[0-9][a-zA-Z0-9.-]+', release):
        raise ValueError('expected vmlinuz-RELEASE')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'guest'
        for name in ('bin','dev','proc','sys','tmp','etc'):
            (root / name).mkdir(parents=True)
        (root / 'tmp').chmod(0o1777)
        shutil.copyfile(busybox, root/'bin/busybox')
        (root/'bin/busybox').chmod(0o755)
        (root/'bin/sh').symlink_to('busybox')
        (root/'etc/passwd').write_text('nobody:x:65534:65534:nobody:/tmp:/bin/sh\n')
        (root/'etc/group').write_text('nogroup:x:65534:\n')
        program = root/'bin/check'
        subprocess.run(['cc','-O2','-Wall','-Werror',Path(__file__).resolve().parents[1]/'sdk/virgl-readback.c',
                        '-o',program,'-lgbm','-lGL','-lEGL'],check=True)
        lib = Path('/usr/lib/x86_64-linux-gnu')
        seeds = [lib/p for p in ('libGLX_mesa.so.0','libEGL_mesa.so.0','dri/virtio_gpu_dri.so','gbm/dri_gbm.so')]
        paths = set(seeds)
        for seed in [program,*seeds]:
            paths.update(_closure(seed.resolve()))
        for path in paths:
            _copy(path, root)
        _copy(Path('/usr/share/glvnd/egl_vendor.d/50_mesa.json'),root)
        init = '#!/bin/sh\nb=/bin/busybox\n$b mount -t devtmpfs devtmpfs /dev\n$b mount -t proc proc /proc\n$b mount -t sysfs sysfs /sys\n'
        deps = subprocess.check_output(['modprobe','-d',modules,'-S',release,'--show-depends','virtio_gpu'],text=True)
        for i,line in enumerate(deps.splitlines()):
            if line.startswith('insmod '):
                with (root/f'{i}.ko').open('wb') as out:
                    subprocess.run(['zstd','-dc',line.split()[1]],stdout=out,check=True)
                init += f'$b insmod /{i}.ko\n'
        init += '''$b sleep 2
$b chmod 666 /dev/dri/renderD128
$b su -s /bin/sh -c 'HOME=/tmp EGL_LOG_LEVEL=warning /bin/check' nobody
echo "probe-status: $?"
$b poweroff -f
'''
        (root/'init').write_text(init)
        (root/'init').chmod(0o755)
        archive = Path(tmp)/'guest.cpio'
        with archive.open('wb') as out:
            subprocess.run(['cpio','--quiet','--owner=0:0','-o','-H','newc'],cwd=root,stdout=out,check=True,
                           input=''.join(str(p.relative_to(root))+'\n' for p in root.rglob('*')).encode())
        serial = subprocess.check_output(['qemu-system-x86_64','-nodefaults','-no-user-config','-no-reboot',
            '-machine','q35,accel=tcg','-m','1536','-nic','none','-monitor','none','-serial','stdio',
            '-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
            '-display',f'egl-headless,rendernode={node}','-device','virtio-gpu-gl-pci','-kernel',kernel,
            '-initrd',archive,'-append','console=ttyS0 quiet panic=1'],timeout=100).decode(errors='replace').replace('\r','')
        timing = re.search(r'^virgl-100-ns: ([0-9]+)$',serial,re.M)
        renderer = re.search(r'^guest-renderer: (virgl.*)$',serial,re.M)
        if not timing or not renderer or 'probe-status: 0\n' not in serial:
            raise RuntimeError(serial[-2000:])
        result.update(guest_rendering_verified=True, guest_benchmark='100 clear/readback pairs',
                      elapsed_ns=int(timing[1]), renderer=renderer[1],guest_blocker=None)
        return result


def probe(node):
    node = Path(node)
    if not re.fullmatch(r'/dev/dri/renderD[0-9]+', str(node)) or not stat.S_ISCHR(node.lstat().st_mode):
        raise ValueError('requires a DRM render node')
    requests = ['qmp_capabilities', 'query-status', 'query-pci', 'quit']
    stream = ''.join(json.dumps(dict(execute=name, id=name)) + '\n' for name in requests)
    result = subprocess.run(['qemu-system-x86_64', '-no-user-config', '-nodefaults', '-S',
                             '-machine', 'q35,accel=tcg', '-nic', 'none', '-monitor', 'none',
                             '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
                             '-display', f'egl-headless,rendernode={node}', '-device', 'virtio-gpu-gl-pci,id=ozgpu',
                             '-qmp', 'stdio'], input=stream, text=True, stdout=subprocess.PIPE, timeout=15, check=True)
    replies = {entry['id']: entry['return'] for entry in map(json.loads, result.stdout.splitlines())
               if 'id' in entry and 'return' in entry}
    if (set(replies) != set(requests) or replies['query-status']['status'] != 'prelaunch' or
            not any(dev['qdev_id'] == 'ozgpu' for bus in replies['query-pci'] for dev in bus['devices'])):
        raise RuntimeError('no paused virtio-gpu device observed')
    # Never boot arbitrary caller-supplied assets. A real probe must package
    # trusted guest userspace and matching modules together; merely having a
    # kernel/initramfs pair does not establish that trust or capability.
    return dict(render_node=str(node), egl_headless=True, virtio_gpu_gl=True,
                guest_rendering_verified=False, guest_benchmark='not_run',
                guest_blocker='benchmark not requested')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('render_node')
    parser.add_argument('--trusted-guest', type=Path, nargs=3, metavar=('KERNEL','MODULE_ROOT','BUSYBOX'))
    args = parser.parse_args()
    print(json.dumps(benchmark(args.render_node,*args.trusted_guest) if args.trusted_guest else probe(args.render_node)))
