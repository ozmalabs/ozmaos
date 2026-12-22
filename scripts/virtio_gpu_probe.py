#!/usr/bin/env python3
"""Probe QEMU EGL/virtio-gpu and report whether a guest benchmark is possible.

The current probe deliberately boots no guest. A render/readback benchmark needs
trusted guest Mesa userspace and the guest virtio_gpu DRM kernel module; the
configured recovery assets provide only a kernel and BusyBox initramfs. In that
case this reports the exact blocker rather than substituting a host benchmark.
No module is loaded on the host and the only optional host interaction is with
the explicitly selected DRM render node.
"""
import argparse
import json
from pathlib import Path
import re
import stat
import subprocess
import os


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
    # The supplied kernel and initramfs are untrusted inputs unless explicitly
    # configured by the caller; never discover or execute arbitrary guest apps.
    kernel = Path(os.environ.get('OZMA_KERNEL', ''))
    initramfs = Path(os.environ.get('OZMA_INITRAMFS', ''))
    guest_assets = bool(kernel.is_file() and initramfs.is_file())
    return dict(render_node=str(node), egl_headless=True, virtio_gpu_gl=True,
                guest_rendering_verified=False, guest_benchmark='not_run',
                guest_blocker=(None if guest_assets else
                    'trusted guest kernel and initramfs with virtio_gpu DRM module and Mesa userspace are not configured'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('render_node')
    print(json.dumps(probe(parser.parse_args().render_node)))
