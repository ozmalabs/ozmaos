#!/usr/bin/env python3
"""Probe QEMU EGL/virtio-gpu initialization without loading guest code."""
import argparse
import json
from pathlib import Path
import re
import stat
import subprocess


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
    return dict(render_node=str(node), egl_headless=True, virtio_gpu_gl=True, guest_rendering_verified=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('render_node')
    print(json.dumps(probe(parser.parse_args().render_node)))
