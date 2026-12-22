"""Opt-in cgroup v2 leaf for a disposable guest manager and its children."""
import os
from pathlib import Path
import sys


WEIGHTS = {'background': 25, 'normal': 100, 'interactive': 400}


def limits(profile, policy=None):
    ram = profile['memory_mib']
    controls = {'cpu.max': f"{profile['vcpus'] * 100000} 100000",
                'cpu.weight': str(WEIGHTS[policy['priority'] if policy else 'normal']),
                'memory.high': str((ram + 128) * 1024**2),
                'memory.max': str((ram + 256) * 1024**2),
                'pids.max': '128'}
    if policy and policy['swap_mib'] is not None:
        controls['memory.swap.max'] = str(policy['swap_mib'] * 1024**2)
    return controls


def create(root, token, profile, policy=None):
    root = Path(root).resolve(strict=True)
    if not root.is_relative_to('/sys/fs/cgroup') or root.stat().st_uid != os.geteuid():
        raise PermissionError('requires an owned delegated cgroup v2 directory')
    if not {'cpu', 'memory', 'pids'} <= set((root / 'cgroup.subtree_control').read_text().split()):
        raise RuntimeError('delegate and enable cpu, memory and pids first')
    leaf = root / ('ozma-' + token)
    leaf.mkdir()
    try:
        for name, value in limits(profile, policy).items():
            control = leaf / name
            control.write_text(value)
            if control.read_text().strip() != value:
                raise RuntimeError('cgroup limit mismatch: ' + name)
        return leaf, leaf.stat().st_ino
    except BaseException:
        leaf.rmdir()
        raise


def verify(leaf, inode):
    if leaf.resolve(strict=True) != leaf or not leaf.is_relative_to('/sys/fs/cgroup') or leaf.stat().st_ino != inode:
        raise RuntimeError('guest cgroup identity changed')


def kill_target(leaf, inode, token):
    """Pin only this run's populated leaf; never target a parent or an empty startup slot."""
    verify(leaf, inode)
    if leaf.name != 'ozma-' + token or leaf.parent == Path('/sys/fs/cgroup'):
        raise RuntimeError('invalid termination target')
    directory = os.open(leaf, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        if os.fstat(directory).st_ino != inode:
            raise RuntimeError('guest cgroup identity changed')
        with os.fdopen(os.open('cgroup.events', os.O_RDONLY, dir_fd=directory)) as events:
            if 'populated 1' not in events.read().splitlines():
                raise RuntimeError('guest group is not populated')
        return os.open('cgroup.kill', os.O_WRONLY | os.O_NOFOLLOW, dir_fd=directory)
    finally:
        os.close(directory)


if __name__ == '__main__':
    # Run as a separate process: preexec_fn would deadlock with broker threads.
    leaf, inode, *command = sys.argv[1:]
    leaf = Path(leaf)
    verify(leaf, int(inode))
    (leaf / 'cgroup.procs').write_text('0')
    if str(os.getpid()) not in (leaf / 'cgroup.procs').read_text().split():
        raise RuntimeError('failed to enter guest cgroup')
    os.execv(command[0], command)
