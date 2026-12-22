"""Opt-in kernel tests. Only run inside a disposable delegated user service."""
import os
import secrets
import signal
import subprocess
import sys
import unittest

import appimage_cgroup as groups
from appimage_cgroup_stats import read_stats


@unittest.skipUnless(os.getenv('OZMA_TEST_CGROUP_ROOT'), 'requires disposable cgroup delegation')
class Limits(unittest.TestCase):
    def setUp(self):
        self.leaf, inode = groups.create(os.environ['OZMA_TEST_CGROUP_ROOT'], secrets.token_hex(16),
                                         dict(memory_mib=512, vcpus=1), dict(priority='normal', swap_mib=0))
        self.addCleanup(self.leaf.rmdir)
        self.child = [sys.executable, '-I', groups.__file__, self.leaf, str(inode), sys.executable, '-I', '-c']

    def test_task_limit(self):
        (self.leaf / 'pids.max').write_text('1')
        subprocess.run(self.child + ['''import errno, subprocess
try:
    subprocess.run(['/bin/true'], check=True)
except OSError as error:
    if error.errno != errno.EAGAIN:
        raise
else:
    raise RuntimeError('unexpected second task')
'''], timeout=10, check=True)
        self.assertGreater(read_stats(self.leaf)['pids_max_events'], 0)

    def test_memory_limit(self):
        # One bounded allocation, in a child with no swap and a verified 32 MiB limit.
        (self.leaf / 'memory.max').write_text(str(32 * 1024**2))
        self.assertEqual(int((self.leaf / 'memory.max').read_text()), 32 * 1024**2)
        result = subprocess.run(self.child + ['data = bytearray(64 * 1024**2)'], timeout=10)
        self.assertEqual(result.returncode, -signal.SIGKILL)
        stats = read_stats(self.leaf)
        self.assertGreater(stats['oom_kill'], 0)
        self.assertGreater(stats['memory_max_events'], 0)
        self.assertEqual(stats['swap_current_bytes'], 0)
