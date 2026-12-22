import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ozma_sdk.ozmapack_appimage import import_appimage

run = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['run']


@unittest.skipUnless(all(os.getenv(k) for k in ('APPIMAGE_TEST_RUNTIME', 'OZMA_KERNEL', 'OZMA_BUSYBOX')),
                     'requires trusted x86-64 kernel, static BusyBox and AppImage runtime')
class Guest(unittest.TestCase):
    def test_guest(self):
        for status in (0, 23, 'timeout'):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                tree = work / 'AppDir'
                tree.mkdir()
                script = tree / 'AppRun'
                script.write_text('''#!/bin/sh
set -eu
test "$(/bin/busybox id -u)" = 65534
/bin/busybox grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status
test -n "$APPDIR"
test ! -w /image
test ! -e /dev/vda
test ! -e /dev/sda
test "$(/bin/busybox wc -l </proc/net/dev)" = 3
echo ok > "$HOME/test"
''' + ('exec /bin/busybox sleep 60\n' if status == 'timeout' else f'exit {status}\n'))
                script.chmod(0o755)
                subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress',
                                '-processors', '1'], check=True)
                image = work / 'app'
                image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes()
                                  + (work / 'fs').read_bytes())
                digest = hashlib.sha256(image.read_bytes()).hexdigest()
                pack = work / 'pack'
                generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
                inputs = (os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'])
                with patch('subprocess.run') as spawn:
                    with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                        run(pack, generation, '0' * 64, *inputs)
                    spawn.assert_not_called()
                if status == 'timeout':
                    with self.assertRaisesRegex(RuntimeError, 'exit=137'):
                        run(pack, generation, digest, *inputs)
                elif status:
                    with self.assertRaisesRegex(RuntimeError, 'exit=23'):
                        run(pack, generation, digest, *inputs)
                else:
                    run(pack, generation, digest, *inputs)
