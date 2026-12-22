"""Offline authenticated input fixtures; only run explicitly selected trusted guests."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

from ozma_sdk.ozmapack_flatpak import import_app
from ozma_sdk.ozmapack_snap import import_store_snap

run = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['run']


@unittest.skipUnless(os.getenv('OZMA_FOREIGN_TESTS'), 'requires trusted development VM fixtures')
class ForeignGuest(unittest.TestCase):
    def launch(self, path, report, kind, command):
        run(path, report['generation'], None, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
            foreign=(kind, command))

    def test_snap(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'pack'
            base = Path(os.environ['OZMA_STORE_FIXTURE'])
            report = import_store_snap(base.with_suffix('.snap'), base.with_suffix('.assert'), path,
                                       expected_name='hello-world', expected_snap_id='buPKUD3TKqCOgLEjjHx5kSiCpIs5cMuQ')
            self.launch(path, report, 'snap', 'bin/echo')

    def test_flatpak(self):
        self.flatpak(False)

    @unittest.skipUnless(os.getenv('OZMA_WAYLAND_CLIENT'), 'requires trusted Weston client')
    def test_graphical_flatpak(self):
        self.flatpak(True)

    def flatpak(self, graphical):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            home = root / 'gpg'
            home.mkdir(mode=0o700)
            gpg = ['gpg','--batch','--homedir',home]
            subprocess.run(gpg + ['--pinentry-mode','loopback','--passphrase','','--quick-gen-key',
                                  'fixture','ed25519','sign','1d'], check=True)
            keyring = root / 'publisher'
            keyring.write_bytes(subprocess.check_output(gpg + ['--export','fixture']))
            signer = next(line.split(':')[9] for line in subprocess.check_output(
                gpg + ['--with-colons', '--fingerprint'], text=True).splitlines() if line.startswith('fpr:'))
            repo = root / 'repo'
            def export(name, runtime, data):
                tree = root / name
                (tree / 'files').mkdir(parents=True)
                (tree / 'export').mkdir()
                section = 'Runtime' if runtime else 'Application'
                extra = '' if runtime else 'runtime=org.example.Base/x86_64/stable\ncommand=fixture\n'
                (tree / 'metadata').write_text(f'[{section}]\nname={name}\n{extra}')
                entry = tree / ('usr/bin/check' if runtime else 'files/bin/fixture')
                entry.parent.mkdir(parents=True)
                entry.write_text('#!/bin/sh\n' + data + '\n')
                entry.chmod(0o755)
                if graphical and not runtime:
                    client = entry.with_name('weston')
                    client.write_bytes(Path(os.environ['OZMA_WAYLAND_CLIENT']).read_bytes())
                    client.chmod(0o755)
                subprocess.run(['flatpak','build-export', *(['--runtime'] if runtime else []),'--arch=x86_64',
                                f'--gpg-sign={signer}',f'--gpg-homedir={home}',repo,tree,'stable'],check=True)
                ref = ('runtime/' if runtime else 'app/') + name + '/x86_64/stable'
                return ref, subprocess.check_output(['ostree',f'--repo={repo}','rev-parse',ref],text=True).strip()
            ref, pin = export('org.example.Test', False, 'exec /usr/bin/check')
            check = 'test "$(/bin/busybox id -u)" = 65534 || exit 1'
            if graphical:
                check += '\n/app/bin/weston &\npid=$!\n/bin/busybox sleep 5\n/bin/busybox kill -INT "$pid" || exit 1\nwait "$pid"'
            _, base = export('org.example.Base', True, check)
            output = root / 'combined'
            report = import_app(repo,output,ref=ref,commit=pin,keyring=keyring,runtime_commit=base)
            if graphical:
                display = root / 'display'
                display.mkdir(mode=0o700)
                run(output, report['generation'], None, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
                    foreign=('flatpak','bin/fixture'), wayland=True, display_dir=display)
                self.assertGreater(len(set((display / 'frame.ppm').read_bytes()[15:])), 5)
            else:
                self.launch(output,report,'flatpak','bin/fixture')
