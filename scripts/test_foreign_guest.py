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
    @unittest.skipUnless(os.getenv('OZMA_TREE_SNAP') and os.getenv('OZMA_CORE22_SNAP'),'requires Store tree and core22')
    def test_core22_tree(self):
        from ozma_sdk.ozmapack_snap import import_store_base_snap
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app,base = Path(os.environ['OZMA_TREE_SNAP']),Path(os.environ['OZMA_CORE22_SNAP'])
            pins = dict(expected_name='core22',expected_snap_id='amcUKQILKXHHTlmSa7NMdnXSx02dNeeT')
            runtime = import_store_base_snap(base,base.with_suffix('.assert'),root/'base',**pins)
            report = import_store_snap(app,app.with_suffix('.assert'),root/'app',expected_name='tree',
                                       expected_snap_id='mmwg3MjkME74VeokgSp5ShniARXHvpg4')
            pins.update(pack_path=root/'base',generation=runtime['generation'],assertions=base.with_suffix('.assert'))
            run(root/'app',report['generation'],None,os.environ['OZMA_KERNEL'],os.environ['OZMA_BUSYBOX'],
                foreign=('snap','bin/tree',pins))

    @unittest.skipUnless(os.getenv('OZMA_HELLO_SNAP') and os.getenv('OZMA_CORE20_SNAP'), 'requires Store pairs')
    def test_store_base_command_chain(self):
        from ozma_sdk.ozmapack_snap import import_store_base_snap
        from ozma_sdk.ozmapack_snap_base import stage_extended
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app, base = Path(os.environ['OZMA_HELLO_SNAP']), Path(os.environ['OZMA_CORE20_SNAP'])
            pins = dict(expected_name='core20', expected_snap_id='DLqre5XGLbDqg9jPtiAhRRjDuPVa5X1q')
            runtime = import_store_base_snap(base,base.with_suffix('.assert'),root/'base',**pins)
            report = import_store_snap(app,app.with_suffix('.assert'),root/'app',expected_name='hello',
                                       expected_snap_id='mVyGrEwiqSi5PugCwyH7WgpoQLemtTd6')
            pins.update(pack_path=root/'base',generation=runtime['generation'],assertions=base.with_suffix('.assert'))
            with self.assertRaises(ValueError):
                stage_extended(root/'app',report['generation'],root/'denied','bin/hello')
            run(root/'app',report['generation'],None,os.environ['OZMA_KERNEL'],os.environ['OZMA_BUSYBOX'],
                foreign=('snap','bin/hello',pins))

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

    @unittest.skipUnless(os.getenv('OZMA_XFCE_ROOT'), 'requires trusted Mousepad distribution tree')
    def test_mousepad_runtime_extension(self):
        self.flatpak(True, mousepad=True)

    def flatpak(self, graphical, mousepad=False):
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
                if mousepad and not runtime:
                    extra += '\n[Extension org.example.Editor]\ndirectory=extensions/editor\n'
                if name == 'org.example.Editor':
                    extra += '\n[ExtensionOf]\nref=app/org.example.Test/x86_64/stable\n'
                (tree / 'metadata').write_text(f'[{section}]\nname={name}\n{extra}')
                entry = tree / ('usr/bin/check' if runtime else 'files/bin/fixture')
                entry.parent.mkdir(parents=True)
                entry.write_text('#!/bin/sh\n' + data + '\n')
                entry.chmod(0o755)
                if mousepad:
                    import shutil
                    xfce = Path(os.environ['OZMA_XFCE_ROOT']) / 'usr'
                    if not runtime:
                        shutil.copyfile(xfce/'bin/mousepad',entry.with_name('mousepad'))
                        entry.with_name('mousepad').chmod(0o755)
                    elif name == 'org.example.Editor':
                        entry.unlink()
                        shutil.copyfile(xfce/'lib/x86_64-linux-gnu/libmousepad.so.0',tree/'files/libmousepad.so.0')
                    else:
                        deps = tree / 'usr/editor'
                        deps.mkdir()
                        for lib in ('libgtksourceview-4.so.0','libgtk-3.so.0','libxml2.so.2'):
                            shutil.copyfile(Path('/lib/x86_64-linux-gnu')/lib, deps/lib)
                        for schema in (xfce/'share/glib-2.0/schemas').glob('*.xml'):
                            shutil.copyfile(schema, deps/schema.name)
                        subprocess.run(['glib-compile-schemas',deps],check=True)
                elif graphical and not runtime:
                    client = entry.with_name('weston')
                    client.write_bytes(Path(os.environ['OZMA_WAYLAND_CLIENT']).read_bytes())
                    client.chmod(0o755)
                subprocess.run(['flatpak','build-export', *(['--runtime'] if runtime else []),'--arch=x86_64',
                                f'--gpg-sign={signer}',f'--gpg-homedir={home}',repo,tree,'stable'],check=True)
                ref = ('runtime/' if runtime else 'app/') + name + '/x86_64/stable'
                return ref, subprocess.check_output(['ostree',f'--repo={repo}','rev-parse',ref],text=True).strip()
            ref, pin = export('org.example.Test', False, 'exec /usr/bin/check')
            check = 'test "$(/bin/busybox id -u)" = 65534 || exit 1'
            extensions = {}
            if mousepad:
                check += '''
export LD_LIBRARY_PATH=/app/extensions/editor:/usr/editor GSETTINGS_SCHEMA_DIR=/usr/editor
/app/bin/mousepad --disable-server &
pid=$!
/bin/busybox sleep 19
/bin/busybox kill -TERM "$pid" || exit 1
wait "$pid"
exit 0'''
                ext_ref, ext_pin = export('org.example.Editor', True, '')
                extensions[ext_ref] = ext_pin
            elif graphical:
                check += '\n/app/bin/weston &\npid=$!\n/bin/busybox sleep 5\n/bin/busybox kill -INT "$pid" || exit 1\nwait "$pid"'
            _, base = export('org.example.Base', True, check)
            output = root / 'combined'
            report = import_app(repo,output,ref=ref,commit=pin,keyring=keyring,runtime_commit=base,
                                extension_commits=extensions)
            if graphical:
                display = root / 'display'
                display.mkdir(mode=0o700)
                run(output, report['generation'], None, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
                    foreign=('flatpak','bin/fixture',None,['org.example.Editor'] if mousepad else []),
                    wayland=True, display_dir=display)
                self.assertGreater(len(set((display / 'frame.ppm').read_bytes()[15:])), 5)
            else:
                self.launch(output,report,'flatpak','bin/fixture')
