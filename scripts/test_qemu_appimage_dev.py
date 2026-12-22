import hashlib
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from ozma_sdk.ozmapack_appimage import import_appimage

run = runpy.run_path(str(Path(__file__).with_name('qemu-appimage-dev.py')))['run']
catalog_api = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))


@unittest.skipUnless(all(os.getenv(k) for k in ('APPIMAGE_TEST_RUNTIME', 'OZMA_KERNEL', 'OZMA_BUSYBOX')),
                     'requires trusted x86-64 kernel, static BusyBox and AppImage runtime')
class Guest(unittest.TestCase):
    @unittest.skipUnless(os.getenv('OZMA_WAYLAND_CLIENT'), 'requires Weston')
    def test_portal_startup(self):
        self.wayland_fixture(Path(os.environ['OZMA_WAYLAND_CLIENT']),False,'portal')

    @unittest.skipUnless(os.getenv('OZMA_VIRGL_NODE'), 'requires explicitly approved guest GPU')
    def test_virgl_wayland(self):
        self.wayland_fixture(Path(__file__).resolve().parents[1]/'target/wayland-input-test',False,'virgl')

    def test_runtime_cache_requires_exact_pins(self):
        pins = run.__globals__['runtime_pins']
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp)/'runtime-cache'/('a'*64)
            obj.parent.mkdir(mode=0o700)
            obj.write_bytes(b'fixture')
            env = {'OZMA_RUNTIME_'+key:value for key,value in dict(UPDATER='/trusted/sdk',REPO='/repo',ROOT='/root',
                STATE=tmp,HEAD='f'*64,KEY='/key',VERSION='1',PROFILE='all').items()}
            receipt = dict(version='1',path=str(obj),sha256=obj.name,length=7)
            with patch.dict(os.environ, env, clear=True), patch.object(subprocess,'check_output') as fetch:
                fetch.return_value = json.dumps(receipt)
                self.assertEqual(pins()[0],obj)
                for changed in (dict(version='2'),dict(path='/other'),dict(length=1)):
                    fetch.return_value = json.dumps(dict(receipt,**changed))
                    with self.assertRaises(ValueError):
                        pins()
                os.environ['OZMA_RUNTIME_PACK'] = 'fallback'
                with self.assertRaises(ValueError):
                    pins()

    def test_stream_port(self):
        # Substitute only pw-cat; exercise both QEMU port directions with real pipes.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'app'
            tree.mkdir()
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
set -eu
if test -x /bin/ozma-stream-play && test -x /bin/ozma-stream-record; then
    /bin/ozma-stream-record | /bin/busybox head -c 4 | /bin/ozma-stream-play
elif test -x /bin/ozma-stream-play; then
    printf "abcd" | /bin/ozma-stream-play
else
    test "$(/bin/ozma-stream-record | /bin/busybox head -c 4)" = abcd
fi
''')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work/'fs', '-quiet', '-no-progress', '-processors', '1'], check=True)
            image = work / 'image'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes() + (work/'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            head = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            spawn = subprocess.Popen
            calls = []
            def mock_device(args, **kwargs):
                if str(args[0]) == '/usr/bin/pw-cat':
                    calls.append(args[1])
                    if args[1] == '--record':
                        return spawn(['/usr/bin/printf','abcd'], **kwargs)
                    return spawn(['/usr/bin/dd','bs=4','count=1',f'of={work}/output'], **kwargs)
                return spawn(args, **kwargs)
            with patch.object(subprocess, 'Popen', side_effect=mock_device):
                for incoming in (True, False):
                    run(pack, head, digest, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
                        stream_input=incoming, stream_output=not incoming)
                self.assertEqual(calls, ['--record', '--playback'])
                self.assertEqual((work/'output').read_bytes(), b'abcd')
                (work/'output').unlink()
                run(pack, head, digest, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
                    stream_input=True, stream_output=True)
            self.assertCountEqual(calls[2:], ['--record', '--playback'])
            self.assertEqual((work/'output').read_bytes(), b'abcd')

    @unittest.skipUnless(os.getenv('OZMA_WAYLAND_CLIENT'), 'requires unmodified weston-simple-shm')
    def test_wayland_client(self):
        self.wayland_fixture(Path(os.environ['OZMA_WAYLAND_CLIENT']), False)

    @unittest.skipUnless(os.getenv('OZMA_SIGNED_RUNTIME_TEST'), 'requires trusted all profile')
    def test_signed_runtime(self):
        from ozma_sdk.ozmapack_runtime import capture
        from ozma_sdk.ozmapack import Package
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        with tempfile.TemporaryDirectory() as tmp:
            path, pub = Path(tmp)/'runtime', Path(tmp)/'pub'
            key = Ed25519PrivateKey.generate()
            pub.write_bytes(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            with Package.create(path) as pack:
                capture(pack, Path(__file__).resolve().parents[1]/'target/wayland-runtime',
                        version='50', profile='all', arch='x86_64', private_key=key)
                head = pack.head
            with patch.dict(os.environ, OZMA_RUNTIME_PACK=str(path), OZMA_RUNTIME_HEAD=head,
                            OZMA_RUNTIME_KEY=str(pub), OZMA_RUNTIME_VERSION='50', OZMA_RUNTIME_PROFILE='all'):
                self.wayland_fixture(Path(os.environ['OZMA_WAYLAND_CLIENT']), False)

    @unittest.skipUnless(os.getenv('OZMA_WAYLAND_CLIENT'), 'requires built Wayland fixture')
    def test_wayland_seat(self):
        self.wayland_fixture(Path(__file__).resolve().parents[1] / 'target/wayland-input-test', True)

    @unittest.skipUnless(os.getenv('OZMA_WAYLAND_CLIENT'), 'requires built Wayland fixture')
    def test_wayland_grab(self):
        self.wayland_fixture(Path(__file__).resolve().parents[1] / 'target/wayland-input-test', True, grab=True)

    @unittest.skipUnless(os.getenv('OZMA_QT_CLIENT'), 'requires Qt analogclock and Qt5 profile')
    def test_qt(self):
        self.wayland_fixture(Path(os.environ['OZMA_QT_CLIENT']), False, 'qt')

    @unittest.skipUnless(os.getenv('OZMA_GTK_CLIENT'), 'requires gtk-builder-tool and GTK3 profile')
    def test_gtk(self):
        self.wayland_fixture(Path(os.environ['OZMA_GTK_CLIENT']), False, 'gtk')

    @unittest.skipUnless(os.getenv('OZMA_QT6_CLIENT'), 'requires Qt6 Widgets analogclock')
    def test_qt6(self):
        self.wayland_fixture(Path(os.environ['OZMA_QT6_CLIENT']), False, 'qt6')

    @unittest.skipUnless(os.getenv('OZMA_GTK4_CLIENT'), 'requires gtk4-builder-tool')
    def test_gtk4(self):
        self.wayland_fixture(Path(os.environ['OZMA_GTK4_CLIENT']), False, 'gtk4')

    @unittest.skipUnless(os.getenv('OZMA_XFCE_ROOT'), 'requires trusted XFCE fixture packages')
    def test_mousepad(self):
        self.wayland_fixture(Path(os.environ['OZMA_XFCE_ROOT'])/'usr/bin/mousepad', False, 'mousepad')

    @unittest.skipUnless(os.getenv('OZMA_XFCE_ROOT'), 'requires trusted XFCE fixture packages')
    def test_thunar(self):
        self.wayland_fixture(Path(os.environ['OZMA_XFCE_ROOT'])/'usr/bin/thunar', False, 'thunar')

    @unittest.skipUnless(os.getenv('OZMA_EXTENDED_TEST'), 'requires a long Wayland session')
    def test_extended_session(self):
        self.wayland_fixture(Path(os.environ['OZMA_WAYLAND_CLIENT']), False, 'extended')

    def test_session_policy_rejects_invalid_requests(self):
        with self.assertRaisesRegex(ValueError,'explicit GPU grant'):
            run(None,None,None,None,None,isolated_virgl=True)
        with self.assertRaisesRegex(ValueError,'offline private'):
            run(None,None,None,None,None,installation='a'*32,reserve=True,settings=b'',
                documents={'demo.db':b'db','demo.db-wal':b'pending'},
                sqlite_migration=(1,'demo.db','items','old','new',2,'up'))
        for seconds in (0, 24, 3661, True, '60'):
            with self.assertRaisesRegex(ValueError, 'extended sessions'):
                run(None,None,None,None,None,installation='a'*32,wayland=True,session_seconds=seconds)
        with self.assertRaisesRegex(ValueError, 'explicit transfer'):
            run(None,None,None,None,None,wayland=True,wayland_clipboard=True)
        with self.assertRaisesRegex(ValueError, 'grant-free'):
            run(None,None,None,None,None,foreign=('snap','bin/test'), microphone='private.wav')

    @unittest.skipUnless(os.getenv('OZMA_XFCE_ROOT'), 'requires XFCE fixtures')
    def test_mousepad_edit_reopen(self):
        self.wayland_fixture(Path(os.environ['OZMA_XFCE_ROOT'])/'usr/bin/mousepad', False, 'mousepad', interactive=True)

    @unittest.skipUnless(os.getenv('OZMA_XFCE_ROOT'), 'requires XFCE fixtures')
    def test_thunar_rename(self):
        self.wayland_fixture(Path(os.environ['OZMA_XFCE_ROOT'])/'usr/bin/thunar', False, 'thunar', interactive=True)

    def wayland_fixture(self, client, input_test, toolkit=None, grab=False, interactive=False):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            (tree / 'client').write_bytes(client.read_bytes())
            (tree / 'client').chmod(0o755)
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
"${0%/*}/client" &
pid=$!
/bin/busybox sleep 4
/bin/busybox kill -INT "$pid" || exit 55
wait "$pid"
''')
            if input_test:
                script.write_text('#!/bin/sh\nset -e\n/bin/ozma-record | /bin/ozma-play\nexec "${0%/*}/client"\n')
                if grab:
                    script.write_text(script.read_text().rstrip() + ' grab\n')
            if toolkit == 'virgl':
                script.write_text('#!/bin/sh\nset -eu\n/bin/ozma-virgl --wayland-frame\nexec "${0%/*}/client" virgl\n')
            elif toolkit == 'extended':
                duration = int(os.getenv('OZMA_ENDURANCE_SECONDS', '28'))
                self.assertTrue(28 <= duration <= 3600)
                script.write_text(script.read_text().replace('sleep 4', f'sleep {duration + 10}'))
            elif toolkit == 'portal':
                shutil.copy('/usr/bin/gdbus',tree/'gdbus')
                script.write_text(script.read_text().replace('#!/bin/sh\n','''#!/bin/sh
test -S /tmp/wayland/bus && test -n "$DBUS_SESSION_BUS_ADDRESS" || exit 54
"${0%/*}/gdbus" call --session --dest org.freedesktop.portal.Desktop --object-path /org/freedesktop/portal/desktop --method org.freedesktop.portal.Settings.Read org.freedesktop.appearance color-scheme | /bin/busybox grep -q 'uint32 0' || exit 55
'''))
            elif toolkit:
                (tree / 'sample.ui').write_text('<interface><object class="GtkWindow" id="window"><child><object class="GtkButton" id="button"><property name="label">Ozma</property><property name="visible">True</property></object></child></object></interface>')
                args = 'preview "${0%/*}/sample.ui"' if toolkit.startswith('gtk') else ''
                setup = ''
                if toolkit in ('mousepad','thunar'):
                    # Only opt-in trusted distribution fixtures, never imported applications.
                    libs = client.parents[1] / 'lib/x86_64-linux-gnu'
                    client_root = Path(__file__).resolve().parents[1] / 'target/wayland-runtime'
                    listing = subprocess.check_output(['ldd',client],env=dict(os.environ,LD_LIBRARY_PATH=str(libs)),text=True)
                    self.assertNotIn('not found', listing)
                    for line in listing.splitlines():
                        if ' => /' in line:
                            path = Path(line.split()[2])
                            if not (client_root / path.relative_to('/')).exists():
                                shutil.copyfile(path,tree/path.name)
                    schemas = client.parents[1] / 'share/glib-2.0/schemas'
                    for schema in schemas.glob('*.xml'):
                        shutil.copyfile(schema,tree/schema.name)
                    subprocess.run(['glib-compile-schemas',tree],check=True)
                    setup = 'export LD_LIBRARY_PATH="${0%/*}" GSETTINGS_SCHEMA_DIR="${0%/*}"\n'
                    args = '--disable-server' if toolkit=='mousepad' else '/tmp/home/Documents'
                script.write_text('#!/bin/sh\n' + setup + '"${0%/*}/client" ' + args + ' &\npid=$!\n/bin/busybox sleep 15\n/bin/busybox kill -TERM "$pid" || exit 55\nwait "$pid"\nexit 0\n')
                if interactive:
                    if toolkit == 'mousepad':
                        args += ' /tmp/home/Documents/note'
                    script.write_text('#!/bin/sh\n' + setup + 'exec "${0%/*}/client" ' + args + '\n')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress', '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes() + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            key = catalog_api['select'](root, source=pack, generation=generation, digest=digest)['id']
            display = work / 'display'
            display.mkdir(mode=0o700)
            if interactive:
                portal = runpy.run_path(str(Path(__file__).with_name('appimage_portal.py')))
                seed = work / 'seed'
                seed.write_bytes(b'initial')
                portal['import_document'](root,key,1,'note',seed)
                def interact(reopen):
                    deadline=time.monotonic()+50
                    while not (display/'frame.ppm').exists():
                        if time.monotonic()>deadline:
                            raise TimeoutError('no first frame')
                        time.sleep(.05)
                    time.sleep(1.5)
                    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sender:
                        sender.settimeout(3)
                        def send(line):
                            sender.sendto((line+'\n').encode(),str(display/'input.sock'))
                            time.sleep(.10)
                        def press(*keys):
                            for name in keys: send('key down '+name)
                            for name in reversed(keys): send('key up '+name)
                        if toolkit=='thunar':
                            press('Control_L','a');press('F2');time.sleep(1)
                        press('Control_L','a')
                        for char in ('again' if reopen else 'ozma'): press(char)
                        if toolkit=='mousepad':press('Control_L','s')
                        else:press('Return')
                        time.sleep(2)
                        send('close')
                for reopen in ([False,True] if toolkit=='mousepad' else [False]):
                    (display/'frame.ppm').unlink(missing_ok=True)
                    with ThreadPoolExecutor(1) as pool:
                        job=pool.submit(interact,reopen)
                        catalog_api['launch'](root,key,1,os.environ['OZMA_KERNEL'],os.environ['OZMA_BUSYBOX'],
                                              display_dir=display,wayland=True,session_seconds=45)
                        job.result()
                    with catalog_api['catalog'](root) as db:
                        rev=catalog_api['document_revision'](db,key)
                        files=catalog_api['read_documents'](root,key,rev,db)
                    if toolkit=='thunar':self.assertEqual(files,{'ozma':b'initial'})
                    else:self.assertEqual(files['note'].strip(),b'again' if reopen else b'ozma')
                return
            spawn = subprocess.run
            def inject(args, **kwargs):
                if input_test and Path(args[0]).name == 'appimage-guest' and Path(args[1]).name == 'qemu':
                    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                        for packet in (b'key down Shift_L\n', b'code down 30\n', b'mouse 12 34 1\n',
                                       b'mouse 22 44 1\n', b'mouse 22 44 0\n'):
                            sender.sendto(packet, str(display / 'input.sock'))
                return spawn(args, **kwargs)
            (work / 'text').write_bytes('Héllo\n'.encode())
            if input_test:
                import wave
                with wave.open(str(work / 'mic.wav'), 'wb') as audio:
                    audio.setparams((1,2,16000,0,'NONE','NONE'))
                    audio.writeframes(bytes(range(256))*20)
            options = dict(paste_file=work / 'text', copy_to=work / 'copy', wayland_clipboard=True,
                           microphone=work / 'mic.wav', speaker=work / 'output.wav',session_seconds=60) if input_test else {}
            if toolkit == 'extended':
                options['session_seconds'] = duration + 60
            if toolkit == 'portal':
                import appimage_portal
                appimage_portal.import_document(root,key,1,'note',work/'text')
                options['portal_document']='note'
                options['session_seconds']=60
            if toolkit == 'virgl':
                catalog_api['set_budget'](root,0,2)
                catalog_api['set_resources'](root,key,1,0,1024,1)
                options.update(session_seconds=90, trusted_virgl=(os.environ['OZMA_VIRGL_NODE'],os.environ['OZMA_VIRGL_MODULES']))
                options['isolated_virgl'] = os.getenv('OZMA_ISOLATED_VIRGL') == '1'
                if os.getenv('OZMA_TEST_CGROUP_ROOT'):
                    options['cgroup_root'] = Path(os.environ['OZMA_TEST_CGROUP_ROOT'])
            replace = os.replace
            stamps = []
            phases = []
            def observe(src, dest, *args, **kwargs):
                replace(src, dest, *args, **kwargs)
                if dest == display / 'frame.ppm':
                    stamps.append(time.monotonic())
                    if grab:
                        data = dest.read_bytes()
                        width = int(data.splitlines()[1].split()[0])
                        start = 15+3*(41*width+33)
                        color = data[start:start+3]
                        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                            if not phases and color == b'\xff\0\0':
                                sender.sendto(b'mouse 30 30 1\n',str(display/'input.sock'))
                                phases.append('dialog')
                            elif phases == ['dialog'] and color == b'\0\xff\0':
                                for packet in (b'mouse 30 30 0\n', b'mouse 4 4 1\n'):
                                    sender.sendto(packet,str(display/'input.sock'))
                                phases.append('popup')
            with patch('subprocess.run', side_effect=inject), patch('os.replace', side_effect=observe):
                catalog_api['launch'](root, key, 1, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
                                      display_dir=display, wayland=True, **options)
            if input_test:
                self.assertEqual((work / 'copy').read_bytes(), b'guest reply')
                self.assertEqual((work / 'mic.wav').read_bytes(), (work / 'output.wav').read_bytes())
            frame = (display / 'frame.ppm').read_bytes()
            if toolkit == 'extended':
                elapsed = stamps[-1] - stamps[0]
                longest = max(b-a for a,b in zip(stamps,stamps[1:]))
                print(f'Weston: {len(stamps)} frames, span {elapsed:.2f}s, maximum gap {longest:.2f}s')
                self.assertGreaterEqual(elapsed,duration)
                self.assertLess(longest,10)
            if os.getenv('OZMA_EGL_CHECK'):
                subprocess.run([Path(__file__).resolve().parents[1]/'target/gl-viewer',display,'--egl-check'],check=True,timeout=15)
            w,h = map(int, os.getenv('OZMA_OUTPUT','640x400').split('x'))
            self.assertEqual(frame[:15], f'P6\n{w} {h}\n255\n'.encode())
            self.assertEqual(len(frame), 15+3*w*h)
            if input_test:
                if grab:
                    self.assertEqual(phases, ['dialog','popup'])
                for x,y,color in [(25,25,b'\xff\0\0'), (33,41,b'\xff\0\0' if grab else b'\0\xff\0'), (90,90,b'\0\0\0')]:
                    start = 15+3*(y*w+x)
                    self.assertEqual(frame[start:start+3], color)
            if toolkit == 'virgl':
                self.assertEqual(frame[15:18],b'\xff\x00\x00')
                self.assertEqual(frame[15+3*80:18+3*80],b'\x00\xff\x00')
            elif not input_test:
                self.assertGreater(len(set(frame[15:])), 3)
            if not input_test and not toolkit and os.getenv('OZMA_MEASURE_DISPLAY'):
                self.assertGreaterEqual(len(stamps), 2)
                print(f'{len(stamps)} frames: {(len(stamps)-1)/(stamps[-1]-stamps[0]):.2f} fps between first and last publication')

    @unittest.skipUnless(os.getenv('OZMA_TEST_CGROUP_ROOT'), 'requires cgroup delegation')
    def test_health_restart_display_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
set -eu
if test -e "$HOME/Documents/saved"; then
    /bin/ozma-ready
    /bin/ozma-heartbeat
    exit 0
fi
/bin/busybox head -c 192000 /dev/zero > /tmp/rgb
/bin/ozma-frame /tmp/rgb
test "$(/bin/ozma-input)" = 'key down A' || exit 125
printf saved > "$HOME/Documents/saved"
/bin/ozma-save
/bin/ozma-ready
/bin/ozma-heartbeat
/bin/ozma-wait-stop
''')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress', '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes() + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            key = catalog_api['select'](root, source=pack, generation=generation, digest=digest)['id']
            display = work / 'display'
            display.mkdir(mode=0o700)
            catalog_api['set_health'](root, key, 1, 0, 1, 2, True)
            catalog_api['set_restart'](root, key, 1, 0, 1, 1)
            spawn = subprocess.run
            def send_input(args, **kwargs):
                if len(args) > 5 and args[1] == '-I' and Path(args[5]).name == 'appimage-guest':
                    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                        sender.sendto(b'key down A\n', str(display / 'input.sock'))
                return spawn(args, **kwargs)
            with patch('subprocess.run', side_effect=send_input):
                result = catalog_api['supervise'](root, key, 1, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'],
                                                  cgroup_root=os.environ['OZMA_TEST_CGROUP_ROOT'], display_dir=display)
            self.assertEqual((result['attempts'], result['status']), (2, 'success'))
            self.assertEqual((display / 'frame.ppm').read_bytes(), b'P6\n320 200\n255\n' + bytes(192000))
            last, first = catalog_api['telemetry_history'](root, key, 1)
            self.assertTrue(first['health_stop'])
            self.assertFalse(last['health_stop'])
            self.assertGreater(first['heartbeat_at'], first['ready_at'])
            self.assertIn('health-stop', [e['event'] for e in catalog_api['lifecycle_log'](root, key, 1)])

    @unittest.skipUnless(os.getenv('OZMA_TEST_CGROUP_ROOT'),
                         'requires delegated cgroup-v2 root for real QEMU integration')
    def test_supervised_restart_after_saved_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
set -eu
marker="$HOME/Documents/restart-marker"
if test -e "$marker"; then
    test "$(/bin/busybox cat "$marker")" = retry
    /bin/ozma-ready
    exit 0
fi
printf retry > "$marker"
/bin/ozma-save
exit 42
''')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress',
                            '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes()
                              + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            installed = catalog_api['select'](root, source=pack, generation=generation, digest=digest)
            key = installed['id']
            delegation = os.environ['OZMA_TEST_CGROUP_ROOT']
            catalog_api['set_restart'](root, key, 1, 0, 1, 1)
            result = catalog_api['supervise'](root, key, 1, os.environ['OZMA_KERNEL'],
                                               os.environ['OZMA_BUSYBOX'], cgroup_root=delegation)
            self.assertEqual(result['attempts'], 2)
            self.assertEqual(result['status'], 'success')
            history = catalog_api['telemetry_history'](root, key, 1)
            execution_ids = [entry['execution_id'] for entry in history]
            self.assertEqual(len(execution_ids), 2)
            self.assertEqual(len(set(execution_ids)), 2)
            self.assertEqual([entry['exit_code'] for entry in history], [0, 42])
            self.assertIsNone(history[1]['ready_at'])
            self.assertGreaterEqual(history[0]['ready_at'], history[0]['started_at'])
            self.assertEqual(catalog_api['recover'](root), 'idle')
            if os.getenv('OZMA_TEST_SERVICE'):
                import time
                catalog_api['manage'](root, key, 1, enabled=True)
                other = catalog_api['select'](root, source=pack, generation=generation, digest=digest)['id']
                catalog_api['manage'](root, other, 1, enabled=True)
                catalog_api['set_budget'](root, 0, 2)
                catalog_api['set_restart'](root, other, 1, 0, 1, 1)
                scripts = Path(__file__).resolve().parent
                proc = subprocess.Popen([scripts.parent / 'target/release/ozmad', '--appimage-service',
                                         scripts / 'appimage_catalog.py', root, os.environ['OZMA_KERNEL'],
                                         os.environ['OZMA_BUSYBOX'], delegation])
                try:
                    deadline = time.monotonic() + 65
                    overlap = False
                    while time.monotonic() < deadline and proc.poll() is None:
                        states = [r['state'] for r in catalog_api['managed'](root)]
                        overlap |= catalog_api['budget'](root)['used'] == 2
                        if all(state not in ('queued', 'launching') for state in states):
                            break
                        time.sleep(0.25)
                    self.assertEqual(states, ['success', 'success'])
                    self.assertTrue(overlap)
                finally:
                    proc.terminate()
                    proc.wait(timeout=15)
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(len(catalog_api['telemetry_history'](root, key, 1)), 3)

    @unittest.skipUnless(os.getenv('OZMA_TEST_CGROUP_ROOT'),
                         'requires delegated cgroup-v2 root for real QEMU integration')
    def test_forced_stop_unresponsive_guest(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
set -eu
printf committed > "$HOME/Documents/note"
/bin/ozma-save
printf unsaved > "$HOME/Documents/note"
/bin/ozma-ready
exec /bin/busybox sleep 6
''')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress',
                            '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes()
                              + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            installed = catalog_api['select'](root, source=pack, generation=generation, digest=digest)
            key = installed['id']
            inputs = (os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'])
            catalog_api['set_isolation'](root, key, 1, 0, 'interactive', 0)
            spawn = subprocess.run
            forced = threading.Event()
            pool_root = work / 'admission'
            pool_root.mkdir(mode=0o700)
            environment = patch.dict(os.environ, OZMA_ADMISSION_ROOT=str(pool_root))
            environment.start()
            self.addCleanup(environment.stop)
            catalog_api['set_pool'](0, 512, 1)

            def control_guest(args, **kwargs):
                bridge = args[5:] if len(args) > 5 and args[1] == '-I' else args
                if not (Path(bridge[0]).name == 'appimage-guest' and
                        (bridge[1] == '--memory-mib' or Path(bridge[1]).name == 'qemu')):
                    return spawn(args, **kwargs)
                proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=kwargs.get('text', False), env=kwargs.get('env'))
                try:
                    import time
                    deadline = time.monotonic() + 45
                    execution_id = None
                    while time.monotonic() < deadline:
                        rows = catalog_api['executions'](root)
                        target = next((r for r in rows if r['id'] == key), None)
                        with catalog_api['catalog'](root) as db:
                            saved = catalog_api['document_state'](db, key)['current']
                        if saved and target and target['stats'] and target['stats']['pids_current'] >= 2:
                            execution_id = target['execution_id']
                            break
                        if proc.poll() is not None:
                            break
                        time.sleep(.05)
                    self.assertIsNotNone(execution_id, 'guest did not publish its checkpoint')
                    result = spawn(['python3', Path(__file__).with_name('appimage_catalog.py'), root, 'wait-ready',
                                    key, '1', execution_id, '--timeout', '4'], check=True, stdout=subprocess.PIPE)
                    self.assertEqual(json.loads(result.stdout)['status'], 'ready')
                    with self.assertRaisesRegex(RuntimeError, 'deadline'):
                        catalog_api['force_stop'](root, key, 1, execution_id)
                    catalog_api['request_stop'](root, key, 1, execution_id, grace_seconds=1)
                    with self.assertRaisesRegex(RuntimeError, 'deadline'):
                        catalog_api['force_stop'](root, key, 1, execution_id)
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        rows = catalog_api['executions'](root)
                        target = next((r for r in rows if r['execution_id'] == execution_id), None)
                        if target and target.get('overdue'):
                            break
                        time.sleep(.05)
                    else:
                        self.fail('stop request did not become overdue')
                    with self.assertRaisesRegex(ValueError, 'stale'):
                        catalog_api['force_stop'](root, key, 1, '0' * 32)
                    spawn(['python3', Path(__file__).with_name('appimage_catalog.py'), root, 'force-stop',
                           key, '1', execution_id, '--confirm-data-loss'], check=True, stdout=subprocess.PIPE)
                    forced.set()
                    stdout, stderr = proc.communicate(timeout=15)
                    result = subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
                    if kwargs.get('check') and result.returncode:
                        raise subprocess.CalledProcessError(result.returncode, args, stdout, stderr)
                    return result
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

            with patch('subprocess.run', side_effect=control_guest):
                with self.assertRaises(subprocess.CalledProcessError):
                    catalog_api['launch'](root, key, 1, *inputs,
                                          cgroup_root=os.environ['OZMA_TEST_CGROUP_ROOT'])
            self.assertTrue(forced.is_set())
            self.assertEqual(catalog_api['pool']()['used'], 1)
            self.assertEqual(catalog_api['recover'](root), 'released')
            self.assertEqual(catalog_api['pool']()['used'], 0)
            self.assertEqual(catalog_api['recover'](root), 'idle')
            self.assertEqual(catalog_api['read_documents'](root, key, 1), {'note': b'committed'})
            history = catalog_api['telemetry_history'](root, key, 1)
            self.assertTrue(history)
            self.assertEqual(history[0]['termination'], 'forced')
            self.assertEqual(catalog_api['budget'](root)['used'], 0)
            self.assertEqual(catalog_api['executions'](root), [])

    def test_simultaneous_guest_launches_reserve_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
set -eu
bb=/bin/busybox
cpu=$($bb grep -c '^processor' /proc/cpuinfo)
ram=$($bb awk '/^MemTotal:/ {print $2}' /proc/meminfo)
if test "$cpu" = 2; then
    test "$ram" -gt 600000
    if test -x /bin/ozma-wait-stop; then
        /bin/ozma-ready
        /bin/ozma-wait-stop || exit 46
        printf stopped >> "$HOME/ozma-state"
    fi
else
    test "$cpu" = 1 && test "$ram" -lt 530000 || exit 45
fi
printf '%s' "$cpu" >> "$HOME/ozma-state"
''')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress',
                            '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes()
                              + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            first = catalog_api['select'](root, source=pack, generation=generation, digest=digest)
            second = catalog_api['select'](root, source=pack, generation=generation, digest=digest)
            installations = (first['id'], second['id'])
            self.assertNotEqual(*installations)
            catalog_api['set_budget'](root, 0, 3)
            command = ['python3', Path(__file__).with_name('appimage_catalog.py'), root]
            subprocess.check_output(command + ['set-resources', first['id'], '1', '0', '768', '2'])
            with catalog_api['catalog'](root) as db:
                for key in installations:
                    catalog_api['write_settings'](db, key, key.encode())
            inputs = (os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'])
            spawn = subprocess.run
            execution_ids = {}
            def check_both():
                state = catalog_api['budget'](root)
                self.assertEqual((state['used'], state['memory_mib'], state['cpu_millis']), (2, 1280, 3000))
                shared = catalog_api['pool']()
                self.assertEqual((shared['used'], shared['memory_mib'], shared['cpu_millis']), (2, 1280, 3000))
                self.assertEqual({row['id'] for row in state['guests']}, set(installations))
                if delegation:
                    rows = json.loads(subprocess.check_output(command + ['executions']))
                    execution_ids.update((r['id'], r['execution_id']) for r in rows)
                    target, = [r for r in rows if r['id'] == first['id']]
                    self.assertTrue(target['supervised'])
                    subprocess.check_output(command + ['request-stop', first['id'], '1', target['execution_id']])
                    self.assertEqual([r['id'] for r in catalog_api['executions'](root) if r['stop_requested']], [first['id']])
            gate = threading.Barrier(2, action=check_both)

            def wait_then_spawn(args, **kwargs):
                bridge = args[5:] if len(args) > 5 and args[1] == '-I' else args
                if Path(bridge[0]).name == 'appimage-guest' and (bridge[1] == '--memory-mib' or Path(bridge[1]).name == 'qemu'):
                    gate.wait(timeout=60)
                    result = spawn(args, **kwargs)
                    custom = bridge[1] == '--memory-mib'
                    state = Path(bridge[8 if custom else 4])
                    reservation, = json.loads((state / 'admission.json').read_bytes())['reservations']
                    claims = reservation['claims']
                    self.assertEqual(claims['memory_bytes']['units'], (768 if custom else 512) * 1024**2)
                    self.assertEqual(claims['cpu_millis']['units'], 2000 if custom else 1000)
                    self.assertEqual(reservation['state'], 'released')
                    return result
                return spawn(args, **kwargs)

            admission = work / 'pool'
            delegation = os.environ.get('OZMA_TEST_CGROUP_ROOT')
            if delegation:
                subprocess.check_output(command + ['set-isolation', first['id'], '1', '0', 'interactive', '0'])
                subprocess.check_output(command + ['set-isolation', second['id'], '1', '0', 'background', '128'])
            admission.mkdir(mode=0o700)
            with patch.dict(os.environ, OZMA_ADMISSION_ROOT=str(admission)), patch('subprocess.run', side_effect=wait_then_spawn):
                subprocess.check_output(command + ['set-pool', '0', '1280', '3'])
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results = list(pool.map(
                        lambda key: catalog_api['launch'](root, key, 1, *inputs, cgroup_root=delegation), installations))
                self.assertEqual(catalog_api['pool']()['used'], 0)
            if delegation:
                for key in installations:
                    stats = catalog_api['telemetry'](root, key, 1)
                    self.assertIsNone(stats['active'])
                    self.assertGreater(stats['last']['cpu_usage_usec'], 0)
                    self.assertGreater(stats['last']['memory_peak_bytes'], 1024**2)
                    self.assertEqual(stats['last']['oom_kill'], 0)
                    sample, = json.loads(subprocess.check_output(command + ['telemetry-history', key, '1']))
                    self.assertEqual(sample['execution_id'], execution_ids[key])
                    self.assertEqual(sample['stop_requested_at'] is not None, key == first['id'])
                    self.assertEqual(sample['controls']['cpu.weight'], '400' if key == first['id'] else '25')
                    self.assertEqual(sample['controls']['memory.swap.max'], '0' if key == first['id'] else str(128 * 1024**2))
                    self.assertEqual(sample['stats']['cpu_usage_usec'], stats['last']['cpu_usage_usec'])
                self.assertFalse(list(Path(delegation).glob('ozma-*')))
            self.assertEqual(len(results), 2)
            self.assertEqual(catalog_api['executions'](root), [])
            self.assertEqual(catalog_api['budget'](root)['used'], 0)
            with catalog_api['catalog'](root) as db:
                for key in installations:
                    expected = b'2' if key == first['id'] else b'1'
                    if delegation and key == first['id']:
                        expected = b'stopped2'
                    self.assertEqual(catalog_api['private_settings'](db, key), (2, key.encode() + expected))

    @unittest.skipUnless(os.getenv('SQLITE_AMALGAMATION'), 'requires trusted sqlite3.c and sqlite3.h')
    def test_sqlite_rollback_journal(self):
        self.run_sqlite(False)

    @unittest.skipUnless(os.getenv("SQLITE_AMALGAMATION"), "requires trusted sqlite3.c and sqlite3.h")
    def test_sqlite_exclusive_wal(self):
        self.run_sqlite(True)

    def run_sqlite(self, wal):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            source = Path(os.environ['SQLITE_AMALGAMATION'])
            subprocess.run(['cc', '-static', '-DSQLITE_OMIT_LOAD_EXTENSION', '-I', source.parent,
                            *(['-DTEST_WAL'] if wal else []),
                            Path(__file__).with_name('appimage-sqlite-fixture.c'), source,
                            '-pthread', '-lm', '-o', tree / 'AppRun'], check=True)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress', '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes() + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            key = catalog_api['select'](root, source=pack, generation=generation, digest=digest)['id']
            args = (root, key, 1, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'])

            keys = work / 'keys'
            keys.mkdir(mode=0o700)
            env = patch.dict(os.environ, OZMA_CATALOG_KEYS=str(keys))
            env.start()
            self.addCleanup(env.stop)
            catalog_api['encrypt_catalog'](root)
            catalog_api['encrypt_documents'](root, key, 1)

            def documents():
                head = catalog_api['history'](root, key, 1)['current']
                return catalog_api['read_documents'](root, key, head)

            if not wal:
                subprocess.run(['sh', Path(__file__).with_name('build-appimage-backup.sh')], check=True)
                command = ['python3', Path(__file__).with_name('appimage_catalog.py'), root]
                subprocess.check_output(command + ['backup-policy', key, '1', '0', '2', '--source', 'test.db'])
            with self.assertRaisesRegex(RuntimeError, 'exit=91'):
                catalog_api['launch'](*args, live_mount=True)
            dirty = documents()
            if wal:
                def verify_backup(files, expected):
                    with sqlite3.connect(':memory:') as db:
                        db.deserialize(files['backup.db'])
                        self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(), ('ok',))
                        self.assertEqual(db.execute('SELECT value FROM state').fetchone(), (expected,))
                self.assertEqual(set(dirty), {'test.db', 'test.db-wal', 'backup.db'})
                self.assertIn(b'later', dirty['test.db-wal'])
                verify_backup(dirty, 'point')
                saved = catalog_api['history'](root, key, 1)['current']
                point = catalog_api['backups'](root, key, 1)['entries'][0]['point']
                catalog_api['launch'](*args, live_mount=True)
                verify_backup(documents(), 'later')
                history = catalog_api['history'](root, key, 1)
                version = history['version']
                # Even while SQLite is writing the replacement, the published
                # backup must remain the previous, independently readable copy.
                staged = 0
                for rev in range(saved + 1, history['latest'] + 1):
                    view = catalog_api['read_documents'](root, key, rev)
                    if view.get('backup-stage'):
                        staged += 1
                        self.assertEqual(view['backup.db'], dirty['backup.db'])
                self.assertGreater(staged, 0)
                current = documents()['test.db']
                policy = catalog_api['retain'](root, key, 1, version, 1)
                self.assertGreaterEqual(policy['pruned_through'], point)
                command = ['python3', Path(__file__).with_name('appimage_catalog.py'), root]
                subprocess.check_output(command + ['rotate-key'])
                rotated = subprocess.check_output(command + ['rotate-documents', key, '1', '0'])
                self.assertEqual(json.loads(rotated)['epoch'], 1)
                points = json.loads(subprocess.check_output(command + ['backups', key, '1']))
                self.assertEqual(len(points['entries']), 2)
                subprocess.check_output(command + ['restore-backup', key, '1', str(version), str(point)])
                verify_backup(documents(), 'point')
                self.assertEqual(documents()['test.db'], current)
                return
            self.assertIn(b'uncommitted', dirty['test.db'])
            self.assertIn(b'committed', dirty['test.db-journal'])
            self.assertNotIn('backup.db', dirty)
            catalog_api['launch'](*args, live_mount=True)
            clean = documents()
            self.assertEqual(set(clean), {'test.db', 'backup.db'})
            points = catalog_api['backups'](root, key, 1)
            self.assertEqual(len(points['entries']), 1)
            self.assertEqual(points['entries'][0]['sha256'], hashlib.sha256(clean['backup.db']).hexdigest())
            with sqlite3.connect(':memory:') as db:
                db.deserialize(clean['backup.db'])
                self.assertEqual(db.execute('SELECT value FROM state').fetchall(), [('recovered',)])
                db.deserialize(clean['test.db'])
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
                self.assertEqual(db.execute('SELECT value FROM state').fetchall(), [('recovered',)])

    def test_live_mount(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tree = work / 'AppDir'
            tree.mkdir()
            script = tree / 'AppRun'
            script.write_text('''#!/bin/sh
set -eu
bb=/bin/busybox
cd "$HOME/Documents"
if test -s ../ozma-state; then
    test "$($bb cat ../ozma-state)" = saved
    test -z "$($bb ls -A /Shared)"
    test "$($bb stat -c %s large)" = 120001
    test "$($bb stat -f -c %b .)" = 256
    test "$($bb stat -f -c %a .)" = 21
    $bb rm large
    test -d archive/empty
    test "$($bb stat -c %a archive/empty)" = 500
    test "$($bb stat -c %a archive/deep/note)" = 400
    test "$($bb stat -c %Y archive/deep/note)" = 1700000000
    $bb chmod 600 archive/deep/note
    test "$($bb cat archive/deep/note)" = data
    $bb mv archive/deep/note note
    $bb rmdir archive/deep archive/empty archive
    if $bb dd if=/dev/zero of=note bs=1 seek=131072 count=1 conv=notrunc; then exit 44; fi
    test "$($bb cat note)" = data
    $bb rm note
    exec 5<file1 6>>file1
    $bb rm file1
    test ! -e file1
    printf fresh > file1
    printf hidden >&6
    test "$($bb cat <&5)" = datahidden
    test "$($bb cat file1)" = fresh
    exec 5<&- 6>&-
    exec 5<file2 6>>file2
    $bb mv file1 file2
    printf detached >&6
    test "$($bb cat <&5)" = datadetached
    test "$($bb cat file2)" = fresh
    exec 5<&- 6>&-
    exit 0
fi
set -- /Shared/*
test "$#" = 2
for file in "$@"; do
    if test -w "$file"; then
        test "$($bb cat "$file")" = draft
        printf stale > "$file"
        if /bin/ozma-share-save "${file##*/}"; then exit 50; fi
        /bin/ozma-share-refresh "${file##*/}" || exit 51
        test "$($bb cat "$file")" = newer || exit 52
        printf published > "$file"
        /bin/ozma-share-save "${file##*/}" || exit 48
        $bb head -c 768000 /dev/zero > /tmp/rgb
        OZMA_FRAME_GZIP=1 /bin/ozma-frame /tmp/rgb 640 400 || exit 53
        printf RGB > /tmp/patch
        /bin/ozma-frame /tmp/patch 639 399 1 1 || exit 54
        printf denied > "$file"
        if /bin/ozma-share-save "${file##*/}"; then exit 49; fi
    else
        test "$($bb cat "$file")" = approved
        if (printf bad > "$file"); then exit 46; fi
    fi
    if $bb rm "$file"; then exit 47; fi
done
for n in 1 2 3 4 5 6 7 8 9; do printf data > "file$n"; done
$bb mkdir -p drafts/deep drafts/empty
$bb mv file9 drafts/deep/note
$bb chmod 500 drafts/empty
$bb chmod 400 drafts/deep/note
$bb touch -d @1700000000 drafts/deep/note
if $bb rmdir drafts/deep; then exit 45; fi
$bb mv drafts archive
$bb dd if=/dev/zero of=large bs=1 seek=120000 count=1
printf saved > ../ozma-state
exit 23
''')
            script.chmod(0o755)
            subprocess.run(['mksquashfs', tree, work / 'fs', '-quiet', '-no-progress', '-processors', '1'], check=True)
            image = work / 'app'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes() + (work / 'fs').read_bytes())
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            pack = work / 'pack'
            generation = import_appimage(image, pack, sha256=digest, architecture='x86_64')['generation']
            root = work / 'catalog'
            key = catalog_api['select'](root, source=pack, generation=generation, digest=digest)['id']
            args = (root, key, 1, os.environ['OZMA_KERNEL'], os.environ['OZMA_BUSYBOX'])
            command = ['python3', Path(__file__).with_name('appimage_catalog.py'), root]
            subprocess.check_output(command + ['set-quota', key, '1', '0', '128'])
            owner = catalog_api['select'](root, source=pack, generation=generation, digest=digest)['id']
            with catalog_api['catalog'](root) as db:
                catalog_api['publish_documents'](db, root, owner, 'd' * 32,
                                                 b'edit:6472616674\nnote:617070726f766564\nprivate:ff\n')
            issued = json.loads(subprocess.check_output(command + ['grant', owner, '1', key, '1', 'note']))
            writer = json.loads(subprocess.check_output(command + ['grant', owner, '1', key, '1', 'edit', '--writable']))
            save = catalog_api['save_shared']
            attempts = []

            def revoke_after_first(*params):
                attempts.append(params[-1])
                if len(attempts) == 1:
                    with catalog_api['catalog'](root) as db:
                        catalog_api['publish_documents'](db, root, owner, 'e' * 32,
                                                         b'edit:6e65776572\nnote:617070726f766564\nprivate:ff\n')
                result = save(*params)
                catalog_api['revoke'](root, owner, 1, writer['grant_id'])
                return result

            display = work / 'display'
            display.mkdir(mode=0o700)
            with patch.dict(catalog_api['launch'].__globals__, save_shared=revoke_after_first), \
                    self.assertRaisesRegex(RuntimeError, 'exit=23'):
                catalog_api['launch'](*args, live_mount=True, display_dir=display)
            self.assertEqual((display / 'frame.ppm').read_bytes(), b'P6\n640 400\n255\n' + bytes(767997) + b'RGB')
            self.assertEqual(attempts, [b'stale', b'published', b'denied'])
            self.assertEqual(catalog_api['read_documents'](root, owner, 3),
                             {'edit': b'published', 'note': b'approved', 'private': b'\xff'})
            subprocess.check_output(command + ['revoke', owner, '1', issued['grant_id']])
            self.assertEqual(catalog_api['read_documents'](root, owner, 1)['note'], b'approved')
            usage = json.loads(subprocess.check_output(command + ['usage', key, '1']))
            self.assertEqual(usage['used_bytes'], 120037)
            self.assertEqual(usage['available_bytes'], 131072 - 120037)
            with catalog_api['catalog'](root) as db:
                self.assertEqual(catalog_api['private_settings'](db, key)[1], b'saved')
                head = catalog_api['document_revision'](db, key)
                self.assertEqual(len(catalog_api['read_documents'](root, key, head)), 13)
            policy = catalog_api['retain'](root, key, 1, head, 3)
            self.assertEqual(policy['pruned_through'], head - 3)
            self.assertFalse((root / ('documents-' + key)).exists())
            catalog_api['launch'](*args, live_mount=True)
            latest = catalog_api['history'](root, key, 1)['latest']
            self.assertEqual(latest, head + 11)
            final = catalog_api['read_documents'](root, key, latest)
            self.assertEqual(set(final), {f'file{i}' for i in range(2, 9)})
            self.assertEqual(final['file2'], b'fresh')
            for revision in range(head + 1, latest + 1):
                for data in catalog_api['read_documents'](root, key, revision).values():
                    self.assertNotIn(b'hidden', data)
                    self.assertNotIn(b'detached', data)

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
test -f "$HOME/ozma-state"
if test -s "$HOME/ozma-state"; then
    test "$(/bin/busybox cat "$HOME/Documents/note.txt")" = hello
    case "$(/bin/busybox cat "$HOME/ozma-state")" in
        saved) /bin/busybox rm "$HOME/Documents/note.txt"; printf restored > "$HOME/ozma-state";;
        restored) printf edited > "$HOME/Documents/note.txt";;
        *) exit 42;;
    esac
else
    printf hello > "$HOME/Documents/note.txt"
    printf saved > "$HOME/ozma-state"
fi
''' + ('exec /bin/busybox sleep 60\n' if status == 'timeout' else
       '/bin/ozma-save || exit 43\nprintf unsaved > "$HOME/Documents/note.txt"\nexit 23\n'
       if status == 23 else 'exit 0\n'))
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
                catalog = work / 'catalog'
                installed = catalog_api['select'](catalog, source=pack, generation=generation, digest=digest)
                with patch('subprocess.run') as spawn:
                    with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                        run(pack, generation, '0' * 64, *inputs)
                    spawn.assert_not_called()
                execute = subprocess.run
                completed = []

                def check_journal(args, **kwargs):
                    result = execute(args, **kwargs)
                    if Path(args[0]).name == 'appimage-guest' and Path(args[1]).name == 'qemu':
                        self.assertNotIn(b'ozma-state:', result.stdout)
                        state = Path(args[4])
                        desired = json.loads((state / 'desired.json').read_bytes())
                        record, = desired['workloads']
                        vm, = json.loads((state / 'vm.json').read_bytes())['records']
                        reservation, = json.loads((state / 'admission.json').read_bytes())['reservations']
                        self.assertEqual(record['owner'], 'appimage-install:' + installed['id'])
                        self.assertEqual(reservation['caller_id'], 'owner-' + hashlib.sha256(
                            record['owner'].encode()).hexdigest())
                        self.assertEqual(reservation['reservation_id'],
                                         record['desired']['admission_reservation_id'])
                        self.assertEqual(reservation['claims']['memory_bytes']['units'], 512 * 1024**2)
                        self.assertEqual(reservation['claims']['cpu_millis']['units'], 1000)
                        self.assertEqual(reservation['state'], 'released')
                        self.assertEqual([(r['owner'], r['request_id']) for r in desired['mutation_receipts']],
                                         [(record['owner'], 'start'), (record['owner'], 'stop')])
                        self.assertEqual(record['desired']['phase'], 'stopped')
                        self.assertEqual(record['observed']['phase'], 'stopped')
                        self.assertEqual(vm['phase'], 'stopped')
                        self.assertEqual(vm['revision'], record['observed']['applied_revision'])
                        self.assertEqual(vm['artifact_digest'], record['desired']['artifact_digest'])
                        completed.append(vm['guest_id'])
                        token = args[-1]
                        receipt = catalog / (token + '.stopped')
                        expected = f"ozma-appimage-stopped-v1 {installed['id']} 1 {token}\n"
                        if status == 0:
                            expected += 'settings:7361766564\ndocuments:20\nnote.txt:68656c6c6f\n'
                        self.assertEqual(receipt.read_text(), expected)
                        if status == 0:
                            retry = execute(args, capture_output=True)
                            self.assertNotEqual(retry.returncode, 0)
                            self.assertIn(b'disposable state already used', retry.stderr)
                            raise ConnectionError('lost manager reply')
                    return result

                with patch('subprocess.run', side_effect=check_journal):
                    if status:
                        expected = 137 if status == 'timeout' else status
                        with self.assertRaisesRegex(RuntimeError, f'exit={expected}'):
                            catalog_api['launch'](catalog, installed['id'], 1, *inputs)
                    else:
                        with self.assertRaisesRegex(ConnectionError, 'lost manager reply'):
                            catalog_api['launch'](catalog, installed['id'], 1, *inputs)
                        recovered = execute(['python3', Path(__file__).with_name('appimage_catalog.py'),
                                             catalog, 'recover'], check=True, capture_output=True)
                        self.assertEqual(json.loads(recovered.stdout), {'status': 'released'})
                        self.assertEqual(catalog_api['recover'](catalog), 'idle')
                self.assertEqual(len(completed), 1)
                with catalog_api['catalog'](catalog) as db:
                    self.assertIsNone(db.execute('SELECT * FROM running').fetchone())
                    self.assertEqual(catalog_api['private_settings'](db, installed['id']),
                                     (1, b'saved') if status == 0 else (0, b''))
                    if status == 23:
                        self.assertEqual(catalog_api['document_revision'](db, installed['id']), 1)
                        self.assertEqual(catalog_api['read_documents'](catalog, installed['id'], 1),
                                         {'note.txt': b'hello'})
                if status == 0:
                    # Uninstall without dropping data, collect old packages, then reinstall.
                    key = installed['id']
                    command = ['python3', Path(__file__).with_name('appimage_catalog.py'), catalog]
                    uninstall = execute(command + ['uninstall', key, '1'],
                                        capture_output=True, check=True)
                    self.assertEqual(json.loads(uninstall.stdout)['revision'], 2)
                    retained = execute(command + ['retained'], capture_output=True, check=True)
                    self.assertEqual([row['id'] for row in json.loads(retained.stdout)], [key])
                    execute(command + ['collect-packages', '--apply'], capture_output=True, check=True)
                    self.assertFalse((catalog / (generation + '.pack')).exists())
                    reinstall = execute(command + ['reinstall', key, '2', str(pack), str(generation), digest],
                                        capture_output=True, check=True)
                    self.assertEqual(json.loads(reinstall.stdout)['revision'], 3)
                    # Boot again through the reinstalled runner and require retained data.
                    catalog_api['launch'](catalog, key, 3, *inputs)
                    with catalog_api['catalog'](catalog) as db:
                        self.assertEqual(catalog_api['private_settings'](db, key), (2, b'restored'))
                        self.assertEqual(catalog_api['document_revision'](db, key), 2)
                        self.assertEqual(catalog_api['read_documents'](catalog, key, 2), {})
                    listing = json.loads(execute(command + ['history', key, '3'],
                                                 capture_output=True, check=True).stdout)
                    self.assertEqual([e['revision'] for e in listing['entries']], [1, 2])
                    restored = execute(command + ['restore', key, '3', str(listing['version']), '1'],
                                       capture_output=True, check=True)
                    self.assertEqual(json.loads(restored.stdout), {'current': 1, 'latest': 2, 'version': 3})
                    catalog_api['launch'](catalog, key, 3, *inputs)
                    self.assertEqual(catalog_api['read_documents'](catalog, key, 3),
                                     {'note.txt': b'edited'})
                    self.assertEqual(catalog_api['read_documents'](catalog, key, 2), {})
