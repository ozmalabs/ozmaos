#!/usr/bin/env python3
"""Build and exercise the native X11 catalog launcher under Xvfb."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import os
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'sdk' / 'desktop-shell.c'


class DesktopShellTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv('OZMA_SHELL_QEMU_TEST')=='1','requires trusted Weston and QEMU fixtures')
    def test_confirmed_real_guest(self):
        import hashlib
        from ozma_sdk.ozmapack_appimage import import_appimage
        import appimage_catalog
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            shell = work/'shell'
            subprocess.run(['cc','-O2',SOURCE,'-o',shell,'-lX11','-ljson-c'],check=True)
            subprocess.run(['cc','-O2',ROOT/'sdk/gl-viewer.c','-o',work/'gl-viewer','-lGL','-lX11','-lEGL'],check=True)
            tree = work/'app'
            tree.mkdir()
            shutil.copy(os.environ['OZMA_WAYLAND_CLIENT'],tree/'weston')
            (tree/'AppRun').write_text('''#!/bin/sh
"${0%/*}/weston" &
pid=$!
/bin/busybox sleep 12
/bin/busybox kill -INT "$pid" || exit 55
wait "$pid" || exit 56
echo successful > /tmp/home/Documents/receipt
''')
            (tree/'AppRun').chmod(0o755)
            subprocess.run(['mksquashfs',tree,work/'fs','-quiet','-no-progress','-processors','1'],check=True)
            image=work/'fixture.AppImage'
            image.write_bytes(Path(os.environ['APPIMAGE_TEST_RUNTIME']).read_bytes()+(work/'fs').read_bytes())
            digest=hashlib.sha256(image.read_bytes()).hexdigest()
            head=import_appimage(image,work/'pack',sha256=digest,architecture='x86_64')['generation']
            root=work/'catalog'
            key=appimage_catalog.select(root,source=work/'pack',generation=head,digest=digest)['id']
            # Exercise the actual CLI, viewer, app and supervisor as children of Xvfb.
            code = '''import ctypes as c,sys,subprocess as s,time,pathlib
x=c.CDLL('libX11.so.6');t=c.CDLL('libXtst.so.6');x.XOpenDisplay.restype=c.c_void_p
d=c.c_void_p(x.XOpenDisplay(None)); assert d
p=s.Popen(sys.argv[1:]); deadline=time.monotonic()+130
def windows():
 return s.check_output(['xwininfo','-root','-tree'],text=True,timeout=3)
try:
 while 'Ozma Desktop' not in windows():
  assert p.poll() is None and time.monotonic()<deadline
  time.sleep(.1)
 t.XTestFakeMotionEvent(d,0,120,134,0)
 for down in (1,0): t.XTestFakeButtonEvent(d,1,down,0)
 x.XFlush(d); time.sleep(.3)
 assert 'GL guest display' not in windows()
 for down in (1,0):t.XTestFakeKeyEvent(d,x.XKeysymToKeycode(d,ord('y')),down,0)
 x.XFlush(d)
 visible=False; rendered=False
 while time.monotonic()<deadline:
  assert p.poll() is None
  listing=windows()
  if 'GL guest display' in listing:
   visible=True
   if not rendered:
    pixels=s.check_output(['import','-window','root','-crop','300x200+108+108','-depth','8','rgb:-'],timeout=4)
    rendered=len(set(pixels))>16
  elif visible: break
  time.sleep(.4)
 assert visible and rendered and 'GL guest display' not in windows()
finally:
 p.terminate();p.wait(timeout=4)
'''
            env=dict(os.environ,PATH=str(work)+os.pathsep+os.environ['PATH'])
            subprocess.run(['xvfb-run','-a',sys.executable,'-c',code,shell,ROOT/'scripts/appimage_catalog.py',root,
                            env['OZMA_KERNEL'],env['OZMA_BUSYBOX']],env=env,check=True,timeout=150)
            with appimage_catalog.catalog(root) as db:
                state=appimage_catalog.document_state(db,key)
                self.assertEqual(appimage_catalog.read_documents(root,key,state['current'],db),{'receipt':b'successful\n'})
                appimage_catalog.require_idle(db,key)

    @unittest.skipUnless(shutil.which('cc') and shutil.which('pkg-config') and
                         shutil.which('xvfb-run'), 'requires C compiler, json-c, X11 and Xvfb')
    def test_native_launcher_builds_and_starts(self):
        with tempfile.TemporaryDirectory(prefix='ozma-desktop-test-') as tmp:
            binary = Path(tmp) / 'desktop-shell'
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', str(SOURCE), '-o', str(binary), '-lX11','-ljson-c'], check=True)
            catalog = Path(tmp)/'fixture.py'
            catalog.write_text('''import sys,json,pathlib,time
if sys.argv[2]=='desktop-list': print(json.dumps([dict(id='a'*32,revision=7)]))
else:
    pathlib.Path(sys.argv[1],'args').write_text(json.dumps(sys.argv[2:]))
    time.sleep(1.5)
''')
            root = Path(tmp) / 'catalog'; root.mkdir(mode=0o700)
            code = '''import sys,ctypes as c,time,subprocess as s,json,pathlib
x=c.CDLL('libX11.so.6'); t=c.CDLL('libXtst.so.6');x.XOpenDisplay.restype=c.c_void_p
d=c.c_void_p(x.XOpenDisplay(None)); assert d
p=s.Popen(sys.argv[1:]);root=pathlib.Path(sys.argv[3])
try:
 time.sleep(.5); assert p.poll() is None
 t.XTestFakeMotionEvent(d,0,120,134,0)
 for down in (1,0):t.XTestFakeButtonEvent(d,1,down,0)
 x.XFlush(d);time.sleep(.2);assert not (root/'args').exists()
 for down in (1,0):t.XTestFakeKeyEvent(d,x.XKeysymToKeycode(d,ord('y')),down,0)
 x.XFlush(d);time.sleep(.3)
 args=json.loads((root/'args').read_text());assert args[:4]==['run','a'*32,'7','--wayland'],args
 directory=pathlib.Path(args[args.index('--display-dir')+1]);assert directory.is_dir()
 def click(a,b):
  t.XTestFakeMotionEvent(d,0,a,b,0)
  for down in (1,0):t.XTestFakeButtonEvent(d,1,down,0)
  x.XFlush(d);time.sleep(.1)
 def visible():
  return 'IsViewable' in s.check_output(['xwininfo','-name','aaaaaaaaaaaa r7'],text=True,timeout=1)
 assert visible()
 click(772,140);assert not visible()
 click(100,590);assert visible()
 time.sleep(1.6);assert not directory.exists() and p.poll() is None
finally:p.terminate();p.wait()
'''
            subprocess.run(['xvfb-run','-a','python3','-c',code,binary,catalog,root,'kernel','busybox'],check=True,timeout=10)


if __name__ == '__main__':
    unittest.main()
