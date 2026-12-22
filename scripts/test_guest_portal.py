"""Private-session-bus integration tests for sdk/guest-portal.c."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'sdk' / 'guest-portal.c'


@unittest.skipUnless(shutil.which('dbus-run-session'), 'dbus-run-session unavailable')
class GuestPortal(unittest.TestCase):
    def test_private_bus_and_exact_capabilities(self):
        if not shutil.which('pkg-config'):
            self.skipTest('pkg-config unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'guest-portal'
            flags = subprocess.check_output(['pkg-config', '--cflags', '--libs', 'gio-2.0', 'glib-2.0'], text=True).split()
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Wno-unused-parameter', '-Wno-missing-field-initializers', str(SOURCE), '-o', str(binary), *flags], check=True)
            docs = Path(tmp) / 'Documents'
            docs.mkdir()
            # Compile-time production path is fixed; test by mounting the fixture
            # at that guest path when permitted, or use the explicit test override.
            (docs / 'approved.txt').write_text('capability')
            code = r'''
import dbus, os, subprocess, sys, time
from dbus.mainloop.glib import DBusGMainLoop
DBusGMainLoop(set_as_default=True)
from gi.repository import GLib
bus=dbus.SessionBus()
env=os.environ.copy(); env['OZMA_GUEST_DOCUMENTS']=sys.argv[2]; env['OZMA_PORTAL_DOCUMENT']='approved.txt'
proc=subprocess.Popen([sys.argv[1]],env=env)
try:
  for _ in range(40):
    try:
      owner=bus.get_object('org.freedesktop.DBus','/org/freedesktop/DBus')
      if dbus.Interface(owner,'org.freedesktop.DBus').NameHasOwner('org.freedesktop.portal.Desktop'):
        proxy=bus.get_object('org.freedesktop.portal.Desktop','/org/freedesktop/portal/desktop'); break
    except dbus.DBusException: time.sleep(.025)
    time.sleep(.025)
  f=dbus.Interface(proxy,'org.freedesktop.portal.FileChooser')
  loop=GLib.MainLoop(); out=[]
  def done(v=None,e=None): out.append((v,e)); loop.quit()
  f.OpenFile('','open',{'document_name':'approved.txt','handle_token':'open1'},reply_handler=lambda p:done(p),error_handler=lambda e:done(e=e))
  loop.run(); assert out[0][1] is None, out
  path=out[0][0]; result=[]
  def response(code,results): result.append((code,results)); loop.quit()
  bus.add_signal_receiver(response,signal_name='Response',dbus_interface='org.freedesktop.portal.Request',path=path)
  loop.run(); assert result[0][0]==0 and list(result[0][1]['uris'])==['file://'+sys.argv[2]+'/approved.txt'], result
  out.clear(); f.OpenFile('','',{'document_name':'../ambient','handle_token':'bad'},reply_handler=lambda p:done(p),error_handler=lambda e:done(e=e)); loop.run(); assert out[0][1]
  out.clear(); f.SaveFile('','',{'document_name':'approved.txt','handle_token':'missing'},reply_handler=lambda p:done(p),error_handler=lambda e:done(e=e)); loop.run(); path=out[0][0]; cancelled=[]
  bus.add_signal_receiver(lambda code,results: (cancelled.append(code),loop.quit()),signal_name='Response',dbus_interface='org.freedesktop.portal.Request',path=path)
  req=dbus.Interface(bus.get_object('org.freedesktop.portal.Desktop',path),'org.freedesktop.portal.Request'); req.Close(); assert not cancelled
finally:
  proc.terminate(); proc.wait(timeout=3)
'''
            subprocess.run(['dbus-run-session', '--', 'python3', '-c', code, str(binary), str(docs)], check=True, timeout=15)


if __name__ == '__main__':
    unittest.main()
