"""Security and integration smoke tests for appimage_portal_bus.py."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name('appimage_portal_bus.py')


class PortalBus(unittest.TestCase):
    def test_interface_is_not_system_portal_and_has_no_path_argument(self):
        module = self._module()
        self.assertEqual(module['BUS_NAME'], 'org.ozma.AppImage.DocumentExchange')
        self.assertEqual(module['DocumentExchange'].ImportDocument._dbus_in_signature, 'sts')
        self.assertEqual(module['DocumentExchange'].ExportDocument._dbus_in_signature, 'sts')
        self.assertEqual(module['DocumentExchange'].OpenFile._dbus_in_signature, 'ssa{sv}')
        self.assertEqual(module['DocumentExchange'].SaveFile._dbus_in_signature, 'ssa{sv}')

    def test_each_operation_requires_confirmation_then_picker(self):
        module = self._module()
        obj = object.__new__(module['DocumentExchange'])
        obj.root = Path('/unused')
        obj.allowed_uids = frozenset((os.getuid(),))
        obj._daemon = type('Daemon', (), {'GetConnectionUnixUser': lambda self, sender: os.getuid()})()
        obj.confirm = lambda action, name: False
        picked = []
        obj.pick = lambda *args: picked.append(args)
        with self.assertRaises(Exception):
            obj.ImportDocument('a' * 32, 1, 'note', _sender=':1.1')
        with self.assertRaises(Exception):
            obj.ExportDocument('a' * 32, 1, 'note', _sender=':1.1')
        self.assertEqual(picked, [])

    def test_safe_guest_uri_and_invalid_requests(self):
        module = self._module()
        cls = module['DocumentExchange']
        self.assertEqual(cls._guest_uri('a b.txt'), 'file:///tmp/home/Documents/a%20b.txt')
        obj = object.__new__(cls)
        obj.allowed_uids = frozenset((os.getuid(),))
        obj._daemon = type('Daemon', (), {'GetConnectionUnixUser': lambda self, sender: os.getuid()})()
        obj.confirm = lambda *a: True
        obj.pick = lambda *a: '/host/selected'
        with self.assertRaisesRegex(Exception, 'Invalid installation-bound'):
            obj.SaveFile('', 'Save', {'installation_id': 'a' * 32,
                                     'installation_revision': '1', 'document_name': '../note'}, _sender=':1.2')

    def test_runs_on_private_session_bus_with_mocks(self):
        if not __import__('shutil').which('dbus-run-session'):
            self.skipTest('dbus-run-session is unavailable')
        code = r'''
import sys, types
import dbus, os, runpy, sys
from dbus.mainloop.glib import DBusGMainLoop
DBusGMainLoop(set_as_default=True)
from gi.repository import GLib
from pathlib import Path
m = runpy.run_path(sys.argv[1])
bus = dbus.SessionBus()
obj = m['DocumentExchange'](bus, Path('/unused'), confirm=lambda *a: False,
                            pick=lambda *a: (_ for _ in ()).throw(AssertionError('picker opened')))
proxy = bus.get_object(m['BUS_NAME'], m['OBJECT_PATH'])
iface = dbus.Interface(proxy, m['DOCUMENT_IFACE'])
loop = GLib.MainLoop()
result = []
def done(value=None, error=None):
    result.append((value, error)); loop.quit()
iface.ImportDocument('a'*32, dbus.UInt64(1), 'note', reply_handler=lambda v: done(v),
                     error_handler=lambda e: done(error=e))
GLib.timeout_add_seconds(3, lambda: (loop.quit(), False)[1])
loop.run()
assert result and result[0][1] and 'not confirmed' in str(result[0][1]), result
import tempfile
with tempfile.TemporaryDirectory() as tmp:
    obj.root = Path(tmp)
    obj.confirm = lambda *a: True
    obj.pick = lambda *a: '/private/host/path'
    obj.portal = {'import_document':lambda *a: {'document_revision':7}}
    chooser = dbus.Interface(proxy, m['INTERFACE'])
    replies = []
    def receive(code, payload, path=None):
        replies.append((code, payload, path)); loop.quit()
    bus.add_signal_receiver(receive, 'Response', m['REQUEST_IFACE'], path_keyword='path')
    for action in (chooser.OpenFile, chooser.SaveFile):
        result.clear(); replies.clear()
        action('', 'title', {'installation_id':'a'*32,'installation_revision':dbus.UInt64(1),
                             'document_name':'note','handle_token':'fixture'},
               reply_handler=lambda path:result.append(path), error_handler=lambda e:done(error=e))
        loop.run()
        assert replies and replies[0][0] == 0 and replies[0][2] == result[0], (result, replies)
        assert list(replies[0][1]['uris']) == ['file:///tmp/home/Documents/note']
    sender = bus.get_unique_name()
    path = obj.OpenFile('', '', {'installation_id':'a'*32,'installation_revision':1,'document_name':'note'}, _sender=sender)
    req = obj._requests[path]
    try: req.Close(_sender=':1.999')
    except dbus.DBusException: pass
    else: raise AssertionError('foreign cancellation')
    req.Close(_sender=sender)
    assert req.closed and not obj._requests
'''
        subprocess.run(['dbus-run-session', '--', sys.executable, '-c', code, str(SCRIPT)],
                       check=True, timeout=15)

    def _module(self):
        import types
        return runpy.run_path(str(SCRIPT))


if __name__ == '__main__':
    unittest.main()
