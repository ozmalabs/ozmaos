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
iface = dbus.Interface(proxy, m['INTERFACE'])
loop = GLib.MainLoop()
result = []
def done(value=None, error=None):
    result.append((value, error)); loop.quit()
iface.ImportDocument('a'*32, dbus.UInt64(1), 'note', reply_handler=lambda v: done(v),
                     error_handler=lambda e: done(error=e))
GLib.timeout_add_seconds(3, lambda: (loop.quit(), False)[1])
loop.run()
assert result and result[0][1] and 'not confirmed' in str(result[0][1]), result
'''
        subprocess.run(['dbus-run-session', '--', sys.executable, '-c', code, str(SCRIPT)],
                       check=True, timeout=15)

    def _module(self):
        import types
        return runpy.run_path(str(SCRIPT))


if __name__ == '__main__':
    unittest.main()
