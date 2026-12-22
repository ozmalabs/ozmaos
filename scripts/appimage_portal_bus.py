"""Opt-in session D-Bus front end for explicit AppImage document exchange.

Bus name: ``org.ozma.AppImage.DocumentExchange`` (never the freedesktop
portal name); object: ``/org/ozma/AppImage/DocumentExchange``; interface:
``org.ozma.AppImage.DocumentExchange``. Methods are
``ImportDocument(s key, t install_revision, s name) -> s JSON`` and
``ExportDocument(s key, t install_revision, s name) -> b``. Neither method
accepts a host path. Each request is authorized by Unix UID, asks for an
interactive confirmation, then opens a native file chooser before delegating
to appimage_portal's bounded, revision-checked functions. Run directly with a
catalog root to own this distinct name on the current session bus.
"""
import json
import os
from pathlib import Path
import runpy
import re
import sys

import dbus
import dbus.service
import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk


BUS_NAME = 'org.ozma.AppImage.DocumentExchange'
OBJECT_PATH = '/org/ozma/AppImage/DocumentExchange'
INTERFACE = BUS_NAME


def _choose(action, name):
    """Require affirmative consent and return one picked path, or None."""
    message = f'{action} private document “{name}” from/to the host?'
    dialog = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION,
                               buttons=Gtk.ButtonsType.YES_NO, text=message)
    try:
        return dialog.run() == Gtk.ResponseType.YES
    finally:
        dialog.destroy()


def _pick(title, action):
    chooser = Gtk.FileChooserNative.new(title, None, action, 'Select', 'Cancel')
    try:
        if chooser.run() == Gtk.ResponseType.ACCEPT:
            file = chooser.get_file()
            return file.get_path() if file else None
        return None
    finally:
        chooser.destroy()


class DocumentExchange(dbus.service.Object):
    """Authorized D-Bus object; ``allowed_uids`` defaults to this user."""

    def __init__(self, bus, root, allowed_uids=None, confirm=None, pick=None):
        self.root = Path(root)
        self.portal = None
        self.allowed_uids = frozenset(allowed_uids if allowed_uids is not None else (os.getuid(),))
        self.confirm = confirm or _choose
        self.pick = pick or _pick
        self._daemon = dbus.Interface(bus.get_object('org.freedesktop.DBus', '/org/freedesktop/DBus'),
                                      'org.freedesktop.DBus')
        super().__init__(dbus.service.BusName(BUS_NAME, bus=bus, do_not_queue=True), OBJECT_PATH)

    @dbus.service.method(INTERFACE, in_signature='sts', out_signature='s',
                         sender_keyword='_sender', connection_keyword='_connection')
    def ImportDocument(self, key, install_revision, name, _sender=None, _connection=None):
        self._authorize_sender(_sender)
        if not self.confirm('Import', self._description(key, install_revision, name)):
            raise dbus.exceptions.DBusException('Import was not confirmed')
        source = self.pick('Choose a document to import', Gtk.FileChooserAction.OPEN)
        if not source:
            raise dbus.exceptions.DBusException('Import cancelled')
        try:
            self._load_portal()
            result = self.portal['import_document'](self.root, key, int(install_revision), name, source)
            return json.dumps(result, separators=(',', ':'))
        except (OSError, ValueError, RuntimeError) as exc:
            raise dbus.exceptions.DBusException(str(exc)) from exc

    @dbus.service.method(INTERFACE, in_signature='sts', out_signature='b',
                         sender_keyword='_sender', connection_keyword='_connection')
    def ExportDocument(self, key, install_revision, name, _sender=None, _connection=None):
        self._authorize_sender(_sender)
        if not self.confirm('Export', self._description(key, install_revision, name)):
            raise dbus.exceptions.DBusException('Export was not confirmed')
        destination = self.pick('Choose a new export destination', Gtk.FileChooserAction.SAVE)
        if not destination:
            raise dbus.exceptions.DBusException('Export cancelled')
        try:
            self._load_portal()
            self.portal['export_document'](self.root, key, int(install_revision), name, destination)
            return True
        except (OSError, ValueError, RuntimeError) as exc:
            raise dbus.exceptions.DBusException(str(exc)) from exc

    @staticmethod
    def _description(key, revision, name):
        if not re.fullmatch('[0-9a-f]{32}', key) or not 0 < len(name) <= 256 or not name.isprintable():
            raise dbus.exceptions.DBusException('Invalid document request')
        return f'{name} · installation {key} revision {revision}'

    def _authorize_sender(self, sender):
        try:
            uid = int(self._daemon.GetConnectionUnixUser(sender))
        except Exception as exc:
            raise dbus.exceptions.DBusException('Cannot authenticate D-Bus caller') from exc
        if uid not in self.allowed_uids:
            raise dbus.exceptions.DBusException('Caller is not permitted to exchange documents')

    def _load_portal(self):
        if self.portal is None:
            self.portal = runpy.run_path(str(Path(__file__).with_name('appimage_portal.py')))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        raise SystemExit(f'usage: {Path(sys.argv[0]).name} CATALOG_ROOT')
    Gtk.init(None)
    from dbus.mainloop.glib import DBusGMainLoop
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    exchange = DocumentExchange(bus, argv[0])
    Gtk.main()
    exchange.remove_from_connection()


if __name__ == '__main__':
    main()
