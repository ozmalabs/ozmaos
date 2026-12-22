"""Private-bus FileChooser-compatible front end for explicit document exchange.

This deliberately owns an Ozma name, never ``org.freedesktop.portal.Desktop``.
The caller supplies an installation key and revision in each request; host
paths are only used internally and are never returned on D-Bus.
"""
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import sys

import dbus
import dbus.service
import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, GLib

BUS_NAME = 'org.ozma.AppImage.DocumentExchange'
OBJECT_PATH = '/org/ozma/AppImage/DocumentExchange'
INTERFACE = 'org.freedesktop.portal.FileChooser'
REQUEST_IFACE = 'org.freedesktop.portal.Request'
DOCUMENT_IFACE = 'org.ozma.AppImage.DocumentExchange'


def _choose(action, name):
    dialog = Gtk.MessageDialog(message_type=Gtk.MessageType.QUESTION,
                               buttons=Gtk.ButtonsType.YES_NO,
                               text=f'{action} private document “{name}” from/to the host?')
    try:
        return dialog.run() == Gtk.ResponseType.YES
    finally:
        dialog.destroy()


def _pick(title, action, suggested_name=''):
    chooser = Gtk.FileChooserNative.new(title, None, action, 'Select', 'Cancel')
    try:
        if suggested_name and action == Gtk.FileChooserAction.SAVE:
            chooser.set_current_name(suggested_name)
        return chooser.get_file().get_path() if chooser.run() == Gtk.ResponseType.ACCEPT else None
    finally:
        chooser.destroy()


class Request(dbus.service.Object):
    def __init__(self, exchange, path, sender):
        self.owner, self.path, self.sender = exchange, path, sender
        self.closed = False
        super().__init__(exchange.connection, path)

    @dbus.service.method(REQUEST_IFACE, in_signature='', out_signature='', sender_keyword='_sender')
    def Close(self, _sender=None):
        if self.sender != _sender:
            raise dbus.exceptions.DBusException('Request belongs to another caller')
        self.dispose()

    def dispose(self):
        if not self.closed:
            self.closed = True
            self.owner._requests.pop(self.path, None)
            self.remove_from_connection()

    def respond(self, code, payload):
        if not self.closed:
            signal = dbus.lowlevel.SignalMessage(self.path, REQUEST_IFACE, 'Response')
            signal.set_destination(self.sender)
            signal.append(dbus.UInt32(code), payload, signature='ua{sv}')
            self.connection.send_message(signal)

class DocumentExchange(dbus.service.Object):
    """FileChooser methods over a distinct, private session-bus name."""
    def __init__(self, bus, root, allowed_uids=None, confirm=None, pick=None):
        self.root = Path(root)
        self.portal = None
        self.allowed_uids = frozenset(allowed_uids if allowed_uids is not None else (os.getuid(),))
        self.confirm, self.pick = confirm or _choose, pick or _pick
        self._daemon = dbus.Interface(bus.get_object('org.freedesktop.DBus', '/org/freedesktop/DBus'),
                                      'org.freedesktop.DBus')
        self._requests = {}
        super().__init__(dbus.service.BusName(BUS_NAME, bus=bus, do_not_queue=True), OBJECT_PATH)

    @dbus.service.method(INTERFACE, in_signature='ssa{sv}', out_signature='o',
                         sender_keyword='_sender')
    def OpenFile(self, parent_window, title, options, _sender=None):
        return self._request('open', title, options, _sender)

    @dbus.service.method(INTERFACE, in_signature='ssa{sv}', out_signature='o',
                         sender_keyword='_sender')
    def SaveFile(self, parent_window, title, options, _sender=None):
        return self._request('save', title, options, _sender)

    def _request(self, mode, title, options, sender):
        self._authorize_sender(sender)
        key, revision, name = (str(options.get(k, '')) for k in ('installation_id', 'installation_revision', 'document_name'))
        try:
            revision = int(revision)
            description = self._description(key, revision, name)
        except (TypeError, ValueError) as exc:
            raise dbus.exceptions.DBusException('Invalid installation-bound request') from exc
        if options.get('multiple') or options.get('directory') or options.get('writable'):
            raise dbus.exceptions.DBusException('Unsupported chooser options')
        token = str(options.get('handle_token', secrets.token_hex(12)))
        if not re.fullmatch('[A-Za-z0-9_]{1,64}', token) or self._requests:
            raise dbus.exceptions.DBusException('Invalid token or chooser busy')
        path = '/org/freedesktop/portal/desktop/request/' + sender.lstrip(':').replace('.', '_') + '/' + token
        request = Request(self, path, sender)
        self._requests[path] = request
        def choose():
            try:
                if request.closed:
                    return False
                if not self.confirm('Import' if mode == 'open' else 'Create empty private document', description):
                    request.respond(1, {})
                    return False
                if request.closed:
                    return False
                self._load_portal()
                if mode == 'open':
                    selected = self.pick('Choose one document to import', Gtk.FileChooserAction.OPEN, name)
                    if not selected:
                        request.respond(1, {})
                        return False
                    if request.closed:
                        return False
                    result = self.portal['import_document'](self.root, key, revision, name, selected)
                else:
                    # Allocate a new private file. No host destination or implicit
                    # writeback is authorized. Publication rejects name conflicts.
                    import tempfile
                    with tempfile.NamedTemporaryFile(dir=self.root) as blank:
                        result = self.portal['import_document'](self.root, key, revision, name, blank.name)
                request.respond(0, {'uris': dbus.Array([self._guest_uri(name)],signature='s'),
                                    'document_revision': dbus.UInt64(result['document_revision'])})
            except Exception:
                request.respond(2, {})
            finally:
                request.dispose()
            return False
        GLib.idle_add(choose)
        return dbus.ObjectPath(path)

    @staticmethod
    def _description(key, revision, name):
        if (not re.fullmatch('[0-9a-f]{32}', key) or not isinstance(revision, int) or revision <= 0
                or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', name)):
            raise ValueError('Invalid document request')
        return f'{name} · installation {key} revision {revision}'

    @staticmethod
    def _guest_uri(name):
        from urllib.parse import quote
        return 'file:///tmp/home/Documents/' + quote(name, safe='')

    @dbus.service.method(DOCUMENT_IFACE, in_signature='sts', out_signature='s',
                         sender_keyword='_sender')
    def ImportDocument(self, key, install_revision, name, _sender=None):
        self._authorize_sender(_sender)
        description = self._description(str(key), int(install_revision), str(name))
        if not self.confirm('Import', description):
            raise dbus.exceptions.DBusException('Import was not confirmed')
        source = self.pick('Choose a document to import', Gtk.FileChooserAction.OPEN, str(name))
        if not source:
            raise dbus.exceptions.DBusException('Import cancelled')
        try:
            self._load_portal()
            result = self.portal['import_document'](self.root, str(key), int(install_revision), str(name), source)
            return json.dumps(result, separators=(',', ':'))
        except (OSError, ValueError, RuntimeError) as exc:
            raise dbus.exceptions.DBusException('Import failed') from exc

    @dbus.service.method(DOCUMENT_IFACE, in_signature='sts', out_signature='b',
                         sender_keyword='_sender')
    def ExportDocument(self, key, install_revision, name, _sender=None):
        self._authorize_sender(_sender)
        description = self._description(str(key), int(install_revision), str(name))
        if not self.confirm('Export', description):
            raise dbus.exceptions.DBusException('Export was not confirmed')
        destination = self.pick('Choose a new export destination', Gtk.FileChooserAction.SAVE, str(name))
        if not destination:
            raise dbus.exceptions.DBusException('Export cancelled')
        try:
            self._load_portal()
            self.portal['export_document'](self.root, str(key), int(install_revision), str(name), destination)
            return True
        except (OSError, ValueError, RuntimeError) as exc:
            raise dbus.exceptions.DBusException('Export failed') from exc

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
