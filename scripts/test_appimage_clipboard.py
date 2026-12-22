#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import socket
import tempfile
import time
import unittest


MODULE = Path(__file__).with_name('appimage_clipboard.py')
spec = importlib.util.spec_from_file_location('appimage_clipboard', MODULE)
clipboard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clipboard)


def connect(path, operation):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(2)
    client.connect(str(path))
    client.sendall(operation)
    return client


class ClipboardTests(unittest.TestCase):
    def wait_socket(self, path):
        for _ in range(100):
            if path.exists():
                return
            time.sleep(.01)
        self.fail('clipboard socket did not appear')

    def test_noop_does_not_create_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            with clipboard.clipboard_channel(tmp):
                self.assertFalse((Path(tmp) / 'clipboard.sock').exists())

    def test_paste_then_duplicate_on_same_persistent_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'clipboard.sock'
            with clipboard.clipboard_channel(tmp, send_text='héllo\n'):
                self.wait_socket(path)
                with connect(path, b'') as client:
                    stream = client.makefile('rb')
                    client.sendall(b'P\n')
                    self.assertEqual(stream.readline(), b'7\n')
                    self.assertEqual(stream.read(7), 'héllo\n'.encode())
                    client.sendall(b'P\n')
                    self.assertEqual(stream.readline(), b'error\n')

    def test_guest_copy_creates_private_file_only_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'clipboard.sock'
            output = Path(tmp) / 'received'
            with clipboard.clipboard_channel(tmp, receive_path=output):
                self.wait_socket(path)
                with connect(path, b'') as client:
                    client.sendall(b'C 10\ntext\tline\n')
                    self.assertEqual(client.recv(3), b'ok\n')
                    client.sendall(b'C 0\n')
                    self.assertEqual(client.recv(6), b'error\n')
                for _ in range(100):
                    if output.exists():
                        break
                    time.sleep(.01)
                self.assertEqual(output.read_bytes(), b'text\tline\n')
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_invalid_and_overlong_text_rejected(self):
        for value in ('bad\x00text', 'bad\x7ftext', 'bad\x85text', 'é' * 2049):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    with clipboard.clipboard_channel(tmp, send_text=value):
                        pass

    def test_ungranted_and_truncated_transfers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'clipboard.sock'
            output = Path(tmp) / 'received'
            with clipboard.clipboard_channel(tmp, receive_path=output):
                with connect(path, b'P\n') as client:
                    self.assertEqual(client.recv(6), b'error\n')
                    client.sendall(b'C 4\nabc')
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(6), b'error\n')
            self.assertFalse(output.exists())

    def test_copy_cannot_overwrite_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'clipboard.sock'
            output = Path(tmp) / 'received'
            output.write_bytes(b'original')
            with clipboard.clipboard_channel(tmp, receive_path=output):
                self.wait_socket(path)
                with connect(path, b'') as client:
                    client.sendall(b'C 11\nreplacement')
                    self.assertEqual(client.recv(6), b'error\n')
            self.assertEqual(output.read_bytes(), b'original')


if __name__ == '__main__':
    unittest.main()
