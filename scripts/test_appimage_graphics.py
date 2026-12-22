import importlib.util
import gzip
from pathlib import Path
import socket
import tempfile
import threading
import unittest

MODULE_PATH = Path(__file__).with_name('appimage_graphics.py')
spec = importlib.util.spec_from_file_location('appimage_graphics', MODULE_PATH)
graphics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(graphics)


class GraphicsChannelTests(unittest.TestCase):
    def test_first_frame_ready_and_one_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            directory = base / 'display'
            directory.mkdir(mode=0o700)
            events = []
            with graphics.display_channel(base, directory, ready=lambda: events.append('ready'),
                                          close_requested=lambda: True), self.connect(base) as client:
                client.settimeout(3)
                for expected in (b'close\n', b'none\n'):
                    client.sendall(b'frame\n' + bytes(graphics.RGB_SIZE))
                    self.assertEqual(client.recv(3), b'ok\n')
                    client.sendall(b'input\n')
                    self.assertEqual(client.recv(32), expected)
            self.assertEqual(events, ['ready'])

    def test_evdev_code_bounds(self):
        for packet in (b'code down 1\n', b'code up 255\n'):
            self.assertTrue(graphics._valid_input(packet))
        for packet in (b'code down 0\n', b'code up 256\n', b'code up -2\n', b'code down 1\nextra'):
            self.assertFalse(graphics._valid_input(packet))

    def connect(self, base):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(base / 'display.sock'))
        return client

    def test_frame_and_input_round_trip(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                rgb = bytes((i % 256 for i in range(graphics.RGB_SIZE)))
                client = self.connect(base)
                client.sendall(b'frame\n' + rgb)
                self.assertEqual(client.recv(3), b'ok\n')
                self.assertEqual((directory / 'frame.ppm').read_bytes(), graphics.PPM_HEADER + rgb)

                sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sender.sendto(b'key down A\n', str(directory / 'input.sock'))
                sender.close()
                # Datagram ingestion runs asynchronously with the listener.
                import time
                deadline = time.monotonic() + 1
                response = None
                while time.monotonic() < deadline:
                    client.sendall(b'input\n')
                    response = client.recv(128)
                    if response != b'none\n':
                        break
                self.assertEqual(response, b'key down A\n')
                client.close()

    def test_resized_frame_and_dirty_rectangle_on_persistent_connection(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                client = self.connect(base)
                first = bytes((i % 256 for i in range(640 * 400 * 3)))
                client.sendall(b'frame 640 400\n' + first)
                self.assertEqual(client.recv(3), b'ok\n')
                expected = b'P6\n640 400\n255\n' + first
                self.assertEqual((directory / 'frame.ppm').read_bytes(), expected)

                patch = bytes((255, 17, 99)) * (2 * 3)
                client.sendall(b'rect 10 20 2 3\n' + patch)
                self.assertEqual(client.recv(3), b'ok\n')
                expected_pixels = bytearray(first)
                for row in range(3):
                    start = ((20 + row) * 640 + 10) * 3
                    expected_pixels[start:start + 6] = patch[row * 6:(row + 1) * 6]
                self.assertEqual((directory / 'frame.ppm').read_bytes(),
                                 b'P6\n640 400\n255\n' + expected_pixels)

                resized = b'\x12' * (800 * 600 * 3)
                client.sendall(b'frame 800 600\n' + resized)
                self.assertEqual(client.recv(3), b'ok\n')
                self.assertEqual((directory / 'frame.ppm').read_bytes(),
                                 b'P6\n800 600\n255\n' + resized)
                client.close()

    def test_invalid_rectangle_closes_without_changing_frame(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                client = self.connect(base)
                rgb = b'\x01' * (640 * 400 * 3)
                client.sendall(b'frame 640 400\n' + rgb)
                self.assertEqual(client.recv(3), b'ok\n')
                previous = (directory / 'frame.ppm').read_bytes()
                client.sendall(b'rect 639 399 2 2\n' + b'\xff' * 12)
                try:
                    self.assertEqual(client.recv(1), b'')
                except ConnectionResetError:
                    pass  # A rejected request may have unread payload bytes.
                self.assertEqual((directory / 'frame.ppm').read_bytes(), previous)
                client.close()

    def test_mouse_bounds_follow_latest_frame_size(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                client = self.connect(base)
                client.sendall(b'frame 800 600\n' + b'\0' * (800 * 600 * 3))
                self.assertEqual(client.recv(3), b'ok\n')
                sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sender.sendto(b'mouse 799 599 0\n', str(directory / 'input.sock'))
                sender.close()
                client.sendall(b'input\n')
                self.assertEqual(client.recv(128), b'mouse 799 599 0\n')
                client.close()

    def test_compressed_patch_rejects_excess_decoded_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory), self.connect(base) as client:
                for header, data in [(b'frame 320 200', bytes(192000)), (b'rect 0 0 1 1', b'RGB')]:
                    payload = gzip.compress(data)
                    client.sendall(b'gzip %d %s\n' % (len(payload), header) + payload)
                    self.assertEqual(client.recv(3), b'ok\n')
                payload = gzip.compress(bytes(192000))
                client.sendall(b'gzip %d rect 0 0 1 1\n' % len(payload) + payload)
                self.assertEqual(client.recv(1), b'')
                self.assertEqual((directory / 'frame.ppm').read_bytes(), graphics.PPM_HEADER + b'RGB' + bytes(191997))

    def test_none_and_invalid_datagram(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sender.sendto(b'mouse 320 4 0\n', str(directory / 'input.sock'))
                sender.close()
                client = self.connect(base)
                client.sendall(b'input\n')
                self.assertEqual(client.recv(128), b'none\n')
                client.close()


if __name__ == '__main__':
    unittest.main()
