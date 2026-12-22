import importlib.util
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
    def test_frame_and_input_round_trip(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                rgb = bytes((i % 256 for i in range(graphics.RGB_SIZE)))
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.connect(str(base / 'share.sock'))
                client.sendall(b'frame\n' + rgb)
                self.assertEqual(client.recv(3), b'ok\n')
                client.close()
                self.assertEqual((directory / 'frame.ppm').read_bytes(), graphics.PPM_HEADER + rgb)

                sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sender.sendto(b'key down A\n', str(directory / 'input.sock'))
                sender.close()
                # Datagram ingestion runs asynchronously with the listener.
                import time
                deadline = time.monotonic() + 1
                response = None
                while time.monotonic() < deadline:
                    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    client.connect(str(base / 'share.sock'))
                    client.sendall(b'input\n')
                    response = client.recv(128)
                    client.close()
                    if response != b'none\n':
                        break
                self.assertEqual(response, b'key down A\n')

    def test_none_and_invalid_datagram(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            directory = base / 'private'
            directory.mkdir(mode=0o700)
            with graphics.display_channel(base, directory):
                sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sender.sendto(b'mouse 320 4 0\n', str(directory / 'input.sock'))
                sender.close()
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                client.connect(str(base / 'share.sock'))
                client.sendall(b'input\n')
                self.assertEqual(client.recv(128), b'none\n')
                client.close()


if __name__ == '__main__':
    unittest.main()
