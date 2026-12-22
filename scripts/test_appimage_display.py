import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch


MODULE = Path(__file__).with_name('appimage_display.py')
spec = importlib.util.spec_from_file_location('appimage_display', MODULE)
display = importlib.util.module_from_spec(spec)
spec.loader.exec_module(display)


class DisplayProtocolTests(unittest.TestCase):
    @unittest.skipUnless(os.getenv('OZMA_EGL_CHECK'), 'requires built GL viewer and EGL device')
    def test_egl_projection(self):
        viewer = MODULE.parents[1] / 'target/gl-viewer'
        with tempfile.TemporaryDirectory() as tmp:
            for width, height in (*display.DIMENSIONS, (200,100)):
                frame = f'P6\n{width} {height}\n255\n'.encode() + b'\xff\x10\x00' + bytes(width*height*3-3)
                (Path(tmp) / 'frame.ppm').write_bytes(frame)
                result = subprocess.run([viewer, tmp, '--egl-check'], timeout=15)
                self.assertEqual(result.returncode, int(width == 200))

    @unittest.skipUnless(os.getenv('DISPLAY'), 'requires Tk display or xvfb-run')
    def test_viewer_scaled_pixels_and_mouse(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            path = Path(tmp)
            (path / 'frame.ppm').write_bytes(display.HEADER + bytes([255, 0, 0]) * 64000)
            receiver.bind(str(path / 'input.sock'))
            receiver.settimeout(1)
            window = display.tk.Tk()
            seen = []
            def check():
                try:
                    canvas = window.winfo_children()[0]
                    seen.append(canvas.image.get(639, 399))
                    canvas.event_generate('<ButtonPress-1>', x=30, y=42)
                finally:
                    window.destroy()
            window.after(500, check)
            with patch.object(display.tk, 'Tk', return_value=window):
                display.view(path, 'test')
            self.assertEqual(seen, [(255, 0, 0)])
            self.assertEqual(receiver.recv(80), b'mouse 15 21 1\n')

    def test_frame_contract_is_exact(self):
        self.assertEqual(display.HEADER, b'P6\n320 200\n255\n')
        self.assertEqual(display.FRAME_SIZE, len(display.HEADER) + 320 * 200 * 3)

    def test_allowed_frame_headers_and_exact_lengths(self):
        for width, height in display.DIMENSIONS:
            header = display.HEADERS[(width, height)]
            frame = header + bytes(width * height * 3)
            self.assertEqual(display.parse_frame(frame), (width, height))
            self.assertIsNone(display.parse_frame(frame[:-1]))
            self.assertIsNone(display.parse_frame(frame + b'x'))
        self.assertIsNone(display.parse_frame(b'P6\n320 200\n255\n#comment\n'))
        self.assertIsNone(display.parse_frame(b'P6\n321 200\n255\n'))

    def test_zoom_fits_with_integer_scale(self):
        self.assertEqual(display.zoom_for_fit(320, 200, 900, 600), 2)
        self.assertEqual(display.zoom_for_fit(800, 600, 4000, 3000), 4)
        self.assertEqual(display.zoom_for_fit(800, 600, 400, 300), 1)

    def test_keysym_allowlist(self):
        for key in ('a', 'A', 'F12', 'underscore_', 'a' * 32):
            self.assertIsNotNone(display.KEYSYM.fullmatch(key))
        for key in ('', 'a-b', 'space key', 'a' * 33, 'é'):
            self.assertIsNone(display.KEYSYM.fullmatch(key))

    def test_unix_datagram_accepts_protocol_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = str(Path(tmp) / 'input.sock')
            receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                receiver.bind(target)
                sender.sendto(b'key down a\n', target)
                self.assertEqual(receiver.recv(128), b'key down a\n')
            finally:
                receiver.close()
                sender.close()


if __name__ == '__main__':
    unittest.main()
