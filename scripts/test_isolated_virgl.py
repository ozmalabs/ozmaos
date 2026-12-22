import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import isolated_virgl


class IsolatedVirglTests(unittest.TestCase):
    def test_renderer_is_reaped_on_exception(self):
        import os

        with tempfile.TemporaryDirectory() as tmp:
            command = [
                sys.executable,
                "-c",
                'import socket, time; s=socket.socket(socket.AF_UNIX); s.bind("gpu.sock"); time.sleep(20)',
            ]
            with (
                patch.object(isolated_virgl, "renderer_command", return_value=command),
                self.assertRaisesRegex(RuntimeError, "abort"),
                isolated_virgl.renderer(tmp, "node") as pid,
            ):
                raise RuntimeError("abort")
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)

    def test_rejects_unsafe_in_process_qemu_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "trusted-virgl").touch()
            with self.assertRaisesRegex(ValueError, "dedicated"), isolated_virgl.renderer(tmp, "node"):
                self.fail("conflicting renderers")

    def test_rejects_non_render_node(self):
        with self.assertRaisesRegex(ValueError, "DRM render node"):
            isolated_virgl.renderer_command("renderer", "/dev/dri/card0", "/tmp/gpu")

    @patch("isolated_virgl.subprocess.run")
    @patch.object(Path, "is_char_device", return_value=True)
    def test_requires_all_separate_renderer_features(self, device, run):
        run.return_value.stdout = "--socket-path --render-node"
        with self.assertRaisesRegex(RuntimeError, "lacks required"):
            isolated_virgl.renderer_command("renderer", "/dev/dri/renderD128", "/tmp/gpu")


if __name__ == "__main__":
    unittest.main()
