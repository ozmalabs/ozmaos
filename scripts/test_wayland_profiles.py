import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock


MODULE = Path(__file__).with_name("wayland_profiles.py")
spec = importlib.util.spec_from_file_location("wayland_profiles", MODULE)
wayland_profiles = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(wayland_profiles)


class WaylandProfilesTests(unittest.TestCase):
    def test_gtk4_and_qt6_profiles_are_supported(self):
        self.assertTrue({"gtk4", "qt6", "all"}.issubset(wayland_profiles._PROFILES))
        self.assertEqual(wayland_profiles._GTK4.name, "libgtk-4.so.1")
        self.assertEqual(wayland_profiles._QT6_PLUGIN.name, "libqwayland-generic.so")

    def test_rejects_unknown_profile_without_touching_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "guest"
            with self.assertRaises(ValueError):
                wayland_profiles.stage(root, "arbitrary")
            self.assertFalse(root.exists())

    def test_closure_rejects_missing_dependencies(self):
        with tempfile.TemporaryDirectory() as temp:
            library = Path(temp) / "lib.so"
            library.write_bytes(b"trusted fixture")
            with mock.patch.object(wayland_profiles.subprocess, "check_output", return_value="libbad.so => not found\n"):
                with self.assertRaisesRegex(RuntimeError, "unresolved library"):
                    wayland_profiles._closure(library)

    def test_closure_rejects_symlink_seed(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "target"
            target.write_bytes(b"x")
            link = Path(temp) / "link"
            link.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "not regular"):
                wayland_profiles._closure(link)


if __name__ == "__main__":
    unittest.main()
