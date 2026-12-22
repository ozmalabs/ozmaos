"""Stage trusted host toolkit runtimes into an isolated Wayland guest root."""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess


_PROFILES = {"minimal", "gtk3", "qt5", "both", "gtk4", "qt6", "all"}
_ARCH = "x86_64-linux-gnu"
_GTK = Path(f"/usr/lib/{_ARCH}/libgtk-3.so.0")
_QT_PLUGIN = Path(f"/usr/lib/{_ARCH}/qt5/plugins/platforms/libqwayland-generic.so")
_GTK4 = Path(f"/usr/lib/{_ARCH}/libgtk-4.so.1")
_QT6_PLUGIN = Path(f"/usr/lib/{_ARCH}/qt6/plugins/platforms/libqwayland-generic.so")


def _regular_file(path: Path) -> Path:
    """Resolve only ordinary files; never import a symlink into the image."""
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"required trusted runtime file is missing or not regular: {path}")
    return path


def _closure(path: Path) -> list[Path]:
    """Get the ldd closure of a known system executable/library."""
    output = subprocess.check_output(["ldd", str(_regular_file(path))], text=True, stderr=subprocess.STDOUT)
    if "not found" in output:
        raise RuntimeError(f"unresolved library dependency for {path}:\n{output}")
    found = [Path(item) for item in re.findall(r"(/[\w./+@-]+)\s+\(0x[0-9a-fA-F]+\)", output)]
    # The loader itself can appear in ldd output with a different layout.
    found += [Path(item) for item in re.findall(r"(?:^|\s)(/[^\s]+)\s+\(0x[0-9a-fA-F]+\)", output) if item not in {str(p) for p in found}]
    if not found:
        raise RuntimeError(f"could not determine dependencies for {path}")
    return found


def _copy(source: Path, root: Path) -> None:
    resolved = _regular_file(source.resolve(strict=True))
    if not resolved.is_relative_to('/usr') and resolved != Path('/etc/fonts/fonts.conf'):
        raise RuntimeError('unexpected runtime source')
    destination = root / source.relative_to("/")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(resolved, destination)
    destination.chmod(source.stat().st_mode & 0o777)


def stage(root: Path, profile: str) -> None:
    """Copy a selected, trusted toolkit profile and its runtime closure to root."""
    if profile not in _PROFILES:
        raise ValueError(f"unsupported Wayland profile: {profile!r}")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    seeds: list[Path] = []
    if profile in {"gtk3", "both", "all"}:
        seeds.append(_GTK)
    if profile in {"qt5", "both", "all"}:
        seeds.extend([_QT_PLUGIN, Path(f'/usr/lib/{_ARCH}/libQt5Widgets.so.5'),
                      _QT_PLUGIN.parents[1] / 'wayland-shell-integration/libxdg-shell.so'])
    if profile in {"gtk4", "all"}:
        seeds.append(_GTK4)
    if profile in {"qt6", "all"}:
        seeds.extend([_QT6_PLUGIN, Path(f'/usr/lib/{_ARCH}/libQt6Widgets.so.6'),
                      _QT6_PLUGIN.parents[1] / 'wayland-shell-integration/libxdg-shell.so'])

    # Essential GUI runtime data is included for every profile, including minimal.
    fontconfig = _regular_file(Path("/etc/fonts/fonts.conf"))
    font = _regular_file(Path(subprocess.check_output(["fc-match", "-f", "%{file}", "sans"], text=True).strip()))
    xkb_root = Path("/usr/share/X11/xkb")
    if xkb_root.is_symlink() or not xkb_root.is_dir():
        raise RuntimeError(f"missing xkb data directory: {xkb_root}")

    for source in seeds:
        for item in [source, *_closure(source.resolve(strict=True))]:
            _copy(item, root)
    _copy(fontconfig, root)
    _copy(font, root)
    if profile == 'minimal':
        return
    if profile in {'gtk3', 'both', 'gtk4', 'all'}:
        _copy(Path('/usr/share/glib-2.0/schemas/gschemas.compiled'), root)
        _copy(Path('/usr/share/mime/mime.cache'), root)
    xkb_dest = root / "usr/share/X11/xkb"
    shutil.copytree(xkb_root, xkb_dest, symlinks=False, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("*.dir"))
    for directory, dirs, files in os.walk(xkb_dest, followlinks=False):
        for name in dirs:
            if (Path(directory) / name).is_symlink():
                raise RuntimeError(f"symlink in xkb data: {Path(directory) / name}")
        for name in files:
            if (Path(directory) / name).is_symlink():
                raise RuntimeError(f"symlink in xkb data: {Path(directory) / name}")
    config = root / "etc/fonts/conf.d"
    config.mkdir(parents=True, exist_ok=True)
