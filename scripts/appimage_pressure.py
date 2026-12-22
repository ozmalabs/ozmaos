"""Small, defensive Linux PSI and cgroup-v2 memory sampler."""

from __future__ import annotations

from pathlib import Path
import re

_PSI_FILES = ("cpu", "memory", "io")
_MAX_UINT = (1 << 63) - 1
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9_.:-]+$")


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError, ValueError):
        return None


def _pressure_bp(text: str | None) -> int | None:
    if not text:
        return None
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] != "some":
            continue
        for field in fields[1:]:
            key, sep, value = field.partition("=")
            if key != "avg10" or not sep:
                continue
            if not re.fullmatch(r'\d{1,3}\.\d{2}', value):
                return None
            bp = int(value.replace('.', ''))
            return bp if bp <= 10000 else None
    return None


def _membership(proc: Path) -> tuple[str | None, str]:
    text = _read(proc / "self/cgroup")
    if text is None:
        return None, "unknown"
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3 or parts[0] != "0" or parts[1] != "":
            continue
        path = parts[2]
        if path == '/':
            return '', 'known'
        if not path.startswith("/") or "\x00" in path:
            return None, "unknown"
        components = path.split("/")[1:]
        if any(c in ("", ".", "..") or not _SAFE_COMPONENT.fullmatch(c) for c in components):
            return None, "unknown"
        return "/".join(components), "known"
    return None, "unknown"


def _memory_headroom(proc: Path, cgroup: Path) -> tuple[int | None, str]:
    relative, status = _membership(proc)
    if relative is None:
        return None, status
    try:
        root = cgroup.resolve(strict=True)
    except (OSError, RuntimeError):
        return None, 'unknown'
    current = root.joinpath(*relative.split("/")) if relative else root
    values: list[int] = []
    while True:
        # resolve(strict=False) plus containment prevents symlink/path escapes.
        try:
            resolved = current.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError, RuntimeError):
            return None, "unknown"
        limit_text = _read(current / "memory.max")
        usage_text = _read(current / "memory.current")
        # A native hierarchy's root lacks memory.max and memory.current.
        if (current == root and limit_text is None and usage_text is None
                and (root / 'cgroup.controllers').is_file() and not (root / 'memory.max').exists()):
            break
        if limit_text is None or usage_text is None:
            return None, "unknown"
        try:
            usage = int(usage_text, 10)
            if usage < 0 or usage > _MAX_UINT:
                raise ValueError
            if limit_text != "max":
                limit = int(limit_text, 10)
                if limit < 0 or limit > _MAX_UINT:
                    raise ValueError
                values.append(max(0, limit - usage))
        except ValueError:
            return None, "unknown"
        if current == root:
            break
        current = current.parent
    if not values:
        return None, "unlimited"
    return min(values) // (1024 * 1024), "known"


def sample(proc: Path = Path("/proc"), cgroup: Path = Path("/sys/fs/cgroup")) -> dict:
    """Return PSI averages as basis points and cgroup-v2 memory headroom."""
    proc, cgroup = Path(proc), Path(cgroup)
    result = {
        f"{name}_some_bp": _pressure_bp(_read(proc / "pressure" / name))
        for name in _PSI_FILES
    }
    available, status = _memory_headroom(proc, cgroup)
    result["cgroup_available_mib"] = available
    result["cgroup_status"] = status
    return result
