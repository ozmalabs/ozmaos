"""Read resource counters from a cgroup-v2 directory."""

from __future__ import annotations

from pathlib import Path


def _counter(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="ascii").strip()
        value = int(text, 10)
        return value if value >= 0 else None
    except (OSError, UnicodeError, ValueError):
        return None


def _keyed_counter(path: Path, key: str) -> int | None:
    try:
        for line in path.read_text(encoding="ascii").splitlines():
            fields = line.split()
            if fields and fields[0] == key:
                if len(fields) != 2:
                    return None
                value = int(fields[1], 10)
                return value if value >= 0 else None
    except (OSError, UnicodeError, ValueError):
        return None
    return None


def _io_stat(path: Path, field: str) -> int | None:
    total = 0
    try:
        lines = path.read_text(encoding="ascii").splitlines()
        for line in lines:
            fields = line.split()
            if not fields or ":" not in fields[0]:
                return None
            found = None
            for item in fields[1:]:
                key, sep, raw = item.partition("=")
                if not sep:
                    return None
                if key == field:
                    if found is not None:
                        return None
                    found = raw
            if found is None:
                return None
            value = int(found, 10)
            if value < 0:
                return None
            total += value
    except (OSError, UnicodeError, ValueError):
        return None
    return total if lines else None


def read_stats(path: Path) -> dict[str, int | None]:
    """Return cgroup-v2 resource counters, using None for unavailable values."""
    path = Path(path)
    memory_high_events = _keyed_counter(path / "memory.events", "high")
    memory_max_events = _keyed_counter(path / "memory.events", "max")
    oom_events = _keyed_counter(path / "memory.events", "oom")
    memory_events_oom = _keyed_counter(path / "memory.events", "oom_kill")
    return {
        "memory_current_bytes": _counter(path / "memory.current"),
        "memory_peak_bytes": _counter(path / "memory.peak"),
        "memory_high_events": memory_high_events,
        "memory_max_events": memory_max_events,
        "oom_events": oom_events,
        "oom_kill": memory_events_oom,
        "cpu_usage_usec": _keyed_counter(path / "cpu.stat", "usage_usec"),
        "cpu_throttled_usec": _keyed_counter(path / "cpu.stat", "throttled_usec"),
        "cpu_throttled_periods": _keyed_counter(path / "cpu.stat", "nr_throttled"),
        "pids_current": _counter(path / "pids.current"),
        "pids_max_events": _keyed_counter(path / "pids.events", "max"),
        "swap_current_bytes": _counter(path / "memory.swap.current"),
        "io_read_bytes": _io_stat(path / "io.stat", "rbytes"),
        "io_write_bytes": _io_stat(path / "io.stat", "wbytes"),
    }
