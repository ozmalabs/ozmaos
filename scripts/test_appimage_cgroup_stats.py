import importlib.util
from pathlib import Path
import tempfile
import unittest


_SPEC = importlib.util.spec_from_file_location(
    "appimage_cgroup_stats",
    Path(__file__).with_name("appimage_cgroup_stats.py"),
)
_MODULE = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(_MODULE)
read_stats = _MODULE.read_stats


class AppimageCgroupStatsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="appimage-cgroup-stats-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, value):
        (self.root / name).write_text(value, encoding="utf-8")

    def test_reads_cgroup_v2_counters_and_aggregates_io_devices(self):
        self.write("memory.current", "12345\n")
        self.write("memory.peak", "23456\n")
        self.write("memory.events", "low 0\nhigh 2\nmax 3\noom 4\noom_kill 5\n")
        self.write("pids.current", "12\n")
        self.write("pids.events", "max 6\n")
        self.write("memory.swap.current", "3456\n")
        self.write("cpu.stat", "usage_usec 678\nuser_usec 100\nthrottled_usec 90\nnr_throttled 7\n")
        self.write(
            "io.stat",
            "8:0 rbytes=100 wbytes=200 rios=1\n"
            "8:16 rios=2 wbytes=300 rbytes=400\n"
            "259:0 rbytes=50 wbytes=60\n",
        )

        self.assertEqual(read_stats(self.root), {
            "memory_current_bytes": 12345,
            "memory_peak_bytes": 23456,
            "memory_high_events": 2,
            "memory_max_events": 3,
            "oom_events": 4,
            "oom_kill": 5,
            "cpu_usage_usec": 678,
            "cpu_throttled_usec": 90,
            "cpu_throttled_periods": 7,
            "pids_current": 12,
            "pids_max_events": 6,
            "swap_current_bytes": 3456,
            "io_read_bytes": 550,
            "io_write_bytes": 560,
        })

    def test_missing_files_and_keys_return_none(self):
        self.write("memory.events", "oom 1\n")
        self.write("cpu.stat", "user_usec 10\n")
        self.write("io.stat", "8:0 rios=1\n")

        self.assertEqual(read_stats(self.root), {
            "memory_current_bytes": None,
            "memory_peak_bytes": None,
            "memory_high_events": None,
            "memory_max_events": None,
            "oom_events": 1,
            "oom_kill": None,
            "cpu_usage_usec": None,
            "cpu_throttled_usec": None,
            "cpu_throttled_periods": None,
            "pids_current": None,
            "pids_max_events": None,
            "swap_current_bytes": None,
            "io_read_bytes": None,
            "io_write_bytes": None,
        })

    def test_malformed_counter_values_return_none(self):
        self.write("memory.current", "not-a-number\n")
        self.write("memory.peak", "-1\n")
        self.write("memory.events", "oom_kill nope\n")
        self.write("cpu.stat", "usage_usec nope\nthrottled_usec 2\nnr_throttled -1\n")
        self.write("pids.events", "max invalid\n")
        self.write("memory.swap.current", "invalid\n")
        self.write("pids.current", "1.5\n")
        self.write("io.stat", "8:0 rbytes=nope wbytes=7\n")

        stats = read_stats(self.root)
        self.assertEqual(stats, {
            "memory_current_bytes": None,
            "memory_peak_bytes": None,
            "memory_high_events": None,
            "memory_max_events": None,
            "oom_events": None,
            "oom_kill": None,
            "cpu_usage_usec": None,
            "cpu_throttled_usec": 2,
            "cpu_throttled_periods": None,
            "pids_current": None,
            "pids_max_events": None,
            "swap_current_bytes": None,
            "io_read_bytes": None,
            "io_write_bytes": 7,
        })


if __name__ == "__main__":
    unittest.main()
