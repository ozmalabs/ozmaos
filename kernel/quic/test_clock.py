"""Focused tests for OZMA_QUIC_CLOCK mode selection in pinned.py.

These tests cover only clock selection and QEMU clock arguments; they
do not build artifacts or start QEMU.
"""

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pinned


class SelectClockTests(unittest.TestCase):
    def test_unset_defaults_to_guest(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(pinned.select_clock(), pinned.CLOCK_GUEST)
        self.assertEqual(pinned.DEFAULT_CLOCK, pinned.CLOCK_GUEST)

    def test_explicit_guest(self):
        self.assertEqual(
            pinned.select_clock({pinned.CLOCK_ENV_VAR: "guest"}),
            pinned.CLOCK_GUEST,
        )

    def test_icount_alias_normalizes_to_guest(self):
        self.assertEqual(
            pinned.select_clock({pinned.CLOCK_ENV_VAR: "icount"}),
            pinned.CLOCK_GUEST,
        )

    def test_wall(self):
        self.assertEqual(
            pinned.select_clock({pinned.CLOCK_ENV_VAR: "wall"}),
            pinned.CLOCK_WALL,
        )

    def test_mapping_argument_is_used_instead_of_os_environ(self):
        with mock.patch.dict(os.environ, {pinned.CLOCK_ENV_VAR: "guest"}, clear=True):
            self.assertEqual(
                pinned.select_clock({pinned.CLOCK_ENV_VAR: "wall"}),
                pinned.CLOCK_WALL,
            )

    def test_unset_in_mapping_defaults_to_guest(self):
        self.assertEqual(pinned.select_clock({}), pinned.CLOCK_GUEST)

    def test_does_not_mutate_mapping(self):
        environ = {pinned.CLOCK_ENV_VAR: "wall"}
        pinned.select_clock(environ)
        self.assertEqual(environ, {pinned.CLOCK_ENV_VAR: "wall"})

    def test_unknown_values_rejected(self):
        for value in (
            "",
            "host",
            "virtual",
            "real-time",
            "WALL",
            "Wall",
            "Guest",
            " guest",
            "wall ",
            "icount,sleep=on",
            "0",
            "1",
            "none",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as caught:
                    pinned.select_clock({pinned.CLOCK_ENV_VAR: value})
                self.assertIn(pinned.CLOCK_ENV_VAR, str(caught.exception))


class QemuClockArgsTests(unittest.TestCase):
    def test_guest_uses_instruction_count(self):
        self.assertEqual(
            pinned.qemu_clock_args(pinned.CLOCK_GUEST),
            ["-icount", "shift=0,sleep=off", "-rtc", "clock=vm"],
        )

    def test_icount_alias_uses_instruction_count(self):
        self.assertEqual(
            pinned.qemu_clock_args("icount"),
            pinned.qemu_clock_args(pinned.CLOCK_GUEST),
        )

    def test_wall_omits_icount_but_keeps_rtc_clock_vm(self):
        args = pinned.qemu_clock_args(pinned.CLOCK_WALL)
        self.assertEqual(args, ["-rtc", "clock=vm"])
        self.assertNotIn("-icount", args)
        self.assertNotIn("shift=0,sleep=off", args)

    def test_unknown_values_rejected(self):
        for value in ("", "host", "WALL", "wall ", None, ["wall"]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                pinned.qemu_clock_args(value)

    def test_returns_independent_list(self):
        first = pinned.qemu_clock_args(pinned.CLOCK_WALL)
        first.append("-bogus")
        self.assertEqual(
            pinned.qemu_clock_args(pinned.CLOCK_WALL), ["-rtc", "clock=vm"]
        )


class FormatRoleElapsedTests(unittest.TestCase):
    def test_wall_report(self):
        self.assertEqual(
            pinned.format_role_elapsed("client", pinned.CLOCK_WALL, 12.3456),
            "client passed clock=wall elapsed=12.346s",
        )

    def test_guest_report_rounds_to_milliseconds(self):
        self.assertEqual(
            pinned.format_role_elapsed("kernel-server", pinned.CLOCK_GUEST, 0),
            "kernel-server passed clock=guest elapsed=0.000s",
        )

    def test_icount_alias_normalizes_in_report(self):
        self.assertEqual(
            pinned.format_role_elapsed("kernel-server", "icount", 1.5),
            "kernel-server passed clock=guest elapsed=1.500s",
        )

    def test_unknown_clock_rejected(self):
        with self.assertRaises(ValueError):
            pinned.format_role_elapsed("client", "host", 1.0)


if __name__ == "__main__":
    unittest.main()
