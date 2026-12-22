#!/usr/bin/env python3
"""Run the complete opt-in development guest suite in a dedicated delegated service."""
import os
import subprocess
from pathlib import Path
import sys

SUITES = ('test_qemu_appimage_dev', 'test_appimage_catalog', 'test_review_compat_pack',
          'test_appimage_cgroup_stats', 'test_appimage_cgroup_limits', 'test_appimage_graphics',
          'test_appimage_display', 'test_appimage_manager', 'test_appimage_metadata',
          'test_appimage_clipboard', 'test_wayland_profiles', 'test_foreign_guest',
          'test_appimage_audio', 'test_appimage_portal', 'test_appimage_portal_bus',
          'test_native_lifecycle', 'test_appimage_update_gate', 'test_ozmapack_hardware_preflight',
          'test_appimage_data_migration', 'test_desktop_shell', 'test_guest_portal',
          'test_isolated_virgl', 'test_sqlite_migrate', 'test_private_pipewire')


def main():
    if os.geteuid() == 0 or sys.argv[1:] != ['--approve-trusted-fixtures']:
        raise SystemExit('run unprivileged with --approve-trusted-fixtures after reviewing all inputs')
    required = ('OZMA_KERNEL', 'OZMA_BUSYBOX', 'APPIMAGE_TEST_RUNTIME', 'SQLITE_AMALGAMATION',
                'OZMA_WAYLAND_CLIENT', 'OZMA_GTK_CLIENT', 'OZMA_GTK4_CLIENT', 'OZMA_QT_CLIENT',
                'OZMA_QT6_CLIENT', 'OZMA_XFCE_ROOT', 'OZMA_STORE_FIXTURE', 'OZMAPACK_SNAP_ASSERTIONS')
    missing = [key for key in required if not os.getenv(key)]
    if missing:
        raise SystemExit('missing trusted fixture paths: ' + ', '.join(missing))
    membership = Path('/proc/self/cgroup').read_text().strip()
    if not membership.startswith('0::/'):
        raise SystemExit('requires unified cgroup v2')
    parent = (Path('/sys/fs/cgroup') / membership[4:]).resolve(strict=True)
    if (not parent.is_relative_to('/sys/fs/cgroup') or not parent.name.startswith('ozma-desktop-test-')
            or parent.suffix != '.service' or parent.stat().st_uid != os.geteuid()
            or (parent / 'cgroup.procs').read_text().split() != [str(os.getpid())]):
        raise SystemExit('requires a dedicated delegated ozma-desktop-test-*.service')
    launcher = parent / 'launcher'
    launcher.mkdir()
    (launcher / 'cgroup.procs').write_text('0')
    (parent / 'cgroup.subtree_control').write_text('+cpu +memory +pids')
    os.environ.update(OZMA_TEST_CGROUP_ROOT=str(parent), OZMA_NATIVE_SCHEDULER='1',
                      OZMA_EXTENDED_TEST='1', OZMA_TEST_SERVICE='1', OZMA_FOREIGN_TESTS='1',
                      OZMA_DISPLAY_TRANSPORT='virtio', TMPDIR='/tmp')
    scripts = str(Path(__file__).resolve().parent)
    os.environ['PYTHONPATH'] = os.pathsep.join([scripts, os.environ.get('PYTHONPATH', '')])
    # Tcl interpreters must be finalized on their creating thread. A later
    # broker thread can trigger cyclic GC of a destroyed Tk window, which
    # aborts the interpreter even after the GUI assertions have passed.
    gui = ('test_appimage_display', 'test_appimage_manager')
    for graphical in (True, False):
        suites = [name for name in SUITES if (name.split('.')[0] in gui) == graphical]
        if suites:
            subprocess.run(['xvfb-run', '-a', sys.executable, '-m', 'unittest', '-v', *suites],check=True)


if __name__ == '__main__':
    main()
