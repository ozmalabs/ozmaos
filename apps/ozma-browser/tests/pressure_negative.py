"""python3 -B tests/pressure_negative.py /absolute/path/ozma-browser

Check that a tab returned to Home after a website visit stays resident.
Requires the same sandboxed Linux runtime and X11 tools as tests/tabs.py.
"""

import argparse
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import tempfile
import time

from pressure import residency
from smoke import terminate, wait_for
from tabs import pages
from pressure_display import Display


def exercise(binary, mode):
    control = mode == 'control'
    args = [] if control else ['--memory-budget-mib', '1']
    with pages() as (base, hits), tempfile.TemporaryFile() as log:
        browser = subprocess.Popen([binary, *args, '--native-start', base + 'alpha'], stderr=log)
        try:
            x = Display()
            try:
                def wait(label, predicate):
                    return wait_for(label, predicate, browser)

                win = wait('initial A', lambda: next((w for w, t in x.windows().items()
                                                      if 'Probe alpha ' in t), None))
                x.focus(x.d, win, 2, 0)

                def live(name):
                    # Require a fresh title update after selection. Back can
                    # either restore a cached document or fetch A again.
                    def read():
                        match = re.search(rf'Probe {name} (\d+) tick (\d+)!', x.title(win))
                        if match and int(match[1]) == hits[name]:
                            return int(match[2])

                    first = wait(name, read)
                    wait(name + ' timer', lambda: (read() or 0) > first)

                def home():
                    return 'Home' in x.title(win)

                live('alpha')
                x.keys('Alt_L', 'Home')
                wait('Home after A', home)
                if not control:
                    # Both tabs say Home. Queue Ctrl+L immediately after Ctrl+T;
                    # returning from B to Home below verifies a distinct tab.
                    x.keys('Control_L', 't')
                    x.address(base + 'beta')
                    live('beta')
                    time.sleep(5)
                    live('beta')
                    x.keys('Control_L', 'Page_Up')
                    wait('original Home', home)

                if control or mode == 'back':
                    x.keys('Alt_L', 'Left')
                if control:
                    # Only the independent, unbudgeted run can select the
                    # fallback. Never hide a broken Back under pressure.
                    deadline = time.monotonic() + 5
                    mode = wait('Back capability', lambda: (
                        'back' if 'Probe alpha ' in x.title(win) else
                        'address' if time.monotonic() >= deadline and home() and hits['alpha'] == 1
                        else None))
                if mode == 'address':
                    x.address(base + 'alpha')
                live('alpha')
                if not control:
                    x.keys('Control_L', 'Page_Down')
                    live('beta')
                x.keys('Control_L', 'q')
                if browser.wait(timeout=8) != 0:
                    raise RuntimeError('unclean exit')
                if not control:
                    counts = residency(log, enabled=True)
                    if counts != dict(suspended=0, restored=0):
                        raise RuntimeError(f'unexpected residency transitions: {counts}')
                    if hits['beta'] != 1:
                        raise RuntimeError('B unexpectedly reloaded')
                return mode
            finally:
                x.close(x.d)
        finally:
            if browser.poll() is None:
                browser.kill()
                browser.wait()


def run(binary, mode):
    with tempfile.TemporaryDirectory(prefix='ozma-negative-', dir='/tmp') as home:
        env = dict(PATH='/usr/bin:/bin', HOME=home, LANG='C.UTF-8', GDK_BACKEND='x11',
                   GSETTINGS_BACKEND='memory', GIO_USE_VFS='local', NO_AT_BRIDGE='1',
                   GTK_IM_MODULE='gtk-im-context-simple', LIBGL_ALWAYS_SOFTWARE='1')
        for key in ('XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME',
                    'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'TMPDIR'):
            env[key] = os.path.join(home, key)
            os.mkdir(env[key], 0o700)
        command = ['xvfb-run', '-a', 'dbus-run-session', '--', sys.executable, '-IB', '-c',
                   'import sys; sys.path.insert(0, sys.argv[1]); import pressure_negative as test; '
                   'test.Path("result").write_text(test.exercise(sys.argv[2], sys.argv[3]))',
                   str(Path(__file__).resolve().parent), binary, mode]
        runner = subprocess.Popen(command, cwd=home, env=env, stdin=subprocess.DEVNULL,
                                  start_new_session=True)
        try:
            status = runner.wait(timeout=90)
        finally:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(runner.pid, sig)
                except ProcessLookupError:
                    break
                time.sleep(0.2)
            runner.wait()
        if status:
            raise SystemExit(f'Private {mode} session failed (exit {status})')
        return (Path(home) / 'result').read_text()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    if not args.binary.is_absolute() or not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error('expected an absolute path to an executable')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, terminate)
    recovery = run(args.binary, 'control')
    run(args.binary, recovery)
    print(f'PASS historical Home: recovery={recovery} suspended=0 restored=0')
