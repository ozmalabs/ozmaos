"""Run with python3 tests/smoke.py /absolute/path/ozma-browser on Linux.

Requires Python 3.9+, xvfb-run, Xvfb, xauth, dbus-run-session, libX11,
libXtst and the browser runtime. No existing desktop session is used.
"""

import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import time


def wait_for(description, predicate, process, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'browser exited ({process.returncode}) awaiting {description}')
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise RuntimeError(f'timed out awaiting {description}')


def descendant(pid, parent):
    while pid > 1:
        status = Path(f'/proc/{pid}/status').read_text(errors='replace')
        pid = int(status.split('\nPPid:')[1].split()[0])
        if pid == parent:
            return True
    return False


def crash_renderer(browser):
    # WebKit may have its own session under bubblewrap. Pin the PID before
    # checking ancestry; never target a user's other WebKit instances.
    for entry in Path('/proc').glob('[0-9]*'):
        pid = int(entry.name)
        try:
            if not (entry / 'comm').read_bytes().startswith(b'WebKitWebProces'):
                continue
            fd = os.pidfd_open(pid)
            try:
                if (descendant(pid, browser.pid) and browser.poll() is None and
                        (entry / 'comm').read_bytes().startswith(b'WebKitWebProces')):
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                    return
            finally:
                os.close(fd)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    raise RuntimeError('no WebKitWebProcess found in private session')


def exercise(binary, disabled):
    from fixture import fixture
    from xdriver import Display

    x = Display()
    with fixture() as (url, server):
        hits = server.hits
        args = ['--no-js', url + '/off'] if disabled else ['--native-start', url + '/dom']
        browser = subprocess.Popen([binary, *args])
        try:
            def wait(label, predicate):
                return wait_for(label, predicate, browser)

            initial = 'Static page' if disabled else 'DOM ready 42'
            win = wait(initial, lambda: next((w for w, t in x.windows().items()
                                              if initial in t), None))
            x.focus(x.d, win, 2, 0)

            def title(text):
                wait(f'title containing {text!r}', lambda: text in x.title(win))

            if disabled:
                wait('noscript image request', lambda: '/noscript' in hits)
                title('Static page')
            else:
                wait('Promise callback', lambda: '/callback/42' in hits)
                x.address(url + '/redirect')
                title('Second 1')
                x.keys('Alt_L', 'Left')
                title('DOM ready 42')
                x.keys('Alt_L', 'Right')
                title('Second ')
                count = hits.count('/second')
                x.keys('Control_L', 'r')
                title(f'Second {count + 1}')
                # Append to the committed address, which must reflect the redirect.
                x.address('/end', append=True)
                title('Committed address')
                x.address('javascript:document.title=123456')
                time.sleep(0.4)
                title('Committed address')
                x.keys('Alt_L', 'Home')
                title('Home')
                x.address(url + '/disconnect')
                wait('failed request', lambda: '/disconnect' in hits)
                time.sleep(0.5)
                title('Home')
                server.recover = True
                x.keys('Control_L', 'r')
                title('Retry worked')
                from tls_probe import untrusted
                untrusted(x, wait)
                x.address(url + '/dom')
                title('DOM ready 42')
                print('PASS: no HTTP request over untrusted TLS and navigation recovered')
                crash_renderer(browser)
                time.sleep(0.8)
                x.address(url + '/second')
                title('Second ')
            x.keys('Control_L', 'q')
            if browser.wait(timeout=8) != 0:
                raise RuntimeError(f'Ctrl+Q returned {browser.returncode}')
            if '/unexpected' in hits:
                raise RuntimeError('page JavaScript ran with --no-js')
            print('PASS', args, hits, flush=True)
        except Exception:
            print(f'Browser {args}: windows={x.windows()} HTTP={hits}', file=sys.stderr)
            raise
        finally:
            if browser.poll() is None:
                browser.kill()
                browser.wait()
            x.close(x.d)


def run(binary, mode):
    if mode not in ('--on', '--off', '--native-home', '--native-home-off'):
        raise ValueError('unknown smoke mode')
    with tempfile.TemporaryDirectory(prefix='ozma-smoke-', dir='/tmp') as home:
        env = dict(PATH='/usr/bin:/bin', HOME=home, LANG='C.UTF-8', GDK_BACKEND='x11',
                   GSETTINGS_BACKEND='memory', GIO_USE_VFS='local', NO_AT_BRIDGE='1',
                   GTK_IM_MODULE='gtk-im-context-simple', LIBGL_ALWAYS_SOFTWARE='1')
        for key in ('XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME',
                    'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'TMPDIR'):
            env[key] = os.path.join(home, key)
            os.mkdir(env[key], 0o700)
        module = 'home_probe' if mode.startswith('--native-home') else 'smoke'
        command = ['xvfb-run', '-a', 'dbus-run-session', '--', sys.executable, '-IB', '-c',
                   f'import sys; sys.path.insert(0, sys.argv[1]); import {module} as probe; '
                   'probe.exercise(sys.argv[2], sys.argv[3].endswith("-off"))',
                   str(Path(__file__).resolve().parent), binary, mode]
        with tempfile.TemporaryFile(dir=home) as log:
            runner = subprocess.Popen(command, cwd=home, env=env, stdin=subprocess.DEVNULL,
                                      stdout=log, stderr=log, start_new_session=True)
            try:
                status = runner.wait(timeout=90)
            finally:
                # Includes the X server, bus, and any surviving app helpers.
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(runner.pid, sig)
                    except ProcessLookupError:
                        break
                    time.sleep(0.2)
                runner.wait()
                log.seek(0)
                output = log.read().decode(errors='replace')
                print(output, end='', flush=True)
            if status:
                if any(word in output.lower() for word in ('bwrap', 'sandbox', 'namespace',
                                                            'operation not permitted')):
                    print('Check host support for sandboxed WebKitGTK: bubblewrap, user '
                          'namespaces and AppArmor/container policy. Sandbox remains enabled.',
                          file=sys.stderr)
                raise SystemExit(f'{mode} failed (exit {status})')


def terminate(*_):
    raise SystemExit('smoke interrupted')


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, terminate)
    if len(sys.argv) == 2 and Path(sys.argv[1]).is_absolute():
        for variant in ('--on', '--off'):
            run(sys.argv[1], variant)
    else:
        raise SystemExit('usage: python3 tests/smoke.py /absolute/path/ozma-browser')
