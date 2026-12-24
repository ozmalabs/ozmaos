"""B6.2: private Linux session teardown probe. Run with python3 -B run.py."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

APP = Path(__file__).resolve().parents[1]
BINARY = APP / 'target/release/ozma-browser'
sys.path.insert(0, str(APP / 'tests'))
ROLES = {'ozma-browser': 'browser', 'WebKitWebProces': 'web',
         'WebKitNetworkPr': 'network', 'bwrap': 'bubblewrap',
         'xdg-dbus-proxy': 'bus_proxy'}


def require(ok):
    if not ok:
        raise RuntimeError('probe invariant failed')


def parse(stat):
    head, tail = stat.rsplit(')', 1)
    pid, name = head.split('(', 1)
    return (int(pid), int(tail.split()[19])), ROLES.get(name, 'other')


def process(pid):
    try:
        return parse(Path(f'/proc/{pid}/stat').read_text(errors='replace'))
    except (FileNotFoundError, ProcessLookupError):
        return None, None


def members(group):
    return set(map(int, (group / 'cgroup.procs').read_text().split()))


def empty(group):
    return 'populated 0' in (group / 'cgroup.events').read_text().splitlines()


def observe(group, seen):
    snapshot = dict(process(pid) for pid in members(group))
    snapshot.pop(None, None)
    current = members(group)
    live = {key: role for key, role in snapshot.items() if key[0] in current}
    seen.update(live)
    return live


def absent(seen):
    return all(process(key[0])[0] != key for key in seen)


def until(seconds, check):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(.025)
    raise TimeoutError


def window_pid(x, win):
    kind, size, remaining = c.c_ulong(), c.c_ulong(), c.c_ulong()
    fmt, data = c.c_int(), c.c_void_p()
    atom = x.symbol(x.d, b'_NET_WM_PID', 0)
    status = x.prop(x.d, win, atom, 0, 1, 0, 6, c.byref(kind), c.byref(fmt),
                    c.byref(size), c.byref(remaining), c.byref(data))
    try:
        if not status and kind.value == 6 and fmt.value == 32 and size.value == 1:
            return c.c_ulong.from_address(data.value).value
    finally:
        if data.value:
            x.free(data)


def close_window(x, win):
    # XClientMessageEvent in a padded XEvent; send only to this window.
    class Event(c.Structure):
        _fields_ = [('type', c.c_int), ('serial', c.c_ulong), ('send', c.c_int),
                    ('display', c.c_void_p), ('window', c.c_ulong),
                    ('message', c.c_ulong), ('format', c.c_int), ('data', c.c_long * 5)]

    buf = (c.c_long * 24)()
    event = Event.from_buffer(buf)
    event.type, event.window, event.format = 33, win, 32
    event.message = x.symbol(x.d, b'WM_PROTOCOLS', 0)
    event.data[0] = x.symbol(x.d, b'WM_DELETE_WINDOW', 0)
    require(x.send(x.d, win, 0, 0, c.byref(buf)))
    x.sync(x.d, 0)


def drained(browser, group, seen):
    observe(group, seen)
    if browser.poll() is None:
        return False
    # The probe is a child subreaper. Reap adopted helpers after Popen has
    # collected the browser. The sentinel must still be alive.
    try:
        while os.waitpid(-1, os.WNOHANG)[0]:
            pass
    except ChildProcessError:
        pass
    return empty(group) and absent(seen)


def exercise(group, forced, sentinel, marker, result):
    from fixture import fixture
    from xdriver import Display, bind

    def preserved():
        return (sentinel.poll() is None and process(sentinel.pid)[0] == marker
                and sentinel.pid in members(group.parent))

    seen = {}
    x = Display()
    lib = c.CDLL('libX11.so.6')
    x.symbol = bind(lib, 'XInternAtom', c.c_ulong, c.c_void_p, c.c_char_p, c.c_int)
    x.send = bind(lib, 'XSendEvent', c.c_int, c.c_void_p, c.c_ulong, c.c_int,
                  c.c_long, c.c_void_p)
    browser = None
    group.mkdir()
    try:
        require(empty(group) and preserved())
        with fixture() as (url, server):
            # A single-threaded launcher moves itself before exec or any fork.
            browser = sp.Popen([sys.executable, '-IB', '-c',
                'import os,sys\nwith open(sys.argv[1],"w") as f: f.write("0")\n'
                'os.execv(sys.argv[2],sys.argv[2:])', str(group / 'cgroup.procs'),
                str(BINARY), url + '/dom'])
            root = process(browser.pid)[0]

            def ready():
                require(browser.poll() is None)
                live = observe(group, seen)
                if (live.get(root) == 'browser' and {'web', 'network'} <= set(live.values())
                        and '/callback/42' in server.hits):
                    return next((w for w, title in x.windows().items()
                                 if 'DOM ready 42' in title and window_pid(x, w) == browser.pid), None)

            win = until(20, ready)
            require(preserved() and browser.poll() is None and process(browser.pid)[0] == root)
            result.update(js_dom_callback=True, window_pid_verified=True, sentinel_before=True)
            if forced:
                (group / 'cgroup.kill').write_text('1')
            else:
                close_window(x, win)
            until(8, lambda: drained(browser, group, seen))
            result.update(exit_code=browser.returncode, subtree_empty=True,
                          tracked_absent=True, sentinel_after=preserved())
            require(result['sentinel_after'] and browser.returncode == (-signal.SIGKILL if forced else 0))
    finally:
        result['observed'] = [{'pid': p, 'start_ticks': t, 'role': role}
                              for (p, t), role in sorted(seen.items())]
        if browser is not None:
            if browser.poll() is None:
                browser.kill()  # direct, unreaped child; may still be in launcher
            if not empty(group):
                (group / 'cgroup.kill').write_text('1')
            until(4, lambda: drained(browser, group, seen))
        group.rmdir()
        x.close(x.d)


def probe():
    require(c.CDLL(None).prctl(36, 1, 0, 0, 0) == 0)  # PR_SET_CHILD_SUBREAPER
    path = Path('/proc/self/cgroup').read_text().strip()
    require(path.startswith('0::/') and path.endswith('.service'))
    parent = Path('/sys/fs/cgroup' + path[3:])
    results = []
    sentinel = sp.Popen(['/usr/bin/sleep', '110'])
    try:
        marker = process(sentinel.pid)[0]
        require(marker is not None)
        for forced in (False, True):
            result = {'action': 'simulated_revocation_cgroup_kill' if forced else 'wm_delete_window',
                      'passed': False}
            results.append(result)
            try:
                exercise(parent / f'browser-{int(forced)}', forced, sentinel, marker, result)
                result['passed'] = True
            except Exception as error:
                result['error'] = type(error).__name__
                break
    finally:
        sentinel.terminate()
        sentinel.wait(timeout=2)
    Path('results.json').write_text(json.dumps(results))


def remove_portal(home):
    # Private session activation can leave a disconnected FUSE mount after
    # systemd stops its daemon. Only unmount this run's exact portal target.
    target = home + '/doc'
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        if line.split()[4] == target and line.split(' - ')[1].split()[0] == 'fuse.portal':
            sp.run(['/usr/bin/fusermount3', '-u', target], timeout=4, check=True,
                   stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            break


def run():
    require(os.getuid() == os.geteuid() != 0)
    with tempfile.TemporaryDirectory(prefix='ozma-teardown-', dir='/tmp') as home:
        cmd = ['systemd-run', '--user', '--quiet', '--wait', '--collect', '--pipe',
               '-p', 'Delegate=yes', '-p', 'RuntimeMaxSec=90', '-p', 'TimeoutStopSec=5',
               '-p', 'KillMode=control-group', '-p', 'LimitCORE=0', '--working-directory=' + home,
               '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', 'LANG=C.UTF-8', 'HOME=' + home,
               'XDG_RUNTIME_DIR=' + home, 'TMPDIR=' + home, 'GDK_BACKEND=x11',
               'xvfb-run', '-a', '-s', '-screen 0 1280x900x24 -nolisten tcp',
               'dbus-run-session', '--', '/usr/bin/python3', '-IB', str(Path(__file__).resolve()), '--inner']
        report = {'scope': 'Linux host test harness; no OzmaOS Supervisor',
                  'binary_sha256': hashlib.sha256(BINARY.read_bytes()).hexdigest(),
                  'unprivileged': True, 'passed': False, 'arms': []}
        try:
            sp.run(cmd, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                   timeout=105, check=True)
            report['arms'] = json.loads((Path(home) / 'results.json').read_text())
            report['passed'] = len(report['arms']) == 2 and all(a['passed'] for a in report['arms'])
        except (sp.SubprocessError, OSError) as error:
            report['error'] = type(error).__name__
        finally:
            remove_portal(home)
    report['private_home_removed'] = not os.path.lexists(home)
    report['passed'] &= report['private_home_removed']
    print(json.dumps(report, indent=2))
    return int(not report['passed'])


if __name__ == '__main__':
    if sys.argv[1:] == ['--inner']:
        require(os.geteuid() != 0 and os.environ.get('DISPLAY') and os.environ.get('DBUS_SESSION_BUS_ADDRESS')
                and os.environ.get('XDG_RUNTIME_DIR') == os.environ.get('HOME') == os.getcwd()
                and Path.cwd().parent == Path('/tmp') and Path.cwd().name.startswith('ozma-teardown-')
                and Path.cwd().stat().st_uid == os.getuid() and Path.cwd().stat().st_mode & 0o077 == 0)
        probe()
    else:
        sys.exit(run())
