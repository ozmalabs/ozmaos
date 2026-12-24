"""Run inside a dedicated 1 GiB systemd user scope; see README.md."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / 'tests'))
from pressure import Display, fixture, measure, residency, wait_for
from tabs import tree

BINARY = HERE.parents[1] / 'target/release/ozma-browser'
CYCLES, HOLD = 6, 8
LIMIT = 1 << 30
EXPECTED = Counter(['live', 'submit', 'receipt'])


def require(ok):
    if not ok:
        raise RuntimeError('trial gate failed')


def group(pid='self'):
    path = Path(f'/proc/{pid}/cgroup').read_text().strip()
    require(path.startswith('0::/'))
    return Path('/sys/fs/cgroup' + path[3:])


def counters(cg):
    return {k: int(v) for k, v in map(str.split, (cg / 'memory.events').read_text().splitlines())}


def exercise(report, base, hits, log):
    x = Display()
    browser = subprocess.Popen([BINARY, '--memory-budget-mib', '1', base + 'live'], stderr=log)
    try:
        def wait(label, predicate):
            report['step'] = label
            return wait_for(label, predicate, browser)

        win = wait('window', lambda: next((w for w, title in x.windows().items()
                                          if 'Probe live ' in title), None))
        x.focus(x.d, win, 2, 0)
        states = {}

        def page(name):
            def read():
                m = re.search(rf'Probe {name} (\d+) (\d+)!', x.title(win))
                return m and tuple(map(int, m.groups()))

            nonce, tick = wait(name, read)
            old, last = states.get(name, (nonce, 0))
            require(nonce == old)
            def advanced():
                current = read()
                if current and current[0] == old and current[1] > max(tick, last):
                    return current

            states[name] = wait(name + ' draft and JS', advanced)
            return states[name][1]

        def home(key):
            x.keys('Control_L', key)
            wait('Home ' + key, lambda: 'Home' in x.title(win))

        def sample(stage):
            report['step'] = stage
            data = measure(browser.pid)
            members = tree(browser.pid)
            data['in_scope'] = bool(members) and all(group(pid) == group() for pid in members)
            report['samples'].append(dict(stage=stage, **data))
            require(data['complete'] and data['in_scope'] and len(members) > 1)

        page('live')
        home('t')
        x.address(base + 'submit')
        page('receipt')
        sample('initial pair')
        for i in range(CYCLES):
            report['cycle'] = i + 1
            home('t')
            x.keys('Control_L', 'Page_Up')
            page('receipt')
            time.sleep(HOLD)
            sample('inactive Home')
            home('Page_Down')
            x.keys('Control_L', 'w')
            receipt = page('receipt')
            x.keys('Control_L', 'Page_Up')
            live = page('live')
            x.keys('Control_L', 'Page_Down')
            page('receipt')
            sample('after close')
            report['step'] = 'requests'
            require(hits == EXPECTED)
            report['cycles'].append(dict(live_tick=live, receipt_tick=receipt, posts=hits['receipt']))
        report['step'] = 'quit'
        require(browser.poll() is None)
        x.keys('Control_L', 'q')
        report['exit'] = browser.wait(timeout=8)
        require(report['exit'] == 0 and hits == EXPECTED)
        report['step'] = 'residency'
        report['transitions'] = residency(log, True)
        require(report['transitions'] == dict(suspended=CYCLES, restored=CYCLES))
        report['step'] = 'complete'
    finally:
        if browser.poll() is None:
            browser.kill()
            browser.wait()
        x.close(x.d)


def worker():
    require(os.environ.get('OZMA_CHURN_PRIVATE') == '1' and Path.home() == Path.cwd())
    report = dict(step='startup', cycles=[], samples=[])
    try:
        with fixture() as (base, hits), tempfile.TemporaryFile() as log:
            try:
                exercise(report, base, hits, log)
            finally:
                report['requests'] = dict(hits)
    except Exception as exc:
        report['error'] = type(exc).__name__
    Path('result.json').write_text(json.dumps(report))


def session(home):
    env = dict(PATH='/usr/bin:/bin', HOME=str(home), OZMA_CHURN_PRIVATE='1',
               LANG='C.UTF-8', GDK_BACKEND='x11',
               GSETTINGS_BACKEND='memory', GIO_USE_VFS='local', NO_AT_BRIDGE='1',
               GTK_IM_MODULE='gtk-im-context-simple', LIBGL_ALWAYS_SOFTWARE='1')
    for key in ('XDG_RUNTIME_DIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME',
                'XDG_STATE_HOME', 'XDG_CACHE_HOME', 'TMPDIR'):
        (home / key).mkdir(mode=0o700)
        env[key] = str(home / key)
    cmd = ['xvfb-run', '-a', 'dbus-run-session', '--', sys.executable, '-IB', HERE, '--worker']
    proc = subprocess.Popen(cmd, cwd=home, env=env, start_new_session=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        require(proc.wait(timeout=160) == 0)
        return json.loads((home / 'result.json').read_text())
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()


def run(report):
    cg = group()
    require(cg.suffix == '.scope' and os.getuid() != 0)
    for key, limit in [('memory.max', LIMIT), ('memory.swap.max', 0)]:
        report[key] = int((cg / key).read_text())
        require(report[key] == limit)
    require(all((p / 'memory.max').read_text().strip() == 'max' or
                int((p / 'memory.max').read_text()) >= LIMIT
                for p in cg.parents if (p / 'memory.max').exists()))
    report['before'] = counters(cg)
    report['sha256'] = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    try:
        with tempfile.TemporaryDirectory(prefix='ozma-churn-') as tmp:
            report['browser'] = session(Path(tmp))
    finally:
        for _ in range(50):
            if (cg / 'cgroup.procs').read_text().split() == [str(os.getpid())]:
                break
            time.sleep(.1)
        else:
            report['cleanup'] = False
        report.setdefault('cleanup', True)
        report['after'] = counters(cg)
        report['peak_bytes'] = int((cg / 'memory.peak').read_text())
        report['swap_peak_bytes'] = int((cg / 'memory.swap.peak').read_text())
    require(report['cleanup'] and report['peak_bytes'] > 0 and report['swap_peak_bytes'] == 0)
    require(all(report['after'][key] == 0 for key in ('oom', 'oom_kill', 'oom_group_kill')))
    require(report['browser']['step'] == 'complete' and 'error' not in report['browser'])


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.argv[1:] == ['--worker']:
        worker()
    else:
        start = time.monotonic()
        result = dict(passed=False, budget_mib=1, cycles=CYCLES, hold_seconds=HOLD)
        try:
            run(result)
            result['passed'] = True
        except Exception as exc:
            result['error'] = type(exc).__name__
        result['elapsed_seconds'] = round(time.monotonic() - start, 2)
        print(json.dumps(result, indent=2))
        sys.exit(not result['passed'])
