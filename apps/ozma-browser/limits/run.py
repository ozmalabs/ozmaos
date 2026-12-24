"""Sequential cgroup v2 qualification for the existing tabs exercise."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
APP = HERE.parent
BROWSER = APP / 'target/release/ozma-browser'
TABS = APP / 'tests/tabs.py'
CG = Path('/sys/fs/cgroup')
ARMS = (4096, 2048, 1024, 512)
OOM = ('oom', 'oom_kill', 'oom_group_kill')
STAGES = [('one', 1), ('two', 2), ('three', 3), ('closed third', 2), ('closed to one', 1)]


def snapshot(group):
    def read(key):
        return (group / ('memory.' + key)).read_text().strip()

    maximum = int(read('max'))
    effective = maximum
    for parent in group.parents:
        if parent == CG:
            break
        value = (parent / 'memory.max').read_text().strip()
        if value != 'max':
            effective = min(effective, int(value))
    events = dict(line.split() for line in read('events').splitlines())
    return dict(max_bytes=maximum, effective_bytes=effective, swap_max_bytes=int(read('swap.max')),
                current_bytes=int(read('current')), peak_bytes=int(read('peak')),
                events={k: int(v) for k, v in events.items()})


def limits_ok(data, mib):
    return (data['max_bytes'] == data['effective_bytes'] == mib * 2**20
            and data['swap_max_bytes'] == 0)


def members(group):
    roles = set()
    for pid in (group / 'cgroup.procs').read_text().split():
        proc = Path('/proc') / pid
        try:
            name = (proc / 'comm').read_text().strip()
            if name == 'ozma-browser' and (proc / 'exe').samefile(BROWSER):
                roles.add('browser')
            elif name.startswith('WebKitWebProces'):
                roles.add('web')
            elif name.startswith('WebKitNetwork'):
                roles.add('network')
        except OSError:
            continue
    return roles


def worker(tmp):
    # Keep the scope alive until the external observer takes its last reading.
    (tmp / 'ready').write_text(Path('/proc/self/cgroup').read_text())
    while not (tmp / 'go').exists():
        time.sleep(.05)
    status = subprocess.call([sys.executable, '-B', TABS, BROWSER, '--output', tmp / 'tabs'])
    (tmp / 'status.tmp').write_text(str(status))
    (tmp / 'status.tmp').rename(tmp / 'status')
    while not (tmp / 'done').exists():
        time.sleep(.05)


def passed(r):
    try:
        return bool(check(r))
    except (KeyError, TypeError, AttributeError):
        return False


def check(r):
    tabs = r.get('tabs', {})
    samples = tabs.get('samples', [])
    return (not r.get('error') and r.get('scope_exit') == r.get('tabs_exit') == 0
            and r.get('drained') and r.get('joint_observations', 0) > 0
            and r['roles'] == ['browser', 'network', 'web']
            and 0 < r['joint_current_bytes'] <= r['after']['peak_bytes']
            and all(limits_ok(r[key], r['mib']) and r[key]['peak_bytes'] >= r[key]['current_bytes'] > 0
                    and all(r[key]['events'][k] == 0 for k in OOM) for key in ('before', 'after'))
            and tabs.get('gui_passed') is True and tabs.get('step') == 'Ctrl+Q'
            and tabs.get('memory_complete') is True
            and [(s['stage'], s['tabs']) for s in samples] == STAGES
            and all(s['complete'] and s['missing_rollups'] == 0
                    and min(s['processes'], s['pss_kib'], s['rss_kib']) > 0 for s in samples))


def arm(mib, tmp):
    unit = 'ozma-tabs-' + uuid.uuid4().hex + '.scope'
    r = dict(mib=mib, joint_observations=0, roles=[])
    start = time.monotonic()
    command = ['systemd-run', '--user', '--scope', '--quiet', '--unit=' + unit,
               '-p', f'MemoryMax={mib}M', '-p', 'MemorySwapMax=0', '-p', 'RuntimeMaxSec=120s',
               sys.executable, '-IB', Path(__file__).resolve(), '--worker', tmp]
    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL)
    group = None
    try:
        while time.monotonic() - start < 105:
            if proc.poll() is not None:
                raise RuntimeError('early exit')
            if group is None:
                ready = tmp / 'ready'
                if ready.exists() and ready.stat().st_size:
                    prefix, path = ready.read_text().strip().split('::')
                    group = CG / path.lstrip('/')
                    if prefix != '0' or group.name != unit:
                        raise ValueError('scope')
                    r['before'] = snapshot(group)
                    if not limits_ok(r['before'], mib):
                        raise ValueError('limits')
                    (tmp / 'go').touch()
            else:
                r['last'] = snapshot(group)
                roles = members(group)
                r['roles'] = sorted(set(r['roles']) | roles)
                if roles == {'browser', 'web', 'network'}:
                    r['joint_observations'] += 1
                    r['joint_current_bytes'] = max(r.get('joint_current_bytes', 0), r['last']['current_bytes'])
                if (tmp / 'status').exists():
                    r['tabs_exit'] = int((tmp / 'status').read_text())
                    r['after'] = snapshot(group)
                    del r['last']
                    (tmp / 'done').touch()
                    proc.wait(timeout=3)
                    break
            time.sleep(.1)
        else:
            raise TimeoutError
    except Exception as exc:
        r['error'] = type(exc).__name__
    finally:
        if proc.poll() is None or ('error' in r and group and group.exists()):
            try:
                subprocess.run(['systemctl', '--user', 'kill', '--signal=KILL', unit], timeout=5,
                               stderr=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired):
                r['cleanup_error'] = True
            if proc.poll() is None:
                proc.kill()
        r['scope_exit'] = proc.wait(timeout=3)
        for _ in range(30):
            if not group or not group.exists():
                break
            time.sleep(.1)
        r['drained'] = group is not None and not group.exists()
    if (tmp / 'tabs').exists():
        try:
            r['tabs'] = json.loads((tmp / 'tabs').read_text())
        except ValueError:
            r['error'] = 'invalid report'
    r['seconds'] = round(time.monotonic() - start, 2)
    r['passed'] = bool(passed(r))
    return r


def main():
    if len(sys.argv) != 2 or Path(sys.argv[1]).name != sys.argv[1] or sys.argv[1] == '..':
        raise SystemExit('usage: python3 -IB run.py NEW_DIRECTORY_NAME')
    out = HERE / sys.argv[1]
    out.mkdir()
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (BROWSER, TABS)}
    ok = True
    for mib in ARMS:
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            result = arm(mib, Path(tmp))
        result['sha256'] = hashes
        (out / f'{mib}.json').write_text(json.dumps(result, indent=2) + '\n')
        print(mib, result['passed'], result['roles'], result.get('error'), flush=True)
        ok &= result['passed']
        if not result['drained']:
            break
    return int(not ok)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--worker':
        worker(Path(sys.argv[2]))
    else:
        sys.exit(main())
