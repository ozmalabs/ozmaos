"""Run the scaling ledger with a single pass over rollups per stable sample."""
import hashlib
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'scaling'))
import scale
import test_scale

PIN = {'native': 'd2ff1cd7f42114eaf95727da8c7ae9303af1d0812b78e89d976069f5674fa527',
       'firefox': 'e3767fa34fe73c69859a6c8e0345fea0b84d782bf3461e5a02cabf45defe21ce'}
FIELDS = ('Pss', 'Rss', 'Private_Dirty', 'Private_Clean', 'Shared_Clean', 'Shared_Dirty',
          'Pss_Anon', 'Pss_File', 'Pss_Shmem', 'Pss_Dirty', 'SwapPss')
KEYS = ('processes', *(f.lower()+'_kib' for f in FIELDS))
PROBE = scale.c.renderers


def parse(text):
    result = {'processes': 1}
    for line in text.splitlines():
        name, _, rest = line.partition(':')
        if name in FIELDS:
            value, unit = rest.split()
            key = name.lower()+'_kib'
            if unit != 'kB' or not value.isdecimal() or key in result:
                raise ValueError
            result[key] = int(value)
    if len(result) != len(KEYS):
        raise ValueError
    return result


def role(engine, proc):
    if engine == 'ozma':
        exe = (proc/'cmdline').read_bytes().split(b'\0', 1)[0]
        if exe.endswith(b'WebKitWebProcess'):
            return 'renderer'
        if exe.endswith(b'WebKitNetworkProcess'):
            return 'network'
        if exe.endswith(b'WebKitGPUProcess'):
            return 'gpu'
        if exe.endswith(b'bwrap'):
            return 'bwrap'
    else:
        comm = (proc/'comm').read_text().strip()
        if comm.startswith(('Web Content', 'Isolated Web')):
            return 'renderer'
        return {'Socket Process': 'network', 'Preallocated': 'preallocated',
                'RDD Process': 'rdd', 'GPU Process': 'gpu', 'Utility Process': 'utility',
                'Privileged Cont': 'privileged', 'WebExtensions': 'extensions',
                'ForkServer': 'forkserver'}.get(comm, 'other')
    return 'other'


def snapshot(root, engine):
    return {pid: (start, 'browser' if pid == root else role(engine, Path(f'/proc/{pid}')))
            for pid, start in scale.c.tree(root).items()}


def total(rows):
    return {key: sum(row[key] for row in rows) for key in KEYS}


def measure(root, engine):
    time.sleep(1)
    for attempt in range(1, 6):
        try:
            before = snapshot(root, engine)
            groups = {}
            for pid, (_, label) in before.items():
                row = parse(Path(f'/proc/{pid}/smaps_rollup').read_text())
                groups.setdefault(label, []).append(row)
            probe = PROBE(root, engine)
            if root in before and before == snapshot(root, engine) and probe:
                if probe['candidates'] != len(groups.get('renderer', [])):
                    raise RuntimeError('renderer mismatch')
                roles = {label: total(rows) for label, rows in groups.items()}
                return dict(**total(roles.values()), roles=roles, attempt=attempt,
                            complete=True, missing_rollups=0, renderer_probe=probe)
        except (OSError, IndexError, ValueError):
            pass
        time.sleep(.15)
    raise RuntimeError('unstable or incomplete sample')


def inner(arm, binary):
    engine = 'ozma' if arm == 'native' else 'firefox'
    digest = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    if digest != PIN[arm]:
        return {'abstention': 'wrong executable'}
    # exercise() asks for its probe immediately after measure(). Return the
    # original probe already collected inside the same identity bracket.
    def sample(root):
        nonlocal probe
        point = measure(root, engine)
        probe = point['renderer_probe']
        return point

    probe = None
    with patch.object(scale.c, 'measure', sample), patch.object(
            scale.c, 'renderers', lambda root, name: probe):
        report = scale.run(engine, binary, arm == 'native')
    report.update(executable_sha256=digest, document_sha256=hashlib.sha256(scale.DOC).hexdigest())
    return report


def valid(report, arm):
    native = arm == 'native'
    if (report.get('executable_sha256') != PIN[arm]
            or (native and report.get('release_sha256') != PIN[arm])):
        return False
    if not test_scale.valid(
            report, 'ozma' if native else 'firefox', native):
        return False
    allowed = {'browser', 'renderer', 'network', 'gpu', 'other'}
    allowed.update({'bwrap'} if native else {
        'preallocated', 'rdd', 'utility', 'privileged', 'extensions', 'forkserver'})
    for sample in report['samples'].values():
        roles = sample.get('roles', {})
        if (not isinstance(roles, dict) or not roles.keys() <= allowed
                or sample.get('attempt') not in range(1, 6)
                or roles.get('browser', {}).get('processes') != 1
                or roles.get('renderer', {}).get('processes') != sample['renderer_probe']['candidates']):
            return False
        for row in roles.values():
            if (set(row) != set(KEYS) or any(type(v) != int or v < 0 for v in row.values())
                    or not row['processes'] or row['rss_kib'] < row['pss_kib']
                    or row['pss_dirty_kib'] > row['pss_kib']
                    or row['rss_kib'] != sum(row[k+'_kib'] for k in
                        ('private_clean', 'private_dirty', 'shared_clean', 'shared_dirty'))
                    or not 0 <= row['pss_kib'] - sum(row[k+'_kib'] for k in
                        ('pss_anon', 'pss_file', 'pss_shmem')) <= 2*row['processes']):
                return False
        if any(sample.get(k) != v for k, v in total(roles.values()).items()):
            return False
    return True


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--inner':
        print('SCALE:'+json.dumps(inner(*sys.argv[2:])))
    elif len(sys.argv) == 3 and sys.argv[1] in PIN and Path(sys.argv[2]).is_absolute():
        arm, binary = sys.argv[1:]
        # Use the existing namespace launcher with a local temporary home and entry point.
        with patch.object(scale, 'HERE', HERE), patch.object(scale, '__file__', str(HERE/'attribute.py')):
            report = scale.isolated(arm, binary)
        print(json.dumps(report, indent=2))
        sys.exit(0 if valid(report, arm) else 1)
    else:
        sys.exit('usage: python3 -B attribute.py native|firefox /absolute/binary')
