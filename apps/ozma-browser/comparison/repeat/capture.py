"""One exclusive, append-only B7.3 capture."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import control

ORDERS = ('OFC', 'FCO', 'COF')
CACHE = Path.home()/'.cache/ms-playwright'
BUILDS = {
    'O': ('ozma', control.APP/'target/release/ozma-browser',
          '0.1.0 (manifest), WebKitGTK 2.52.6',
          '8937661339fe15f9eb23e268d4f06016d9f5949e147b71450cf0dea95005e9cb'),
    'F': ('firefox', CACHE/'firefox-1509/firefox/firefox', 'Mozilla Firefox 146.0.1',
          'e3767fa34fe73c69859a6c8e0345fea0b84d782bf3461e5a02cabf45defe21ce'),
    'C': ('chromium', CACHE/'chromium-1255/chrome-linux64/chrome',
          'Google Chrome for Testing 159.0.8154.6',
          '045558b2f167db04624e36d952496705418a85d87ff9b5fb55a8c40cc59201ae'),
}
DOC = '04c78bf17b0d5035dac7f23710c5288542a73653bf8ca91ff4f7090fff500108'
INPUTS = {
    'control.py': '18a5297a560447f0ea64e3af12b5c741a9c3c9a4dc504dfe477ca7a4adabf495',
    'bus.conf': 'b7ab237610b27938957e9bea9cf0a5e52ed501a08488f6122043e112ce36596f',
    '../tests/tabs.py': '015a559c586dd9aeda6c38d65d6a4b79bb32adf09cc05cad13c5886fa9f13980',
    '../tests/xdriver.py': '43db8be91c08791134534ebaabec33ef3d69c6457d119135150a002e34116f7c',
}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_sources():
    for path, expected in INPUTS.items():
        if digest(control.HERE/path) != expected:
            raise ValueError('changed input: ' + path)
    if hashlib.sha256(control.DOC).hexdigest() != DOC:
        raise ValueError('changed document')


def preflight():
    check_sources()
    for key, (_, path, _, expected) in BUILDS.items():
        if not os.access(path, os.X_OK) or digest(path) != expected:
            raise ValueError('missing or changed executable: ' + key)


def inner(key, binary):
    engine, _, _, expected = BUILDS[key]
    sha = digest(Path(binary))
    if sha != expected:
        raise ValueError('changed executable')
    checks = []
    observe = control.observe

    def record(x, browser, server, tab):
        observe(x, browser, server, tab)
        checks.append(control.expected(tab))

    control.observe = record
    report = control.run(engine, binary)
    report.update(title_checks=checks, binary_sha256=sha,
                  document_sha256=hashlib.sha256(control.DOC).hexdigest())
    print('CONTROL:' + json.dumps(report))


# Same namespace and timeout as control.isolated; change cwd, bus path and entry point.
SCRIPT = '''set -eu
/usr/sbin/ip link set lo up
mount --bind "$HOME" /mnt
export HOME=/mnt TMPDIR=/mnt XDG_RUNTIME_DIR=/mnt
unshare -U --map-user=1000 --map-group=1000 xvfb-run -a dbus-run-session --config-file=../bus.conf -- "$@"
exit 0'''


def isolated(key):
    engine, binary, _, _ = BUILDS[key]
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        env = dict(PATH='/usr/bin:/bin', HOME=tmp, XDG_RUNTIME_DIR=tmp,
                   TMPDIR=tmp, LANG='C.UTF-8', GDK_BACKEND='x11')
        cmd = ['/usr/bin/timeout', '-k', '2', '55', '/usr/bin/unshare', '-Urnpf',
               '--kill-child', '--mount-proc', 'sh', '-c', SCRIPT, 'control',
               '/usr/bin/python3', '-B', str(HERE/'capture.py'), '--inner', key, binary]
        result = subprocess.run(cmd, env=env, capture_output=True, cwd=HERE)
    lines = [line[8:] for line in result.stdout.splitlines() if line.startswith(b'CONTROL:')]
    if result.returncode or len(lines) != 1:
        return dict(engine=engine, abstention='isolated runner failed', code=result.returncode)
    return json.loads(lines[0])


def capture(destination):
    preflight()
    with destination.open('x') as out:
        for block, order in enumerate(ORDERS, 1):
            for position, key in enumerate(order, 1):
                try:
                    run = isolated(key)
                except Exception as error:
                    run = dict(engine=BUILDS[key][0], abstention=type(error).__name__)
                row = dict(block=block, order=order, position=position, build=key, run=run)
                print(json.dumps(row), file=out, flush=True)
                os.fsync(out.fileno())
                print(block, position, key, run.get('abstention', 'reported'), flush=True)
    from validate import summarize
    summarize(destination)


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--inner':
        inner(*sys.argv[2:])
    elif len(sys.argv) == 2 and Path(sys.argv[1]).name == sys.argv[1] and sys.argv[1].endswith('.jsonl'):
        capture(HERE/sys.argv[1])
    else:
        sys.exit('usage: python3 -B capture.py NEW.jsonl')
