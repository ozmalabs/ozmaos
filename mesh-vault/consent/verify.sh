#!/bin/sh
set -eu
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$PWD/target"
mkdir -p target/tmp
export TMPDIR="$PWD/target/tmp"
timeout 120 cargo build --locked --offline
cc -Wall -Wextra -Werror input.c -o target/input -lX11 -l:libXtst.so.6
export GDK_BACKEND=x11 NO_AT_BRIDGE=1 GTK_THEME=Adwaita LC_ALL=C.UTF-8
timeout -k 2 90 xvfb-run -a -s '-screen 0 1024x768x24 -nolisten tcp' python3 - <<'PY'
import os, subprocess, time

def test(args, action, env=None):
    start = time.monotonic()
    with subprocess.Popen(['target/debug/consent-demo', *args], env=env,
                          stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as app:
        try:
            if action:
                title = 'Consent demo - ' + args[0].capitalize()
                subprocess.run(['target/input', title, action], check=True, timeout=4)
            output, _ = app.communicate(timeout=13 if action == 'timeout' else 2)
        finally:
            if app.poll() is None:
                app.kill()
        expected = (0, b'SIMULATION allow-once\n') if action == 'allow' else (1, b'SIMULATION deny\n')
        elapsed = time.monotonic() - start
        if (app.returncode, output) != expected or (action == 'timeout' and elapsed < 10):
            raise RuntimeError((args, action, app.returncode, output, elapsed))
        print('PASS', args, action, round(elapsed, 2), flush=True)

for fixture in ('desktop', 'browser'):
    for action in ('deny', 'allow', 'default', 'escape', 'close', 'timeout'):
        test([fixture], action)
for args in ([], ['other'], ['desktop', 'extra']):
    test(args, None)
test(['browser'], None, dict(os.environ, DISPLAY=''))
for actions in [['allow']*5, ['allow','deny']]:
    with subprocess.Popen(['target/debug/consent-demo','vault'],stdout=subprocess.PIPE) as app:
        try:
            for step,action in zip(('Save','Update','Navigate','Verify','Remove'),actions):
                subprocess.run(['target/input','Vault trial - '+step,action],check=True,timeout=12)
            output,_=app.communicate(timeout=4)
        finally:
            if app.poll() is None:
                app.kill()
        expected=(0,b'SIMULATION lifecycle verified\n') if len(actions)==5 else (1,b'SIMULATION stopped\n')
        if (app.returncode,output)!=expected:
            raise RuntimeError((actions,app.returncode,output))
        print('PASS vault',actions)
PY
