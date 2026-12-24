import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import time

sys.path.insert(0, '/')
import verify_sandbox
import home_probe

binary = '/usr/bin/ozma-browser'
if os.getuid() != 1000 or socket.if_nameindex() != [(1, 'lo')]:
    raise RuntimeError('unexpected guest identity or network')
os.environ.update(DISPLAY=':1', XAUTHORITY='/mnt/auth')
sp.run(['xauth', '-q'], input='add :1 MIT-MAGIC-COOKIE-1 '+secrets.token_hex(16)+'\n',
       text=True, check=True)
x = sp.Popen(['Xvfb', ':1', '-screen', '0', '1280x900x24', '-nolisten', 'tcp', '-auth', '/mnt/auth'])
try:
    for _ in range(100):
        if Path('/tmp/.X11-unix/X1').exists():
            break
        time.sleep(.05)
    sp.run([binary, '--self-test'], check=True)
    verify_sandbox.run(binary)
    for disabled in (False, True):
        home_probe.exercise(binary, disabled)
    print('OZMA_RESULT '+json.dumps(dict(sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
          kernel=os.uname().release, uid=os.getuid(), loopback_only=True,
          sandbox_fetch=True, native_home=True, js_off=True)), flush=True)
finally:
    x.terminate()
    x.wait(timeout=5)
