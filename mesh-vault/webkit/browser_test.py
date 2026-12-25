"""Private launcher with disposable HTTPS origin."""
import runpy
import os
from pathlib import Path
import signal
import select
import subprocess
import time

display = runpy.run_path('/tmp/xdriver.py')['Display']()
base = 'https://127.0.0.1:8443/'
with subprocess.Popen(['/tmp/browser','--no-js',base+'a'],stdout=subprocess.PIPE) as browser:
    try:
        def focus(title):
            end=time.monotonic()+12
            while time.monotonic()<end and browser.poll() is None:
                for win,text in display.windows().items():
                    if title in text:
                        display.focus(display.d,win,2,0)
                        return
                time.sleep(.05)
            raise RuntimeError('missing fixture title: '+title)

        def step(expected):
            display.keys('F8')
            if not select.select([browser.stdout],[],[],12)[0]:
                raise RuntimeError('missing browser acknowledgement')
            result=browser.stdout.readline()
            if not result.startswith(b'vault-trial: '+expected):
                raise RuntimeError('unexpected result for '+expected.decode()+': '+repr(result))
            print('PASS',expected.decode(),flush=True)

        focus('Vault First')
        for verb in ['saved','updated','verified','deleted']:
            step(('Test marker '+verb).encode())
        # Pause our own disposable helper before update. Navigation must remain
        # responsive and drop the pending operation without a completion receipt.
        def helpers():
            children=Path(f'/proc/{browser.pid}/task/{browser.pid}/children').read_text().split()
            found=[]
            for pid in children:
                try:
                    if Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[1:2]==[b'--vault-fixture-child']:
                        found.append(int(pid))
                except FileNotFoundError:
                    pass
            return found

        end=time.monotonic()+4
        while helpers() and time.monotonic()<end:
            time.sleep(.02)
        if helpers():
            raise RuntimeError('completed broker still running')
        step(b'Test marker saved')
        peer,=helpers()
        os.kill(peer,signal.SIGSTOP)
        try:
            display.keys('F8')
            display.address(base+'b')
            focus('Vault Second')
        finally:
            os.kill(peer,signal.SIGCONT)
        end=time.monotonic()+4
        while helpers() and time.monotonic()<end:
            time.sleep(.02)
        if helpers():
            raise RuntimeError('cancelled broker still running')
        print('PASS browser navigated while helper paused; cancellation reaped helper')
        step(b'Vault test unavailable')
        display.keys('Control_L','q')
        if browser.wait(timeout=5)!=0:
            raise RuntimeError('unclean exit')
    finally:
        if browser.poll() is None:
            browser.kill()
