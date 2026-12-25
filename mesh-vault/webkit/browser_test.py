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
                        display.sync(display.d,0)
                        return
                time.sleep(.05)
            raise RuntimeError('missing fixture title: '+title)

        def request(title,choice='allow',account='Alpha'):
            focus('Vault First')
            display.keys('F8')
            focus('Vault trial - Choose')
            if account is None:
                display.keys('Escape')
                return
            display.keys('Tab')
            if account=='Beta':
                display.keys('Tab')
            display.keys('space')
            focus('Vault trial - '+title)
            if choice=='allow':
                display.keys('Tab')
                display.keys('space')
            elif choice!='timeout':
                display.keys(choice)

        def receipt(expected):
            if not select.select([browser.stdout],[],[],12)[0]:
                raise RuntimeError('missing browser acknowledgement')
            result=browser.stdout.readline()
            if not result.startswith(b'vault-trial: '+expected):
                raise RuntimeError('unexpected result for '+expected.decode()+': '+repr(result))
            print('PASS',expected.decode(),flush=True)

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

        request('Save',account=None)
        receipt(b'Operation denied')
        for choice in ['Return','Escape','timeout']:
            start=time.monotonic()
            request('Save',choice)
            receipt(b'Operation denied')
            if helpers() or (choice=='timeout' and time.monotonic()-start<10):
                raise RuntimeError('denied save unexpectedly started broker or expired early')
        def wait_exit():
            end=time.monotonic()+4
            while helpers() and time.monotonic()<end:
                time.sleep(.02)
            if helpers():
                raise RuntimeError('completed broker still running')

        first=None
        for title,verb in [('Save','saved'),('Update','updated'),('Verify','verified'),('Delete','deleted')]:
            for account in ['Beta','Alpha']:
                if title=='Update':
                    request(title,'space',account)
                    receipt(b'Operation denied')
                request(title,account=account)
                receipt(('Test marker '+verb).encode())
                if title=='Save':
                    first,=helpers()
                if title=='Update':
                    wait_exit()
                if title=='Verify' and first in helpers():
                    raise RuntimeError('verification did not reopen in fresh broker')
        print('PASS independent Alpha and Beta entries across broker restart')

        wait_exit()
        request('Save')
        receipt(b'Test marker saved')
        peer,=helpers()
        os.kill(peer,signal.SIGSTOP)
        try:
            request('Update')
            focus('Vault First')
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
        display.keys('F8')
        receipt(b'Vault test unavailable')
        display.keys('Control_L','q')
        if browser.wait(timeout=5)!=0:
            raise RuntimeError('unclean exit')
    finally:
        if browser.poll() is None:
            browser.kill()
