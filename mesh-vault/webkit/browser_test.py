"""Private launcher with disposable HTTPS origin."""
import runpy
import hashlib
import os
from pathlib import Path
import signal
import select
import subprocess
import time
import tempfile
from contextlib import ExitStack


class Service:
    def __init__(self, runtime):
        self.env=dict(os.environ,XDG_RUNTIME_DIR=runtime,OZMA_SYNTHETIC_STORE='fixture')
        def profile(name, path, verbs):
            digest=hashlib.sha256()
            with open(path,'rb') as source:
                for block in iter(lambda: source.read(65536),b''):
                    digest.update(block)
            commands=','.join(verb+item for verb in verbs for item in ('alpha','beta'))
            return f'{name}:{digest.hexdigest()}:{commands}'
        self.env['OZMA_SYNTHETIC_ALLOWLIST']=';'.join([
            profile('cli','/tmp/service/mesh-vault-ctl',['verify','save'])+',health,status,lock,shutdown',
            profile('browser','/tmp/browser',['save','update','verifysecond','deletesecond'])])
        self.sock=Path(runtime)/'mesh-vault-synthetic/broker.sock'
        self.child=None
        self.factor=bytearray(32)
        with open('/dev/urandom','rb',buffering=0) as source:
            if source.readinto(self.factor)!=32:
                raise RuntimeError('missing private bootstrap material')

    def ctl(self, command, expected):
        result=subprocess.check_output(['/tmp/service/mesh-vault-ctl',command],env=self.env,text=True,timeout=4)
        if result.strip()!=expected:
            raise RuntimeError('unexpected CLI receipt: '+command)

    def start(self):
        binary='/tmp/session-service' if Path('/tmp/session-service').is_file() else '/tmp/service/mesh-vault-broker'
        self.child=subprocess.Popen([binary],env=self.env,stdin=subprocess.PIPE,bufsize=0)
        with self.child.stdin as bootstrap:
            if bootstrap.write(self.factor)!=32:
                raise RuntimeError('incomplete service bootstrap')
        end=time.monotonic()+20
        while not self.sock.is_socket():
            if time.monotonic()>=end or self.child.poll() is not None:
                raise RuntimeError('staged broker unavailable')
            time.sleep(.02)
        self.ctl('health','ok')
        if binary=='/tmp/session-service':
            # The identical CLI binary launched by an unrelated intermediate
            # process must fail the additional parent/session check.
            result=subprocess.check_output(['/usr/bin/python3','-I','-c',
                'import subprocess; subprocess.run(["/tmp/service/mesh-vault-ctl","lock"],check=True)'],
                env=self.env,text=True,timeout=5)
            if result.strip()!='denied':
                raise RuntimeError('unbound CLI accepted')
            self.ctl('status','ready')
            print('PASS unbound CLI refused; signed harness client admitted',flush=True)

    def stop(self):
        if self.child is None or self.child.poll() is not None:
            return
        try:
            self.ctl('shutdown','stopping')
            if self.child.wait(timeout=4)!=0:
                raise RuntimeError('broker shutdown failed')
        finally:
            if self.child.poll() is None:
                self.child.kill()
                self.child.wait()

display = runpy.run_path('/tmp/xdriver.py')['Display']()
base = 'https://127.0.0.1:8443/'
with ExitStack() as stack:
    service=None
    env=os.environ.copy()
    if Path('/tmp/service/mesh-vault-broker').is_file():
        runtime=stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp'))
        service=Service(runtime)
        stack.callback(service.factor.__setitem__, slice(None), bytes(32))
        stack.callback(service.stop)
        service.start()
        env.update(XDG_RUNTIME_DIR=runtime,OZMA_BROWSER_SERVICE_TRIAL='fixture')
    browser=stack.enter_context(subprocess.Popen(['/tmp/browser','--no-js',base+'a'],stdout=subprocess.PIPE,env=env))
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
            # A child can exit before its reaper releases the single-helper
            # permit. Only retry an explicit pre-dialog busy response.
            for _ in range(5):
                display.keys('F8')
                if not select.select([browser.stdout],[],[],.12)[0]:
                    break
                if browser.stdout.readline()!=b'vault-trial: The previous vault helper is closing. Try again shortly.\n':
                    raise RuntimeError('unexpected receipt before native approval')
                time.sleep(.05)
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
            if service and title=='Verify':
                service.ctl('verifyalpha','verified')
                service.ctl('verifybeta','verified')
                service.ctl('deletealpha','denied')
                service.ctl('verifyalpha','verified')
                service.ctl('lock','locked')
                service.ctl('verifyalpha','denied')
                service.stop()
                service.start()
                print('PASS CLI verified browser entries; lock refused access; service restarted')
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
        if service:
            for account in ['alpha','beta']:
                service.ctl('verify'+account,'denied')
                service.ctl('save'+account,'denied')
            display.address(base+'b')
            focus('Vault Second')
            display.keys('F8')
            receipt(b'Vault test unavailable')
            display.keys('Control_L','q')
            if browser.wait(timeout=5)!=0:
                raise RuntimeError('unclean exit')
            print('PASS CLI confirmed browser tombstones')
            raise SystemExit(0)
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
