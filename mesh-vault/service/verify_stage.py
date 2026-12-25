"""Exercise the packaged binaries without installing a service."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time


def verify(stage):
    binaries = stage/'usr/bin'
    digest = hashlib.sha256((binaries/'mesh-vault-ctl').read_bytes()).hexdigest()
    ops = 'health,status,lock,shutdown,savealpha,savebeta,updatealpha,updatebeta,verifyalpha,verifybeta,deletebeta'
    with tempfile.TemporaryDirectory(prefix='vault-run-', dir=stage) as runtime:
        env = {'XDG_RUNTIME_DIR': runtime, 'PATH': '/usr/bin:/bin'}
        server = dict(env, OZMA_SYNTHETIC_STORE='fixture',
                      OZMA_SYNTHETIC_ALLOWLIST=f'cli:{digest}:{ops}')
        sock = Path(runtime)/'mesh-vault-synthetic/broker.sock'
        for phase in range(2):
            with sp.Popen([binaries/'mesh-vault-broker'], env=server) as child:
                try:
                    end = time.monotonic()+20
                    while not sock.is_socket():
                        if child.poll() is not None or time.monotonic() >= end:
                            raise RuntimeError('broker unavailable')
                        time.sleep(.02)
                    items = ([('savealpha','saved'),('savealpha','denied'),('updatealpha','updated'),
                              ('deletealpha','denied'),('savebeta','saved'),('updatebeta','updated')] if phase==0 else
                             [('verifyalpha','verified'),('verifybeta','verified'),('deletebeta','deleted'),
                              ('savebeta','denied'),('verifybeta','denied'),('verifyalpha','verified')])
                    for command, reply in [('health','ok'), ('status','ready'), *items, ('lock','locked'),
                                           ('status','locked'),('verifyalpha','denied'), ('shutdown','stopping')]:
                        output = sp.check_output([binaries/'mesh-vault-ctl',command],env=env,
                                                 text=True,timeout=3)
                        if output.strip()!=reply:
                            raise RuntimeError('unexpected service receipt')
                    if child.wait(timeout=4)!=0 or sock.exists():
                        raise RuntimeError('broker cleanup failed')
                finally:
                    if child.poll() is None:
                        child.kill()


if __name__=='__main__':
    os.chdir(Path(__file__).resolve().parent)
    stage=Path(sp.check_output(['sh','stage.sh'],text=True).strip())
    if stage.parent != Path.cwd()/'target' or not stage.name.startswith('stage.') or stage.is_symlink():
        raise RuntimeError('unexpected staging path')
    try:
        verify(stage)
        print('PASS staged service and CLI across two clean starts')
    finally:
        shutil.rmtree(stage)
