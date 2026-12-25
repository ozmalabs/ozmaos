"""Exercise the packaged binaries without installing a service."""
from contextlib import contextmanager
import ctypes
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time


@contextmanager
def random_factor():
    # Fill mutable memory directly, without an immutable Python bytes copy.
    factor = (ctypes.c_ubyte * 32)()
    try:
        getrandom = ctypes.CDLL(None).getrandom
        getrandom.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint)
        getrandom.restype = ctypes.c_ssize_t
        if getrandom(factor, 32, 0) != 32:
            raise RuntimeError('random generation failed')
        yield factor
    finally:
        ctypes.memset(factor, 0, 32)

@contextmanager
def launch(binary, env, factor):
    with sp.Popen([binary], env=env, stdin=sp.PIPE, bufsize=0) as child:
        try:
            with child.stdin as pipe:
                if factor is not None and pipe.write(factor) != 32:
                    raise RuntimeError('short pipe write')
            yield child
        finally:
            if child.poll() is None:
                child.kill()

def verify(stage):
    binaries = stage/'usr/bin'
    digest = hashlib.sha256((binaries/'mesh-vault-ctl').read_bytes()).hexdigest()
    ops = 'health,status,lock,shutdown,savealpha,savebeta,updatealpha,updatebeta,verifyalpha,verifybeta,deletebeta'
    with tempfile.TemporaryDirectory(prefix='vault-run-', dir=stage) as runtime, random_factor() as key:
        env = {'XDG_RUNTIME_DIR': runtime, 'PATH': '/usr/bin:/bin'}
        server = dict(env, OZMA_SYNTHETIC_STORE='fixture',
                      OZMA_SYNTHETIC_ALLOWLIST=f'cli:{digest}:{ops}')
        sock = Path(runtime)/'mesh-vault-synthetic/broker.sock'
        broker = binaries/'mesh-vault-broker'
        for phase in range(2):
            if phase:
                with random_factor() as wrong:
                    for rejected in (None, wrong):
                        with launch(broker, server, rejected) as child:
                            if child.wait(timeout=20) <= 0 or sock.exists():
                                raise RuntimeError('expected startup refusal')
            with launch(broker, server, key) as child:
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
