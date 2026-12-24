"""Disposable Secret Service adapter qualification. No input or ambient keyring."""
import ctypes as c
import os
from pathlib import Path
import secrets
import signal
import subprocess as sp
import sys
import tempfile
import time


def exercise(root):
    root = Path(root).resolve()
    if (Path.home() != root or Path.cwd() != root or root.stat().st_mode & 0o077
            or not os.environ['DBUS_SESSION_BUS_ADDRESS'].startswith(f'unix:path={root}/bus,')):
        raise RuntimeError('private bus required')
    daemon = sp.Popen(['gnome-keyring-daemon','--foreground','--components=secrets',
                       '--control-directory',str(root/'control')], stdout=sp.DEVNULL,
                      stderr=sp.DEVNULL, stdin=sp.DEVNULL)
    try:
        for _ in range(60):
            result = sp.run(['gdbus','call','--session','--dest','org.freedesktop.DBus',
                             '--object-path','/org/freedesktop/DBus','--method',
                             'org.freedesktop.DBus.GetConnectionUnixProcessID','org.freedesktop.secrets'],
                            capture_output=True, timeout=2)
            if result.stdout.strip() == f'(uint32 {daemon.pid},)'.encode() and daemon.poll() is None:
                break
            time.sleep(.05)
        else:
            raise RuntimeError('private Secret Service not ready')
        lib = c.CDLL('libsecret-1.so.0')
        ptr, string = c.c_void_p, c.c_char_p
        def bind(name,returns,*types):
            fn=getattr(lib,name)
            fn.argtypes=types
            fn.restype=returns
            return fn
        schema=bind('secret_schema_new',ptr,string,c.c_int)(b'org.ozma.Trial',0,b'fixture',c.c_int(0),ptr())
        if not schema:
            raise RuntimeError('schema unavailable')
        store=bind('secret_password_store_sync',c.c_int,ptr,string,string,string,ptr,ptr)
        lookup=bind('secret_password_lookup_sync',ptr,ptr,ptr,ptr)
        clear=bind('secret_password_clear_sync',c.c_int,ptr,ptr,ptr)
        free=bind('secret_password_free',None,ptr)
        attr=(b'fixture',secrets.token_hex(16).encode(),ptr())
        try:
            for value in [b'synthetic-A',b'synthetic-B']:
                if not store(schema,b'session',b'Ozma synthetic trial',value,None,None,*attr):
                    raise RuntimeError('session store failed')
                found=lookup(schema,None,None,*attr)
                try:
                    if not found or c.string_at(found)!=value:
                        raise RuntimeError('fixture mismatch')
                finally:
                    if found:
                        free(found)
            if not clear(schema,None,None,*attr):
                raise RuntimeError('session clear failed')
            error=ptr()
            found=lookup(schema,None,c.byref(error),*attr)
            if found or error.value or daemon.poll() is not None:
                raise RuntimeError('absence not confirmed')
        finally:
            bind('secret_schema_unref',None,ptr)(schema)
    finally:
        daemon.terminate()
        daemon.wait(timeout=3)


def trial():
    with tempfile.TemporaryDirectory(prefix='ozma-keychain-',dir='/tmp') as tmp:
        root=Path(tmp)
        (root/'control').mkdir(mode=0o700)
        (root/'bus.conf').write_text(f'''<busconfig><type>session</type><listen>unix:path={root}/bus</listen>
        <policy context="default"><allow send_destination="*"/><allow receive_sender="*"/>
        <allow own="*"/></policy></busconfig>''')
        cmd=['dbus-run-session','--config-file=bus.conf','--',sys.executable,'-IB','-c',
             'import runpy,sys; runpy.run_path(sys.argv[1])["exercise"](sys.argv[2])',str(Path(__file__).resolve()),tmp]
        env=dict(HOME=tmp,PATH='/usr/bin:/bin',LANG='C.UTF-8',XDG_RUNTIME_DIR=tmp,XDG_DATA_HOME=tmp,
                 XDG_CACHE_HOME=tmp,XDG_CONFIG_HOME=tmp,TMPDIR=tmp)
        proc=sp.Popen(cmd,cwd=root,env=env,start_new_session=True,stdin=sp.DEVNULL)
        try:
            if proc.wait(timeout=20):
                raise RuntimeError('private provider trial failed')
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()
    print('PASS: disposable session store, replace, lookup, clear and absence')


if __name__=='__main__':
    trial()
