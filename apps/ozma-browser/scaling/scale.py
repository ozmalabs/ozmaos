import ctypes
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'comparison'))
import control as c

SHA = '8937661339fe15f9eb23e268d4f06016d9f5949e147b71450cf0dea95005e9cb'
POINTS = (1, 3, 5, 8, 12, 16)
DOC = b'''<!doctype html><title>Ledger</title><main></main><script>
const tab = Number(location.pathname.slice(1));
const orders = Array.from({length: 12000}, (_, id) => ({id,
  customer: `Account ${tab}-${id}`, units: 1 + id%13,
  price: (id*37 + tab*11)%997, history: [id, id+tab, id*2]}));
const index = new Map(orders.map(o => [o.id,o]));
const rows = orders.filter(o => o.id%3 === 0).sort((a,b) => b.price-a.price);
const main = document.querySelector('main');
main.innerHTML = rows.map(o => `<article><b>${o.customer}</b> <span>${o.units}</span> <output></output></article>`).join('');
const totals = [...main.querySelectorAll('output')];
let revision = 0;
function report() {
  let sum = 0;
  for (let i=0;i<totals.length;i++) {
    const o = index.get(rows[i].id);
    sum += (i+1)*Number(totals[i].textContent) + o.history[1];
  }
  const result = `Ledger-${tab}-${revision}-${index.size}-${totals.length}-${sum}-ok`;
  document.title = result;
  fetch('/'+result);
}
Promise.resolve().then(() => {
  rows.forEach((o,i) => totals[i].textContent = o.price*o.units);
  addEventListener('keydown', e => {
    if (e.key !== 'v' || e.repeat) return;
    revision++;
    rows[0].history[1] += tab;
    totals[0].textContent = Number(totals[0].textContent)+1;
    report();
  });
  report();
});
</script>'''


def expected(tab, revision):
    def price(i):
        return (i*37 + tab*11) % 997
    ids = sorted(range(0, 12000, 3), key=price, reverse=True)
    total = sum(n*price(i)*(1+i%13)+i+tab for n,i in enumerate(ids, 1))
    return f'Ledger-{tab}-{revision}-12000-4000-{total+revision*(tab+1)}-ok'


class Handler(c.Handler):
    def do_GET(self):
        path = self.path[1:]
        if path in map(str, range(1, 17)):
            self.server.loads.append(int(path))
            body = DOC
        elif path.startswith('Ledger-'):
            self.server.results.append(path if path == self.server.target else 'unexpected')
            body = b''
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def exercise(name, browser, x, server, base, report):
    revisions = [0]*17
    wanted = []

    def wait(tab, trigger):
        token = server.target = expected(tab, revisions[tab])
        wanted.append(token)
        trigger()
        end = time.monotonic()+6
        while time.monotonic() < end:
            if browser.poll() is not None:
                raise RuntimeError('browser exited')
            for win,title in x.windows().items():
                if token in title and server.results == wanted:
                    x.focus(x.d, win, 2, 0)
                    return
            time.sleep(.04)
        raise RuntimeError('title or callback mismatch')

    for n in range(1,17):
        report['step'] = ['load', n]
        if n > 1:
            x.keys('Control_L','t')
            time.sleep(.5)
        wait(n, lambda: x.address(base+str(n)) if n>1 else None)
        if n not in POINTS:
            continue
        for tab in [*range(n-1,0,-1), n]:
            report['step'] = ['verify', n, tab]
            if n>1:
                x.keys('Control_L','Page_Up')
                time.sleep(.16)
            revisions[tab] += 1
            wait(tab, lambda: x.keys('v'))
        sample = c.measure(browser.pid)
        sample['renderer_probe'] = c.renderers(browser.pid, name)
        if server.loads != list(range(1,n+1)) or server.results != wanted:
            raise RuntimeError('sequence mismatch')
        report['samples'][str(n)] = sample
    del report['step']


def run(name, binary, native=False):
    if os.getuid()!=1000 or Path.home()!=Path('/mnt') or socket.if_nameindex()!=[(1,'lo')]:
        raise RuntimeError('isolation')
    if ctypes.CDLL(None).prctl(36,1,0,0,0):
        raise RuntimeError('subreaper')
    report = dict(engine=name, samples={}, version=c.version(name,binary))
    if name=='ozma':
        report['release_sha256'] = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
        expected_sha = (json.loads((HERE.parent/'plan/results/native-admission.json').read_bytes())
                        ['input_elf_sha256'] if native else SHA)
        if report['release_sha256'] != expected_sha:
            raise RuntimeError('wrong build')
        if native:
            report['native_home'] = True
    profile = Path.home()/'profile'
    profile.mkdir()
    args = {'ozma': ['--native-home'] if native else [], 'firefox':['-no-remote','-profile',str(profile)],
            'chromium':[f'--user-data-dir={profile}','--no-first-run','--no-default-browser-check']}[name]
    x = c.Display()
    with c.ThreadingHTTPServer(('127.0.0.1',0), Handler) as server:
        server.loads, server.results, server.target = [], [], expected(1,0)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        base = f'http://127.0.0.1:{server.server_port}/'
        browser = sp.Popen([binary,*args,base+'1'],cwd=Path.home(),stdout=sp.DEVNULL)
        try:
            exercise(name,browser,x,server,base,report)
        except RuntimeError as err:
            report['abstention'] = str(err)
        finally:
            for _ in range(max(0,len(server.loads)-3)):
                if browser.poll() is not None:
                    break
                x.keys('Control_L','w')
                time.sleep(.24)
            report['cleanup'] = c.cleanup(browser,x,True)
            server.shutdown()
            x.close(x.d)
        report.update(loads=server.loads,results=server.results)
    return report


def isolated(name,binary):
    script = '''set -eu
/usr/sbin/ip link set lo up
mount --bind "$HOME" /mnt
export HOME=/mnt TMPDIR=/mnt XDG_RUNTIME_DIR=/mnt
unshare -U --map-user=1000 --map-group=1000 xvfb-run -a dbus-run-session --config-file=bus.conf -- "$@"
exit 0'''
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        env = dict(PATH='/usr/bin:/bin',HOME=tmp,XDG_RUNTIME_DIR=tmp,TMPDIR=tmp,
                   LANG='C.UTF-8',GDK_BACKEND='x11')
        cmd = ['timeout','-k','2','110','unshare','-Urnpf','--kill-child','--mount-proc',
               'sh','-c',script,'scale','/usr/bin/python3','-B',__file__,'--inner',name,binary]
        result = sp.run(cmd,env=env,capture_output=True,cwd=c.HERE)
        if not result.returncode:
            for line in result.stdout.splitlines():
                if line.startswith(b'SCALE:'):
                    return json.loads(line[6:])
        return dict(engine=name,abstention='isolated runner failed',code=result.returncode)


if __name__=='__main__':
    if len(sys.argv) == 4 and sys.argv[1]=='--inner':
        native = sys.argv[2] == 'native'
        print('SCALE:'+json.dumps(run('ozma' if native else sys.argv[2], sys.argv[3], native)))
    elif (len(sys.argv) == 3 and sys.argv[1] in ('ozma', 'firefox', 'chromium', 'native')
          and Path(sys.argv[2]).is_absolute()):
        name,binary = sys.argv[1:]
        report = isolated(name,binary)
        report['document_sha256'] = hashlib.sha256(DOC).hexdigest()
        print(json.dumps(report,indent=2))
        if 'abstention' in report:
            sys.exit(1)
    else:
        sys.exit('usage: python3 -B scale.py ozma|native|firefox|chromium /absolute/binary')
