"""Run private GTK Home smoke tests via smoke.run; no public navigation."""
from pathlib import Path
import subprocess
import sys
import time

from fixture import fixture
from smoke import run, wait_for
from tabs import tree, measure
from xdriver import Display


def web_processes(pid):
    return [p for p in tree(pid) if Path(f'/proc/{p}/comm').read_bytes().startswith(b'WebKitWebProces')]


def exercise(binary, disabled):
    x = Display()
    args = ['--no-js', '--native-start'] if disabled else []
    with fixture() as (url, server):
        browser = subprocess.Popen([binary, '--native-home', *args])
        try:
            def wait(name, check):
                return wait_for(name, check, browser)

            win = wait('GTK Home window', lambda: next((w for w, title in x.windows().items()
                                                       if title == 'Home — Ozma Browser'), None))
            x.focus(x.d, win, 2, 0)

            def title(text):
                wait(text, lambda: text in x.title(win))

            def pristine():
                sample = measure(browser.pid)
                if not sample['complete'] or web_processes(browser.pid) or server.hits:
                    raise RuntimeError('unexpected page process, load or incomplete sample')
                return sample['pss_kib']

            first = pristine()
            x.keys('Control_L', 'r')
            x.address('javascript:document.title=123456')
            title('Home')
            x.keys('Control_L', 't')
            time.sleep(.2)
            second = pristine()
            for _ in range(14):
                x.keys('Control_L', 't')
            full = pristine()
            # A further request must not grow the notebook past its limit.
            x.keys('Control_L', 't')
            for _ in range(14):
                x.keys('Control_L', 'w')
            title('Home')
            x.address(url + ('/off' if disabled else '/dom'))
            title('Static page' if disabled else 'DOM ready 42')
            callback = '/noscript' if disabled else '/callback/42'
            wait('callback', lambda: callback in server.hits)
            if not web_processes(browser.pid):
                raise RuntimeError('no renderer after promotion')
            x.keys('Control_L', 'Page_Up')
            title('Home')
            x.keys('Control_L', 'Page_Up')
            title('Static page' if disabled else 'DOM ready 42')
            x.keys('Control_L', 'Page_Up')
            title('Home')
            x.address(url + '/redirect')
            title('Second 1')
            x.keys('Control_L', 'w')
            title('Static page' if disabled else 'DOM ready 42')
            x.keys('Control_L', 'Shift_L', 't')
            title('Second 2')
            x.keys('Alt_L', 'Home')
            title('Home')
            x.keys('Control_L', 'q')
            if browser.wait(timeout=8) or '/unexpected' in server.hits or server.hits.count(callback) != 1:
                raise RuntimeError('unexpected script, replay or exit status')
            print('PASS native Home: JS disabled:', disabled, '1/2/16 Home PSS KiB:', first, second, full)
        finally:
            if browser.poll() is None:
                browser.kill()
                browser.wait()
            x.close(x.d)


if __name__ == '__main__':
    for variant in ('--native-home', '--native-home-off'):
        run(str(Path(sys.argv[1]).resolve(strict=True)), variant)
