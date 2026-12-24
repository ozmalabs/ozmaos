"""Local HTTP pages for smoke.py. Run directly for a manual session."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import signal
from threading import Thread


DOM = '''<!doctype html><title>Waiting for DOM</title>
<button id="go">start</button><output id="result"></output>
<script>
document.addEventListener('DOMContentLoaded', () => {
  const button = document.querySelector('#go');
  const result = document.querySelector('#result');
  button.addEventListener('click', () => {
    Promise.resolve(6).then(n => {
      result.textContent = String(n * 7);
      return fetch('/callback/' + result.textContent);
    }).then(reply => reply.text()).then(text => {
      document.title = text + ' ' + result.textContent;
    }).catch(() => { document.title = 'Callback failed'; });
  });
  button.click();
});
</script>'''

OFF = '''<!doctype html><title>Static page</title>
<script>document.title = 'Unexpected JS'; fetch('/unexpected');</script>
<noscript><img src="/noscript" alt="scripts disabled"></noscript>'''


class Pages(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        hits = self.server.hits
        hits.append(self.path)
        if self.path == '/disconnect' and not self.server.recover:
            # EOF before headers: unlike an HTTP 404 this is a transport error.
            self.close_connection = True
            return
        pages = {
            '/dom': DOM,
            '/callback/42': 'DOM ready',
            '/second': f'<!doctype html><title>Second {hits.count("/second")}</title>',
            '/second/end': '<!doctype html><title>Committed address</title>',
            '/disconnect': '<!doctype html><title>Retry worked</title>',
            '/off': OFF,
            '/noscript': '<svg xmlns="http://www.w3.org/2000/svg"/>',
        }
        types = {'/callback/42': 'text/plain', '/noscript': 'image/svg+xml'}
        body = pages.get(self.path, '').encode()
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/second')
        else:
            self.send_response(200 if body else 404)
        self.send_header('Content-Type', types.get(self.path, 'text/html') + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def fixture():
    with ThreadingHTTPServer(('127.0.0.1', 0), Pages) as server:
        server.hits = []
        server.recover = False
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}', server
        finally:
            server.shutdown()
            thread.join()


if __name__ == '__main__':
    with fixture() as (base, http):
        print(base + '/dom', flush=True)
        try:
            signal.pause()
        except KeyboardInterrupt:
            print(http.hits)
