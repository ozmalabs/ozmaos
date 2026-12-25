"""Run inside run.sh's private network and tmpfs only."""

import os
import ssl
import subprocess
import tempfile
import threading
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Pages(BaseHTTPRequestHandler):
    def parse_request(self):
        self.server.requests.append(self.raw_requestline)
        return super().parse_request()

    def do_GET(self):
        if self.path not in ("/a", "/b"):
            self.send_error(404)
            return
        body = b"<title>Vault First</title><p>First</p>" if self.path == "/a" else b"<title>Vault Second</title><p>Second</p>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
        self.server.served.append(self.path)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True)

@contextmanager
def listener(port, tls):
    with HTTPServer(("127.0.0.1", port), Pages) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.served = []
        server.requests = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        os.chdir(work)
        key = ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        openssl(*key, "-x509", "-days", "1", "-subj", "/CN=Disposable WebKit CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign", "-keyout", "ca.key", "-out", "ca.pem")
        openssl(*key, "-subj", "/CN=loopback", "-keyout", "server.key", "-out", "server.csr")
        Path("extensions").write_text("basicConstraints=critical,CA:FALSE\n"
                                      "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-days", "1", "-extfile", "extensions", "-out", "server.pem")
        os.unlink("ca.key")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain("server.pem", "server.key")
        os.unlink("server.key")
        browser = Path('/tmp/browser').exists()
        if not browser:
            openssl(*key, "-x509", "-days", "1", "-subj", "/CN=untrusted",
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "extendedKeyUsage=serverAuth", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", "untrusted.key", "-out", "untrusted.pem")
            untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            untrusted.load_cert_chain("untrusted.pem", "untrusted.key")
            os.unlink("untrusted.key")
        os.chdir("/tmp")
        with ExitStack() as listeners:
            server = listeners.enter_context(listener(8443, tls))
            if not browser:
                negative = listeners.enter_context(listener(8444, untrusted))
            program = ['python3', '-I', '/tmp/browser_test.py'] if browser else ['/tmp/trial']
            subprocess.run([
                "bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev",
                "--proc", "/proc", "--bind", "/tmp", "/tmp", "--bind", "/run", "/run",
                "--ro-bind", f"{work}/ca.pem", "/etc/ssl/certs/ca-certificates.crt",
                "dbus-run-session", "--", "xvfb-run", "-a", "-s", "-extension GLX", *program,
            ], check=True)
        if server.served != ["/a", "/b"]:
            raise RuntimeError("expected both HTTPS requests in order")
        if not browser and negative.requests:
            raise RuntimeError("unexpected HTTP request on untrusted listener")


if __name__ == "__main__":
    main()
