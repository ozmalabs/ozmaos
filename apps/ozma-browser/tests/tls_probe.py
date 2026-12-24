"""Loopback only: matching IP, disposable self-signed certificate, no trust changes."""
import os
import socket
import ssl
import subprocess
from threading import Event, Thread


def untrusted(x, wait):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with os.fdopen(os.memfd_create('ozma-test-pem'), 'wb') as pem:
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', '-', '-out', '-'], stdout=pem, check=True, timeout=10)
        context.load_cert_chain(f'/proc/self/fd/{pem.fileno()}')
        trusted = ssl.create_default_context(cafile=f'/proc/self/fd/{pem.fileno()}')

    hello, closed, request, stop, failed = Event(), Event(), Event(), Event(), Event()
    context.set_servername_callback(lambda *_: hello.set())
    with socket.create_server(('127.0.0.1', 0)) as listener:
        listener.settimeout(.1)

        def serve():
            while not stop.is_set():
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                with client:
                    closed.clear()
                    client.settimeout(4)
                    try:
                        with context.wrap_socket(client, server_side=True) as conn:
                            if conn.recv(4096):
                                request.set()
                                conn.sendall(b'HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n')
                    except (ssl.SSLError, ConnectionError):
                        pass  # WebKit may reset instead of sending a TLS alert.
                    except OSError:
                        failed.set()
                    finally:
                        closed.set()

        worker = Thread(target=serve, daemon=True)
        worker.start()
        try:
            # Verify this endpoint with an independent, explicitly trusting client.
            with socket.create_connection(listener.getsockname(), timeout=5) as sock:
                with trusted.wrap_socket(sock, server_hostname='127.0.0.1') as conn:
                    conn.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    if not conn.recv(4096).startswith(b'HTTP/1.1 204') or not closed.wait(5):
                        raise RuntimeError('trusted client control failed')
            for event in (request, closed, hello):
                event.clear()
            x.address(f'https://127.0.0.1:{listener.getsockname()[1]}/')
            wait('TLS connection closed', lambda: hello.is_set() and closed.is_set())
            request.wait(1)
        finally:
            stop.set()
            worker.join(5)
        if worker.is_alive() or failed.is_set() or request.is_set():
            raise RuntimeError('expected no request over untrusted TLS')
