#!/usr/bin/env python3
"""Protocol fixture only; it does not implement peer/session authorization."""
import json
import os
import socket
import struct
import sys

socket_path = sys.argv[1]
try:
    os.unlink(socket_path)
except FileNotFoundError:
    pass


def receive(client):
    prefix = bytearray()
    while len(prefix) < 4:
        chunk = client.recv(4 - len(prefix))
        if not chunk:
            raise SystemExit("short request prefix")
        prefix.extend(chunk)
    length = struct.unpack(">I", prefix)[0]
    if not 1 <= length <= 64 * 1024:
        raise SystemExit("request frame out of bounds")
    body = bytearray()
    while len(body) < length:
        chunk = client.recv(length - len(body))
        if not chunk:
            raise SystemExit("short request body")
        body.extend(chunk)
    return json.loads(body)


def respond(client, request, result):
    response = json.dumps({
        "protocol_version": 1,
        "request_id": request["request_id"],
        "result": result,
    }, separators=(",", ":")).encode()
    client.sendall(struct.pack(">I", len(response)) + response)


def expect(request, operation, payload):
    if request.get("operation") != operation or request.get("payload") != payload:
        raise SystemExit(f"unexpected request: {request!r}")


with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.bind(socket_path)
    listener.listen(8)
    status = {
        "profile": "org.ozma.indicators/1",
        "generation": 4,
        "sequence": 9,
        "captured_at_ms": 1000,
        "flags": {"online": True, "muted": False, "charging": True},
    }
    with listener.accept()[0] as client:
        request = receive(client)
        expect(request, "status_read", {"profile": "org.ozma.indicators/1"})
        respond(client, request, {"Ok": status})

    with listener.accept()[0] as client:
        request = receive(client)
        expect(request, "settings_get", {"key": "dashboard.view"})
        respond(client, request, {"Ok": {"revision": 1, "value": {"density": "compact"}}})

    with listener.accept()[0] as client:
        request = receive(client)
        expect(request, "ozma_log_head", {"stream": "dashboard"})
        respond(client, request, {"Ok": {"latest_sequence": 0}})

    with listener.accept()[0] as client:
        request = receive(client)
        payload = b"dashboard-sequenced-log"
        expect(request, "ozma_log_append_sequenced", {
            "stream": "dashboard",
            "expected_previous_sequence": 0,
            "payload": list(payload),
        })
        respond(client, request, {
            "Ok": {"sequence": 1, "digest": "development-fixture", "replayed": False}
        })

try:
    os.unlink(socket_path)
except FileNotFoundError:
    pass
