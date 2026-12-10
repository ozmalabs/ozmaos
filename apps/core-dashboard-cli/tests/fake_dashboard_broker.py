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

    put_payload = {
        "key": "dashboard.view",
        "value": {"density": "compact"},
        "expected_revision": 0,
    }
    with listener.accept()[0] as client:
        lost_reply = receive(client)
        expect(lost_reply, "settings_put", put_payload)
        # The development dashboard must interpret a lost reply as uncertain,
        # then retry the exact same operation and request id.
    with listener.accept()[0] as client:
        retry = receive(client)
        expect(retry, "settings_put", put_payload)
        if retry["request_id"] != lost_reply["request_id"]:
            raise SystemExit("settings retry changed the original request id")
        respond(client, retry, {"Ok": {"revision": 1, "request_id": retry["request_id"]}})

    with listener.accept()[0] as client:
        request = receive(client)
        expect(request, "settings_get", {"key": "dashboard.view"})
        respond(client, request, {"Ok": {"revision": 1, "value": {"density": "compact"}}})

    for accepted, dropped in ((700, 0), (324, 376)):
        with listener.accept()[0] as client:
            request = receive(client)
            if request.get("operation") != "ozma_log_append":
                raise SystemExit(f"unexpected log operation: {request!r}")
            payload = request.get("payload", {})
            record = payload.get("payload", [])
            expected_byte = 65 if accepted == 700 else 66
            if payload.get("stream") != "dashboard" or len(record) != 700 or any(byte != expected_byte for byte in record):
                raise SystemExit(f"unexpected bounded log append payload: {request!r}")
            respond(client, request, {"Ok": {
                "accepted_bytes": accepted,
                "dropped_bytes": dropped,
                "quota_bytes": 1024,
            }})

    with listener.accept()[0] as client:
        request = receive(client)
        expect(request, "ozma_log_export", {"stream": "dashboard", "after_sequence": 0, "limit": 16})
        respond(client, request, {"Err": "denied"})

try:
    os.unlink(socket_path)
except FileNotFoundError:
    pass
