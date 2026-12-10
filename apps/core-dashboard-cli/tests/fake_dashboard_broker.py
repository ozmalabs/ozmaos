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

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.bind(socket_path)
    listener.listen(2)
    expected = [
        ("status_read", {"profile": "org.ozma.indicators/1"}, {
            "profile": "org.ozma.indicators/1",
            "generation": 4,
            "sequence": 9,
            "captured_at_ms": 1000,
            "flags": {"online": True, "muted": False, "charging": True},
        }),
        ("settings_get", {"key": "dashboard.view"}, {
            "revision": 3,
            "value": {"density": "compact"},
        }),
    ]
    for name, payload, result in expected:
        with listener.accept()[0] as client:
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
            request = json.loads(body)
            if request.get("operation") != name or request.get("payload") != payload:
                raise SystemExit(f"unexpected request: {request!r}")
            response = json.dumps({
                "protocol_version": 1,
                "request_id": request["request_id"],
                "result": {"Ok": result},
            }, separators=(",", ":")).encode()
            client.sendall(struct.pack(">I", len(response)) + response)
try:
    os.unlink(socket_path)
except FileNotFoundError:
    pass
