"""Disposable identities for the two trusted guest fixtures only."""

import hashlib
import struct
import time
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_private_key,
)


def identity(role):
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f"guest-{role}")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .sign(key, None)
    )
    return cert.public_bytes(Encoding.DER), key.private_bytes(
        Encoding.DER, PrivateFormat.PKCS8, NoEncryption()
    )


def enroll(identities, mapping):
    """Issue offline OzmaOS development credentials scoped to service and mapping."""
    issuer = Ed25519PrivateKey.generate()
    start = int(time.time()) - 30
    times = struct.pack(">QQ", start, start + 1200)

    def field(text):
        data = text.encode("ascii")
        return struct.pack(">H", len(data)) + data

    records = bytearray(times)
    for role in (1, 2):
        cert, pkcs8 = identities[role]
        key = load_der_private_key(pkcs8, None)
        pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        node = hashlib.sha256(cert).digest()
        identity = (
            field("native-" + str(role))
            + field(node.hex())
            + field("sha256:" + hashlib.sha256(pub).hexdigest())
            + pub
        )
        scope = b"\x00\x01" + field(
            f"ozma.native.{8000 + role}." + hashlib.sha256(mapping).hexdigest()
        )
        offer = (
            b"ozmaos/dev-enrollment-offer/v1\0"
            + identity
            + b"\x00\x01\x00\x01"
            + scope
            + node
            + times
        )
        credential = (
            b"ozmaos/dev-enrollment-credential/v1\0"
            + identity
            + b"\x00\x01"
            + scope
            + field(node.hex())
            + times
        )
        records.extend(pub + key.sign(offer) + issuer.sign(credential))
    return issuer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw), records


def provision(root, identities, role, enrollment):
    (root / "authority").write_bytes(enrollment[0])
    (root / "members").write_bytes(enrollment[1])
    cert, key = identities[role]
    peer = identities[3 - role][0]
    (root / "local.der").write_bytes(cert)
    (root / "peer.der").write_bytes(peer)
    (root / "key.der").write_bytes(key)
    (root / "nodes").write_bytes(
        hashlib.sha256(cert).digest() + hashlib.sha256(peer).digest()
    )
    (root / "revoked").write_bytes(b"")
