"""Run the actual Rust helper pair with disposable credentials and no network."""

import hashlib
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from identities import enroll, identity, provision


@unittest.skipUnless(
    os.getenv("OZMA_ATTACHMENT"), "requires compiled native-attachment"
)
class Attachment(unittest.TestCase):
    def pair(self, error=None, ids=None):
        ids = ids or {i: identity(i) for i in (1, 2)}
        enrollment = enroll(ids, b"local")
        processes = []
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ends = socket.socketpair()
            try:
                for i, role in enumerate(("initiator", "responder"), 1):
                    path = root / role
                    path.mkdir()
                    provision(path, ids, i, enrollment)
                    if i == 1 and error == "malformed-revocation":
                        (path / "revoked").write_text("not-a-node-id\n")
                    if i == 1 and error == "expired":
                        members = path / "members"
                        members.write_bytes(
                            (1).to_bytes(8)
                            + (2).to_bytes(8)
                            + members.read_bytes()[16:]
                        )
                    if i == 1 and error == "authority":
                        (path / "authority").write_bytes(bytes(32))
                    if i == 2 and error == "credential":
                        altered = bytearray((path / "members").read_bytes())
                        altered[-1] ^= 1
                        (path / "members").write_bytes(altered)
                    if i == 2 and error == "wrong-key":
                        (path / "key.der").write_bytes(identity(3)[1])
                    (path / "mapping").write_bytes(
                        b"other" if i == 1 and error == "mapping" else b"local"
                    )
                    if i == 1 and error == "revoked":
                        (path / "revoked").write_text(
                            hashlib.sha256(ids[2][0]).hexdigest()
                        )
                    if i == 2 and error == "wrong":
                        (path / "peer.der").write_bytes(identity(3)[0])
                    with ends[i - 1] as channel:
                        processes.append(
                            subprocess.Popen(
                                [
                                    os.environ["OZMA_ATTACHMENT"],
                                    "--role",
                                    role,
                                    "--cert",
                                    "local.der",
                                    "--key",
                                    "key.der",
                                    "--peer-cert",
                                    "peer.der",
                                    "--codec",
                                    "mapping",
                                    "--revocations",
                                    "revoked",
                                    "--secret-out",
                                    "attachment",
                                ],
                                cwd=path,
                                stdin=channel,
                                stdout=channel,
                                stderr=subprocess.DEVNULL,
                            )
                        )
                statuses = [p.wait(timeout=6) for p in processes]
                if error:
                    self.assertTrue(all(statuses))
                    self.assertFalse(list(root.glob("*/attachment")))
                    return
                self.assertEqual(statuses, [0, 0])
                keys = []
                for path in root.glob("*/attachment"):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    keys.append(path.read_bytes().split()[0])
                self.assertEqual(len(keys), 2)
                self.assertTrue(keys[0] == keys[1])
                return hashlib.sha256(keys[0]).digest()
            finally:
                for channel in ends:
                    channel.close()
                for p in processes:
                    if p.poll() is None:
                        p.kill()
                    p.wait()

    def test_authenticated(self):
        ids = {i: identity(i) for i in (1, 2)}
        self.assertNotEqual(self.pair(ids=ids), self.pair(ids=ids))

    def test_refusals(self):
        for reason in (
            "wrong",
            "revoked",
            "mapping",
            "authority",
            "credential",
            "wrong-key",
            "malformed-revocation",
            "expired",
        ):
            with self.subTest(reason=reason):
                self.pair(reason)
