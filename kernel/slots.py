#!/usr/bin/env python3
"""Development-only, authenticated A/B kernel boot trial harness.

This is a host-side test harness only: it does not change boot configuration.
"""

import argparse
import json
import sqlite3
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from ozma_sdk.ozmapack import Package
from ozma_sdk.ozmapack_kernel import stage


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _manifest(head, tag, commit, slot, signer):
    body = {
        "schema": "org.ozma.kernel-slot/1",
        "slot": slot,
        "head": head,
        "tag": tag,
        "commit": commit,
    }
    signature = signer.sign(_canonical(body))
    return {"body": body, "signature": signature.hex()}


def trusted_pin(signer):
    """Return the out-of-band Ed25519 trust pin (raw public key hex)."""
    return signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def verify_manifest(manifest, pin, slot, head):
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"body", "signature"}
        or not isinstance(manifest["body"], dict)
    ):
        raise ValueError("invalid slot manifest")
    body = manifest["body"]
    if set(body) != {"schema", "slot", "head", "tag", "commit"}:
        raise ValueError("invalid slot fields")
    if (
        body.get("schema") != "org.ozma.kernel-slot/1"
        or body.get("slot") != slot
        or body.get("head") != head
    ):
        raise ValueError("missing, stale, or mismatched slot manifest")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
            bytes.fromhex(manifest["signature"]), _canonical(body)
        )
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("slot manifest authentication failed") from exc


def boot_trial(
    pack_a, pack_b, *, heads, pin, tag, commit, out, busybox, work, boot, rollback=False
):
    """Authenticate A/B independently, trial B, then explicitly boot A on failure.

    ``boot(out, staged, busybox, work)`` is the real smoke boot callback.
    """
    out, work = Path(out), Path(work)
    work.mkdir(mode=0o700)
    if heads["A"] == heads["B"]:
        raise ValueError("identical generation heads")
    failures = []
    for slot in ("A",) if rollback else ("B", "A"):
        package, head = (pack_a if slot == "A" else pack_b), heads[slot]
        staged = work / f"staged-{slot}"
        try:
            manifest = json.loads(
                (Path(package).parent / f"{slot}.manifest.json").read_text()
            )
            verify_manifest(manifest, pin, slot, head)
            if manifest["body"]["tag"] != tag or manifest["body"]["commit"] != commit:
                raise ValueError("wrong signed source identity")
            with Package.open(package) as pack:
                stage(pack, staged, tag=tag, commit=commit, head=head)
            attempt = work / slot
            attempt.mkdir(mode=0o700)
            boot(out, staged, Path(busybox), attempt)
            return slot
        except (
            ValueError,
            OSError,
            RuntimeError,
            KeyError,
            sqlite3.Error,
            subprocess.SubprocessError,
        ) as exc:
            failures.append(f"{slot}: {exc}")
            (work / f"{slot}.failure").write_text(str(exc))
    raise RuntimeError("no eligible slot: " + "; ".join(failures))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("pack_a", type=Path)
    p.add_argument("pack_b", type=Path)
    p.add_argument("--head-a", required=True)
    p.add_argument("--head-b", required=True)
    p.add_argument("--pin", required=True, help="trusted raw Ed25519 public key hex")
    p.add_argument("--tag", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--busybox", required=True, type=Path)
    p.add_argument("--work", required=True, type=Path)
    p.add_argument("--rollback", action="store_true")
    args = p.parse_args(argv)
    # Manifest signatures are deliberately produced out-of-band. The CLI only
    # consumes those authenticated records and delegates booting to smoke.py.
    from smoke import boot

    result = boot_trial(
        args.pack_a,
        args.pack_b,
        heads={"A": args.head_a, "B": args.head_b},
        pin=args.pin,
        tag=args.tag,
        commit=args.commit,
        out=args.out,
        busybox=args.busybox,
        work=args.work,
        boot=boot,
        rollback=args.rollback,
    )
    print(f"booted slot {result}")


if __name__ == "__main__":
    main()
