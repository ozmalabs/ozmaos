"""Exercise signed disposable slot manifests, including an explicit rollback."""

import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from prepare import COMMIT, TAG
from slots import _manifest, boot_trial, trusted_pin
from smoke import boot, capture_kernel


def run(out, candidate, sdk, busybox, work):
    work.mkdir(mode=0o700)
    signer = Ed25519PrivateKey.generate()
    heads = {}
    if (out / "arch/x86/boot/bzImage").read_bytes() == (
        candidate / "arch/x86/boot/bzImage"
    ).read_bytes():
        raise ValueError("supply distinct A and B kernel builds")
    for slot, build in [("A", out), ("B", candidate)]:
        heads[slot] = capture_kernel(build, sdk, work / f"{slot}.pack")
        manifest = _manifest(heads[slot], TAG, COMMIT, slot, signer)
        (work / f"{slot}.manifest.json").write_text(json.dumps(manifest))
    pin = trusted_pin(signer)
    print("fixture public pin:", pin, flush=True)

    def check(name, expected, rollback=False):
        result = boot_trial(
            work / "A.pack",
            work / "B.pack",
            heads=heads,
            pin=pin,
            tag=TAG,
            commit=COMMIT,
            out=out,
            busybox=busybox,
            work=work / name,
            boot=boot,
            rollback=rollback,
        )
        if result != expected:
            raise RuntimeError(f"{name}: unexpected slot {result}")
        print(f"{name}: verified {result}", flush=True)

    check("trial", "B")
    check("rollback", "A", True)
    for slot in "BA":
        manifest = work / f"{slot}.manifest.json"
        data = json.loads(manifest.read_text())
        data["signature"] = "00" * 64
        manifest.write_text(json.dumps(data))
        if slot == "B":
            check("corrupt-B", "A")
    try:
        check("neither", "none")
    except RuntimeError as error:
        if str(error).count("slot manifest authentication failed") != 2:
            raise
        print("both invalid manifests rejected")
    else:
        raise RuntimeError("expected dual rejection")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "candidate", "sdk", "busybox", "work"):
        p.add_argument(name, type=Path)
    run(**vars(p.parse_args()))
