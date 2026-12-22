#!/usr/bin/env python3
"""Apply the OzmaOS private socket family reservation to a clean pinned tree."""

import argparse
import subprocess
from pathlib import Path

TAG = "next-20261221"
COMMIT = "742bc5bf1c12d4ca86de3d45fc3347781332dd54"
EDITS = {
    "net/socket.c": [
        (
            '[PF_MCTP]\t= "PF_MCTP",',
            '[PF_MCTP]\t= "PF_MCTP",\n\t[PF_OZMA]\t= "PF_OZMA",',
        )
    ],
    "include/linux/socket.h": [
        ("#define AF_MAX\t\t46", "#define AF_OZMA\t\t46\n#define AF_MAX\t\t47"),
        (
            "#define PF_MAX\t\tAF_MAX",
            "#define PF_OZMA\t\tAF_OZMA\n#define PF_MAX\t\tAF_MAX",
        ),
    ],
    "net/core/sock.c": [('  x "AF_MAX"', '  x "AF_OZMA"  , \\\n  x "AF_MAX"')],
    "security/selinux/hooks.c": [
        (
            "#if PF_MAX > 46",
            "\t\tcase PF_OZMA:\n\t\t\treturn SECCLASS_OZMA_SOCKET;\n#if PF_MAX > 47",
        )
    ],
    "security/selinux/include/classmap.h": [
        ("#if PF_MAX > 46", "#if PF_MAX > 47"),
        (
            "\t/* last one */",
            '\t{ "ozma_socket", { COMMON_SOCK_PERMS, NULL } },\n\t/* last one */',
        ),
    ],
}


def prepare(root, *, check_only=False):
    def git(*args):
        return subprocess.check_output(["git", "-C", root, *args])

    for ref in ("HEAD", TAG + "^{commit}"):
        if git("rev-parse", ref).decode().strip() != COMMIT:
            raise ValueError("unexpected linux-next revision")
    if git("ls-files", "--others", "--exclude-standard") or git(
        "diff", "--cached", "--name-only"
    ):
        raise ValueError("use a dedicated clean checkout")
    if set(git("diff", "--name-only").decode().splitlines()) - EDITS.keys():
        raise ValueError("unrelated kernel edits")
    outputs = {}
    for name, edits in EDITS.items():
        path = root / name
        original = git("show", "HEAD:" + name).decode()
        text = original
        for old, new in edits:
            if text.count(old) != 1:
                raise ValueError("unexpected source layout: " + name)
            text = text.replace(old, new)
        if path.is_symlink() or path.read_text() not in (original, text):
            raise ValueError("conflicting kernel patch: " + name)
        outputs[path] = text
    for path, text in outputs.items():
        if path.read_text() != text:
            if check_only:
                raise ValueError(f"missing Ozma kernel edit: {path}")
            path.write_text(text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    prepare(parser.parse_args().source)
