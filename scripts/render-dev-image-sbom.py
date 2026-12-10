#!/usr/bin/env python3
"""Render a deterministic SPDX 2.3 inventory from dev-image provenance.

The SPDX creation time is normalized to SOURCE_DATE_EPOCH, defaulting to the
Unix epoch. The output records observed hashes, not source or trust claims.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import sys

CREATOR = "Tool: OzmaOS development SBOM renderer"
EPOCH_COMMENT = (
    "Creation time is normalized from SOURCE_DATE_EPOCH (default 0) for "
    "reproducible development output; it is not a wall-clock assertion."
)


def fail(message: str) -> None:
    raise ValueError(message)


def sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        fail(f"{label} must be a lowercase SHA-256 digest")
    return value


def checked_size(value: object, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        fail(f"{label} must be a nonnegative byte count")
    return value


def package(spdx_id: str, name: str, version: str, digest: str, comment: str, purpose: str = "OTHER") -> dict:
    return {
        "name": name,
        "SPDXID": spdx_id,
        "versionInfo": version or "NOASSERTION",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": purpose,
        "comment": comment,
    }


def render(manifest: dict, source_date_epoch: int = 0, provenance_sha256: str | None = None) -> dict:
    if manifest.get("manifest_version") != 1:
        fail("unsupported provenance manifest version")
    if manifest.get("classification") != "development-only" or manifest.get("qualification") != "none":
        fail("provenance must remain development-only and unqualified")
    if not isinstance(source_date_epoch, int) or source_date_epoch < 0:
        fail("SOURCE_DATE_EPOCH must be a nonnegative integer")

    inputs = manifest.get("inputs")
    if not isinstance(inputs, dict) or set(inputs) != {"kernel", "ozmad", "busybox"}:
        fail("provenance must contain kernel, ozmad, and busybox inputs")
    outputs = manifest.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != {"initramfs.cpio", "initramfs.cpio.gz"}:
        fail("provenance must contain cpio and gzip outputs")
    tools = manifest.get("tools")
    if not isinstance(tools, dict) or not tools:
        fail("provenance must contain observed build tools")

    packages = []
    relationships = []

    def add(spdx_id: str, name: str, version: str, digest: str, comment: str, purpose: str = "OTHER") -> None:
        packages.append(package(spdx_id, name, version, digest, comment, purpose))
        relationships.append({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": spdx_id,
        })

    for key, label in (("kernel", "Provisional kernel input"), ("ozmad", "ozmad static binary"), ("busybox", "BusyBox static binary")):
        item = inputs[key]
        if not isinstance(item, dict):
            fail(f"invalid provenance input {key}")
        digest = sha256(item.get("sha256"), f"inputs.{key}.sha256")
        checked_size(item.get("size_bytes"), f"inputs.{key}.size_bytes")
        classification = item.get("classification", "development-only-input")
        if key == "kernel" and classification != "provisional-development-input":
            fail("kernel input must be explicitly provisional")
        add(
            f"SPDXRef-Input-{key}", label, "NOASSERTION", digest,
            f"Observed input; classification={classification}; path intentionally omitted.",
            "OPERATING-SYSTEM" if key == "kernel" else "APPLICATION",
        )

    for key in sorted(tools):
        item = tools[key]
        if not isinstance(item, dict):
            fail(f"invalid provenance tool {key}")
        digest = sha256(item.get("sha256"), f"tools.{key}.sha256")
        version = item.get("version")
        if not isinstance(version, str) or not version:
            fail(f"tools.{key}.version must be an observed nonempty string")
        add(
            f"SPDXRef-Tool-{key}", f"Build tool: {key}", version, digest,
            "Host build tool identified by observed executable hash and version.",
        )

    for key in ("initramfs.cpio", "initramfs.cpio.gz"):
        item = outputs[key]
        if not isinstance(item, dict):
            fail(f"invalid provenance output {key}")
        digest = sha256(item.get("sha256"), f"outputs.{key}.sha256")
        checked_size(item.get("size_bytes"), f"outputs.{key}.size_bytes")
        add(
            "SPDXRef-Output-" + ("Cpio" if key.endswith(".cpio") else "Gzip"),
            f"Development image artifact: {key}", "NOASSERTION", digest,
            "Build output identified by observed SHA-256; development-only and unqualified.",
            "ARCHIVE",
        )

    provenance_hash = provenance_sha256 or hashlib.sha256(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    sha256(provenance_hash, "provenance sha256")
    add(
        "SPDXRef-Provenance", "OzmaOS development build provenance", "1",
        provenance_hash, "Canonical JSON digest of the input provenance manifest.",
    )

    created = dt.datetime.fromtimestamp(source_date_epoch, tz=dt.timezone.utc)
    created_text = created.isoformat(timespec="seconds").replace("+00:00", "Z")
    canonical_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "OzmaOS QEMU development initramfs input inventory",
        "documentNamespace": f"https://ozmaos.invalid/spdx/dev-initramfs/{provenance_hash}",
        "creationInfo": {
            "creators": [CREATOR],
            "created": created_text,
        },
        "packages": sorted(packages, key=lambda item: item["SPDXID"]),
        "relationships": sorted(relationships, key=lambda item: item["relatedSpdxElement"]),
        "annotations": [{
            "annotationDate": created_text,
            "annotationType": "OTHER",
            "annotator": CREATOR,
            "comment": EPOCH_COMMENT,
        }],
        "comment": "Classification=development-only; qualification=none. This inventory is not a signature, SBOM completeness claim, or production trust evidence.",
    }
    return canonical_doc


def file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifacts(manifest: dict, provenance_path: pathlib.Path) -> None:
    """Rehash every referenced input, build tool and archive before rendering."""
    checks: list[tuple[pathlib.Path, str, int | None, str]] = []
    for group in ("inputs", "tools"):
        for name, item in manifest[group].items():
            path_value = item.get("path")
            if not isinstance(path_value, str) or not path_value:
                fail(f"{group}.{name}.path must name an observed artifact")
            expected_size = item.get("size_bytes") if group == "inputs" else None
            checks.append((pathlib.Path(path_value), sha256(item.get("sha256"), f"{group}.{name}.sha256"), expected_size, f"{group}.{name}"))
    for name, item in manifest["outputs"].items():
        checks.append((provenance_path.parent / name, sha256(item.get("sha256"), f"outputs.{name}.sha256"), item.get("size_bytes"), f"outputs.{name}"))
    for path, expected_hash, expected_size, label in checks:
        if not path.is_file():
            fail(f"{label} artifact is missing: {path}")
        if expected_size is not None and path.stat().st_size != checked_size(expected_size, f"{label}.size_bytes"):
            fail(f"{label} size differs from provenance")
        if file_sha256(path) != expected_hash:
            fail(f"{label} bytes differ from provenance SHA-256")


def main(args: list[str]) -> int:
    if len(args) != 3:
        print("Usage: render-dev-image-sbom.py PROVENANCE.json OUTPUT.spdx.json", file=sys.stderr)
        return 2
    try:
        source_epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
        manifest = json.loads(pathlib.Path(args[1]).read_text(encoding="utf-8"))
        provenance_path = pathlib.Path(args[1]).resolve()
        document = render(manifest, source_epoch, file_sha256(provenance_path))
        verify_artifacts(manifest, provenance_path)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"SBOM render failed: {error}", file=sys.stderr)
        return 1
    output = pathlib.Path(args[2])
    output.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(f"spdx_sha256={hashlib.sha256(output.read_bytes()).hexdigest()}")
    print("classification=development-only qualification=none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
