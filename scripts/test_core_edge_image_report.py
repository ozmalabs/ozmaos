from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.core_appliance_image_report import (
    GUEST_MARKERS as BASE_MARKERS,
    prepare_output as prepare_base,
    render_report as render_base,
    sha256,
)
from scripts.core_edge_image_report import (
    EDGE_ARTIFACT_PATHS,
    render_report,
    stage_declarations,
    validate_report,
)


ROOT = Path(__file__).resolve().parents[1]
PROVENANCE_RENDERER = ROOT / "scripts/render-core-edge-provenance.py"
PROVENANCE_REPORT = ROOT / "core/ozmad/profiles/core-edge-dev-provenance.json"


class CoreEdgeImageReportTests(unittest.TestCase):
    def test_declaration_provenance_is_deterministic_and_unqualified(self):
        result = subprocess.run(
            [sys.executable, str(PROVENANCE_RENDERER), "--check", str(PROVENANCE_REPORT)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def _fixture(self, temporary: Path) -> tuple[Path, dict]:
        output = temporary / "edge"
        output.mkdir()
        base = output / "base"
        kernel, core, helper = (temporary / name for name in ("kernel", "ozmad", "busybox"))
        kernel.write_bytes(b"arbitrary provisional kernel")
        core.write_bytes(b"static core fixture")
        helper.write_bytes(b"busybox helper fixture")
        qemu = Path(sys.executable)
        prepare_base(base, ROOT, kernel, core, helper, qemu)
        guest = base / "guest"
        for name, contents in (
            ("initramfs.cpio", b"cpio fixture"),
            ("initramfs.cpio.gz", b"gzip fixture"),
            ("ozmaos-dev-initramfs.spdx.json", b"{}\n"),
        ):
            (guest / name).write_bytes(contents)
        log = guest / "qemu.log"
        log.write_text("\n".join(BASE_MARKERS) + "\n")
        provenance = {
            "classification": "development-only",
            "qualification": "none",
            "inputs": {
                name: {"sha256": sha256(base / "inputs" / path)}
                for name, path in (("kernel", "kernel"), ("ozmad", "ozmad"), ("busybox", "busybox"))
            },
            "outputs": {
                name: {"sha256": sha256(guest / name)}
                for name in ("initramfs.cpio", "initramfs.cpio.gz")
            },
        }
        provenance_path = guest / "provenance.json"
        provenance_path.write_text(json.dumps(provenance))
        boot_report = {
            "result": "passed",
            "qualification": "none",
            "kernel_sha256": provenance["inputs"]["kernel"]["sha256"],
            "provenance_sha256": sha256(provenance_path),
            "guest_log": {"sha256": sha256(log)},
        }
        (guest / "boot-report.json").write_text(json.dumps(boot_report))
        render_base(base, qemu, "QEMU fixture")
        stage_declarations(output)
        report = render_report(output)
        return output, report

    def test_edge_report_closes_reused_base_image_and_keeps_edge_gates_open(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            validate_report(report, output)
            self.assertEqual(report["family_id"], "family-core-edge")
            self.assertEqual(report["scope"], "core-appliance-base-only")
            self.assertFalse(report["edge_runtime_conformance"])
            self.assertFalse(report["device_backend_conformance"])
            self.assertEqual(len(report["artifacts"]), len(EDGE_ARTIFACT_PATHS))

    def test_report_validates_after_bundle_relocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, report = self._fixture(root)
            relocated = root / "relocated"
            shutil.copytree(output, relocated)
            validate_report(report, relocated)

    def test_capability_mutation_cannot_promote_missing_oci_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            manifest_path = output / EDGE_ARTIFACT_PATHS["edge_capabilities"]
            manifest = json.loads(manifest_path.read_text())
            for capability in manifest["capabilities"]:
                if capability["id"] == "oci-workload-runtime":
                    capability["status"] = "supported"
                    capability["enforcement"] = "hard"
            manifest_path.write_text(json.dumps(manifest))
            provenance_path = output / EDGE_ARTIFACT_PATHS["edge_provenance"]
            provenance = json.loads(provenance_path.read_text())
            provenance["declaration_digests"]["core/ozmad/profiles/core-edge-dev-capabilities.json"] = sha256(manifest_path)
            provenance_path.write_text(json.dumps(provenance))
            for name in ("edge_capabilities", "edge_provenance"):
                artifact_path = EDGE_ARTIFACT_PATHS[name]
                path = output / artifact_path
                report["artifacts"][name] = {
                    "path": artifact_path,
                    "sha256": sha256(path),
                    "size_bytes": path.stat().st_size,
                }
            with self.assertRaisesRegex(ValueError, "cannot promote an unconfigured OCI runtime"):
                validate_report(report, output)

    def test_output_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, report = self._fixture(Path(temporary))
            (output / EDGE_ARTIFACT_PATHS["base_ozmad"]).write_bytes(b"changed Core")
            with self.assertRaisesRegex(ValueError, "base_ozmad artifact"):
                validate_report(report, output)


if __name__ == "__main__":
    unittest.main()
