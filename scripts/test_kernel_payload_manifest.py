import tempfile
import unittest
from pathlib import Path

from scripts.kernel_payload_manifest import OUTPUT_ARTIFACTS, render_manifest, validate_manifest


class KernelPayloadManifestTests(unittest.TestCase):
    def _render_fixture(self, root):
        sources = []
        for name in ("kernel", "module", "helper", "runner"):
            path = root / f"source-{name}"
            path.write_text(name)
            sources.append(path)
        output = root / "evidence"
        output.mkdir()
        for name, filename in OUTPUT_ARTIFACTS.items():
            if name.startswith("qemu_log_"):
                slot = name.removeprefix("qemu_log_")
                content = (
                    f"secureboot-state=1\nkernel-payload=present\nozmaos-secureboot-selected-slot={slot}\n"
                    if slot in ("A", "B", "recovery")
                    else "Access Denied\n"
                )
            elif name.endswith("_log"):
                content = "Access Denied\n"
            else:
                content = f"artifact {name}"
            (output / filename).write_text(content)
        manifest = render_manifest(output, *sources[:3], ["A", "B", "recovery"], runner=sources[3])
        return output, manifest

    def test_rendered_manifest_is_verifiable_and_explicitly_provisional(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, manifest = self._render_fixture(root)
            validate_manifest(manifest, output)
            self.assertEqual(manifest["classification"], "provisional-development-only")
            self.assertFalse(manifest["qualification"]["kernel_transport_qualified"])

    def test_artifact_digest_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, manifest = self._render_fixture(root)
            (output / manifest["artifacts"]["module"]["path"]).write_text("tampered")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                validate_manifest(manifest, output)

    def test_overstated_transport_claim_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, manifest = self._render_fixture(root)
            manifest["qualification"]["kernel_transport_qualified"] = True
            with self.assertRaisesRegex(ValueError, "must not overstate"):
                validate_manifest(manifest, output)

    def test_unknown_top_level_claim_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, manifest = self._render_fixture(root)
            manifest["claim"] = "kernel transport passed"
            with self.assertRaisesRegex(ValueError, "top-level fields"):
                validate_manifest(manifest, output)

    def test_unknown_qualification_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, manifest = self._render_fixture(root)
            manifest["qualification"]["claim"] = "signed"
            with self.assertRaisesRegex(ValueError, "qualification fields"):
                validate_manifest(manifest, output)

    def test_missing_top_level_and_qualification_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output, manifest = self._render_fixture(root)

            missing_top_level = dict(manifest)
            del missing_top_level["guest_boot"]
            with self.assertRaisesRegex(ValueError, "top-level fields"):
                validate_manifest(missing_top_level, output)

            missing_qualification = dict(manifest)
            missing_qualification["qualification"] = dict(manifest["qualification"])
            del missing_qualification["qualification"]["module_loaded"]
            with self.assertRaisesRegex(ValueError, "qualification fields"):
                validate_manifest(missing_qualification, output)

    def test_output_uki_digest_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, manifest = self._render_fixture(Path(temporary))
            (output / OUTPUT_ARTIFACTS["uki_A"]).write_text("mutated UKI")
            with self.assertRaisesRegex(ValueError, "uki_A artifact is missing or has a SHA-256 mismatch"):
                validate_manifest(manifest, output)

    def test_missing_output_rejection_log_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output, manifest = self._render_fixture(Path(temporary))
            (output / OUTPUT_ARTIFACTS["tampered_log"]).unlink()
            with self.assertRaisesRegex(ValueError, "tampered_log artifact is missing or has a SHA-256 mismatch"):
                validate_manifest(manifest, output)


if __name__ == "__main__":
    unittest.main()
