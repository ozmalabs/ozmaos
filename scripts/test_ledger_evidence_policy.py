import unittest

from scripts.ledger_evidence_policy import (
    is_workspace_contained_evidence,
    may_skip_missing_absolute_evidence,
)


class LedgerEvidencePolicyTests(unittest.TestCase):
    def test_only_exact_hosted_controller_source_for_a4(self):
        from hashlib import sha256
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from scripts import ledger_evidence_policy as policy

        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / 'source.rs'
            source.write_bytes(b'fixture')
            item = 'a4-dispatch-to-workload-pilot'
            path = policy.O1_SOURCE
            matches = policy.hosted_source_matches
            self.assertFalse(matches(item, path, source, ci_mode=True))
            with patch.object(policy, 'O1_SHA256', sha256(b'fixture').hexdigest()):
                self.assertTrue(matches(item, path, source, ci_mode=True))
                self.assertFalse(matches(item, path, source, ci_mode=False))
                self.assertFalse(matches('other', path, source, ci_mode=True))
                self.assertFalse(matches(item, Path('/other'), source, ci_mode=True))
                source.unlink()
                self.assertFalse(matches(item, path, source, ci_mode=True))

    def test_hosted_check_may_skip_absent_absolute_report_paths(self):
        self.assertTrue(
            may_skip_missing_absolute_evidence(
                "/tmp/ozmaos-run/report.json", ci_mode=True
            )
        )

    def test_hosted_check_still_requires_workspace_relative_paths(self):
        self.assertFalse(
            may_skip_missing_absolute_evidence(
                "docs/project-roadmap.md", ci_mode=True
            )
        )

    def test_local_check_does_not_skip_absolute_paths(self):
        self.assertFalse(
            may_skip_missing_absolute_evidence(
                "/tmp/report.json", ci_mode=False
            )
        )

    def test_hosted_check_only_skips_project_retained_artifact_paths(self):
        self.assertTrue(
            may_skip_missing_absolute_evidence(
                "/tmp/ozmaos-run/report.json", ci_mode=True
            )
        )
        self.assertFalse(
            may_skip_missing_absolute_evidence("/etc/report.json", ci_mode=True)
        )

    def test_relative_evidence_must_resolve_inside_workspace(self):
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "docs").mkdir()
            self.assertTrue(is_workspace_contained_evidence("docs/plan.md", root))
            self.assertFalse(is_workspace_contained_evidence("../outside", root))
            target = root.parent / f"{root.name}-outside"
            target.mkdir()
            try:
                (root / "escape").symlink_to(target, target_is_directory=True)
                self.assertFalse(is_workspace_contained_evidence("escape/file", root))
            finally:
                target.rmdir()


if __name__ == "__main__":
    unittest.main()
