"""Unit tests for storage runner selector-count parsing."""

from __future__ import annotations

import importlib.util
import copy
import json
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("run-storage-conformance.py")
SPEC = importlib.util.spec_from_file_location("run_storage_conformance", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
VECTOR_VALIDATOR_SPEC = importlib.util.spec_from_file_location(
    "validate_storage_vectors", Path(__file__).with_name("validate-storage-vectors.py")
)
assert VECTOR_VALIDATOR_SPEC is not None and VECTOR_VALIDATOR_SPEC.loader is not None
VECTOR_VALIDATOR = importlib.util.module_from_spec(VECTOR_VALIDATOR_SPEC)
VECTOR_VALIDATOR_SPEC.loader.exec_module(VECTOR_VALIDATOR)


class SelectorCountTests(unittest.TestCase):
    def test_python_unittest_count(self):
        self.assertEqual(MODULE.selected_count("python", "Ran 1 test in 0.02s\n"), 1)
        self.assertEqual(MODULE.selected_count("python", "Ran 2 tests in 0.02s\n"), 2)

    def test_cargo_sums_empty_and_selected_binary_targets(self):
        output = "running 0 tests\n\nrunning 1 test\ntest passed\n"
        self.assertEqual(MODULE.selected_count("cargo", output), 1)

    def test_empty_selector_is_detected(self):
        self.assertEqual(MODULE.selected_count("cargo", "running 0 tests\n"), 0)
        self.assertEqual(MODULE.selected_count("python", "Ran 0 tests in 0.01s\n"), 0)

    def test_runner_executes_and_hashes_shared_file_entry_feed_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "file_entry_feed_matches_shared_vector_across_rust_stores_and_reopen",
            source,
        )
        self.assertIn('"docs/test-vectors/file-entry-feed-v1.json"', source)
        self.assertIn('"platform/windows-host/src/lib.rs"', source)

    def test_runner_executes_and_hashes_shared_file_entry_mutation_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for selector in (
            "file_entry_mutation_receipts_match_shared_vector_across_rust_stores",
            "windows_file_entry_mutation_receipts_match_shared_vector_after_reopen",
        ):
            self.assertIn(selector, source)
        self.assertIn('"docs/test-vectors/file-entry-mutation-v1.json"', source)

    def test_file_entry_mutation_vector_rejects_semantic_mutations(self):
        vector_path = Path(__file__).parents[1] / "docs/test-vectors/file-entry-mutation-v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        for mutate in (
            lambda v: v["operations"][1].__setitem__("reopen_before", False),
            lambda v: v["operations"][2].__setitem__("outcome", "replay"),
            lambda v: v["operations"][3].__setitem__("request_id", "different-id"),
            lambda v: v["operations"][5].__setitem__("to", "/changed"),
            lambda v: v["expected"]["alice_changes"].append(
                {"kind": "moved", "old_path": "/moved", "path": "/moved", "item": "doc"}
            ),
        ):
            candidate = copy.deepcopy(vector)
            mutate(candidate)
            with self.assertRaises(ValueError):
                VECTOR_VALIDATOR.validate_file_entry_mutation(candidate)

    def test_runner_registers_file_entry_change_capacity_consumers_and_hashes_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for selector in (
            "file_entry_change_capacity_matches_shared_vector_without_partial_state",
            "sqlite_file_entry_change_capacity_matches_shared_vector_without_partial_state",
            "windows_file_entry_change_capacity_matches_shared_vector_without_partial_state",
        ):
            self.assertIn(selector, source)
        self.assertIn('"docs/test-vectors/file-entry-change-capacity-v1.json"', source)

    def test_runner_registers_file_entry_row_capacity_consumers_and_hashes_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for selector in (
            "file_entry_capacity_matches_shared_vector_without_partial_state",
            "sqlite_file_entry_capacity_matches_shared_vector_without_partial_state",
            "windows_file_entry_capacity_matches_shared_vector_without_partial_state",
        ):
            self.assertIn(selector, source)
        self.assertIn('"docs/test-vectors/file-entry-capacity-v1.json"', source)

    def test_file_entry_capacity_vector_rejects_semantic_mutations(self):
        vector_path = Path(__file__).parents[1] / "docs/test-vectors/file-entry-capacity-v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        for mutate in (
            lambda v: v.__setitem__("global_entry_capacity", 4),
            lambda v: v["owner_capacity_denial"].__setitem__("outcome", "committed"),
            lambda v: v["global_capacity_denial"].__setitem__("owner", v["owner_capacity_denial"]["owner"]),
            lambda v: v["global_capacity_denial"].__setitem__("path", v["global_fill_entry"]["path"]),
            lambda v: v["owner_capacity_denial"].__setitem__("path", "relative-owner-denial"),
            lambda v: v["global_fill_entry"].__setitem__("path", "relative-fill"),
            lambda v: v["global_capacity_denial"].__setitem__("path", "relative-global-denial"),
            lambda v: v["final_state"].__setitem__("entry_count", 4),
            lambda v: v.__setitem__("denial_state_unchanged_through_reopen", False),
        ):
            candidate = copy.deepcopy(vector)
            mutate(candidate)
            with self.assertRaises(ValueError):
                VECTOR_VALIDATOR.validate_file_entry_capacity(candidate)

    def test_file_entry_change_capacity_vector_rejects_semantic_mutations(self):
        vector_path = Path(__file__).parents[1] / "docs/test-vectors/file-entry-change-capacity-v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        for mutate in (
            lambda v: v.__setitem__("global_change_capacity", 4),
            lambda v: v["owner_capacity_denial"].__setitem__("outcome", "committed"),
            lambda v: v["global_capacity_denial"].__setitem__("owner", "change-owner-a"),
            lambda v: v["global_capacity_denial"].__setitem__("path", v["global_fill_entry"]["path"]),
            lambda v: v["final_state"].__setitem__("owner_b_sequences", [1]),
            lambda v: v.__setitem__("denial_state_unchanged_through_reopen", False),
        ):
            candidate = copy.deepcopy(vector)
            mutate(candidate)
            with self.assertRaises(ValueError):
                VECTOR_VALIDATOR.validate_file_entry_change_capacity(candidate)

    def test_runner_executes_and_hashes_private_settings_provider_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "file_backed_settings_provider_matches_shared_vector_across_reopen",
            source,
        )
        self.assertIn('"docs/test-vectors/private-settings-provider-v1.json"', source)
        self.assertIn('"core/ozmad/src/broker_settings.rs"', source)
        self.assertIn('"core/settings-broker/src/lib.rs"', source)

    def test_runner_registers_windows_sqlite_private_settings_vector_consumer(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "sqlite_settings_provider_matches_shared_vector_across_reopen",
            source,
        )
        self.assertIn('"docs/test-vectors/private-settings-provider-v1.json"', source)
        self.assertIn('"platform/windows-host/src/lib.rs"', source)

    def test_runner_registers_sequenced_log_provider_vector_consumers_and_hashes(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn(
            "sequenced_log_provider_matches_shared_vector_across_reopen",
            source,
        )
        self.assertIn("sequenced-log-provider-v1.json", source)
        for selector in (
            "windows_memory_sequenced_log_matches_shared_vector_and_volatile_reopen",
            "sqlite_sequenced_log_matches_shared_vector_across_reopen",
        ):
            self.assertIn(selector, source)
        self.assertIn('"core/ozmad/src/ozma_log.rs"', source)
        self.assertIn('"platform/windows-host/src/windows_logs.rs"', source)
        self.assertIn('"platform/windows-host/src/windows_log_sqlite.rs"', source)

    def test_runner_registers_receipt_capacity_consumers_and_hashes_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for selector in (
            "receipt_capacity_matches_shared_vector_and_retries_after_reclaim",
            "sqlite_receipt_capacity_matches_shared_vector_and_retries_after_reclaim",
            "broker_maps_unreceipted_sqlite_receipt_capacity_to_resource_exhausted",
            "windows_ozmafs_receipt_capacity_matches_shared_vector_and_retries_after_reclaim",
        ):
            self.assertIn(selector, source)
        self.assertIn('"docs/test-vectors/ozmafs-receipt-capacity-v1.json"', source)

    def test_runner_registers_logical_byte_capacity_consumers_and_hashes_vector(self):
        source = SCRIPT.read_text(encoding="utf-8")
        for selector in (
            "logical_byte_capacity_matches_shared_vector_and_replays_quota_receipt_after_reopen",
            "sqlite_logical_byte_capacity_matches_shared_vector_and_replays_quota_after_reopen",
            "sqlite_receipt_outcome_column_migrates_existing_committed_and_conflict_rows",
            "broker_returns_and_replays_logical_byte_quota_receipt",
            "windows_ozmafs_logical_byte_capacity_matches_shared_vector_after_reopen",
        ):
            self.assertIn(selector, source)
        self.assertIn('"docs/test-vectors/ozmafs-byte-capacity-v1.json"', source)

    def test_logical_byte_capacity_vector_rejects_contract_mutations(self):
        vector_path = Path(__file__).parents[1] / "docs/test-vectors/ozmafs-byte-capacity-v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        for mutate in (
            lambda v: v.__setitem__("logical_byte_limit", 13),
            lambda v: v["overflow_put"].__setitem__("receipt_present", False),
            lambda v: v["conflict_put"].__setitem__("receipt_present", False),
            lambda v: v["after_denial"].__setitem__("revision_payload_bytes", 7),
            lambda v: v.__setitem__("exact_replay_after_reopen", False),
        ):
            candidate = copy.deepcopy(vector)
            mutate(candidate)
            with self.assertRaises(ValueError):
                VECTOR_VALIDATOR.validate_byte_capacity(candidate)

    def test_receipt_capacity_vector_rejects_semantic_mutations(self):
        vector_path = Path(__file__).parents[1] / "docs/test-vectors/ozmafs-receipt-capacity-v1.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        for mutate in (
            lambda v: v["unseen_put"].__setitem__("receipt_present", True),
            lambda v: v["unseen_put"].__setitem__("full_outcome", "unavailable"),
            lambda v: v["reclaimed_state"].__setitem__("receipt_count", 4096),
            lambda v: v.__setitem__("denial_state_unchanged", False),
        ):
            candidate = copy.deepcopy(vector)
            mutate(candidate)
            with self.assertRaises(ValueError):
                VECTOR_VALIDATOR.validate_receipt_capacity(candidate)


if __name__ == "__main__":
    unittest.main()
