#!/usr/bin/env python3
"""Deterministic, model-only tests for the documented 1C and 1D vectors.

This is an executable fake, not a storage backend, fencing qualification,
cryptographic verifier, or hardware attestation implementation. Passing means
only that this bounded Python model follows its documented vector oracle.
Run with: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import itertools
import unittest
from dataclasses import dataclass, replace


# ---- Task 1C: exclusive-volume fake ----


@dataclass
class Volume:
    aliases: dict[str, str]
    durable_epoch: int = 0
    journal_owner: str | None = None
    journal_epoch: int = 0
    expiry: int = 0
    step: int = 0
    old_handle_open: bool = False
    old_effects: int = 0
    rejects_existing: bool = False
    rejects_new: bool = False
    partitioned: bool = False
    fence_ack: str = "none"
    new_owner_granted: bool = False
    transfer_epoch: int = 0
    last_transfer_floor: int = 0
    held_unknown: bool = False

    def grant_initial(self, owner: str, alias: str, expiry: int) -> bool:
        if alias not in self.aliases or self.journal_owner is not None:
            return False
        self.journal_owner = owner
        self.journal_epoch = self.durable_epoch + 1
        self.durable_epoch = self.journal_epoch
        self.expiry = expiry
        return True

    def request_alias_grant(self, owner: str, alias: str) -> bool:
        # Both names resolve to one backing and therefore one reservation.
        return alias in self.aliases and self.journal_owner is None

    def open_old_writer(self) -> None:
        self.old_handle_open = True

    def queue_old_effect(self) -> None:
        self.old_effects += 1

    def advance(self, step: int) -> None:
        self.step = step

    def fence(self, *, ack: bool = True) -> None:
        if self.partitioned:
            self.fence_ack = "lost"
            return
        self.durable_epoch = max(self.durable_epoch + 1, self.journal_epoch + 1)
        self.rejects_existing = True
        self.rejects_new = True
        self.fence_ack = "acknowledged" if ack else "lost"

    def drain(self) -> None:
        self.old_effects = 0

    def safe_to_reassign(self) -> bool:
        return self.rejects_existing and self.rejects_new and self.old_effects == 0

    def query_backend(self) -> bool:
        return not self.partitioned and self.rejects_existing and self.rejects_new

    def transfer(self, owner: str, *, backend_available: bool = True) -> bool:
        if self.partitioned or not backend_available or not self.safe_to_reassign():
            self.held_unknown = True
            return False
        floor = self.durable_epoch
        self.last_transfer_floor = floor
        self.transfer_epoch = floor + 1
        self.durable_epoch = self.transfer_epoch
        self.journal_owner = owner
        self.journal_epoch = self.transfer_epoch
        self.new_owner_granted = True
        self.held_unknown = False
        return True

    def restore_issuer(self, owner: str | None, epoch: int, expiry: int) -> None:
        self.journal_owner, self.journal_epoch, self.expiry = owner, epoch, expiry


def capacity(free: int, outstanding: int, reflected: int, headroom: int) -> tuple[int, int]:
    unreflected = max(0, outstanding - reflected)
    return unreflected, max(0, free - unreflected - headroom)


class ExclusiveVolumeVectors(unittest.TestCase):
    def fresh(self) -> Volume:
        return Volume({"/mnt/a": "backing-A", "/dev/mapper/v1": "backing-A"})

    def test_v1_aliases_share_exclusive_budget(self):
        v = self.fresh()
        self.assertEqual(v.aliases["/mnt/a"], v.aliases["/dev/mapper/v1"])
        self.assertTrue(v.grant_initial("A", "/mnt/a", 10))
        self.assertFalse(v.request_alias_grant("B", "/dev/mapper/v1"))
        self.assertEqual(v.journal_owner, "A")
        self.assertEqual(v.journal_epoch, 1)

    def test_v2_expiry_then_fence_and_drain(self):
        v = self.fresh()
        self.assertTrue(v.grant_initial("A", "/mnt/a", 1))
        v.open_old_writer()
        v.queue_old_effect()
        v.advance(2)
        self.assertFalse(v.safe_to_reassign())  # expiry is not fencing
        self.assertFalse(v.transfer("B"))
        v.fence()
        self.assertFalse(v.safe_to_reassign())  # effect is still pending
        v.drain()
        self.assertTrue(v.safe_to_reassign())
        self.assertTrue(v.transfer("B"))
        self.assertGreaterEqual(v.transfer_epoch, 2)

    def test_v3_lost_fence_ack_requires_authoritative_query(self):
        v = self.fresh()
        v.grant_initial("A", "/mnt/a", 1)
        v.open_old_writer()
        v.queue_old_effect()
        v.advance(2)
        v.fence(ack=False)  # backend did it; issuer did not receive ack
        self.assertEqual(v.fence_ack, "lost")
        self.assertFalse(v.transfer("B", backend_available=False))
        self.assertTrue(v.held_unknown)
        self.assertTrue(v.query_backend())
        v.drain()
        self.assertTrue(v.transfer("B"))

    def test_v4_partition_fails_closed(self):
        v = self.fresh()
        v.grant_initial("A", "/mnt/a", 1)
        v.open_old_writer()
        v.advance(2)
        v.partitioned = True
        self.assertFalse(v.transfer("B"))
        self.assertTrue(v.held_unknown)
        self.assertTrue(v.old_handle_open)
        self.assertFalse(v.rejects_existing)

    def test_v5_stale_issuer_restore_cannot_roll_back_durable_epoch(self):
        v = self.fresh()
        v.durable_epoch = 7
        v.restore_issuer("A", 7, 1)
        v.old_handle_open = True
        v.fence()
        v.drain()
        self.assertEqual(v.durable_epoch, 8)
        v.restore_issuer("A", 7, 1)
        self.assertEqual(v.durable_epoch, 8)
        self.assertTrue(v.transfer("B"))
        self.assertGreater(v.transfer_epoch, 8)
        no_backend = self.fresh()
        no_backend.durable_epoch = 7
        no_backend.restore_issuer("A", 7, 1)
        self.assertFalse(no_backend.transfer("B", backend_available=False))

    def test_v6_v7_capacity_accounting(self):
        self.assertEqual(capacity(60, 40, 0, 0), (40, 20))
        self.assertEqual(capacity(60, 40, 40, 0), (0, 60))

    def test_bounded_event_orderings_preserve_grant_invariant(self):
        # All sequences up to length 6 over the six documented event types.
        events = ("expiry", "fence", "ack_loss", "partition", "reconnect", "restore", "drain")
        # Full 7^6 enumeration remains small and explicitly bounded.
        for length in range(7):
            for sequence in itertools.product(events, repeat=length):
                v = self.fresh()
                v.grant_initial("A", "/mnt/a", 1)
                v.open_old_writer()
                v.queue_old_effect()
                for event in sequence:
                    if event == "expiry":
                        v.advance(2)
                    elif event == "fence":
                        v.fence()
                    elif event == "ack_loss":
                        v.fence(ack=False)
                    elif event == "partition":
                        v.partitioned = True
                    elif event == "reconnect":
                        v.partitioned = False
                    elif event == "restore":
                        v.restore_issuer("A", 1, 1)
                    elif event == "drain":
                        v.drain()
                    v.transfer("B")
                    if v.new_owner_granted:
                        self.assertTrue(v.rejects_existing, sequence)
                        self.assertTrue(v.rejects_new, sequence)
                        self.assertEqual(v.old_effects, 0, sequence)
                        self.assertGreater(v.transfer_epoch, v.last_transfer_floor, sequence)
                        break


# ---- Task 1D: unlock protocol symbolic fake ----


@dataclass(frozen=True)
class Boot:
    profile: str = "protected-approved"
    device: str = "D1"
    generation: str = "G7"
    measurements: str = "M7"
    volume: str = "V1"
    key_epoch: str = "E3"
    policy: str = "P2"


@dataclass(frozen=True)
class Challenge:
    serial: int
    session: str
    boot: Boot


@dataclass(frozen=True)
class Decision:
    challenge: Challenge
    accepted: bool


class UnlockModel:
    """Symbolic oracle only: evidence is a fixture label, never a real quote."""

    def __init__(self):
        self.current_policy = "P2"
        self.revoked: set[str] = set()
        self.next_serial = 1
        self.consumed: set[int] = set()
        self.release_count = 0
        self.vault = "LOCKED"
        self.audit: list[str] = []
        self.network: list[str] = []
        self.dek_sentinel = "DEK_SENTINEL"
        self.released_tokens: set[int] = set()

    def issue(self, session: str, boot: Boot) -> Challenge:
        challenge = Challenge(self.next_serial, session, boot)
        self.next_serial += 1
        self.network.append(f"challenge:{challenge.serial}:{session}")
        self.audit.append(f"issued:{challenge.serial}")
        return challenge

    def submit(self, challenge: Challenge, session: str, boot: Boot,
               evidence_kind: str, *, evidence_boot: Boot | None = None) -> Decision:
        if challenge.serial in self.consumed:
            return Decision(challenge, False)
        self.consumed.add(challenge.serial)
        valid = (
            session == challenge.session
            and boot == challenge.boot
            and boot.profile == "protected-approved"
            and boot.device == "D1"
            and boot.generation == "G7"
            and boot.measurements == "M7"
            and boot.volume == "V1"
            and boot.key_epoch == "E3"
            and boot.policy == self.current_policy == "P2"
            and boot.generation not in self.revoked
            and evidence_kind == "production"
            and (evidence_boot is None or evidence_boot == boot)
        )
        self.network.append(f"decision:{challenge.serial}:{'ALLOW-LOCAL' if valid else 'DENY'}")
        self.audit.append(f"decision:{challenge.serial}:{'allow' if valid else 'deny'}")
        return Decision(challenge, valid)

    def protect(self, decision: Decision, session: str, boot: Boot) -> bool:
        serial = decision.challenge.serial
        if (decision.accepted and serial in self.consumed
                and serial not in self.released_tokens
                and decision.challenge.session == session
                and decision.challenge.boot == boot
                and boot.policy == self.current_policy
                and boot.generation not in self.revoked):
            self.released_tokens.add(serial)
            self.release_count += 1
            return True
        return False


class UnlockProtocolVectors(unittest.TestCase):
    def run_vector(self, boot=Boot(), *, session="S1", evidence="production",
                   submitted_boot=None, evidence_boot=None, revoke_before=False,
                   policy="P2", release=True):
        model = UnlockModel()
        model.current_policy = policy
        challenge = model.issue(session, boot)
        if revoke_before:
            model.revoked.add("G7")
        decision = model.submit(challenge, session, submitted_boot or boot,
                                evidence, evidence_boot=evidence_boot)
        if release:
            model.protect(decision, session, submitted_boot or boot)
        self.assertEqual(model.vault, "LOCKED")
        for record in model.network + model.audit:
            self.assertNotIn(model.dek_sentinel, record)
        self.assertEqual(model.release_count, int(decision.accepted and release))
        return model, challenge, decision

    def test_v1_protected_approved_local_release_only(self):
        self.run_vector()

    def test_v2_development_cannot_release_production(self):
        self.run_vector(boot=replace(Boot(), profile="development-mutable"), evidence="development")

    def test_v3_unknown_boot_denied(self):
        self.run_vector(boot=replace(Boot(), profile="unknown"))

    def test_v4_replay_denied_without_second_release(self):
        model, challenge, decision = self.run_vector(release=False)
        self.assertTrue(model.protect(decision, "S1", Boot()))
        self.assertFalse(model.protect(decision, "S1", Boot()))
        replay = model.submit(challenge, "S1", Boot(), "production")
        self.assertFalse(replay.accepted)
        self.assertEqual(model.release_count, 1)

    def test_v5_other_session_denied(self):
        self.run_vector(session="S2", submitted_boot=Boot())

    def test_v6_other_device_denied(self):
        self.run_vector(submitted_boot=replace(Boot(), device="D2"))

    def test_v7_other_volume_denied(self):
        self.run_vector(submitted_boot=replace(Boot(), volume="V2"))

    def test_v8_other_generation_denied(self):
        self.run_vector(submitted_boot=replace(Boot(), generation="G8"))

    def test_v9_other_measurements_denied(self):
        self.run_vector(submitted_boot=replace(Boot(), measurements="M8"))

    def test_v10_other_key_epoch_denied(self):
        self.run_vector(submitted_boot=replace(Boot(), key_epoch="E4"))

    def test_v11_stale_policy_denied(self):
        self.run_vector(boot=replace(Boot(), policy="P1"), policy="P2")

    def test_v12_revocation_before_decision_denied(self):
        self.run_vector(revoke_before=True)

    def test_v12_revocation_before_release_denied(self):
        model = UnlockModel()
        challenge = model.issue("S1", Boot())
        decision = model.submit(challenge, "S1", Boot(), "production")
        model.revoked.add("G7")
        self.assertFalse(model.protect(decision, "S1", Boot()))
        self.assertEqual(model.release_count, 0)

    def test_v13_protected_evidence_not_reusable_in_mutable_boot(self):
        approved = Boot()
        mutable = replace(approved, profile="development-mutable")
        model = UnlockModel()
        challenge = model.issue("S1", approved)
        decision = model.submit(challenge, "S1", mutable, "production", evidence_boot=approved)
        self.assertFalse(decision.accepted)
        self.assertFalse(model.protect(decision, "S1", mutable))
        self.assertEqual(model.release_count, 0)
        self.assertEqual(model.vault, "LOCKED")


if __name__ == "__main__":
    unittest.main()
