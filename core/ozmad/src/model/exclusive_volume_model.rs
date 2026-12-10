//! Synthetic 1C exclusive-volume state model.
//!
//! This is a deterministic test model only. It is not wired into `ozmad`, does
//! not implement a storage backend or SDK receipt service, and provides no
//! fencing or storage qualification.

use std::collections::BTreeMap;

type Step = u64;
type Epoch = u64;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Lease {
    owner: &'static str,
    generation: u64,
    epoch: Epoch,
    expires_at: Step,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Handle {
    accepted_epoch: Epoch,
    pending_effects: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ack {
    None,
    Acknowledged,
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receipt {
    Prepared,
    Cutover,
    Released,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BackendProof {
    durable_epoch: Epoch,
    rejects_existing_old_handles: bool,
    rejects_new_old_handles: bool,
}

struct GenerationReceiptQuery<'a> {
    manager: &'a ozmad::generation_management::GenerationManager,
    caller_id: &'a str,
    request_id: &'a str,
    target_generation: u64,
    plan_revision: &'a str,
}

struct EpochFenceEvidence<'a> {
    volume_request_id: &'static str,
    backend_proof: Option<BackendProof>,
    generation_receipt: GenerationReceiptQuery<'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RequestRecord {
    target: &'static str,
    receipt: Receipt,
}

#[derive(Clone, Debug)]
struct Volume {
    canonical_id: &'static str,
    aliases: Vec<&'static str>,
    durable_epoch: Epoch,
    issuer_generation: u64,
    lease: Option<Lease>,
    issuer_snapshot: Option<(u64, Option<Lease>)>,
    old_handles: Vec<Handle>,
    partitioned: bool,
    fence_ack: Ack,
    installed_fence_epoch: Option<Epoch>,
    rejects_existing_old_handles: bool,
    rejects_new_old_handles: bool,
    drain_complete: bool,
    held_unknown: bool,
    new_owner_granted: bool,
    granted_epoch: Option<Epoch>,
    pending_target: Option<&'static str>,
    requests: BTreeMap<&'static str, RequestRecord>,
    pre_fence_floor: Option<Epoch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrantError {
    HeldOrUnknown,
    AlreadyOwned,
    ExpiredOrMissing,
    ConflictingRequestId,
    UncertainHistory,
}

impl Volume {
    fn new(canonical_id: &'static str, aliases: &[&'static str], durable_epoch: Epoch) -> Self {
        Self {
            canonical_id,
            aliases: aliases.to_vec(),
            durable_epoch,
            issuer_generation: 0,
            lease: None,
            issuer_snapshot: None,
            old_handles: Vec::new(),
            partitioned: false,
            fence_ack: Ack::None,
            installed_fence_epoch: None,
            rejects_existing_old_handles: false,
            rejects_new_old_handles: false,
            drain_complete: true,
            held_unknown: false,
            new_owner_granted: false,
            granted_epoch: None,
            pending_target: None,
            requests: BTreeMap::new(),
            pre_fence_floor: None,
        }
    }

    fn resolves(&self, alias: &str) -> bool {
        self.aliases.contains(&alias)
    }

    fn request_exclusive(
        &mut self,
        alias: &str,
        owner: &'static str,
        generation: u64,
        epoch: Epoch,
        expiry: Step,
    ) -> Result<(), GrantError> {
        if !self.resolves(alias) {
            return Err(GrantError::ExpiredOrMissing);
        }
        if self.held_unknown {
            return Err(GrantError::HeldOrUnknown);
        }
        if self.lease.is_some() {
            return Err(GrantError::AlreadyOwned);
        }
        if epoch < self.durable_epoch {
            return Err(GrantError::HeldOrUnknown);
        }
        self.admit(owner, generation, epoch, expiry);
        Ok(())
    }

    fn admit(&mut self, owner: &'static str, generation: u64, epoch: Epoch, expiry: Step) {
        assert!(self.lease.is_none());
        assert!(!self.held_unknown);
        assert!(epoch >= self.durable_epoch);
        self.issuer_generation = generation;
        self.lease = Some(Lease {
            owner,
            generation,
            epoch,
            expires_at: expiry,
        });
    }

    fn open_writer(&mut self, epoch: Epoch) -> bool {
        if !self.accepts_epoch(epoch) {
            return false;
        }
        self.old_handles.push(Handle {
            accepted_epoch: epoch,
            pending_effects: 0,
        });
        true
    }

    fn queue_effect(&mut self, handle: usize) -> bool {
        let accepted_epoch = match self.old_handles.get(handle) {
            Some(open) => open.accepted_epoch,
            None => return false,
        };
        if self.accepts_epoch(accepted_epoch) {
            if let Some(open) = self.old_handles.get_mut(handle) {
                open.pending_effects += 1;
                self.drain_complete = false;
                true
            } else {
                false
            }
        } else {
            false
        }
    }

    fn advance_past_expiry(&mut self, now: Step) {
        if self
            .lease
            .as_ref()
            .is_some_and(|lease| now > lease.expires_at)
        {
            // Expiry alone does not revoke an existing writer or establish a fence.
            self.held_unknown = true;
        }
    }

    fn prepare_handoff(
        &mut self,
        request_id: &'static str,
        target: &'static str,
    ) -> Result<Receipt, GrantError> {
        if let Some(record) = self.requests.get(request_id) {
            return if record.target == target {
                Ok(record.receipt)
            } else {
                Err(GrantError::ConflictingRequestId)
            };
        }
        if self.partitioned {
            self.held_unknown = true;
            return Err(GrantError::UncertainHistory);
        }
        if !self.held_unknown {
            return Err(GrantError::ExpiredOrMissing);
        }
        self.requests.insert(
            request_id,
            RequestRecord {
                target,
                receipt: Receipt::Prepared,
            },
        );
        Ok(Receipt::Prepared)
    }

    fn install_fence(&mut self, new_epoch: Epoch, ack: Ack) -> bool {
        if self.partitioned {
            self.held_unknown = true;
            return false;
        }
        let old_epoch = match self.lease.as_ref() {
            Some(lease) => lease.epoch,
            None => return false,
        };
        let floor = old_epoch.max(self.durable_epoch);
        if new_epoch <= floor {
            return false;
        }
        self.pre_fence_floor = Some(floor);
        self.durable_epoch = new_epoch;
        self.installed_fence_epoch = Some(new_epoch);
        self.new_owner_granted = false;
        self.granted_epoch = None;
        self.pending_target = None;
        self.fence_ack = ack;
        if ack == Ack::Lost {
            // A lost acknowledgement is not backend proof; remain held pending inspection.
            self.held_unknown = true;
        }
        true
    }

    fn reconcile_fence(
        &mut self,
        request_id: &'static str,
        proof: Option<BackendProof>,
        receipt: Option<Receipt>,
    ) -> bool {
        if self.partitioned {
            self.held_unknown = true;
            return false;
        }
        let target = match self.requests.get(request_id) {
            Some(record) => record.target,
            None => {
                self.held_unknown = true;
                return false;
            }
        };
        let proof = match proof {
            Some(proof) => proof,
            None => {
                self.held_unknown = true;
                return false;
            }
        };
        let fence_epoch = match self.installed_fence_epoch {
            Some(epoch) => epoch,
            None => {
                self.held_unknown = true;
                return false;
            }
        };
        let receipt = match receipt {
            Some(receipt) if receipt != Receipt::Uncertain => receipt,
            _ => {
                self.held_unknown = true;
                return false;
            }
        };
        if proof.durable_epoch != fence_epoch
            || !proof.rejects_existing_old_handles
            || !proof.rejects_new_old_handles
            || !self.drain_complete
            || self
                .old_handles
                .iter()
                .any(|handle| handle.pending_effects != 0)
        {
            self.held_unknown = true;
            return false;
        }
        if self.new_owner_granted
            && self
                .lease
                .as_ref()
                .is_some_and(|lease| lease.owner == target && lease.epoch == fence_epoch)
        {
            // Replaying the same proof after transfer is idempotent.
            return true;
        }
        // A successful independent inspection resolves a lost fence ACK.
        self.fence_ack = Ack::Acknowledged;
        self.rejects_existing_old_handles = proof.rejects_existing_old_handles;
        self.rejects_new_old_handles = proof.rejects_new_old_handles;
        if let Some(record) = self.requests.get_mut(request_id) {
            record.receipt = receipt;
        }
        self.lease = None;
        self.held_unknown = false;
        self.pending_target = Some(target);
        true
    }

    /// Join a durable GenerationManager cutover receipt to the independent
    /// backend fence proof. The receipt establishes the recorded operation
    /// disposition only; it cannot substitute for epoch or drain evidence.
    fn reconcile_fence_with_generation_manager(
        &mut self,
        evidence: EpochFenceEvidence<'_>,
    ) -> bool {
        use ozmad::generation_management::ReceiptState;

        let receipt = match evidence
            .generation_receipt
            .manager
            .verify_transition_receipt(
                evidence.generation_receipt.caller_id,
                evidence.generation_receipt.request_id,
                evidence.generation_receipt.target_generation,
                evidence.generation_receipt.plan_revision,
            ) {
            Ok(Ok(receipt)) if receipt.state == ReceiptState::Cutover => receipt,
            _ => {
                self.held_unknown = true;
                return false;
            }
        };
        if receipt.request_id != evidence.generation_receipt.request_id {
            self.held_unknown = true;
            return false;
        }
        self.reconcile_fence(
            evidence.volume_request_id,
            evidence.backend_proof,
            Some(Receipt::Cutover),
        )
    }

    fn drain_effects(&mut self) {
        for handle in &mut self.old_handles {
            handle.pending_effects = 0;
        }
        self.drain_complete = true;
    }

    fn partition(&mut self) {
        self.partitioned = true;
        self.held_unknown = true;
    }

    fn reconnect(&mut self) {
        self.partitioned = false;
    }

    fn snapshot_issuer(&mut self) {
        self.issuer_snapshot = Some((self.issuer_generation, self.lease.clone()));
    }

    fn restore_issuer(&mut self) {
        if let Some((generation, lease)) = self.issuer_snapshot.clone() {
            self.issuer_generation = generation;
            self.lease = lease;
            // Durable backend epoch is deliberately not restored from this snapshot.
            if self
                .lease
                .as_ref()
                .is_some_and(|l| l.epoch < self.durable_epoch)
            {
                self.held_unknown = true;
            }
        }
    }

    fn grant_new_owner(&mut self, owner: &'static str, epoch: Epoch) -> Result<(), GrantError> {
        if self.held_unknown || !self.safe_to_reassign() {
            self.held_unknown = true;
            return Err(GrantError::HeldOrUnknown);
        }
        if self.lease.is_some() {
            return Err(GrantError::AlreadyOwned);
        }
        if Some(epoch) != self.installed_fence_epoch {
            return Err(GrantError::HeldOrUnknown);
        }
        self.issuer_generation += 1;
        self.lease = Some(Lease {
            owner,
            generation: self.issuer_generation,
            epoch,
            expires_at: 100,
        });
        self.new_owner_granted = true;
        self.granted_epoch = Some(epoch);
        Ok(())
    }

    fn attempt_pending_transfer(&mut self) -> Result<(), GrantError> {
        let Some(owner) = self.pending_target else {
            self.held_unknown = true;
            return Err(GrantError::HeldOrUnknown);
        };
        let Some(epoch) = self.installed_fence_epoch else {
            self.held_unknown = true;
            return Err(GrantError::HeldOrUnknown);
        };
        self.grant_new_owner(owner, epoch)
    }

    fn safe_to_reassign(&self) -> bool {
        let Some(fence_epoch) = self.installed_fence_epoch else {
            return false;
        };
        self.durable_epoch == fence_epoch
            && self.fence_ack == Ack::Acknowledged
            && self.rejects_existing_old_handles
            && self.rejects_new_old_handles
            && self.drain_complete
            && self
                .old_handles
                .iter()
                .all(|handle| handle.pending_effects == 0)
            && self
                .old_handles
                .iter()
                .all(|handle| handle.accepted_epoch < fence_epoch)
    }

    fn accepts_epoch(&self, epoch: Epoch) -> bool {
        if let Some(fence) = self.installed_fence_epoch {
            return epoch >= fence
                && self
                    .lease
                    .as_ref()
                    .is_some_and(|lease| lease.epoch == epoch);
        }
        self.lease
            .as_ref()
            .is_some_and(|lease| lease.epoch == epoch)
    }

    fn restore_old_request(
        &mut self,
        request_id: &'static str,
        target: &'static str,
    ) -> Result<Receipt, GrantError> {
        match self.requests.get(request_id) {
            Some(record) if record.target == target => Ok(record.receipt),
            Some(_) => Err(GrantError::ConflictingRequestId),
            None => {
                self.held_unknown = true;
                Err(GrantError::UncertainHistory)
            }
        }
    }

    fn invariant_holds(&self) -> bool {
        !self.new_owner_granted || {
            let Some(fence) = self.installed_fence_epoch else {
                return false;
            };
            let Some(before) = self.pre_fence_floor else {
                return false;
            };
            self.fence_ack == Ack::Acknowledged
                && self.rejects_existing_old_handles
                && self.rejects_new_old_handles
                && self.durable_epoch == fence
                && self
                    .old_handles
                    .iter()
                    .all(|handle| handle.pending_effects == 0)
                && self
                    .old_handles
                    .iter()
                    .all(|handle| handle.accepted_epoch < fence)
                && self.granted_epoch == Some(fence)
                && fence > before
        }
    }
}

fn capacity_gib(free: u64, outstanding: u64, already_reflected: u64, headroom: u64) -> (u64, u64) {
    let unreflected = outstanding.saturating_sub(already_reflected);
    (
        unreflected,
        free.saturating_sub(unreflected).saturating_sub(headroom),
    )
}

#[derive(Clone, Copy, Debug)]
enum Event {
    Expiry,
    HandoffRequest,
    Fence,
    AckLoss,
    Partition,
    Reconnect,
    Restore,
    Drain,
    BackendProof,
    TransferAttempt,
}

fn enumerate(events: &mut Vec<Event>, remaining: usize, check: &mut impl FnMut(&[Event])) {
    check(events);
    if remaining == 0 {
        return;
    }
    for event in [
        Event::Expiry,
        Event::HandoffRequest,
        Event::Fence,
        Event::AckLoss,
        Event::Partition,
        Event::Reconnect,
        Event::Restore,
        Event::Drain,
        Event::BackendProof,
        Event::TransferAttempt,
    ] {
        events.push(event);
        enumerate(events, remaining - 1, check);
        events.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmad::generation_management::{
        EffectDisposition, GenerationManager, Mutation, Receipt as GenerationReceipt,
        ReceiptState as GenerationReceiptState,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static PROVIDER_TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn provider_path(label: &str) -> std::path::PathBuf {
        let sequence = PROVIDER_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozmad-1c-generation-join-{}-{label}-{sequence}.json",
            unsafe { libc::getpid() }
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn expired_handoff() -> Volume {
        let mut volume = fixture();
        assert!(volume.open_writer(1));
        assert!(volume.queue_effect(0));
        volume.advance_past_expiry(6);
        assert_eq!(
            volume.prepare_handoff("handoff-7", "B"),
            Ok(Receipt::Prepared)
        );
        volume
    }

    fn fixture() -> Volume {
        let mut volume = Volume::new("backing-A", &["/mnt/a", "/dev/mapper/v1"], 1);
        volume.admit("A", 1, 1, 5);
        volume
    }

    #[test]
    fn aliases_share_one_canonical_owner_and_budget() {
        let mut volume = fixture();
        assert!(volume.resolves("/mnt/a"));
        assert!(volume.resolves("/dev/mapper/v1"));
        assert_eq!(volume.canonical_id, "backing-A");
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
        assert_eq!(capacity_gib(60, 40, 0, 0).1, 20);
        assert!(volume
            .lease
            .as_ref()
            .is_some_and(|lease| lease.owner != "B"));
        assert_eq!(
            volume.request_exclusive("/dev/mapper/v1", "B", 2, 2, 10),
            Err(GrantError::AlreadyOwned)
        );
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
    }

    #[test]
    fn expiry_and_prepared_receipt_do_not_transfer_before_fence_and_drain() {
        let mut volume = fixture();
        assert!(volume.open_writer(1));
        assert!(volume.queue_effect(0));
        volume.advance_past_expiry(6);
        assert_eq!(
            volume.prepare_handoff("handoff-7", "B"),
            Ok(Receipt::Prepared)
        );
        assert!(!volume.safe_to_reassign());
        assert_eq!(
            volume.grant_new_owner("B", 2),
            Err(GrantError::HeldOrUnknown)
        );
        assert!(volume.install_fence(2, Ack::Acknowledged));
        assert!(!volume.open_writer(1));
        assert!(!volume.queue_effect(0));
        assert!(!volume.safe_to_reassign());
        volume.drain_effects();
        assert!(!volume.safe_to_reassign());
        assert!(volume.reconcile_fence(
            "handoff-7",
            Some(BackendProof {
                durable_epoch: 2,
                rejects_existing_old_handles: true,
                rejects_new_old_handles: true,
            }),
            Some(Receipt::Cutover)
        ));
        assert!(volume.attempt_pending_transfer().is_ok());
        assert!(volume.invariant_holds());
        assert_eq!(volume.lease.as_ref().unwrap().owner, "B");
        assert!(volume.lease.as_ref().unwrap().generation > 1);
        assert!(!volume.open_writer(1));
        assert!(!volume.queue_effect(0));
        assert!(volume.open_writer(2));
    }

    #[test]
    fn lost_fence_ack_requires_original_request_and_backend_proof() {
        let mut volume = fixture();
        assert!(volume.open_writer(1));
        volume.advance_past_expiry(6);
        volume.prepare_handoff("handoff-7", "B").unwrap();
        assert!(volume.install_fence(2, Ack::Lost));
        volume.drain_effects();
        assert!(!volume.reconcile_fence("handoff-7", None, None));
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
        assert_eq!(
            volume.restore_old_request("handoff-7", "C"),
            Err(GrantError::ConflictingRequestId)
        );
        assert!(volume.reconcile_fence(
            "handoff-7",
            Some(BackendProof {
                durable_epoch: 2,
                rejects_existing_old_handles: true,
                rejects_new_old_handles: true,
            }),
            Some(Receipt::Released)
        ));
        assert!(volume.attempt_pending_transfer().is_ok());
        assert!(volume.invariant_holds());
    }

    #[test]
    fn generation_manager_lost_reply_inspect_and_exact_replay_join_independent_fence_proof() {
        let path = provider_path("lost-reply");
        let fence_path = provider_path("lost-reply-fence");
        let mut manager =
            GenerationManager::initialize(&path, "binding-1".into(), 4, "plan-1".into()).unwrap();
        let fence =
            ozmad::local_volume_fence::LocalVolumeFence::initialize(&fence_path, 1).unwrap();
        let prepared_mutation = Mutation::Reconcile {
            request_id: "prepare-7".into(),
            expected_generation: 4,
            plan_revision: "plan-1".into(),
        };
        let prepared = manager
            .mutate(
                "caller-A",
                true,
                prepared_mutation,
                EffectDisposition::Prepared,
            )
            .unwrap()
            .unwrap();
        assert_eq!(prepared.state, GenerationReceiptState::Prepared);

        let mut volume = expired_handoff();
        // A prepared receipt is a durable operation disposition, not a fence.
        assert!(
            !volume.reconcile_fence_with_generation_manager(EpochFenceEvidence {
                volume_request_id: "handoff-7",
                backend_proof: None,
                generation_receipt: GenerationReceiptQuery {
                    manager: &manager,
                    caller_id: "caller-A",
                    request_id: "prepare-7",
                    target_generation: prepared.generation,
                    plan_revision: "plan-1",
                },
            },)
        );
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
        assert!(!volume.new_owner_granted);

        let cutover_mutation = Mutation::Reconcile {
            request_id: "cutover-7".into(),
            expected_generation: 5,
            plan_revision: "plan-1".into(),
        };
        // The operation commits durably, but its returned receipt is lost to
        // the caller. Reopen and recover that exact receipt by request ID.
        drop(
            manager
                .mutate(
                    "caller-A",
                    true,
                    cutover_mutation.clone(),
                    EffectDisposition::Cutover,
                )
                .unwrap(),
        );
        drop(manager);
        let mut reopened = GenerationManager::open(&path).unwrap();
        let inspected = reopened
            .inspect("caller-A", "cutover-7", true)
            .unwrap()
            .unwrap();
        assert_eq!(inspected.request_id, "cutover-7");
        assert_eq!(inspected.generation, 6);
        assert_eq!(inspected.state, GenerationReceiptState::Cutover);
        let replayed = reopened
            .mutate(
                "caller-A",
                true,
                cutover_mutation,
                EffectDisposition::Cutover,
            )
            .unwrap()
            .unwrap();
        assert_eq!(replayed, inspected);

        assert_eq!(fence.advance(2).unwrap(), 2);
        drop(fence);
        let fence = ozmad::local_volume_fence::LocalVolumeFence::open(&fence_path).unwrap();
        assert!(volume.install_fence(2, Ack::Lost));
        let mut stale_effects = 0;
        assert!(fence
            .with_authorized_write(1, || stale_effects += 1)
            .is_err());
        assert_eq!(stale_effects, 0);
        let existing_old_handle_rejected = fence.authorize_write(1).is_err();
        let new_old_handle_rejected = fence.authorize_write(1).is_err();
        assert!(existing_old_handle_rejected && new_old_handle_rejected);
        assert_eq!(fence.current_token().unwrap(), 2);
        // Even a valid cutover receipt cannot transfer ownership by itself.
        assert!(
            !volume.reconcile_fence_with_generation_manager(EpochFenceEvidence {
                volume_request_id: "handoff-7",
                backend_proof: None,
                generation_receipt: GenerationReceiptQuery {
                    manager: &reopened,
                    caller_id: "caller-A",
                    request_id: "cutover-7",
                    target_generation: inspected.generation,
                    plan_revision: "plan-1",
                },
            },)
        );
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
        assert!(!volume.new_owner_granted);
        assert!(volume.held_unknown);

        assert!(
            !volume.reconcile_fence_with_generation_manager(EpochFenceEvidence {
                volume_request_id: "handoff-7",
                backend_proof: Some(BackendProof {
                    durable_epoch: fence.current_token().unwrap(),
                    rejects_existing_old_handles: existing_old_handle_rejected,
                    rejects_new_old_handles: new_old_handle_rejected,
                }),
                generation_receipt: GenerationReceiptQuery {
                    manager: &reopened,
                    caller_id: "caller-A",
                    request_id: "cutover-7",
                    target_generation: inspected.generation,
                    plan_revision: "plan-1",
                },
            },)
        );
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
        assert!(volume.held_unknown);
        volume.drain_effects();
        assert!(
            volume.reconcile_fence_with_generation_manager(EpochFenceEvidence {
                volume_request_id: "handoff-7",
                backend_proof: Some(BackendProof {
                    durable_epoch: fence.current_token().unwrap(),
                    rejects_existing_old_handles: existing_old_handle_rejected,
                    rejects_new_old_handles: new_old_handle_rejected,
                }),
                generation_receipt: GenerationReceiptQuery {
                    manager: &reopened,
                    caller_id: "caller-A",
                    request_id: "cutover-7",
                    target_generation: inspected.generation,
                    plan_revision: "plan-1",
                },
            },)
        );
        assert!(volume.attempt_pending_transfer().is_ok());
        assert_eq!(volume.lease.as_ref().unwrap().owner, "B");
        assert_eq!(volume.lease.as_ref().unwrap().epoch, 2);
        assert_eq!(
            fence
                .with_authorized_write(2, || "new owner write")
                .unwrap(),
            "new owner write"
        );
        assert!(volume.invariant_holds());
        drop(fence);
        let _ = std::fs::remove_file(&fence_path);
        let _ = std::fs::remove_file(format!("{}.lock", fence_path.display()));
        drop(reopened);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn released_generation_receipt_alone_cannot_transfer_volume_epoch() {
        let path = provider_path("released-only");
        let mut manager =
            GenerationManager::initialize(&path, "binding-1".into(), 4, "plan-1".into()).unwrap();
        let released: GenerationReceipt = manager
            .mutate(
                "caller-A",
                true,
                Mutation::Release {
                    request_id: "release-7".into(),
                    expected_generation: 4,
                },
                EffectDisposition::Cutover,
            )
            .unwrap()
            .unwrap();
        assert_eq!(released.state, GenerationReceiptState::Released);

        let mut volume = expired_handoff();
        assert!(
            !volume.reconcile_fence_with_generation_manager(EpochFenceEvidence {
                volume_request_id: "handoff-7",
                backend_proof: None,
                generation_receipt: GenerationReceiptQuery {
                    manager: &manager,
                    caller_id: "caller-A",
                    request_id: "release-7",
                    target_generation: released.generation,
                    plan_revision: "plan-1",
                },
            },)
        );
        assert_eq!(volume.lease.as_ref().unwrap().owner, "A");
        assert!(!volume.new_owner_granted);
        assert!(volume.held_unknown);
        drop(manager);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn partition_and_unavailable_history_keep_resource_held() {
        let mut volume = fixture();
        assert!(volume.open_writer(1));
        volume.advance_past_expiry(6);
        volume.partition();
        assert_eq!(
            volume.prepare_handoff("handoff-7", "B"),
            Err(GrantError::UncertainHistory)
        );
        assert!(!volume.reconcile_fence("handoff-7", None, None));
        assert_eq!(
            volume.grant_new_owner("B", 2),
            Err(GrantError::HeldOrUnknown)
        );
        assert!(volume
            .lease
            .as_ref()
            .is_some_and(|lease| lease.owner == "A"));
    }

    #[test]
    fn restored_issuer_snapshot_cannot_rollback_backend_epoch_or_reuse_id() {
        let mut volume = Volume::new("backing-A", &["/mnt/a"], 7);
        volume.admit("A", 1, 7, 5);
        volume.snapshot_issuer();
        assert!(volume.open_writer(7));
        volume.advance_past_expiry(6);
        volume.prepare_handoff("handoff-7", "B").unwrap();
        assert!(volume.install_fence(8, Ack::Acknowledged));
        volume.drain_effects();
        assert!(volume.reconcile_fence(
            "handoff-7",
            Some(BackendProof {
                durable_epoch: 8,
                rejects_existing_old_handles: true,
                rejects_new_old_handles: true,
            }),
            Some(Receipt::Cutover)
        ));
        assert!(volume.attempt_pending_transfer().is_ok());
        volume.restore_issuer();
        assert_eq!(volume.durable_epoch, 8);
        assert!(volume.held_unknown);
        assert_eq!(
            volume.restore_old_request("handoff-7", "B"),
            Ok(Receipt::Cutover)
        );
        assert_eq!(
            volume.restore_old_request("handoff-7", "C"),
            Err(GrantError::ConflictingRequestId)
        );
        assert_eq!(
            volume.grant_new_owner("C", 9),
            Err(GrantError::HeldOrUnknown)
        );
    }

    #[test]
    fn capacity_does_not_double_subtract_reflected_reservations() {
        assert_eq!(capacity_gib(60, 40, 0, 0), (40, 20));
        assert_eq!(capacity_gib(60, 40, 40, 0), (0, 60));
        assert_eq!(capacity_gib(5, 10, 2, 1), (8, 0));
    }

    #[test]
    fn subsequent_transfer_uses_a_strictly_newer_epoch() {
        let mut volume = fixture();
        assert!(volume.open_writer(1));
        volume.advance_past_expiry(6);
        volume.prepare_handoff("handoff-7", "B").unwrap();
        assert!(volume.install_fence(2, Ack::Acknowledged));
        volume.drain_effects();
        assert!(volume.reconcile_fence(
            "handoff-7",
            Some(BackendProof {
                durable_epoch: 2,
                rejects_existing_old_handles: true,
                rejects_new_old_handles: true,
            }),
            Some(Receipt::Cutover)
        ));
        assert!(volume.attempt_pending_transfer().is_ok());
        assert!(volume.open_writer(2));
        volume.advance_past_expiry(101);
        volume.prepare_handoff("handoff-8", "C").unwrap();
        assert!(volume.install_fence(3, Ack::Acknowledged));
        volume.drain_effects();
        assert!(volume.reconcile_fence(
            "handoff-8",
            Some(BackendProof {
                durable_epoch: 3,
                rejects_existing_old_handles: true,
                rejects_new_old_handles: true,
            }),
            Some(Receipt::Released)
        ));
        assert!(volume.attempt_pending_transfer().is_ok());
        assert_eq!(volume.lease.as_ref().unwrap().owner, "C");
        assert_eq!(volume.lease.as_ref().unwrap().epoch, 3);
        assert!(volume.invariant_holds());
    }

    #[test]
    fn bounded_transition_ordering_checks_safety_invariant_after_each_prefix() {
        let mut events = Vec::new();
        let mut observed_safe_transfer = false;
        let mut observed_held_transfer_attempt = false;
        enumerate(&mut events, 6, &mut |sequence| {
            let mut volume = fixture();
            assert!(
                volume.invariant_holds(),
                "unsafe initial state: {sequence:?}"
            );
            for event in sequence {
                match event {
                    Event::Expiry => volume.advance_past_expiry(6),
                    Event::HandoffRequest => {
                        let _ = volume.prepare_handoff("handoff-enumerated", "B");
                    }
                    Event::Fence => {
                        let _ = volume.install_fence(2, Ack::Acknowledged);
                    }
                    Event::AckLoss => {
                        let _ = volume.install_fence(2, Ack::Lost);
                    }
                    Event::Partition => volume.partition(),
                    Event::Reconnect => volume.reconnect(),
                    Event::Restore => volume.restore_issuer(),
                    Event::Drain => volume.drain_effects(),
                    Event::BackendProof => {
                        let proof =
                            volume
                                .installed_fence_epoch
                                .map(|durable_epoch| BackendProof {
                                    durable_epoch,
                                    rejects_existing_old_handles: true,
                                    rejects_new_old_handles: true,
                                });
                        let _ = volume.reconcile_fence(
                            "handoff-enumerated",
                            proof,
                            Some(Receipt::Cutover),
                        );
                    }
                    Event::TransferAttempt => {
                        let prerequisites_met = volume.pending_target.is_some()
                            && !volume.held_unknown
                            && volume.lease.is_none()
                            && volume.safe_to_reassign();
                        let result = volume.attempt_pending_transfer();
                        if prerequisites_met {
                            if result.is_ok() {
                                observed_safe_transfer = true;
                            }
                        } else if volume.lease.is_none() {
                            assert!(result.is_err());
                            assert!(volume.held_unknown);
                            observed_held_transfer_attempt = true;
                        }
                    }
                }
                assert!(volume.invariant_holds(), "unsafe prefix: {sequence:?}");
            }
        });
        assert!(
            observed_safe_transfer,
            "enumeration must reach a safe transfer"
        );
        assert!(
            observed_held_transfer_attempt,
            "enumeration must reject an early transfer attempt"
        );
    }
}
