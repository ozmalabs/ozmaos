//! Synthetic trial-write and rollback model for task 3A.
//!
//! This is a deterministic state model only. Generation authorization,
//! signatures, boot selection, persistence, and app-instance continuity are
//! represented by abstract inputs; this module does not implement or qualify
//! any of them in a guest or on hardware.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_SETTING_VALUE_BYTES: usize = 1_048_576;
const MAX_WRITE_RECEIPTS: usize = 4096;
const MAX_ID_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataCompatibility {
    Compatible,
    Incompatible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrialPhase {
    Stable,
    Trial,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    pub revision: u64,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteRequest {
    pub request_id: String,
    pub app_instance_id: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub request_id: String,
    pub app_instance_id: String,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteOutcome {
    Committed(WriteReceipt),
    ReplyLost(WriteReceipt),
    DeferredUntilPromotion,
    OutcomeUncertain,
    Denied(DenialReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenialReason {
    TrialNotActive,
    AlreadyRolledBack,
    FallbackNotAuthorized,
    IncompatibleTrial,
    AppInstanceMismatch,
    RequestIdConflict,
    RetryAfterUncertainOutcome,
    InvalidRequest,
    ReceiptCapacity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReceiptLookup {
    Found(WriteReceipt),
    OutcomeUncertain,
    Denied(DenialReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredWrite {
    receipt: WriteReceipt,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialRollbackModel {
    active_generation: String,
    candidate_generation: Option<String>,
    fallback_a_authorized: bool,
    compatibility: Option<DataCompatibility>,
    phase: TrialPhase,
    setting: Setting,
    writes: HashMap<String, StoredWrite>,
    mutation_count: u64,
    /// Whether the host can prove continuity for the same app instance after
    /// restart/update. This is explicitly supplied, never inferred from ID
    /// reuse or the latest setting value.
    same_instance_continuity_authorized: bool,
}

impl TrialRollbackModel {
    pub fn new(
        active_generation: impl Into<String>,
        setting: Setting,
    ) -> Result<Self, DenialReason> {
        let active_generation = active_generation.into();
        if !valid_id(&active_generation) || setting.value.len() > MAX_SETTING_VALUE_BYTES {
            return Err(DenialReason::InvalidRequest);
        }
        Ok(Self {
            active_generation,
            candidate_generation: None,
            fallback_a_authorized: false,
            compatibility: None,
            phase: TrialPhase::Stable,
            setting,
            writes: HashMap::new(),
            mutation_count: 0,
            same_instance_continuity_authorized: false,
        })
    }

    pub fn begin_trial(
        &mut self,
        candidate_generation: impl Into<String>,
        compatibility: DataCompatibility,
        fallback_a_authorized: bool,
    ) -> Result<(), DenialReason> {
        let candidate_generation = candidate_generation.into();
        if !valid_id(&candidate_generation) || candidate_generation == self.active_generation {
            return Err(DenialReason::InvalidRequest);
        }
        self.candidate_generation = Some(candidate_generation);
        self.compatibility = Some(compatibility);
        self.fallback_a_authorized = fallback_a_authorized;
        self.phase = TrialPhase::Trial;
        self.same_instance_continuity_authorized = false;
        Ok(())
    }

    pub fn commit_setting(
        &mut self,
        request: &WriteRequest,
        reply_delivered: bool,
    ) -> WriteOutcome {
        if !valid_id(&request.request_id)
            || !valid_id(&request.app_instance_id)
            || request.value.len() > MAX_SETTING_VALUE_BYTES
        {
            return WriteOutcome::Denied(DenialReason::InvalidRequest);
        }
        if self.phase != TrialPhase::Trial {
            return WriteOutcome::Denied(if self.phase == TrialPhase::RolledBack {
                DenialReason::AlreadyRolledBack
            } else {
                DenialReason::TrialNotActive
            });
        }
        if self.compatibility == Some(DataCompatibility::Incompatible) {
            // Do not acknowledge a commit which the fallback generation may
            // not be able to read. The model keeps the old complete value.
            return WriteOutcome::DeferredUntilPromotion;
        }
        if self.compatibility != Some(DataCompatibility::Compatible) {
            return WriteOutcome::OutcomeUncertain;
        }

        if let Some(existing) = self.writes.get(&request.request_id) {
            if existing.receipt.app_instance_id != request.app_instance_id {
                return WriteOutcome::Denied(DenialReason::AppInstanceMismatch);
            }
            if existing.value != request.value {
                return WriteOutcome::Denied(DenialReason::RequestIdConflict);
            }
            return if reply_delivered {
                WriteOutcome::Committed(existing.receipt.clone())
            } else {
                WriteOutcome::ReplyLost(existing.receipt.clone())
            };
        }

        if self.writes.len() >= MAX_WRITE_RECEIPTS {
            return WriteOutcome::Denied(DenialReason::ReceiptCapacity);
        }
        let Some(next_revision) = self.setting.revision.checked_add(1) else {
            return WriteOutcome::Denied(DenialReason::ReceiptCapacity);
        };
        let Some(next_mutation_count) = self.mutation_count.checked_add(1) else {
            return WriteOutcome::Denied(DenialReason::ReceiptCapacity);
        };

        self.setting.revision = next_revision;
        self.setting.value = request.value.clone();
        self.mutation_count = next_mutation_count;
        let receipt = WriteReceipt {
            request_id: request.request_id.clone(),
            app_instance_id: request.app_instance_id.clone(),
            revision: self.setting.revision,
        };
        self.writes.insert(
            request.request_id.clone(),
            StoredWrite {
                receipt: receipt.clone(),
                value: request.value.clone(),
            },
        );

        if reply_delivered {
            WriteOutcome::Committed(receipt)
        } else {
            WriteOutcome::ReplyLost(receipt)
        }
    }

    /// Roll back to A only when the caller supplies the independent abstract
    /// authorization result. No signature or boot-chain validation is done.
    pub fn rollback_to_active_a(&mut self, active_a_authorized: bool) -> Result<(), DenialReason> {
        if self.phase != TrialPhase::Trial {
            return Err(DenialReason::TrialNotActive);
        }
        if !self.fallback_a_authorized || !active_a_authorized {
            return Err(DenialReason::FallbackNotAuthorized);
        }
        self.candidate_generation
            .take()
            .ok_or(DenialReason::TrialNotActive)?;
        // The candidate never became active in this bounded scenario; A stays
        // active and the complete setting revision remains available to it.
        self.phase = TrialPhase::RolledBack;
        Ok(())
    }

    pub fn authorize_same_instance_continuity(&mut self, authorized: bool) {
        self.same_instance_continuity_authorized = authorized;
    }

    pub fn lookup_receipt(
        &self,
        request_id: &str,
        authenticated_app_instance_id: &str,
    ) -> ReceiptLookup {
        let Some(stored) = self.writes.get(request_id) else {
            return ReceiptLookup::OutcomeUncertain;
        };
        if stored.receipt.app_instance_id != authenticated_app_instance_id {
            return ReceiptLookup::Denied(DenialReason::AppInstanceMismatch);
        }
        if self.phase == TrialPhase::RolledBack && !self.same_instance_continuity_authorized {
            return ReceiptLookup::OutcomeUncertain;
        }
        ReceiptLookup::Found(stored.receipt.clone())
    }

    /// A post-restart retry is prohibited when continuity is absent. When
    /// continuity is present this resolves to the original durable receipt and
    /// never applies a second mutation.
    pub fn retry_original_write(&self, request: &WriteRequest) -> WriteOutcome {
        if self.phase == TrialPhase::RolledBack && !self.same_instance_continuity_authorized {
            return WriteOutcome::OutcomeUncertain;
        }
        match self.writes.get(&request.request_id) {
            Some(existing) if existing.receipt.app_instance_id != request.app_instance_id => {
                WriteOutcome::Denied(DenialReason::AppInstanceMismatch)
            }
            Some(existing) if existing.value != request.value => {
                WriteOutcome::Denied(DenialReason::RequestIdConflict)
            }
            Some(existing) => WriteOutcome::Committed(existing.receipt.clone()),
            None => WriteOutcome::OutcomeUncertain,
        }
    }

    pub fn setting(&self) -> &Setting {
        &self.setting
    }

    pub fn active_generation(&self) -> &str {
        &self.active_generation
    }

    pub fn phase(&self) -> TrialPhase {
        self.phase
    }

    pub fn mutation_count(&self) -> u64 {
        self.mutation_count
    }
}

fn valid_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ID_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(compatibility: DataCompatibility) -> TrialRollbackModel {
        let mut model = TrialRollbackModel::new(
            "A",
            Setting {
                revision: 1,
                value: "0x05".into(),
            },
        )
        .unwrap();
        model.begin_trial("B", compatibility, true).unwrap();
        model
    }

    fn write_request() -> WriteRequest {
        WriteRequest {
            request_id: "write-1".into(),
            app_instance_id: "app-instance-1".into(),
            value: "0x06".into(),
        }
    }

    fn rollback(model: &mut TrialRollbackModel) {
        model.rollback_to_active_a(true).unwrap();
        assert_eq!(model.active_generation(), "A");
        assert_eq!(model.phase(), TrialPhase::RolledBack);
        assert_eq!(model.setting().revision, 2);
        assert_eq!(model.setting().value, "0x06");
    }

    #[test]
    fn compatible_trial_write_with_delivered_reply_survives_rollback() {
        let mut model = fixture(DataCompatibility::Compatible);
        assert!(matches!(
            model.commit_setting(&write_request(), true),
            WriteOutcome::Committed(WriteReceipt { revision: 2, .. })
        ));
        rollback(&mut model);
        assert_eq!(model.mutation_count(), 1);
    }

    #[test]
    fn compatible_trial_write_with_lost_reply_recovers_for_continuous_instance() {
        let mut model = fixture(DataCompatibility::Compatible);
        let request = write_request();
        assert!(matches!(
            model.commit_setting(&request, false),
            WriteOutcome::ReplyLost(WriteReceipt { revision: 2, .. })
        ));
        rollback(&mut model);
        model.authorize_same_instance_continuity(true);
        assert!(matches!(
            model.lookup_receipt("write-1", "app-instance-1"),
            ReceiptLookup::Found(WriteReceipt { revision: 2, .. })
        ));
        assert!(matches!(
            model.retry_original_write(&request),
            WriteOutcome::Committed(WriteReceipt { revision: 2, .. })
        ));
        assert_eq!(model.mutation_count(), 1);
        assert_eq!(model.setting().value, "0x06");
    }

    #[test]
    fn different_instance_cannot_read_or_recover_receipt() {
        let mut model = fixture(DataCompatibility::Compatible);
        let request = write_request();
        let _ = model.commit_setting(&request, false);
        rollback(&mut model);
        model.authorize_same_instance_continuity(true);
        assert_eq!(
            model.lookup_receipt("write-1", "app-instance-2"),
            ReceiptLookup::Denied(DenialReason::AppInstanceMismatch)
        );
        let mut other = request.clone();
        other.app_instance_id = "app-instance-2".into();
        assert_eq!(
            model.retry_original_write(&other),
            WriteOutcome::Denied(DenialReason::AppInstanceMismatch)
        );
        assert_eq!(model.mutation_count(), 1);
    }

    #[test]
    fn absent_continuity_preserves_uncertainty_and_blocks_retry() {
        let mut model = fixture(DataCompatibility::Compatible);
        let request = write_request();
        let _ = model.commit_setting(&request, false);
        rollback(&mut model);
        assert_eq!(
            model.lookup_receipt("write-1", "app-instance-1"),
            ReceiptLookup::OutcomeUncertain
        );
        assert_eq!(
            model.retry_original_write(&request),
            WriteOutcome::OutcomeUncertain
        );
        assert_eq!(model.mutation_count(), 1);
    }

    #[test]
    fn incompatible_trial_write_is_deferred_without_acknowledging_commit() {
        let mut model = fixture(DataCompatibility::Incompatible);
        assert_eq!(
            model.commit_setting(&write_request(), true),
            WriteOutcome::DeferredUntilPromotion
        );
        assert_eq!(model.setting().revision, 1);
        assert_eq!(model.setting().value, "0x05");
        assert_eq!(model.mutation_count(), 0);
    }

    #[test]
    fn trial_write_model_bounds_receipts_values_and_identifiers() {
        let mut model = fixture(DataCompatibility::Compatible);
        for index in 0..MAX_WRITE_RECEIPTS {
            let request = WriteRequest {
                request_id: format!("write-{index}"),
                app_instance_id: "app-instance-1".into(),
                value: "0x06".into(),
            };
            assert!(matches!(
                model.commit_setting(&request, true),
                WriteOutcome::Committed(_)
            ));
        }
        let revision_at_capacity = model.setting().revision;
        let count_at_capacity = model.mutation_count();
        assert_eq!(model.writes.len(), MAX_WRITE_RECEIPTS);

        let exact_replay = WriteRequest {
            request_id: "write-0".into(),
            app_instance_id: "app-instance-1".into(),
            value: "0x06".into(),
        };
        assert!(matches!(
            model.commit_setting(&exact_replay, true),
            WriteOutcome::Committed(WriteReceipt { revision: 2, .. })
        ));

        let mut new_request = write_request();
        new_request.request_id = "capacity-overflow".into();
        assert_eq!(
            model.commit_setting(&new_request, true),
            WriteOutcome::Denied(DenialReason::ReceiptCapacity)
        );

        let mut oversized_value = write_request();
        oversized_value.value = "x".repeat(MAX_SETTING_VALUE_BYTES + 1);
        assert_eq!(
            model.commit_setting(&oversized_value, true),
            WriteOutcome::Denied(DenialReason::InvalidRequest)
        );
        let mut malformed_id = write_request();
        malformed_id.request_id = "bad id".into();
        assert_eq!(
            model.commit_setting(&malformed_id, true),
            WriteOutcome::Denied(DenialReason::InvalidRequest)
        );
        assert_eq!(model.setting().revision, revision_at_capacity);
        assert_eq!(model.mutation_count(), count_at_capacity);

        let mut exhausted_revision = fixture(DataCompatibility::Compatible);
        exhausted_revision.setting.revision = u64::MAX;
        assert_eq!(
            exhausted_revision.commit_setting(&write_request(), true),
            WriteOutcome::Denied(DenialReason::ReceiptCapacity)
        );
        assert_eq!(exhausted_revision.mutation_count(), 0);

        let mut exhausted_mutations = fixture(DataCompatibility::Compatible);
        exhausted_mutations.mutation_count = u64::MAX;
        assert_eq!(
            exhausted_mutations.commit_setting(&write_request(), true),
            WriteOutcome::Denied(DenialReason::ReceiptCapacity)
        );
        assert_eq!(exhausted_mutations.setting().revision, 1);
    }
}
