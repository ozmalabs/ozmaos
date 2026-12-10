//! Synthetic trial-write and rollback model for task 3A.
//!
//! This is a deterministic state model only. Generation authorization,
//! signatures, boot selection, persistence, and app-instance continuity are
//! represented by abstract inputs; this module does not implement or qualify
//! any of them in a guest or on hardware.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
    pub fn new(active_generation: impl Into<String>, setting: Setting) -> Self {
        Self {
            active_generation: active_generation.into(),
            candidate_generation: None,
            fallback_a_authorized: false,
            compatibility: None,
            phase: TrialPhase::Stable,
            setting,
            writes: HashMap::new(),
            mutation_count: 0,
            same_instance_continuity_authorized: false,
        }
    }

    pub fn begin_trial(
        &mut self,
        candidate_generation: impl Into<String>,
        compatibility: DataCompatibility,
        fallback_a_authorized: bool,
    ) {
        self.candidate_generation = Some(candidate_generation.into());
        self.compatibility = Some(compatibility);
        self.fallback_a_authorized = fallback_a_authorized;
        self.phase = TrialPhase::Trial;
        self.same_instance_continuity_authorized = false;
    }

    pub fn commit_setting(
        &mut self,
        request: &WriteRequest,
        reply_delivered: bool,
    ) -> WriteOutcome {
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

        self.setting.revision += 1;
        self.setting.value = request.value.clone();
        self.mutation_count += 1;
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
        );
        model.begin_trial("B", compatibility, true);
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
}
