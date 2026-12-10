//! Typed local SDK discovery and admission policy join.
//!
//! Requests contain provider/workload intent only. Caller and owner identities,
//! operation grants, and claim ceilings come from the trusted context policy.
//! This is a local facade, not broker/C ABI integration or remote authority.

use crate::admission::{
    AdmissionError, AdmissionReceipt, LocalAdmissionController, LocalAdmissionRequest,
    LocalReservation, MonotonicClock, ReservationState, ResourceClaim, ResourceDimension,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PROVIDER_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkOperation {
    Read,
    Search,
    Write,
    Lease,
    Release,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdkAdmissionError {
    Invalid(&'static str),
    ProviderNotFound,
    Denied,
    ClaimExceedsPolicy(ResourceDimension),
    Admission(AdmissionError),
}

impl std::fmt::Display for SdkAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SDK discovery/admission denied: {self:?}")
    }
}
impl std::error::Error for SdkAdmissionError {}
impl From<AdmissionError> for SdkAdmissionError {
    fn from(value: AdmissionError) -> Self {
        Self::Admission(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkProvider {
    pub provider_id: String,
    pub capabilities: BTreeSet<SdkOperation>,
}

/// Local policy output from an already-authorized session. The policy
/// implementation must derive these identity and grant fields from the
/// authenticated session/manifest join, never from request JSON.
#[derive(Debug, Clone)]
pub struct TrustedSdkAccess {
    pub caller_id: String,
    pub owner_id: String,
    pub local_operations: BTreeSet<SdkOperation>,
    pub manifest_operations: BTreeSet<SdkOperation>,
    pub maximum_claim_units: BTreeMap<ResourceDimension, u64>,
    pub maximum_lease_ttl_ms: u64,
}

pub trait SdkAdmissionPolicy<C> {
    fn trusted_access(
        &self,
        context: &C,
        provider_id: &str,
    ) -> Result<TrustedSdkAccess, SdkAdmissionError>;

    /// Confirm that the trusted workload/backend observer recorded this exact
    /// reservation's workload as stopped. Request JSON cannot supply this fact.
    fn confirm_stopped(
        &self,
        context: &C,
        provider_id: &str,
        reservation: &LocalReservation,
    ) -> Result<bool, SdkAdmissionError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkDiscoverRequest {
    pub provider_id: String,
    pub requested_operations: BTreeSet<SdkOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkDiscoverResponse {
    pub provider_id: String,
    pub authorized_operations: BTreeSet<SdkOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkLeaseRequest {
    pub provider_id: String,
    pub request_id: String,
    pub workload_id: String,
    pub expected_admission_revision: u64,
    pub lease_ttl_ms: u64,
    pub claims: BTreeMap<ResourceDimension, ResourceClaim>,
    pub requested_operations: BTreeSet<SdkOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkLeaseResponse {
    pub provider_id: String,
    pub owner_id: String,
    pub receipt: AdmissionReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkReleaseRequest {
    pub provider_id: String,
    pub reservation_id: String,
    pub expected_admission_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkReleaseResponse {
    pub provider_id: String,
    pub revision: u64,
    pub state: ReservationState,
}

pub struct SdkDiscoveryAdmission<C, P> {
    providers: BTreeMap<String, SdkProvider>,
    policy: P,
    _context: std::marker::PhantomData<fn(C)>,
}

impl<C, P: SdkAdmissionPolicy<C>> SdkDiscoveryAdmission<C, P> {
    pub fn new(
        providers: impl IntoIterator<Item = SdkProvider>,
        policy: P,
    ) -> Result<Self, SdkAdmissionError> {
        let mut by_id = BTreeMap::new();
        for provider in providers {
            validate_provider_id(&provider.provider_id)?;
            if provider.capabilities.is_empty()
                || by_id
                    .insert(provider.provider_id.clone(), provider)
                    .is_some()
            {
                return Err(SdkAdmissionError::Invalid("provider catalog"));
            }
        }
        Ok(Self {
            providers: by_id,
            policy,
            _context: std::marker::PhantomData,
        })
    }

    pub fn discover(
        &self,
        context: &C,
        request: SdkDiscoverRequest,
    ) -> Result<SdkDiscoverResponse, SdkAdmissionError> {
        let provider = self.provider(&request.provider_id)?;
        let access = self.policy.trusted_access(context, &request.provider_id)?;
        validate_access(&access)?;
        let authorized_operations = intersect_operations(
            &request.requested_operations,
            &provider.capabilities,
            &access,
        );
        Ok(SdkDiscoverResponse {
            provider_id: provider.provider_id.clone(),
            authorized_operations,
        })
    }

    pub fn admit<K: MonotonicClock>(
        &self,
        context: &C,
        admission: &mut LocalAdmissionController<K>,
        request: SdkLeaseRequest,
    ) -> Result<SdkLeaseResponse, SdkAdmissionError> {
        let provider = self.provider(&request.provider_id)?;
        let access = self.policy.trusted_access(context, &request.provider_id)?;
        validate_access(&access)?;
        let authorized = intersect_operations(
            &request.requested_operations,
            &provider.capabilities,
            &access,
        );
        if !authorized.contains(&SdkOperation::Lease) {
            return Err(SdkAdmissionError::Denied);
        }
        if request.lease_ttl_ms == 0 || request.lease_ttl_ms > access.maximum_lease_ttl_ms {
            return Err(SdkAdmissionError::Denied);
        }
        for (dimension, claim) in &request.claims {
            if access
                .maximum_claim_units
                .get(dimension)
                .is_none_or(|maximum| claim.units > *maximum)
            {
                return Err(SdkAdmissionError::ClaimExceedsPolicy(*dimension));
            }
        }
        let receipt = admission.admit(
            &access.caller_id,
            LocalAdmissionRequest {
                request_id: request.request_id,
                workload_id: request.workload_id,
                expected_revision: request.expected_admission_revision,
                lease_ttl_ms: request.lease_ttl_ms,
                claims: request.claims,
                storage: None,
            },
        )?;
        Ok(SdkLeaseResponse {
            provider_id: request.provider_id,
            owner_id: access.owner_id,
            receipt,
        })
    }

    pub fn release<K: MonotonicClock>(
        &self,
        context: &C,
        admission: &mut LocalAdmissionController<K>,
        request: SdkReleaseRequest,
    ) -> Result<SdkReleaseResponse, SdkAdmissionError> {
        self.provider(&request.provider_id)?;
        let access = self.policy.trusted_access(context, &request.provider_id)?;
        validate_access(&access)?;
        if !access.local_operations.contains(&SdkOperation::Release)
            || !access.manifest_operations.contains(&SdkOperation::Release)
            || !self
                .provider(&request.provider_id)?
                .capabilities
                .contains(&SdkOperation::Release)
        {
            return Err(SdkAdmissionError::Denied);
        }
        let snapshot = admission.snapshot()?;
        let reservation = snapshot
            .reservations
            .iter()
            .find(|reservation| reservation.reservation_id == request.reservation_id)
            .ok_or(AdmissionError::ReservationNotFound)?;
        if reservation.caller_id != access.caller_id {
            return Err(AdmissionError::CallerMismatch.into());
        }
        if !self
            .policy
            .confirm_stopped(context, &request.provider_id, reservation)?
        {
            return Err(SdkAdmissionError::Denied);
        }
        if reservation.state == ReservationState::Released {
            return Ok(SdkReleaseResponse {
                provider_id: request.provider_id,
                revision: snapshot.revision,
                state: ReservationState::Released,
            });
        }
        let revision = admission.release(
            &access.caller_id,
            request.expected_admission_revision,
            &request.reservation_id,
        )?;
        let state = admission
            .snapshot()?
            .reservations
            .into_iter()
            .find(|reservation| reservation.reservation_id == request.reservation_id)
            .map(|reservation| reservation.state)
            .ok_or(AdmissionError::ReservationNotFound)?;
        Ok(SdkReleaseResponse {
            provider_id: request.provider_id,
            revision,
            state,
        })
    }

    fn provider(&self, provider_id: &str) -> Result<&SdkProvider, SdkAdmissionError> {
        validate_provider_id(provider_id)?;
        self.providers
            .get(provider_id)
            .ok_or(SdkAdmissionError::ProviderNotFound)
    }
}

fn validate_provider_id(value: &str) -> Result<(), SdkAdmissionError> {
    if value.is_empty()
        || value.len() > MAX_PROVIDER_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(SdkAdmissionError::Invalid("provider ID"));
    }
    Ok(())
}

fn intersect_operations(
    requested: &BTreeSet<SdkOperation>,
    provider: &BTreeSet<SdkOperation>,
    access: &TrustedSdkAccess,
) -> BTreeSet<SdkOperation> {
    requested
        .intersection(provider)
        .filter(|operation| {
            access.local_operations.contains(operation)
                && access.manifest_operations.contains(operation)
        })
        .copied()
        .collect()
}

fn validate_access(access: &TrustedSdkAccess) -> Result<(), SdkAdmissionError> {
    for value in [&access.caller_id, &access.owner_id] {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Err(SdkAdmissionError::Denied);
        }
    }
    if access.maximum_lease_ttl_ms == 0 || access.maximum_claim_units.is_empty() {
        return Err(SdkAdmissionError::Denied);
    }
    Ok(())
}
