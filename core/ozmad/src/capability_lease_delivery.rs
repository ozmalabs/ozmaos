//! Validation for A4 ABI 1.1 `register.leases` delivery.
//!
//! This module checks a trusted, already-resolved manifest resource list
//! against a provider-produced delivery list. It does not authenticate either
//! input, resolve provider grants, or enforce the granted resource. Callers
//! must keep those responsibilities at their respective trust boundaries.

use crate::capability_dispatch::{SdkLeaseUse, SdkServiceDispatchLease};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const MAX_LEASES: usize = 256;
const MAX_TEXT_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeaseKind {
    Device,
    Port,
    Storage,
    Secret,
    Setting,
    Network,
    HostNetwork,
    HostService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeaseUse {
    Exclusive,
    Shared,
}

/// The minimum trusted manifest projection needed to validate delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestLease {
    pub id: String,
    pub kind: LeaseKind,
    pub use_kind: LeaseUse,
}

/// Exact trusted lookup key for one worker generation's lease delivery.
/// Implementations must resolve the manifest by its authenticated digest and
/// derive grants from trusted provider state; request JSON must never fill
/// these fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityLeaseDeliveryRequest {
    pub dispatch_id: String,
    pub generation: u64,
    pub request_id: String,
    pub manifest_digest: String,
    pub sdk_leases: Vec<SdkServiceDispatchLease>,
}

/// Result returned by the trusted lease authority. Echoing the complete lookup
/// key makes stale or cross-generation resolver responses fail closed.
#[derive(Debug)]
pub struct ResolvedCapabilityLeaseDelivery {
    pub dispatch_id: String,
    pub generation: u64,
    pub request_id: String,
    pub manifest_digest: String,
    pub sdk_leases: Vec<SdkServiceDispatchLease>,
    pub manifest_leases: Vec<ManifestLease>,
    pub delivered_leases: Vec<DeliveredLease>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityLeaseResolverError {
    Unavailable,
    Denied,
}

/// Production implementations must bind resolution to the current signed
/// manifest, provider authorization state, dispatch, generation, request ID
/// and every SDK lease identity/scope. Replaying an identical request ID must
/// return exactly the same lease material; changed content under that ID must
/// be rejected. The trait itself does not confer authority.
pub trait CapabilityLeaseDeliveryResolver {
    fn resolve(
        &mut self,
        request: &CapabilityLeaseDeliveryRequest,
    ) -> Result<ResolvedCapabilityLeaseDelivery, CapabilityLeaseResolverError>;
}

impl ResolvedCapabilityLeaseDelivery {
    pub fn validate_for(
        &self,
        request: &CapabilityLeaseDeliveryRequest,
    ) -> Result<(), LeaseDeliveryError> {
        if self.dispatch_id != request.dispatch_id
            || self.generation != request.generation
            || self.request_id != request.request_id
            || self.manifest_digest != request.manifest_digest
            || self.sdk_leases != request.sdk_leases
            || !valid_digest(&self.manifest_digest)
        {
            return Err(LeaseDeliveryError::BindingMismatch);
        }
        let required: BTreeSet<_> = self
            .manifest_leases
            .iter()
            .map(|lease| lease.id.as_str())
            .collect();
        let bound: BTreeSet<_> = request
            .sdk_leases
            .iter()
            .map(|lease| lease.resource_id.as_str())
            .collect();
        if required != bound || required.len() != self.manifest_leases.len() {
            return Err(LeaseDeliveryError::BindingMismatch);
        }
        validate_delivery(&self.manifest_leases, &self.delivered_leases)?;
        for sdk in &request.sdk_leases {
            let requirement = self
                .manifest_leases
                .iter()
                .find(|lease| lease.id == sdk.resource_id)
                .ok_or(LeaseDeliveryError::Missing)?;
            let expected_use = match requirement.use_kind {
                LeaseUse::Exclusive => SdkLeaseUse::Exclusive,
                LeaseUse::Shared => SdkLeaseUse::Shared,
            };
            if sdk.use_kind != expected_use {
                return Err(LeaseDeliveryError::EpochMismatch);
            }
            let delivered = self
                .delivered_leases
                .iter()
                .find(|grant| grant.id == sdk.resource_id)
                .ok_or(LeaseDeliveryError::Missing)?;
            if delivered.epoch != sdk.epoch {
                return Err(LeaseDeliveryError::EpochMismatch);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressDestination {
    pub protocol: EgressProtocol,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressProtocol {
    Tcp,
    Udp,
    Http,
    Https,
}

/// One ABI 1.1 grant. Exactly one kind-specific field is permitted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveredLease {
    pub id: String,
    pub kind: LeaseKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<SecretLeaseHandle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress: Option<Vec<EgressDestination>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
}

/// Opaque resource handles are short-lived worker authority. Redact them from
/// diagnostics and wipe the owned string when the grant is dropped.
pub struct SecretLeaseHandle(Zeroizing<String>);

impl SecretLeaseHandle {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for SecretLeaseHandle {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretLeaseHandle {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl Serialize for SecretLeaseHandle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretLeaseHandle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

impl std::fmt::Debug for SecretLeaseHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl std::fmt::Debug for DeliveredLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeliveredLease")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("path", &self.path)
            .field("name", &self.name)
            .field("handle", &self.handle)
            .field("address", &self.address)
            .field("egress", &self.egress)
            .field("epoch", &self.epoch)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDeliveryError {
    TooMany,
    InvalidManifest,
    InvalidDelivery,
    Missing,
    Extra,
    KindMismatch,
    WrongGrantField,
    InvalidGrantValue,
    EpochMismatch,
    BindingMismatch,
}

impl std::fmt::Display for LeaseDeliveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooMany => "too many capability leases",
            Self::InvalidManifest => "invalid manifest lease set",
            Self::InvalidDelivery => "invalid delivered lease set",
            Self::Missing => "manifest lease is missing from delivery",
            Self::Extra => "delivery contains a lease absent from the manifest",
            Self::KindMismatch => "delivered lease kind differs from manifest",
            Self::WrongGrantField => "delivered lease has wrong kind-specific fields",
            Self::InvalidGrantValue => "delivered lease grant value is invalid",
            Self::EpochMismatch => "lease fencing epoch does not match lease use",
            Self::BindingMismatch => "lease delivery does not match trusted dispatch binding",
        })
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl std::error::Error for LeaseDeliveryError {}

/// Verify exact one-to-one coverage, kind-specific grant shape and epoch use.
/// The caller must obtain `manifest` from authenticated, digest-pinned policy.
/// This validates that an exclusive grant has a positive SDK epoch and a
/// shared grant has none. The trusted issuer must additionally advance that
/// per-resource SDK epoch monotonically and enforce it on every write; the
/// Ozma workload fencing epoch is a separate authority and cannot be reused.
pub fn validate_delivery(
    manifest: &[ManifestLease],
    delivered: &[DeliveredLease],
) -> Result<(), LeaseDeliveryError> {
    if manifest.len() > MAX_LEASES || delivered.len() > MAX_LEASES {
        return Err(LeaseDeliveryError::TooMany);
    }
    let mut requirements = BTreeMap::new();
    for lease in manifest {
        if !valid_text(&lease.id) || requirements.insert(lease.id.as_str(), lease).is_some() {
            return Err(LeaseDeliveryError::InvalidManifest);
        }
    }
    let mut seen = BTreeSet::new();
    for grant in delivered {
        if !valid_text(&grant.id) || !seen.insert(grant.id.as_str()) {
            return Err(LeaseDeliveryError::InvalidDelivery);
        }
        let requirement = requirements
            .get(grant.id.as_str())
            .ok_or(LeaseDeliveryError::Extra)?;
        if grant.kind != requirement.kind {
            return Err(LeaseDeliveryError::KindMismatch);
        }
        validate_grant_shape(grant)?;
        match (requirement.use_kind, grant.epoch) {
            (LeaseUse::Exclusive, Some(epoch)) if epoch > 0 => {}
            (LeaseUse::Shared, None) => {}
            _ => return Err(LeaseDeliveryError::EpochMismatch),
        }
    }
    if seen.len() != requirements.len() {
        return Err(LeaseDeliveryError::Missing);
    }
    Ok(())
}

fn validate_grant_shape(grant: &DeliveredLease) -> Result<(), LeaseDeliveryError> {
    let has_path = grant.path.is_some();
    let has_name = grant.name.is_some();
    let has_handle = grant.handle.is_some();
    let has_address = grant.address.is_some();
    let has_egress = grant.egress.is_some();
    let expected = match grant.kind {
        LeaseKind::Device | LeaseKind::Storage => has_path,
        LeaseKind::Setting => has_name,
        LeaseKind::Secret | LeaseKind::HostNetwork | LeaseKind::HostService => has_handle,
        LeaseKind::Port => has_address,
        LeaseKind::Network => has_egress,
    };
    let fields = [has_path, has_name, has_handle, has_address, has_egress];
    if !expected || fields.iter().filter(|present| **present).count() != 1 {
        return Err(LeaseDeliveryError::WrongGrantField);
    }
    let value_is_valid = [
        grant.path.as_deref(),
        grant.name.as_deref(),
        grant.handle.as_ref().map(SecretLeaseHandle::as_str),
        grant.address.as_deref(),
    ]
    .into_iter()
    .flatten()
    .all(valid_text);
    let kind_value_is_valid = match grant.kind {
        LeaseKind::Device | LeaseKind::Storage => grant
            .path
            .as_ref()
            .is_some_and(|value| value.starts_with('/') && value.len() <= 4096),
        LeaseKind::Port => grant
            .address
            .as_ref()
            .is_some_and(|value| valid_port_address(value)),
        _ => true,
    };
    if !value_is_valid
        || !kind_value_is_valid
        || grant
            .egress
            .as_ref()
            .is_some_and(|items| items.is_empty() || items.iter().any(|item| !valid_egress(item)))
    {
        return Err(LeaseDeliveryError::InvalidGrantValue);
    }
    Ok(())
}

fn valid_port_address(value: &str) -> bool {
    if let Some(fd) = value.strip_prefix("fd:") {
        return !fd.is_empty() && fd.bytes().all(|byte| byte.is_ascii_digit());
    }
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        return address.port() > 0;
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    if port == 0 || host.is_empty() || host.starts_with('[') || host.contains(':') {
        return false;
    }
    valid_dns_host(host)
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TEXT_BYTES && !value.chars().any(char::is_control)
}

fn valid_egress(value: &EgressDestination) -> bool {
    value.port > 0 && valid_network_host(&value.host)
}

fn valid_network_host(host: &str) -> bool {
    if host.len() > 253 || host != host.to_ascii_lowercase() {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if let Some(address) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        return address.parse::<std::net::Ipv6Addr>().is_ok();
    }
    valid_dns_host(host)
}

fn valid_dns_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && label.as_bytes()[0] != b'-'
                && label.as_bytes()[label.len() - 1] != b'-'
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(kind: LeaseKind, use_kind: LeaseUse) -> Vec<ManifestLease> {
        vec![ManifestLease {
            id: "resource-a".into(),
            kind,
            use_kind,
        }]
    }

    fn grant(kind: LeaseKind, epoch: Option<u64>) -> DeliveredLease {
        let mut value = DeliveredLease {
            id: "resource-a".into(),
            kind,
            path: None,
            name: None,
            handle: None,
            address: None,
            egress: None,
            epoch,
        };
        match kind {
            LeaseKind::Device | LeaseKind::Storage => value.path = Some("/dev/example".into()),
            LeaseKind::Setting => value.name = Some("volume".into()),
            LeaseKind::Secret | LeaseKind::HostNetwork | LeaseKind::HostService => {
                value.handle = Some("ozma-handle-1".into())
            }
            LeaseKind::Port => value.address = Some("127.0.0.1:9000".into()),
            LeaseKind::Network => {
                value.egress = Some(vec![EgressDestination {
                    protocol: EgressProtocol::Https,
                    host: "api.example.test".into(),
                    port: 443,
                }])
            }
        }
        value
    }

    #[test]
    fn resolver_result_is_bound_to_exact_request_and_sdk_resources() {
        let sdk_lease = SdkServiceDispatchLease {
            resource_id: "resource-a".into(),
            lease_id: "sdk-lease-a".into(),
            use_kind: SdkLeaseUse::Exclusive,
            epoch: Some(73),
            scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
            scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                crate::capability_dispatch::QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-a".into(),
                },
            ),
        };
        let request = CapabilityLeaseDeliveryRequest {
            dispatch_id: "dispatch-a".into(),
            generation: 8,
            request_id: "register-a-8".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![sdk_lease.clone()],
        };
        let resolved = ResolvedCapabilityLeaseDelivery {
            dispatch_id: request.dispatch_id.clone(),
            generation: request.generation,
            request_id: request.request_id.clone(),
            manifest_digest: request.manifest_digest.clone(),
            sdk_leases: vec![sdk_lease],
            manifest_leases: manifest(LeaseKind::Storage, LeaseUse::Exclusive),
            delivered_leases: vec![grant(LeaseKind::Storage, Some(73))],
        };
        assert_eq!(resolved.validate_for(&request), Ok(()));

        let mismatched_use = ResolvedCapabilityLeaseDelivery {
            dispatch_id: request.dispatch_id.clone(),
            generation: request.generation,
            request_id: request.request_id.clone(),
            manifest_digest: request.manifest_digest.clone(),
            sdk_leases: request.sdk_leases.clone(),
            manifest_leases: manifest(LeaseKind::Storage, LeaseUse::Shared),
            delivered_leases: vec![grant(LeaseKind::Storage, Some(73))],
        };
        assert_eq!(
            mismatched_use.validate_for(&request),
            Err(LeaseDeliveryError::EpochMismatch)
        );

        let mut changed_request = request.clone();
        changed_request.request_id = "register-a-9".into();
        assert_eq!(
            resolved.validate_for(&changed_request),
            Err(LeaseDeliveryError::BindingMismatch)
        );
        let mut changed_generation = request.clone();
        changed_generation.generation += 1;
        assert_eq!(
            resolved.validate_for(&changed_generation),
            Err(LeaseDeliveryError::BindingMismatch)
        );
        let mut changed_grant_epoch = resolved;
        changed_grant_epoch.delivered_leases[0].epoch = Some(74);
        assert_eq!(
            changed_grant_epoch.validate_for(&request),
            Err(LeaseDeliveryError::EpochMismatch)
        );
    }

    #[test]
    fn opaque_lease_handle_is_redacted_from_debug_output() {
        let secret = SecretLeaseHandle::from("provider-handle-secret");
        let debug = format!("{secret:?}");
        assert_eq!(debug, "[REDACTED]");
        assert!(!debug.contains("provider-handle-secret"));
        let grant = DeliveredLease {
            id: "secret-resource".into(),
            kind: LeaseKind::Secret,
            path: None,
            name: None,
            handle: Some(secret),
            address: None,
            egress: None,
            epoch: None,
        };
        let debug = format!("{grant:?}");
        assert!(!debug.contains("provider-handle-secret"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn accepts_each_kind_with_exact_grant_field_and_epoch_rule() {
        for kind in [
            LeaseKind::Device,
            LeaseKind::Port,
            LeaseKind::Storage,
            LeaseKind::Secret,
            LeaseKind::Setting,
            LeaseKind::Network,
            LeaseKind::HostNetwork,
            LeaseKind::HostService,
        ] {
            assert_eq!(
                validate_delivery(
                    &manifest(kind, LeaseUse::Exclusive),
                    &[grant(kind, Some(1))]
                ),
                Ok(())
            );
            assert_eq!(
                validate_delivery(&manifest(kind, LeaseUse::Shared), &[grant(kind, None)]),
                Ok(())
            );
        }
    }

    #[test]
    fn requires_exact_resource_coverage() {
        let expected = manifest(LeaseKind::Storage, LeaseUse::Exclusive);
        assert_eq!(
            validate_delivery(&expected, &[]),
            Err(LeaseDeliveryError::Missing)
        );
        let mut extra = grant(LeaseKind::Storage, Some(1));
        extra.id = "extra".into();
        assert_eq!(
            validate_delivery(&expected, &[extra]),
            Err(LeaseDeliveryError::Extra)
        );
        let mut duplicated = grant(LeaseKind::Storage, Some(1));
        duplicated.id = "resource-a".into();
        assert_eq!(
            validate_delivery(
                &[expected[0].clone(), expected[0].clone()],
                &[grant(LeaseKind::Storage, Some(1))]
            ),
            Err(LeaseDeliveryError::InvalidManifest)
        );
        assert_eq!(
            validate_delivery(&expected, &[grant(LeaseKind::Storage, Some(1)), duplicated]),
            Err(LeaseDeliveryError::InvalidDelivery)
        );
    }

    #[test]
    fn rejects_kind_field_epoch_and_malformed_values() {
        let expected = manifest(LeaseKind::Storage, LeaseUse::Exclusive);
        assert_eq!(
            validate_delivery(&expected, &[grant(LeaseKind::Device, Some(1))]),
            Err(LeaseDeliveryError::KindMismatch)
        );
        let mut wrong_field = grant(LeaseKind::Storage, Some(1));
        wrong_field.handle = Some("raw-privilege".into());
        assert_eq!(
            validate_delivery(&expected, &[wrong_field]),
            Err(LeaseDeliveryError::WrongGrantField)
        );
        assert_eq!(
            validate_delivery(&expected, &[grant(LeaseKind::Storage, None)]),
            Err(LeaseDeliveryError::EpochMismatch)
        );
        assert_eq!(
            validate_delivery(
                &manifest(LeaseKind::Storage, LeaseUse::Shared),
                &[grant(LeaseKind::Storage, Some(1))]
            ),
            Err(LeaseDeliveryError::EpochMismatch)
        );
        let mut invalid = grant(LeaseKind::Storage, Some(1));
        invalid.path = Some("\n".into());
        assert_eq!(
            validate_delivery(&expected, &[invalid]),
            Err(LeaseDeliveryError::InvalidGrantValue)
        );
        let mut bad_address = grant(LeaseKind::Port, Some(1));
        bad_address.address = Some("*:9000".into());
        assert_eq!(
            validate_delivery(
                &manifest(LeaseKind::Port, LeaseUse::Exclusive),
                &[bad_address]
            ),
            Err(LeaseDeliveryError::InvalidGrantValue)
        );
        let mut invalid_egress = grant(LeaseKind::Network, None);
        invalid_egress.egress.as_mut().unwrap()[0].host = "bad host".into();
        assert_eq!(
            validate_delivery(
                &manifest(LeaseKind::Network, LeaseUse::Shared),
                &[invalid_egress]
            ),
            Err(LeaseDeliveryError::InvalidGrantValue)
        );
        let mut ipv6_egress = grant(LeaseKind::Network, None);
        ipv6_egress.egress.as_mut().unwrap()[0].host = "[2001:db8::1]".into();
        assert_eq!(
            validate_delivery(
                &manifest(LeaseKind::Network, LeaseUse::Shared),
                &[ipv6_egress]
            ),
            Ok(())
        );
    }

    #[test]
    fn json_rejects_unknown_and_wrong_kind_fields() {
        let unknown = serde_json::json!({"id":"resource-a", "kind":"storage", "path":"/data", "epoch":1, "other":"extra"});
        assert!(serde_json::from_value::<DeliveredLease>(unknown).is_err());
        let value = serde_json::json!({"id":"resource-a", "kind":"storage", "path":"/data", "epoch":1, "handle":"extra"});
        let parsed = serde_json::from_value::<DeliveredLease>(value).unwrap();
        assert_eq!(
            validate_delivery(
                &manifest(LeaseKind::Storage, LeaseUse::Exclusive),
                &[parsed]
            ),
            Err(LeaseDeliveryError::WrongGrantField)
        );
    }
}
