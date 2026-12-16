//! Validation for A4 ABI 1.1 `register.leases` delivery.
//!
//! This module checks a trusted, already-resolved manifest resource list
//! against a provider-produced delivery list. It does not authenticate either
//! input, resolve provider grants, or enforce the granted resource. Callers
//! must keep those responsibilities at their respective trust boundaries.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveredLease {
    pub id: String,
    pub kind: LeaseKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress: Option<Vec<EgressDestination>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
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
        })
    }
}

impl std::error::Error for LeaseDeliveryError {}

/// Verify exact one-to-one coverage, kind-specific grant shape and epoch use.
/// The caller must obtain `manifest` from authenticated, digest-pinned policy.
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
    let value_is_valid = grant
        .path
        .iter()
        .chain(grant.name.iter())
        .chain(grant.handle.iter())
        .chain(grant.address.iter())
        .all(|value| valid_text(value));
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
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && label.as_bytes()[0] != b'-'
            && label.as_bytes()[label.len() - 1] != b'-'
    })
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TEXT_BYTES && !value.chars().any(char::is_control)
}

fn valid_egress(value: &EgressDestination) -> bool {
    !value.host.is_empty()
        && value.host.len() <= 253
        && value.host == value.host.to_ascii_lowercase()
        && value.port > 0
        && !value.host.chars().any(char::is_control)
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
