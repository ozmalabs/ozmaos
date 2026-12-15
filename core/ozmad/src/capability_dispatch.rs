//! Versioned identity mapping for controller capability dispatches.
//!
//! This is a data-model scaffold, not a transport or lifecycle implementation.
//! In particular, SDK service-dispatch lease identity and OzmaOS resource
//! reservation identity are separate fields and must not be substituted.

use crate::workload::WorkloadId;
use serde::{Deserialize, Serialize};

const MAX_ID_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedRef {
    pub mesh: String,
    pub id: String,
}

impl QualifiedRef {
    pub fn validate(&self) -> Result<(), DispatchRecordError> {
        validate_component(&self.mesh, "mesh")?;
        validate_component(&self.id, "qualified id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkLeaseScopeKind {
    Principal,
    Session,
    Instance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdkServiceDispatchLease {
    pub lease_id: String,
    pub scope_kind: SdkLeaseScopeKind,
    pub scope: QualifiedRef,
}

impl SdkServiceDispatchLease {
    fn validate(&self) -> Result<(), DispatchRecordError> {
        validate_component(&self.lease_id, "SDK lease id")?;
        self.scope.validate()
    }
}

/// Durable mapping keys belonging to distinct authority and lifecycle domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDispatchRecord {
    pub schema_version: u32,
    pub dispatch_id: String,
    pub manifest_digest: String,
    pub template_id: String,
    pub principal: QualifiedRef,
    pub instance: QualifiedRef,
    pub session: QualifiedRef,
    pub sdk_lease: SdkServiceDispatchLease,
    pub ozma_workload_id: String,
    pub ozma_resource_lease_id: String,
}

impl CapabilityDispatchRecord {
    pub fn validate(&self) -> Result<(), DispatchRecordError> {
        if self.schema_version != 1 {
            return Err(DispatchRecordError::UnsupportedVersion);
        }
        validate_component(&self.dispatch_id, "dispatch id")?;
        validate_digest(&self.manifest_digest)?;
        validate_component(&self.template_id, "template id")?;
        self.principal.validate()?;
        self.instance.validate()?;
        self.session.validate()?;
        self.sdk_lease.validate()?;
        WorkloadId::parse(self.ozma_workload_id.clone())
            .map_err(|_| DispatchRecordError::Invalid("Ozma workload id"))?;
        validate_component(&self.ozma_resource_lease_id, "Ozma resource lease id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchRecordError {
    UnsupportedVersion,
    Invalid(&'static str),
}

impl std::fmt::Display for DispatchRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported dispatch record version"),
            Self::Invalid(field) => write!(f, "invalid capability dispatch {field}"),
        }
    }
}

impl std::error::Error for DispatchRecordError {}

fn validate_component(value: &str, field: &'static str) -> Result<(), DispatchRecordError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(DispatchRecordError::Invalid(field));
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), DispatchRecordError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(DispatchRecordError::Invalid("manifest digest"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> CapabilityDispatchRecord {
        CapabilityDispatchRecord {
            schema_version: 1,
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "user-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            },
            sdk_lease: SdkServiceDispatchLease {
                lease_id: "sdk-lease-1".into(),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                },
            },
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-9".into(),
        }
    }

    #[test]
    fn keeps_sdk_and_ozma_lease_identities_separate() {
        let record = record();
        record.validate().unwrap();
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["sdk_lease"]["lease_id"], "sdk-lease-1");
        assert_eq!(value["ozma_resource_lease_id"], "resource-lease-9");
        assert_ne!(
            value["sdk_lease"]["lease_id"],
            value["ozma_resource_lease_id"]
        );
        assert_eq!(value["principal"]["mesh"], "mesh-a");
        assert_eq!(value["session"]["id"], "session-1");
    }

    #[test]
    fn rejects_unqualified_or_legacy_principal_and_scope_ids() {
        let mut unqualified = record();
        unqualified.principal.mesh.clear();
        assert_eq!(
            unqualified.validate(),
            Err(DispatchRecordError::Invalid("mesh"))
        );

        let mut legacy = record();
        legacy.principal.id = "legacy:subject".into();
        assert_eq!(
            legacy.validate(),
            Err(DispatchRecordError::Invalid("qualified id"))
        );

        let mut scope = record();
        scope.sdk_lease.scope.id = "session@mesh-a".into();
        assert_eq!(
            scope.validate(),
            Err(DispatchRecordError::Invalid("qualified id"))
        );
    }

    #[test]
    fn rejects_unknown_versions_and_unknown_fields() {
        let mut newer = record();
        newer.schema_version = 2;
        assert_eq!(
            newer.validate(),
            Err(DispatchRecordError::UnsupportedVersion)
        );

        let mut value = serde_json::to_value(record()).unwrap();
        value["sdk_lease"]["flattened_identity"] = serde_json::json!("wrong");
        assert!(serde_json::from_value::<CapabilityDispatchRecord>(value).is_err());
    }
}
