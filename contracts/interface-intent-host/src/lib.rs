//! Draft interface-intent host snapshot values and provider seam.
//!
//! This mirrors SDK `interface-host-snapshot-v1.schema.json`. A snapshot is
//! generation-bound presentation/input evidence; it grants no authority and
//! does not prove that a renderer realized the described surface. This crate
//! has no native provider. Its fixture provider is explicitly simulated.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub mod handoff;

pub const HOST_SNAPSHOT_SCHEMA: &str = "org.ozma.interface-host-snapshot/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSnapshot {
    pub schema: String,
    pub snapshot_id: String,
    pub instance: String,
    pub generation: u64,
    pub captured_at: String,
    pub audience: String,
    pub mode: String,
    pub state_revision: String,
    pub topology: Vec<TopologySurface>,
    pub capabilities: HostCapabilities,
    pub policy_revision: String,
    pub preference_revision: String,
    pub resources: HostResources,
    #[serde(
        default,
        deserialize_with = "deserialize_present_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub extensions: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologySurface {
    pub id: String,
    pub kind: String,
    pub trust: String,
    pub availability: SurfaceAvailability,
    #[serde(
        default,
        deserialize_with = "deserialize_present_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub geometry: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SurfaceAvailability {
    Available,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCapabilities {
    pub input: Vec<String>,
    pub feedback: Vec<String>,
    pub accessibility: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_evidence: Vec<String>,
}

/// Known resource fields are typed. The draft schema intentionally permits
/// additional resource measurements, which are preserved as opaque JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HostResources {
    #[serde(
        default,
        deserialize_with = "deserialize_present_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub memory_bytes: Option<u64>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_non_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub latency_budget_ms: Option<u64>,
    #[serde(flatten)]
    pub additional: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotValidationError {
    WrongSchema,
    InvalidIdentifier(&'static str),
    InvalidTimestamp,
    InvalidResourceName,
}

impl HostSnapshot {
    /// Validate the schema's required values and its RFC 3339 timestamp field.
    /// Deserialization separately rejects unknown fields as the schema does.
    pub fn validate(&self) -> Result<(), SnapshotValidationError> {
        if self.schema != HOST_SNAPSHOT_SCHEMA {
            return Err(SnapshotValidationError::WrongSchema);
        }
        for (field, value) in [
            ("snapshot_id", self.snapshot_id.as_str()),
            ("instance", self.instance.as_str()),
            ("audience", self.audience.as_str()),
            ("mode", self.mode.as_str()),
            ("state_revision", self.state_revision.as_str()),
            ("policy_revision", self.policy_revision.as_str()),
            ("preference_revision", self.preference_revision.as_str()),
        ] {
            if !valid_identifier(value) {
                return Err(SnapshotValidationError::InvalidIdentifier(field));
            }
        }
        if !valid_rfc3339(&self.captured_at) {
            return Err(SnapshotValidationError::InvalidTimestamp);
        }
        for surface in &self.topology {
            for (field, value) in [
                ("topology.id", surface.id.as_str()),
                ("topology.kind", surface.kind.as_str()),
                ("topology.trust", surface.trust.as_str()),
            ] {
                if !valid_identifier(value) {
                    return Err(SnapshotValidationError::InvalidIdentifier(field));
                }
            }
        }
        for value in self
            .capabilities
            .input
            .iter()
            .chain(&self.capabilities.feedback)
            .chain(&self.capabilities.accessibility)
            .chain(&self.capabilities.policy_evidence)
            .chain(&self.capabilities.device_evidence)
        {
            if !valid_identifier(value) {
                return Err(SnapshotValidationError::InvalidIdentifier("capability"));
            }
        }
        for name in self.resources.additional.keys() {
            if !valid_identifier(name) {
                return Err(SnapshotValidationError::InvalidResourceName);
            }
        }
        Ok(())
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.chars().any(|c| !c.is_whitespace())
        && !value
            .chars()
            .any(|c| ('\u{0000}'..='\u{001f}').contains(&c))
}

/// `Option<T>` normally accepts an explicit JSON null as `None`. The draft
/// schema permits these fields to be omitted, but if present requires their
/// concrete type, so invoke `T`'s deserializer directly and reject null.
fn deserialize_present_non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn valid_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }
    let Some(year) = digits(bytes, 0, 4) else {
        return false;
    };
    let Some(month) = digits(bytes, 5, 2) else {
        return false;
    };
    let Some(day) = digits(bytes, 8, 2) else {
        return false;
    };
    let Some(hour) = digits(bytes, 11, 2) else {
        return false;
    };
    let Some(minute) = digits(bytes, 14, 2) else {
        return false;
    };
    let Some(second) = digits(bytes, 17, 2) else {
        return false;
    };
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > month_days || hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let mut index = 19;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if start == index {
            return false;
        }
    }
    match bytes.get(index) {
        Some(b'Z' | b'z') => index += 1,
        Some(b'+' | b'-') => {
            let Some(offset_hour) = digits(bytes, index + 1, 2) else {
                return false;
            };
            if bytes.get(index + 3) != Some(&b':') {
                return false;
            }
            let Some(offset_minute) = digits(bytes, index + 4, 2) else {
                return false;
            };
            if offset_hour > 23 || offset_minute > 59 {
                return false;
            }
            index += 6;
        }
        _ => return false,
    }
    index == bytes.len()
}

fn digits(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let end = start.checked_add(len)?;
    let slice = bytes.get(start..end)?;
    if !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    slice.iter().try_fold(0u32, |value, digit| {
        value.checked_mul(10)?.checked_add(u32::from(digit - b'0'))
    })
}

/// Provenance label for the source of a returned snapshot. This is a local
/// evidence classification, not cryptographic provenance or a trust grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotEvidence {
    NativeProviderUnqualified,
    SimulatedFixture,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotCapture {
    snapshot: HostSnapshot,
    evidence: SnapshotEvidence,
}

impl SnapshotCapture {
    /// Wrap a validated value received from a native provider. The label says
    /// only that provider data was used; it is not independent qualification.
    pub fn from_unqualified_native_provider(
        snapshot: HostSnapshot,
    ) -> Result<Self, SnapshotProviderError> {
        snapshot
            .validate()
            .map_err(SnapshotProviderError::InvalidSnapshot)?;
        Ok(Self {
            snapshot,
            evidence: SnapshotEvidence::NativeProviderUnqualified,
        })
    }

    pub fn snapshot(&self) -> &HostSnapshot {
        &self.snapshot
    }

    pub fn evidence(&self) -> SnapshotEvidence {
        self.evidence
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotProviderError {
    NoNativeObservationSource,
    InvalidSnapshot(SnapshotValidationError),
}

pub trait HostSnapshotProvider {
    fn capture(&mut self) -> Result<SnapshotCapture, SnapshotProviderError>;
}

/// Default host composition has no native topology or capability source and
/// therefore yields no snapshot. It never fills missing fields with claims.
#[derive(Debug, Default)]
pub struct UnavailableHostSnapshotProvider;

impl HostSnapshotProvider for UnavailableHostSnapshotProvider {
    fn capture(&mut self) -> Result<SnapshotCapture, SnapshotProviderError> {
        Err(SnapshotProviderError::NoNativeObservationSource)
    }
}

/// Deterministic I0 fixture provider. Its result is always labelled simulated
/// and must not be interpreted as native host or accessibility evidence.
#[derive(Debug)]
pub struct SimulatedFixtureProvider {
    snapshot: HostSnapshot,
}

impl SimulatedFixtureProvider {
    pub fn new(snapshot: HostSnapshot) -> Result<Self, SnapshotValidationError> {
        snapshot.validate()?;
        Ok(Self { snapshot })
    }
}

impl HostSnapshotProvider for SimulatedFixtureProvider {
    fn capture(&mut self) -> Result<SnapshotCapture, SnapshotProviderError> {
        Ok(SnapshotCapture {
            snapshot: self.snapshot.clone(),
            evidence: SnapshotEvidence::SimulatedFixture,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const I0_HOST_SNAPSHOT: &str =
        include_str!("../../../docs/test-vectors/interface-host-snapshot-v1.json");

    fn fixture() -> HostSnapshot {
        serde_json::from_str(I0_HOST_SNAPSHOT).unwrap()
    }

    #[test]
    fn shared_i0_host_snapshot_vector_round_trips() {
        let snapshot = fixture();
        snapshot.validate().unwrap();
        let encoded = serde_json::to_value(snapshot).unwrap();
        assert_eq!(
            encoded,
            serde_json::from_str::<Value>(I0_HOST_SNAPSHOT).unwrap()
        );
    }

    #[test]
    fn unknown_schema_fields_fail_closed_at_each_closed_object() {
        for mutation in [
            r#"{"schema":"org.ozma.interface-host-snapshot/1","snapshot_id":"s","instance":"i","generation":0,"captured_at":"2026-12-17T09:00:00Z","audience":"operator","mode":"normal","state_revision":"r1","topology":[],"capabilities":{"input":[],"feedback":[],"accessibility":[]},"policy_revision":"p1","preference_revision":"u1","resources":{},"invented":true}"#,
            r#"{"schema":"org.ozma.interface-host-snapshot/1","snapshot_id":"s","instance":"i","generation":0,"captured_at":"2026-12-17T09:00:00Z","audience":"operator","mode":"normal","state_revision":"r1","topology":[],"capabilities":{"input":[],"feedback":[],"accessibility":[],"invented":[]},"policy_revision":"p1","preference_revision":"u1","resources":{}}"#,
            r#"{"schema":"org.ozma.interface-host-snapshot/1","snapshot_id":"s","instance":"i","generation":0,"captured_at":"2026-12-17T09:00:00Z","audience":"operator","mode":"normal","state_revision":"r1","topology":[{"id":"d","kind":"display","trust":"unknown","availability":"unknown","invented":true}],"capabilities":{"input":[],"feedback":[],"accessibility":[]},"policy_revision":"p1","preference_revision":"u1","resources":{}}"#,
        ] {
            assert!(serde_json::from_str::<HostSnapshot>(mutation).is_err());
        }
    }

    #[test]
    fn optional_schema_fields_may_be_absent_but_not_explicitly_null() {
        let mut missing_fields = serde_json::to_value(fixture()).unwrap();
        missing_fields.as_object_mut().unwrap().remove("extensions");
        missing_fields["topology"][0]
            .as_object_mut()
            .unwrap()
            .remove("geometry");
        missing_fields["resources"]
            .as_object_mut()
            .unwrap()
            .remove("memory_bytes");
        missing_fields["resources"]
            .as_object_mut()
            .unwrap()
            .remove("latency_budget_ms");
        assert!(serde_json::from_value::<HostSnapshot>(missing_fields).is_ok());

        let mut null_extensions = serde_json::to_value(fixture()).unwrap();
        null_extensions["extensions"] = Value::Null;
        assert!(serde_json::from_value::<HostSnapshot>(null_extensions).is_err());

        let mut null_geometry = serde_json::to_value(fixture()).unwrap();
        null_geometry["topology"][0]["geometry"] = Value::Null;
        assert!(serde_json::from_value::<HostSnapshot>(null_geometry).is_err());

        let mut null_memory = serde_json::to_value(fixture()).unwrap();
        null_memory["resources"]["memory_bytes"] = Value::Null;
        assert!(serde_json::from_value::<HostSnapshot>(null_memory).is_err());

        let mut null_latency = serde_json::to_value(fixture()).unwrap();
        null_latency["resources"]["latency_budget_ms"] = Value::Null;
        assert!(serde_json::from_value::<HostSnapshot>(null_latency).is_err());
    }

    #[test]
    fn invalid_required_fields_and_timestamps_are_rejected() {
        let mut snapshot = fixture();
        snapshot.captured_at = "2026-02-30T09:00:00Z".into();
        assert_eq!(
            snapshot.validate(),
            Err(SnapshotValidationError::InvalidTimestamp)
        );
        let mut snapshot = fixture();
        snapshot.mode = "\n".into();
        assert_eq!(
            snapshot.validate(),
            Err(SnapshotValidationError::InvalidIdentifier("mode"))
        );
        let mut snapshot = fixture();
        snapshot.schema = "org.ozma.interface-host-snapshot/2".into();
        assert_eq!(
            snapshot.validate(),
            Err(SnapshotValidationError::WrongSchema)
        );
        let mut snapshot = fixture();
        snapshot.mode = "\u{0080}".into();
        assert_eq!(snapshot.validate(), Ok(()));
        let mut snapshot = fixture();
        snapshot.mode = "\u{001f}".into();
        assert_eq!(
            snapshot.validate(),
            Err(SnapshotValidationError::InvalidIdentifier("mode"))
        );
    }

    #[test]
    fn unconfigured_provider_returns_no_snapshot_and_fixture_is_simulated() {
        assert_eq!(
            UnavailableHostSnapshotProvider.capture(),
            Err(SnapshotProviderError::NoNativeObservationSource)
        );
        let capture = SimulatedFixtureProvider::new(fixture())
            .unwrap()
            .capture()
            .unwrap();
        assert_eq!(capture.evidence(), SnapshotEvidence::SimulatedFixture);
        assert_eq!(capture.snapshot().snapshot_id, "snapshot-b-1");
    }

    #[test]
    fn schema_permitted_resource_extensions_are_preserved() {
        let mut snapshot = fixture();
        snapshot
            .resources
            .additional
            .insert("fallback_budget_ms".into(), Value::from(120));
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(value["resources"]["fallback_budget_ms"], 120);
    }
}
