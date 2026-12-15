//! Separate, versioned envelope for the O1 capability worker control surface.
//!
//! This profile deliberately does not add operations to `contracts/broker`
//! protocol v1. It defines framing-level values only; it does not authenticate
//! a caller, resolve a signed dispatch, verify provider grants, or authorize an
//! effect. The authenticated Unix endpoint and handler remain separate work.

use crate::broker::{BrokerFault, StrictJson};
use serde::{Deserialize, Serialize};

pub const CAPABILITY_CONTROL_SCHEMA_VERSION: u16 = 1;
pub const MAX_CAPABILITY_CONTROL_FRAME_BYTES: usize = 64 * 1024;
const MAX_REQUEST_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityControlOperation {
    Prepare,
    Start,
    Observe,
    Readiness,
    Stop,
    Cancel,
    Reconcile,
    Revoke,
}

/// Request profile for the dedicated O1 endpoint. This framing scaffold uses
/// generic JSON payloads and therefore does not itself reject claimed
/// authority, provider-grant, or launch-handle fields. Future typed handlers
/// must reject such claims and resolve authority out of band; launch secrets
/// must use a separate trusted delivery channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlRequest {
    pub schema_version: u16,
    pub request_id: String,
    pub operation: CapabilityControlOperation,
    pub payload: StrictJson,
}

impl CapabilityControlRequest {
    pub fn validate(&self) -> Result<(), BrokerFault> {
        if self.schema_version != CAPABILITY_CONTROL_SCHEMA_VERSION
            || self.request_id.is_empty()
            || self.request_id.len() > MAX_REQUEST_ID_BYTES
            || !self
                .request_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(BrokerFault::InvalidRequest);
        }
        let encoded = serde_json::to_vec(self).map_err(|_| BrokerFault::InvalidRequest)?;
        if encoded.len().saturating_add(4) > MAX_CAPABILITY_CONTROL_FRAME_BYTES {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityControlResponse {
    pub schema_version: u16,
    pub request_id: String,
    pub result: Result<StrictJson, BrokerFault>,
}

impl CapabilityControlResponse {
    pub fn validate_for(&self, request: &CapabilityControlRequest) -> Result<(), BrokerFault> {
        if self.schema_version != CAPABILITY_CONTROL_SCHEMA_VERSION
            || self.request_id != request.request_id
        {
            return Err(BrokerFault::InvalidRequest);
        }
        let encoded = serde_json::to_vec(self).map_err(|_| BrokerFault::InvalidRequest)?;
        if encoded.len().saturating_add(4) > MAX_CAPABILITY_CONTROL_FRAME_BYTES {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(payload: serde_json::Value) -> CapabilityControlRequest {
        CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "o1.start.1".into(),
            operation: CapabilityControlOperation::Start,
            payload: StrictJson(payload),
        }
    }

    #[test]
    fn profile_is_independently_versioned_bounded_and_rejects_bad_ids() {
        assert_eq!(CAPABILITY_CONTROL_SCHEMA_VERSION, 1);
        assert!(request(json!({"dispatch_id": "d1"})).validate().is_ok());

        let mut wrong_version = request(json!(null));
        wrong_version.schema_version = CAPABILITY_CONTROL_SCHEMA_VERSION + 1;
        assert_eq!(wrong_version.validate(), Err(BrokerFault::InvalidRequest));

        let mut invalid_id = request(json!(null));
        invalid_id.request_id = "bad/id".into();
        assert_eq!(invalid_id.validate(), Err(BrokerFault::InvalidRequest));

        let oversized = request(json!({"padding": "x".repeat(MAX_CAPABILITY_CONTROL_FRAME_BYTES)}));
        assert_eq!(oversized.validate(), Err(BrokerFault::InvalidRequest));
    }

    #[test]
    fn strict_payload_rejects_nested_duplicate_keys_and_unknown_envelope_fields() {
        let duplicate = r#"{"schema_version":1,"request_id":"r1","operation":"start","payload":{"nested":{"x":1,"x":2}}}"#;
        assert!(serde_json::from_str::<CapabilityControlRequest>(duplicate).is_err());

        let unknown = r#"{"schema_version":1,"request_id":"r1","operation":"start","payload":null,"authority":"claimed"}"#;
        assert!(serde_json::from_str::<CapabilityControlRequest>(unknown).is_err());

        // Framing accepts untrusted claims inside generic payloads; typed
        // handlers must reject them before resolving authority out of band.
        assert!(
            request(json!({"authority": "claimed", "launch_handle": "raw"}))
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn response_is_bound_to_exact_request_id_and_version() {
        let request = request(json!({"dispatch_id": "d1"}));
        let response = CapabilityControlResponse {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: request.request_id.clone(),
            result: Ok(StrictJson(json!({"accepted": true}))),
        };
        assert!(response.validate_for(&request).is_ok());

        let mut wrong_id = response.clone();
        wrong_id.request_id = "other".into();
        assert_eq!(
            wrong_id.validate_for(&request),
            Err(BrokerFault::InvalidRequest)
        );
    }
}
