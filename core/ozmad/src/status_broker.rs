//! Local broker handler for typed status-profile reads.
//!
//! This handler consumes the existing `flags-v1` payload codec and requires a
//! trusted policy adapter to supply the caller's `org.ozma.status.read` grant,
//! selected profile, and clock. It is not wired into the default Supervisor
//! listener and does not authenticate a peer or establish a transport.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::status_profile::{DecodeError, IndicatorFlags};
use serde::Deserialize;
use serde_json::{json, Value};

const STATUS_READ_CAPABILITY: &str = "org.ozma.status.read";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub profile: String,
    pub generation: u64,
    pub sequence: u64,
    pub captured_at_ms: u64,
    pub flags_v1: Vec<u8>,
}

pub trait StatusReadPolicy<C> {
    fn granted_capabilities(&self, context: &C) -> &[String];
    fn selected_profile(&self, context: &C) -> Result<String, BrokerFault>;
    fn now_ms(&self, context: &C) -> Result<u64, BrokerFault>;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusReadRequest {
    profile: String,
}

pub struct StatusProfileBrokerService<P> {
    policy: P,
    snapshot: StatusSnapshot,
    max_age_ms: u64,
}

impl<P> StatusProfileBrokerService<P> {
    pub fn new(policy: P, snapshot: StatusSnapshot, max_age_ms: u64) -> Result<Self, BrokerFault> {
        if max_age_ms == 0 || !valid_profile(&snapshot.profile) {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self {
            policy,
            snapshot,
            max_age_ms,
        })
    }
}

impl<C, P: StatusReadPolicy<C>> RequestHandler<C> for StatusProfileBrokerService<P> {
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        if request.operation != Operation::StatusRead {
            return Err(BrokerFault::Unsupported);
        }
        let body: StatusReadRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        let grants = self.policy.granted_capabilities(context);
        if !grants.iter().any(|grant| grant == STATUS_READ_CAPABILITY) {
            return Err(BrokerFault::Denied);
        }
        let selected = self.policy.selected_profile(context)?;
        if !valid_profile(&body.profile)
            || body.profile != selected
            || body.profile != self.snapshot.profile
        {
            return Err(BrokerFault::Denied);
        }
        if self.snapshot.generation == 0 || self.snapshot.sequence == 0 {
            return Err(BrokerFault::Unavailable);
        }
        let now = self.policy.now_ms(context)?;
        if self.snapshot.captured_at_ms > now
            || now - self.snapshot.captured_at_ms > self.max_age_ms
        {
            return Err(BrokerFault::Unavailable);
        }
        let flags = IndicatorFlags::decode(&self.snapshot.flags_v1).map_err(map_decode_error)?;
        Ok(json!({
            "profile": self.snapshot.profile,
            "generation": self.snapshot.generation,
            "sequence": self.snapshot.sequence,
            "captured_at_ms": self.snapshot.captured_at_ms,
            "flags": {
                "online": flags.online,
                "muted": flags.muted,
                "charging": flags.charging
            }
        }))
    }
}

fn valid_profile(profile: &str) -> bool {
    !profile.is_empty()
        && profile.len() <= 128
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte))
}

fn map_decode_error(error: DecodeError) -> BrokerFault {
    match error {
        DecodeError::InvalidLength | DecodeError::ReservedBitsSet => BrokerFault::InvalidRequest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{BrokerRequest, StrictJson, PROTOCOL_VERSION};
    use serde_json::json;

    struct Policy {
        grants: Vec<String>,
        profile: String,
        now: u64,
    }

    impl StatusReadPolicy<()> for Policy {
        fn granted_capabilities(&self, _: &()) -> &[String] {
            &self.grants
        }
        fn selected_profile(&self, _: &()) -> Result<String, BrokerFault> {
            Ok(self.profile.clone())
        }
        fn now_ms(&self, _: &()) -> Result<u64, BrokerFault> {
            Ok(self.now)
        }
    }

    fn request(profile: &str) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "status-read-1".into(),
            operation: Operation::StatusRead,
            payload: StrictJson(json!({"profile": profile})),
        }
    }

    fn service(
        grants: &[&str],
        profile: &str,
        now: u64,
        snapshot: StatusSnapshot,
    ) -> StatusProfileBrokerService<Policy> {
        StatusProfileBrokerService::new(
            Policy {
                grants: grants.iter().map(|grant| (*grant).into()).collect(),
                profile: profile.into(),
                now,
            },
            snapshot,
            500,
        )
        .unwrap()
    }

    fn snapshot(flags: Vec<u8>, captured_at_ms: u64) -> StatusSnapshot {
        StatusSnapshot {
            profile: "org.ozma.indicators/1".into(),
            generation: 4,
            sequence: 9,
            captured_at_ms,
            flags_v1: flags,
        }
    }

    #[test]
    fn requires_typed_grant_and_exact_selected_profile() {
        let mut denied = service(&[], "org.ozma.indicators/1", 1000, snapshot(vec![5], 900));
        assert_eq!(
            denied.handle(&(), &request("org.ozma.indicators/1")),
            Err(BrokerFault::Denied)
        );

        let mut mismatch = service(
            &[STATUS_READ_CAPABILITY],
            "org.ozma.other/1",
            1000,
            snapshot(vec![5], 900),
        );
        assert_eq!(
            mismatch.handle(&(), &request("org.ozma.indicators/1")),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn rejects_stale_future_and_invalid_flags_state() {
        let mut stale = service(
            &[STATUS_READ_CAPABILITY],
            "org.ozma.indicators/1",
            2000,
            snapshot(vec![5], 1000),
        );
        assert_eq!(
            stale.handle(&(), &request("org.ozma.indicators/1")),
            Err(BrokerFault::Unavailable)
        );
        let mut future = service(
            &[STATUS_READ_CAPABILITY],
            "org.ozma.indicators/1",
            1000,
            snapshot(vec![5], 1001),
        );
        assert_eq!(
            future.handle(&(), &request("org.ozma.indicators/1")),
            Err(BrokerFault::Unavailable)
        );
        let mut invalid = service(
            &[STATUS_READ_CAPABILITY],
            "org.ozma.indicators/1",
            1000,
            snapshot(vec![0x08], 900),
        );
        assert_eq!(
            invalid.handle(&(), &request("org.ozma.indicators/1")),
            Err(BrokerFault::InvalidRequest)
        );
    }

    #[test]
    fn returns_typed_flags_only_for_fresh_profile_snapshot() {
        let mut service = service(
            &[STATUS_READ_CAPABILITY],
            "org.ozma.indicators/1",
            1000,
            snapshot(vec![5], 900),
        );
        assert_eq!(
            service
                .handle(&(), &request("org.ozma.indicators/1"))
                .unwrap(),
            json!({
                "profile":"org.ozma.indicators/1", "generation":4, "sequence":9,
                "captured_at_ms":900, "flags":{"online":true,"muted":false,"charging":true}
            })
        );
    }
}
