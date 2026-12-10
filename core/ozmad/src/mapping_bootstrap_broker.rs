//! Bounded local broker adapter around mapping-bootstrap-v1.
//!
//! Policy and channel identifiers must come from the trusted broker session
//! context. This handler models control records only; it does not authenticate
//! a peer, supply a carrier, or prove that a returned record was delivered.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::mapping_bootstrap::{ChannelBindingKey, ChannelContext, Initiator, ProfileKey};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_BOOTSTRAP_RECORD_BYTES: usize = 521; // 8-byte header + 513-byte payload
const BOOTSTRAP_DEADLINE_MS: u64 = 30_000;
const CAPABILITY: &str = "org.ozma.mapping.bootstrap";

pub trait MappingBootstrapPolicy<C> {
    /// Capabilities are supplied by the trusted manifest/local policy join.
    fn granted_capabilities(&self, context: &C) -> &[String];
    /// Return channel properties and bounded attachment/service/caller
    /// identifiers from the trusted carrier/session boundary, not the request.
    fn channel_context(&self, context: &C) -> Result<ChannelContext, BrokerFault>;
    fn profile_offer(&self, context: &C) -> Result<(Vec<ProfileKey>, ProfileKey), BrokerFault>;
    fn now_ms(&self, context: &C) -> Result<u64, BrokerFault>;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapRequest {
    record: Option<Vec<u8>>,
}

struct ActiveBootstrap {
    binding: ChannelBindingKey,
    deadline_ms: u64,
    selected_profile: ProfileKey,
    endpoint: Initiator,
}

pub struct MappingBootstrapBrokerService<P> {
    policy: P,
    state: Option<ActiveBootstrap>,
}

impl<P> MappingBootstrapBrokerService<P> {
    pub fn new(policy: P) -> Self {
        Self {
            policy,
            state: None,
        }
    }
}

impl<C, P: MappingBootstrapPolicy<C>> RequestHandler<C> for MappingBootstrapBrokerService<P> {
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        if request.operation != Operation::MappingBootstrap {
            return Err(BrokerFault::Unsupported);
        }
        let body: BootstrapRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        if !self
            .policy
            .granted_capabilities(context)
            .iter()
            .any(|capability| capability == CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }
        let channel = self.policy.channel_context(context)?;
        let binding = channel.binding_key().map_err(|_| BrokerFault::Denied)?;
        let now = self.policy.now_ms(context)?;

        if self.state.is_none() {
            if body.record.is_some() {
                return Err(BrokerFault::InvalidRequest);
            }
            let (offer, selected_profile) = self.policy.profile_offer(context)?;
            if !offer.contains(&selected_profile) {
                return Err(BrokerFault::Denied);
            }
            let (endpoint, record) =
                Initiator::start(channel, offer.clone(), offer).map_err(map_bootstrap_error)?;
            let deadline_ms = now
                .checked_add(BOOTSTRAP_DEADLINE_MS)
                .ok_or(BrokerFault::Unavailable)?;
            self.state = Some(ActiveBootstrap {
                binding,
                deadline_ms,
                selected_profile,
                endpoint,
            });
            return Ok(json!({"record": record, "ready": false}));
        }

        let state = self.state.as_mut().ok_or(BrokerFault::Unavailable)?;
        if state.binding != binding {
            return Err(BrokerFault::Denied);
        }
        // A record arriving at the deadline is already late. Treat the
        // deadline as an exclusive upper bound at the millisecond boundary.
        if now >= state.deadline_ms {
            self.state = None;
            return Err(BrokerFault::Unavailable);
        }
        let record = body.record.ok_or(BrokerFault::InvalidRequest)?;
        if record.is_empty() || record.len() > MAX_BOOTSTRAP_RECORD_BYTES {
            return Err(BrokerFault::InvalidRequest);
        }
        let response = match state.endpoint.receive(&record) {
            Ok(response) => response,
            Err(error) => {
                self.state = None;
                return Err(map_bootstrap_error(error));
            }
        };
        if state
            .endpoint
            .selected_profile()
            .is_some_and(|profile| profile != state.selected_profile)
        {
            self.state = None;
            return Err(BrokerFault::Denied);
        }
        Ok(json!({"record": response, "ready": state.endpoint.payload_ready()}))
    }
}

fn map_bootstrap_error(error: crate::mapping_bootstrap::BootstrapError) -> BrokerFault {
    use crate::mapping_bootstrap::BootstrapError;
    match error {
        BootstrapError::WrongTurn | BootstrapError::Closed => BrokerFault::Conflict,
        BootstrapError::ChannelPrecondition
        | BootstrapError::InvalidBindingIdentifier
        | BootstrapError::AdmissionRevoked => BrokerFault::Denied,
        BootstrapError::RecordTooLarge => BrokerFault::ResourceExhausted,
        _ => BrokerFault::InvalidRequest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct FixturePolicy {
        grants: Vec<String>,
        selected: ProfileKey,
        now: u64,
    }

    impl MappingBootstrapPolicy<(&str, &str)> for FixturePolicy {
        fn granted_capabilities(&self, _: &(&str, &str)) -> &[String] {
            &self.grants
        }
        fn channel_context(&self, context: &(&str, &str)) -> Result<ChannelContext, BrokerFault> {
            Ok(ChannelContext {
                fresh: true,
                authenticated: true,
                ordered: true,
                reliable: true,
                bidirectional: true,
                attachment: format!("attachment:{}", context.0),
                service_instance: "status-service-1".into(),
                caller_scope: format!("caller:{}", context.1),
            })
        }
        fn profile_offer(
            &self,
            _: &(&str, &str),
        ) -> Result<(Vec<ProfileKey>, ProfileKey), BrokerFault> {
            Ok((vec![self.selected], self.selected))
        }
        fn now_ms(&self, _: &(&str, &str)) -> Result<u64, BrokerFault> {
            Ok(self.now)
        }
    }

    #[test]
    fn denies_before_bootstrap_state_without_manifest_operation_capability() {
        let policy = FixturePolicy {
            grants: vec![],
            selected: ProfileKey([0x11; 32]),
            now: 1,
        };
        let mut service = MappingBootstrapBrokerService::new(policy);
        let request = BrokerRequest {
            protocol_version: 1,
            request_id: "bootstrap-denied".into(),
            operation: Operation::MappingBootstrap,
            payload: crate::broker::StrictJson(json!({"record":null})),
        };
        assert_eq!(
            service.handle(&("attachment", "caller"), &request),
            Err(BrokerFault::Denied)
        );
        assert!(service.state.is_none());
    }

    #[test]
    fn enforces_record_limit_and_deadline_before_accepting_control_state() {
        let policy = FixturePolicy {
            grants: vec![CAPABILITY.into()],
            selected: ProfileKey([0x22; 32]),
            now: 100,
        };
        let context = ("attachment", "caller");
        let mut service = MappingBootstrapBrokerService::new(policy);
        let start = BrokerRequest {
            protocol_version: 1,
            request_id: "bounded-start".into(),
            operation: Operation::MappingBootstrap,
            payload: crate::broker::StrictJson(json!({"record":null})),
        };
        let offer: Vec<u8> =
            serde_json::from_value(service.handle(&context, &start).unwrap()["record"].clone())
                .unwrap();
        let mut peer = crate::mapping_bootstrap::Responder::new(
            ChannelContext {
                fresh: true,
                authenticated: true,
                ordered: true,
                reliable: true,
                bidirectional: true,
                attachment: "attachment:attachment".into(),
                service_instance: "service-1".into(),
                caller_scope: "caller:caller".into(),
            },
            [ProfileKey([0x22; 32])],
        )
        .unwrap();
        let select = peer.receive(&offer).unwrap();
        let oversized = BrokerRequest {
            protocol_version: 1,
            request_id: "bounded-oversize".into(),
            operation: Operation::MappingBootstrap,
            payload: crate::broker::StrictJson(
                json!({"record":vec![0; MAX_BOOTSTRAP_RECORD_BYTES + 1]}),
            ),
        };
        assert_eq!(
            service.handle(&context, &oversized),
            Err(BrokerFault::InvalidRequest)
        );
        let valid = BrokerRequest {
            protocol_version: 1,
            request_id: "bounded-select".into(),
            operation: Operation::MappingBootstrap,
            payload: crate::broker::StrictJson(json!({"record":select})),
        };
        assert!(
            service.handle(&context, &valid).is_ok(),
            "oversized record must not advance state"
        );

        service.policy.now = 100 + BOOTSTRAP_DEADLINE_MS;
        let expired = BrokerRequest {
            protocol_version: 1,
            request_id: "bounded-expired".into(),
            operation: Operation::MappingBootstrap,
            payload: crate::broker::StrictJson(json!({"record":[1]})),
        };
        assert_eq!(
            service.handle(&context, &expired),
            Err(BrokerFault::Unavailable)
        );
        assert!(service.state.is_none());
    }
}
