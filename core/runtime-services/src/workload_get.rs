//! Target-neutral, authenticated WorkloadGet route.
//!
//! The provider receives the complete trusted app session and an opaque,
//! strictly validated workload ID. Request data never supplies execution
//! details such as a PID, path, or command.

use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
    MAX_FRAME_BYTES,
};
use ozmaos_session_contracts::AppSessionContext;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const WORKLOAD_GET_CAPABILITY: &str = "org.ozma.workload.get";
pub const MAX_WORKLOAD_ID_BYTES: usize = 128;
const MAX_RESPONSE_BYTES: usize = MAX_FRAME_BYTES / 2;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadGetRequest {
    pub workload_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadBackend {
    NativeProcess,
    OciContainer,
    VirtualMachine,
    Wasm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadDesiredPhase {
    Running,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadCapability {
    TrustedArtifactVerification,
    ProcessTreeContainment,
    CpuMemoryLimits,
    FilesystemIsolation,
    NetworkIsolation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRequirements {
    pub version: u32,
    #[serde(default)]
    pub require_hard: BTreeSet<WorkloadCapability>,
}

impl Default for WorkloadRequirements {
    fn default() -> Self {
        Self {
            version: 1,
            require_hard: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadObservedPhase {
    Absent,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadFailureCode {
    BackendUnavailable,
    InvalidArtifact,
    ResourceDenied,
    StartFailed,
    StopFailed,
    ProcessExited,
    Unknown,
}

/// Typed projection of the existing Core `desired` object. It intentionally
/// carries workload configuration, never process invocation details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadGetDesired {
    pub id: String,
    pub revision: u64,
    pub backend: WorkloadBackend,
    pub phase: WorkloadDesiredPhase,
    pub artifact_digest: String,
    #[serde(default)]
    pub requirements: WorkloadRequirements,
    #[serde(default)]
    pub admission_reservation_id: Option<String>,
}

/// Typed host observation. PID, executable path, and command line are absent
/// by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadGetObserved {
    pub phase: WorkloadObservedPhase,
    pub applied_revision: Option<u64>,
    pub failure: Option<WorkloadFailureCode>,
}

/// Response shape remains `{store_revision, desired, observed}` for callers
/// shared with the existing Core workload service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadGetResponse {
    pub store_revision: u64,
    pub desired: WorkloadGetDesired,
    pub observed: WorkloadGetObserved,
}

/// Host provider for WorkloadGet. The full session is passed so the provider
/// can apply owner, app instance, and session binding policy itself.
pub trait WorkloadGetProvider {
    fn get(
        &mut self,
        session: &AppSessionContext,
        workload_id: &str,
    ) -> Result<WorkloadGetResponse, BrokerFault>;
}

pub struct CoreWorkloadGetHandler<P> {
    provider: P,
}

impl<P: WorkloadGetProvider> CoreWorkloadGetHandler<P> {
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    pub fn provider_mut(&mut self) -> &mut P {
        &mut self.provider
    }
}

impl<P: WorkloadGetProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreWorkloadGetHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if request.operation != Operation::WorkloadGet {
            return Err(BrokerFault::InvalidRequest);
        }
        if !context
            .capability_grants()
            .iter()
            .any(|grant| grant == WORKLOAD_GET_CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }
        let body: WorkloadGetRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        validate_workload_id(&body.workload_id)?;
        let response = self
            .provider
            .get(context.session(), &body.workload_id)
            .map_err(|error| {
                if error == BrokerFault::Denied {
                    BrokerFault::NotFound
                } else {
                    error
                }
            })?;
        validate_response(&response, &body.workload_id)?;
        let encoded = serde_json::to_vec(&response).map_err(|_| BrokerFault::Unavailable)?;
        if encoded.len() > MAX_RESPONSE_BYTES {
            return Err(BrokerFault::ResourceExhausted);
        }
        serde_json::from_slice(&encoded).map_err(|_| BrokerFault::Unavailable)
    }
}

/// Validate an opaque WorkloadGet ID before host provider setup or lookup.
pub fn validate_workload_id(value: &str) -> Result<(), BrokerFault> {
    if value.is_empty()
        || value.len() > MAX_WORKLOAD_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(BrokerFault::InvalidRequest);
    }
    Ok(())
}

fn validate_response(
    response: &WorkloadGetResponse,
    requested_id: &str,
) -> Result<(), BrokerFault> {
    validate_workload_id(&response.desired.id).map_err(|_| BrokerFault::Unavailable)?;
    if response.desired.id != requested_id
        || response.desired.revision == 0
        || response.desired.artifact_digest.len() != 64
        || !response
            .desired
            .artifact_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || response.desired.requirements.version != 1
        || response
            .desired
            .admission_reservation_id
            .as_ref()
            .is_some_and(|value| {
                value.is_empty()
                    || value.len() > MAX_WORKLOAD_ID_BYTES
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
        || response
            .observed
            .applied_revision
            .is_some_and(|revision| revision == 0 || revision > response.desired.revision)
        || (matches!(
            response.observed.phase,
            WorkloadObservedPhase::Failed | WorkloadObservedPhase::Lost
        ) != response.observed.failure.is_some())
    {
        return Err(BrokerFault::Unavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    struct Provider {
        calls: Rc<RefCell<Vec<(String, String, String)>>>,
        result: Result<WorkloadGetResponse, BrokerFault>,
    }

    impl WorkloadGetProvider for Provider {
        fn get(
            &mut self,
            session: &AppSessionContext,
            workload_id: &str,
        ) -> Result<WorkloadGetResponse, BrokerFault> {
            self.calls.borrow_mut().push((
                session.owner.clone(),
                session.app_instance.clone(),
                workload_id.to_owned(),
            ));
            self.result.clone()
        }
    }

    fn response(id: &str) -> WorkloadGetResponse {
        WorkloadGetResponse {
            store_revision: 7,
            desired: WorkloadGetDesired {
                id: id.into(),
                revision: 3,
                backend: WorkloadBackend::NativeProcess,
                phase: WorkloadDesiredPhase::Running,
                artifact_digest: "a".repeat(64),
                requirements: WorkloadRequirements::default(),
                admission_reservation_id: None,
            },
            observed: WorkloadGetObserved {
                phase: WorkloadObservedPhase::Running,
                applied_revision: Some(3),
                failure: None,
            },
        }
    }

    fn request(payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: ozmaos_broker_contracts::PROTOCOL_VERSION,
            request_id: "wg1".into(),
            operation: Operation::WorkloadGet,
            payload: ozmaos_broker_contracts::StrictJson(payload),
        }
    }

    fn context(
        request: &BrokerRequest,
        capability: bool,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            AppSessionContext {
                app_instance: "instance-x".into(),
                session: "session-x".into(),
                owner: "owner-x".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: None,
            },
            request,
            [Operation::WorkloadGet],
            capability.then(|| WORKLOAD_GET_CAPABILITY.to_owned()),
        )
        .unwrap()
    }

    #[test]
    fn capability_and_malformed_ids_are_rejected_before_provider_effects() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut handler = CoreWorkloadGetHandler::new(Provider {
            calls: calls.clone(),
            result: Ok(response("alpha")),
        });
        let req = request(serde_json::json!({"workload_id":"alpha"}));
        assert_eq!(
            handler.handle(&context(&req, false), &req),
            Err(BrokerFault::Denied)
        );
        for id in ["", "../secret", "with space", &"x".repeat(129)] {
            let req = request(serde_json::json!({"workload_id":id}));
            assert_eq!(
                handler.handle(&context(&req, true), &req),
                Err(BrokerFault::InvalidRequest)
            );
        }
        let extra = request(serde_json::json!({"workload_id":"alpha","pid":12}));
        assert_eq!(
            handler.handle(&context(&extra, true), &extra),
            Err(BrokerFault::InvalidRequest)
        );
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn provider_receives_full_session_and_unknown_ids_remain_not_found() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut handler = CoreWorkloadGetHandler::new(Provider {
            calls: calls.clone(),
            result: Ok(response("alpha")),
        });
        let req = request(serde_json::json!({"workload_id":"alpha"}));
        let value = handler.handle(&context(&req, true), &req).unwrap();
        assert_eq!(
            calls.borrow().as_slice(),
            &[("owner-x".into(), "instance-x".into(), "alpha".into())]
        );
        assert_eq!(value["store_revision"], 7);
        assert_eq!(value["desired"]["id"], "alpha");
        assert_eq!(value["observed"]["phase"], "running");
        assert!(value.get("pid").is_none());
        assert!(value.get("path").is_none());
        assert!(serde_json::to_vec(&value).unwrap().len() <= MAX_RESPONSE_BYTES);

        let missing = request(serde_json::json!({"workload_id":"missing"}));
        let mut missing_handler = CoreWorkloadGetHandler::new(Provider {
            calls: calls.clone(),
            result: Err(BrokerFault::Denied),
        });
        assert_eq!(
            missing_handler.handle(&context(&missing, true), &missing),
            Err(BrokerFault::NotFound)
        );
    }

    #[test]
    fn provider_must_return_matching_bounded_desired_record() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut handler = CoreWorkloadGetHandler::new(Provider {
            calls,
            result: Ok(response(&"a".repeat(129))),
        });
        let req = request(serde_json::json!({"workload_id":"alpha"}));
        assert_eq!(
            handler.handle(&context(&req, true), &req),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn process_exit_is_valid_as_lost_and_rejected_as_stopped() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut valid = response("alpha");
        valid.observed.phase = WorkloadObservedPhase::Lost;
        valid.observed.applied_revision = None;
        valid.observed.failure = Some(WorkloadFailureCode::ProcessExited);
        let req = request(serde_json::json!({"workload_id":"alpha"}));
        let mut handler = CoreWorkloadGetHandler::new(Provider {
            calls: calls.clone(),
            result: Ok(valid),
        });
        let value = handler.handle(&context(&req, true), &req).unwrap();
        assert_eq!(value["observed"]["phase"], "lost");
        assert_eq!(value["observed"]["failure"], "process_exited");

        let mut invalid = response("alpha");
        invalid.observed.phase = WorkloadObservedPhase::Stopped;
        invalid.observed.applied_revision = None;
        invalid.observed.failure = Some(WorkloadFailureCode::ProcessExited);
        let mut handler = CoreWorkloadGetHandler::new(Provider {
            calls,
            result: Ok(invalid),
        });
        assert_eq!(
            handler.handle(&context(&req, true), &req),
            Err(BrokerFault::Unavailable)
        );
    }
}
