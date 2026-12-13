//! Target-neutral WorkloadSubmit and WorkloadStop routes.
//!
//! Requests describe workload intent only. Host-selected providers resolve
//! artifacts and process execution details from trusted local policy.

use crate::workload_get::{validate_workload_id, WorkloadBackend};
use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
    MAX_FRAME_BYTES,
};
use ozmaos_session_contracts::AppSessionContext;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const WORKLOAD_SUBMIT_CAPABILITY: &str = "org.ozma.workload.submit";
pub const WORKLOAD_STOP_CAPABILITY: &str = "org.ozma.workload.stop";
const MAX_RESPONSE_BYTES: usize = MAX_FRAME_BYTES / 2;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadSubmitRequest {
    pub workload_id: String,
    pub expected_store_revision: u64,
    pub backend: WorkloadBackend,
    pub artifact_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadStopRequest {
    pub workload_id: String,
    pub expected_workload_revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadMutationDisposition {
    DesiredCommitted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadMutationExecution {
    Pending,
}

/// Receipt returned after a desired-state mutation is committed. Execution
/// remains pending until a host backend observes the requested revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadMutationResponse {
    pub disposition: WorkloadMutationDisposition,
    pub execution: WorkloadMutationExecution,
    pub store_revision: u64,
    pub workload_revision: u64,
    pub replayed: bool,
}

pub trait WorkloadSubmitProvider {
    fn submit(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadSubmitRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault>;
}

pub trait WorkloadStopProvider {
    fn stop(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadStopRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault>;
}

pub struct CoreWorkloadSubmitHandler<P> {
    provider: P,
}

impl<P: WorkloadSubmitProvider> CoreWorkloadSubmitHandler<P> {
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

impl<P: WorkloadSubmitProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreWorkloadSubmitHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if request.operation != Operation::WorkloadSubmit {
            return Err(BrokerFault::InvalidRequest);
        }
        require_capability(context, WORKLOAD_SUBMIT_CAPABILITY)?;
        let body: WorkloadSubmitRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        validate_workload_id(&body.workload_id)?;
        validate_digest(&body.artifact_digest)?;
        let response = self
            .provider
            .submit(context.session(), &request.request_id, &body)
            .map_err(mask_provider_denial)?;
        encode_response(response)
    }
}

pub struct CoreWorkloadStopHandler<P> {
    provider: P,
}

impl<P: WorkloadStopProvider> CoreWorkloadStopHandler<P> {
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

impl<P: WorkloadStopProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreWorkloadStopHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if request.operation != Operation::WorkloadStop {
            return Err(BrokerFault::InvalidRequest);
        }
        require_capability(context, WORKLOAD_STOP_CAPABILITY)?;
        let body: WorkloadStopRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        validate_workload_id(&body.workload_id)?;
        if body.expected_workload_revision == 0 {
            return Err(BrokerFault::InvalidRequest);
        }
        let response = self
            .provider
            .stop(context.session(), &request.request_id, &body)
            .map_err(mask_provider_denial)?;
        encode_response(response)
    }
}

fn require_capability(
    context: &AuthorizedRequestContext<AppSessionContext>,
    capability: &str,
) -> Result<(), BrokerFault> {
    if context
        .capability_grants()
        .iter()
        .any(|grant| grant == capability)
    {
        Ok(())
    } else {
        Err(BrokerFault::Denied)
    }
}

fn validate_digest(value: &str) -> Result<(), BrokerFault> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BrokerFault::InvalidRequest);
    }
    Ok(())
}

fn mask_provider_denial(error: BrokerFault) -> BrokerFault {
    if error == BrokerFault::Denied {
        BrokerFault::NotFound
    } else {
        error
    }
}

fn encode_response(response: WorkloadMutationResponse) -> Result<Value, BrokerFault> {
    if response.store_revision == 0 || response.workload_revision == 0 {
        return Err(BrokerFault::Unavailable);
    }
    let encoded = serde_json::to_vec(&response).map_err(|_| BrokerFault::Unavailable)?;
    if encoded.len() > MAX_RESPONSE_BYTES {
        return Err(BrokerFault::ResourceExhausted);
    }
    serde_json::from_slice(&encoded).map_err(|_| BrokerFault::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmaos_broker_contracts::{StrictJson, PROTOCOL_VERSION};
    use serde_json::json;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    struct Calls {
        submit: Vec<(AppSessionContext, String, WorkloadSubmitRequest)>,
        stop: Vec<(AppSessionContext, String, WorkloadStopRequest)>,
    }

    struct Provider {
        calls: Rc<RefCell<Calls>>,
        response: Result<WorkloadMutationResponse, BrokerFault>,
    }

    impl WorkloadSubmitProvider for Provider {
        fn submit(
            &mut self,
            session: &AppSessionContext,
            request_id: &str,
            request: &WorkloadSubmitRequest,
        ) -> Result<WorkloadMutationResponse, BrokerFault> {
            self.calls.borrow_mut().submit.push((
                session.clone(),
                request_id.to_owned(),
                request.clone(),
            ));
            self.response.clone()
        }
    }

    impl WorkloadStopProvider for Provider {
        fn stop(
            &mut self,
            session: &AppSessionContext,
            request_id: &str,
            request: &WorkloadStopRequest,
        ) -> Result<WorkloadMutationResponse, BrokerFault> {
            self.calls.borrow_mut().stop.push((
                session.clone(),
                request_id.to_owned(),
                request.clone(),
            ));
            self.response.clone()
        }
    }

    fn response() -> WorkloadMutationResponse {
        WorkloadMutationResponse {
            disposition: WorkloadMutationDisposition::DesiredCommitted,
            execution: WorkloadMutationExecution::Pending,
            store_revision: 5,
            workload_revision: 2,
            replayed: false,
        }
    }

    fn session() -> AppSessionContext {
        AppSessionContext {
            app_instance: "instance-x".into(),
            session: "session-x".into(),
            owner: "owner-x".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        }
    }

    fn request(operation: Operation, request_id: &str, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.into(),
            operation,
            payload: StrictJson(payload),
        }
    }

    fn context(
        session: AppSessionContext,
        request: &BrokerRequest,
        operations: impl IntoIterator<Item = Operation>,
        capability: Option<&str>,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            session,
            request,
            operations,
            capability.into_iter().map(str::to_owned),
        )
        .unwrap()
    }

    fn provider(calls: Rc<RefCell<Calls>>) -> Provider {
        Provider {
            calls,
            response: Ok(response()),
        }
    }

    #[test]
    fn submit_authorizes_before_effect_and_delivers_full_session_and_request_id() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let session = session();
        let req = request(
            Operation::WorkloadSubmit,
            "submit-1",
            json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64)}),
        );
        let mut handler = CoreWorkloadSubmitHandler::new(provider(calls.clone()));
        let other_request = request(
            Operation::WorkloadGet,
            "get-1",
            json!({"workload_id":"alpha"}),
        );
        let wrong_operation = context(
            session.clone(),
            &other_request,
            [Operation::WorkloadGet],
            Some(WORKLOAD_SUBMIT_CAPABILITY),
        );
        assert_eq!(
            handler.handle(&wrong_operation, &req),
            Err(BrokerFault::Denied)
        );
        assert!(calls.borrow().submit.is_empty());
        let denied = context(session.clone(), &req, [Operation::WorkloadSubmit], None);
        assert_eq!(handler.handle(&denied, &req), Err(BrokerFault::Denied));
        assert!(calls.borrow().submit.is_empty());

        let authorized = context(
            session.clone(),
            &req,
            [Operation::WorkloadSubmit],
            Some(WORKLOAD_SUBMIT_CAPABILITY),
        );
        assert_eq!(
            handler.handle(&authorized, &req).unwrap()["replayed"],
            false
        );
        let calls = calls.borrow();
        assert_eq!(calls.submit.len(), 1);
        assert_eq!(calls.submit[0].0, session);
        assert_eq!(calls.submit[0].1, "submit-1");
        assert_eq!(calls.submit[0].2.workload_id, "alpha");
    }

    #[test]
    fn stop_authorizes_before_effect_and_delivers_full_session_and_request_id() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let session = session();
        let req = request(
            Operation::WorkloadStop,
            "stop-1",
            json!({"workload_id":"alpha","expected_workload_revision":2}),
        );
        let mut handler = CoreWorkloadStopHandler::new(provider(calls.clone()));
        let other_request = request(
            Operation::WorkloadGet,
            "get-2",
            json!({"workload_id":"alpha"}),
        );
        let denied = context(
            session.clone(),
            &other_request,
            [Operation::WorkloadGet],
            Some(WORKLOAD_STOP_CAPABILITY),
        );
        assert_eq!(handler.handle(&denied, &req), Err(BrokerFault::Denied));
        assert!(calls.borrow().stop.is_empty());

        let missing_grant = context(session.clone(), &req, [Operation::WorkloadStop], None);
        assert_eq!(
            handler.handle(&missing_grant, &req),
            Err(BrokerFault::Denied)
        );
        assert!(calls.borrow().stop.is_empty());

        let authorized = context(
            session.clone(),
            &req,
            [Operation::WorkloadStop],
            Some(WORKLOAD_STOP_CAPABILITY),
        );
        assert_eq!(
            handler.handle(&authorized, &req).unwrap()["execution"],
            "pending"
        );
        let calls = calls.borrow();
        assert_eq!(calls.stop.len(), 1);
        assert_eq!(calls.stop[0].0, session);
        assert_eq!(calls.stop[0].1, "stop-1");
    }

    #[test]
    fn strict_payload_and_invalid_intent_are_rejected_before_provider_effects() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let mut submit = CoreWorkloadSubmitHandler::new(provider(calls.clone()));
        let mut stop = CoreWorkloadStopHandler::new(provider(calls.clone()));
        let good_submit = json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64)});
        let good_stop = json!({"workload_id":"alpha","expected_workload_revision":2});
        let mut invalid_submit = vec![
            json!({"workload_id":"../x","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64)}),
            json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"bad"}),
            json!({"workload_id":"alpha","expected_store_revision":-1,"backend":"native_process","artifact_digest":"a".repeat(64)}),
            json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64),"path":"C:\\evil.exe"}),
            json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64),"command":"evil"}),
            json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64),"pid":2}),
        ];
        invalid_submit.push(json!({"workload_id":"alpha","expected_store_revision":0,"backend":"native_process","artifact_digest":"a".repeat(64),"requirements":{}}));
        for payload in invalid_submit {
            let req = request(Operation::WorkloadSubmit, "submit-invalid", payload);
            let auth = context(
                session(),
                &req,
                [Operation::WorkloadSubmit],
                Some(WORKLOAD_SUBMIT_CAPABILITY),
            );
            assert_eq!(submit.handle(&auth, &req), Err(BrokerFault::InvalidRequest));
        }
        for payload in [
            json!({"workload_id":"alpha","expected_workload_revision":0}),
            json!({"workload_id":"../x","expected_workload_revision":1}),
            json!({"workload_id":"alpha","expected_workload_revision":1,"pid":2}),
            json!({"workload_id":"alpha","expected_workload_revision":1,"command":"x"}),
        ] {
            let req = request(Operation::WorkloadStop, "stop-invalid", payload);
            let auth = context(
                session(),
                &req,
                [Operation::WorkloadStop],
                Some(WORKLOAD_STOP_CAPABILITY),
            );
            assert_eq!(stop.handle(&auth, &req), Err(BrokerFault::InvalidRequest));
        }
        assert!(calls.borrow().submit.is_empty());
        assert!(calls.borrow().stop.is_empty());

        // Keep the valid shapes visible in this test as the canonical wire contract.
        assert!(serde_json::from_value::<WorkloadSubmitRequest>(good_submit).is_ok());
        assert!(serde_json::from_value::<WorkloadStopRequest>(good_stop).is_ok());
    }

    #[test]
    fn denied_provider_is_owner_masked_and_invalid_response_fails_closed() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let req = request(
            Operation::WorkloadStop,
            "stop-hidden",
            json!({"workload_id":"hidden","expected_workload_revision":1}),
        );
        let auth = context(
            session(),
            &req,
            [Operation::WorkloadStop],
            Some(WORKLOAD_STOP_CAPABILITY),
        );
        let hidden = Provider {
            calls: calls.clone(),
            response: Err(BrokerFault::Denied),
        };
        assert_eq!(
            CoreWorkloadStopHandler::new(hidden).handle(&auth, &req),
            Err(BrokerFault::NotFound)
        );

        let mut bad = response();
        bad.workload_revision = 0;
        let invalid = Provider {
            calls,
            response: Ok(bad),
        };
        assert_eq!(
            CoreWorkloadStopHandler::new(invalid).handle(&auth, &req),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn provider_response_size_is_bounded() {
        // The response fields are intentionally fixed-size; maximum revision
        // values remain below the broker response budget.
        let mut value = response();
        value.store_revision = u64::MAX;
        value.workload_revision = u64::MAX;
        let encoded = serde_json::to_vec(&value).unwrap();
        assert!(encoded.len() <= MAX_RESPONSE_BYTES);
        assert!(encode_response(value).is_ok());
    }
}
