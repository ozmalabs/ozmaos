//! Typed broker routes for the local workload desired-state store.
//!
//! This service is intentionally not connected to the production listener.
//! Broker dispatch invokes `RequestAuthorizer` before this handler; the
//! supplied `WorkloadAccessPolicy` must derive a principal from that trusted
//! context and authorize existing-owner access. No Unix UID is interpreted as
//! an app identity here. The test policy below is only a model.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::workload::{
    BackendKind, LocalWorkloadStore, WorkloadCapability, WorkloadError, WorkloadId,
    WorkloadOwnerId, WorkloadRequirements, WorkloadStopMutation, WorkloadSubmitMutation,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadAccessOperation {
    Submit,
    Read,
    Stop,
}

/// Policy adapter over an already authenticated broker context. `owner_for`
/// must return a stable canonical owner identifier; `authorize_existing`
/// decides whether that principal may access a persisted workload owner.
pub trait WorkloadAccessPolicy<C> {
    fn owner_for(&self, context: &C) -> Result<WorkloadOwnerId, BrokerFault>;

    /// Return policy requirements for this authenticated principal and backend.
    /// The service adds its immutable local security floor after this call.
    fn requirements_for_submit(
        &self,
        context: &C,
        backend: BackendKind,
    ) -> Result<PolicyRequirements, BrokerFault>;

    fn authorize_existing(
        &self,
        context: &C,
        stored_owner: &WorkloadOwnerId,
        operation: WorkloadAccessOperation,
    ) -> Result<(), BrokerFault>;
}

/// Trusted, revisioned local policy floor. It is never accepted from a broker
/// request and is folded into the durable request fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRequirements {
    pub policy_revision: u64,
    pub requirements: WorkloadRequirements,
}

pub struct WorkloadService<'a, P> {
    store: &'a mut LocalWorkloadStore,
    access: P,
}

impl<'a, P> WorkloadService<'a, P> {
    pub fn new(store: &'a mut LocalWorkloadStore, access: P) -> Self {
        Self { store, access }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitWorkloadRequest {
    pub workload_id: String,
    pub expected_store_revision: u64,
    pub backend: BackendKind,
    pub artifact_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetWorkloadRequest {
    pub workload_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopWorkloadRequest {
    pub workload_id: String,
    pub expected_workload_revision: u64,
}

#[derive(Serialize)]
struct CanonicalStop<'a> {
    protocol_version: u16,
    request_id: &'a str,
    operation: &'static str,
    payload: &'a StopWorkloadRequest,
}

#[derive(Serialize)]
struct CanonicalSubmit<'a> {
    protocol_version: u16,
    request_id: &'a str,
    operation: &'static str,
    policy_revision: u64,
    effective_requirements: &'a WorkloadRequirements,
    payload: &'a SubmitWorkloadRequest,
}

impl<C, P> RequestHandler<C> for WorkloadService<'_, P>
where
    P: WorkloadAccessPolicy<C>,
{
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        match request.operation {
            Operation::WorkloadSubmit => self.submit(context, request),
            Operation::WorkloadGet => self.get(context, request),
            Operation::WorkloadStop => self.stop(context, request),
            _ => Err(BrokerFault::Unsupported),
        }
    }
}

impl<P> WorkloadService<'_, P> {
    fn submit<C>(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault>
    where
        P: WorkloadAccessPolicy<C>,
    {
        let body: SubmitWorkloadRequest = parse_payload(request)?;
        let id = WorkloadId::parse(body.workload_id.clone()).map_err(map_store_error)?;
        let owner = self.access.owner_for(context)?;
        let policy_requirements = self.access.requirements_for_submit(context, body.backend)?;
        let mut requirements = policy_requirements.requirements;
        requirements
            .require_hard
            .insert(WorkloadCapability::TrustedArtifactVerification);
        if body.backend == BackendKind::NativeProcess {
            requirements
                .require_hard
                .insert(WorkloadCapability::ProcessTreeContainment);
        }
        requirements.validate().map_err(map_store_error)?;

        if let Some(stored_owner) = self.store.snapshot().owner(&id) {
            self.access
                .authorize_existing(context, stored_owner, WorkloadAccessOperation::Submit)
                .map_err(mask_existing_owner)?;
        }

        let canonical = serde_json::to_vec(&CanonicalSubmit {
            protocol_version: request.protocol_version,
            request_id: &request.request_id,
            operation: "workload_submit",
            policy_revision: policy_requirements.policy_revision,
            effective_requirements: &requirements,
            payload: &body,
        })
        .map_err(|_| BrokerFault::InvalidRequest)?;
        let request_digest = hex_digest(&canonical);
        let reply = self
            .store
            .submit_idempotent(WorkloadSubmitMutation {
                owner,
                request_id: request.request_id.clone(),
                request_digest,
                expected_store_revision: body.expected_store_revision,
                id,
                backend: body.backend,
                phase: crate::workload::DesiredPhase::Running,
                artifact_digest: body.artifact_digest,
                requirements,
                admission_reservation_id: None,
            })
            .map_err(map_store_error)?;
        Ok(json!({
            "disposition": reply.result.disposition,
            "execution": "pending",
            "store_revision": reply.result.store_revision,
            "workload_revision": reply.result.workload_revision,
            "replayed": reply.replayed,
        }))
    }

    fn get<C>(&self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault>
    where
        P: WorkloadAccessPolicy<C>,
    {
        let body: GetWorkloadRequest = parse_payload(request)?;
        let id = WorkloadId::parse(body.workload_id).map_err(map_store_error)?;
        let owner = self
            .store
            .snapshot()
            .owner(&id)
            .ok_or(BrokerFault::NotFound)?;
        self.access
            .authorize_existing(context, owner, WorkloadAccessOperation::Read)
            .map_err(mask_existing_owner)?;
        let desired = self
            .store
            .snapshot()
            .desired(&id)
            .ok_or(BrokerFault::NotFound)?;
        let observed = self
            .store
            .snapshot()
            .observed(&id)
            .ok_or(BrokerFault::NotFound)?;
        Ok(json!({
            "store_revision": self.store.snapshot().revision(),
            "desired": desired,
            "observed": observed,
        }))
    }

    fn stop<C>(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault>
    where
        P: WorkloadAccessPolicy<C>,
    {
        let body: StopWorkloadRequest = parse_payload(request)?;
        let id = WorkloadId::parse(body.workload_id.clone()).map_err(map_store_error)?;
        let owner = self
            .store
            .snapshot()
            .owner(&id)
            .ok_or(BrokerFault::NotFound)?;
        self.access
            .authorize_existing(context, owner, WorkloadAccessOperation::Stop)
            .map_err(mask_existing_owner)?;
        let owner = self.access.owner_for(context)?;
        let canonical = serde_json::to_vec(&CanonicalStop {
            protocol_version: request.protocol_version,
            request_id: &request.request_id,
            operation: "workload_stop",
            payload: &body,
        })
        .map_err(|_| BrokerFault::InvalidRequest)?;
        let reply = self
            .store
            .stop_idempotent(WorkloadStopMutation {
                owner,
                request_id: request.request_id.clone(),
                request_digest: hex_digest(&canonical),
                id,
                expected_workload_revision: body.expected_workload_revision,
            })
            .map_err(map_store_error)?;
        Ok(json!({
            "disposition": reply.result.disposition,
            "execution": "pending",
            "store_revision": reply.result.store_revision,
            "workload_revision": reply.result.workload_revision,
            "replayed": reply.replayed,
        }))
    }
}

fn mask_existing_owner(error: BrokerFault) -> BrokerFault {
    if error == BrokerFault::Denied {
        BrokerFault::NotFound
    } else {
        error
    }
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

fn map_store_error(error: WorkloadError) -> BrokerFault {
    match error {
        WorkloadError::Invalid(_) => BrokerFault::InvalidRequest,
        WorkloadError::RequestIdReuse => BrokerFault::Conflict,
        WorkloadError::AccessDenied => BrokerFault::NotFound,
        WorkloadError::AdmissionReservationRequired => BrokerFault::Denied,
        WorkloadError::ReceiptCapacity | WorkloadError::ResourceExhausted => {
            BrokerFault::ResourceExhausted
        }
        WorkloadError::MissingWorkload => BrokerFault::NotFound,
        WorkloadError::RevisionExhausted => BrokerFault::Conflict,
        WorkloadError::Io(_)
        | WorkloadError::CorruptState
        | WorkloadError::Backend(_)
        | WorkloadError::NotConverged
        | WorkloadError::Lost
        | WorkloadError::RequirementsUnsatisfied(_) => BrokerFault::Unavailable,
    }
}

fn hex_digest(input: &[u8]) -> String {
    let bytes = Sha256::digest(input);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{serve_one, PeerCredentials, StrictJson, PROTOCOL_VERSION};
    use crate::workload::{DesiredPhase, WorkloadCapability, WorkloadId};
    use serde_json::json;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[derive(Clone)]
    struct TestContext {
        owner: WorkloadOwnerId,
        request_authorized: bool,
        policy_revision: u64,
    }

    struct TestAuthorizer(TestContext);

    impl crate::broker::RequestAuthorizer for TestAuthorizer {
        type Context = TestContext;

        fn authorize(
            &mut self,
            _: PeerCredentials,
            _: &BrokerRequest,
        ) -> Result<Self::Context, BrokerFault> {
            if self.0.request_authorized {
                Ok(self.0.clone())
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    struct TestAccess;

    impl WorkloadAccessPolicy<TestContext> for TestAccess {
        fn owner_for(&self, context: &TestContext) -> Result<WorkloadOwnerId, BrokerFault> {
            Ok(context.owner.clone())
        }

        fn requirements_for_submit(
            &self,
            context: &TestContext,
            _: BackendKind,
        ) -> Result<PolicyRequirements, BrokerFault> {
            Ok(PolicyRequirements {
                policy_revision: context.policy_revision,
                requirements: WorkloadRequirements::default(),
            })
        }

        fn authorize_existing(
            &self,
            context: &TestContext,
            stored_owner: &WorkloadOwnerId,
            _: WorkloadAccessOperation,
        ) -> Result<(), BrokerFault> {
            if &context.owner == stored_owner {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    fn owner(name: &str) -> WorkloadOwnerId {
        WorkloadOwnerId::parse(name).unwrap()
    }

    fn store_path() -> PathBuf {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ozma-workload-service-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir.join("state.json")
    }

    fn submit_request(
        request_id: &str,
        workload_id: &str,
        expected_store_revision: u64,
        artifact_digest: &str,
    ) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.into(),
            operation: Operation::WorkloadSubmit,
            payload: StrictJson(json!({
                "workload_id": workload_id,
                "expected_store_revision": expected_store_revision,
                "backend": "native_process",
                "artifact_digest": artifact_digest,
            })),
        }
    }

    fn call(store: &mut LocalWorkloadStore, context: TestContext, request: BrokerRequest) -> Value {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let body = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        let mut service = WorkloadService::new(store, TestAccess);
        serve_one(&mut server, &mut TestAuthorizer(context), &mut service).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut bytes = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut bytes).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn context(owner_id: &str) -> TestContext {
        TestContext {
            owner: owner(owner_id),
            request_authorized: true,
            policy_revision: 1,
        }
    }

    fn context_at_policy_revision(owner_id: &str, policy_revision: u64) -> TestContext {
        TestContext {
            owner: owner(owner_id),
            request_authorized: true,
            policy_revision,
        }
    }

    #[test]
    fn submit_replays_receipt_after_reopen_and_rejects_request_id_reuse() {
        let path = store_path();
        let first_request = submit_request("submit-1", "dashboard", 0, DIGEST_A);
        {
            let mut store = LocalWorkloadStore::open(&path).unwrap();
            let response = call(&mut store, context("app.alpha"), first_request.clone());
            assert_eq!(response["result"]["Ok"]["disposition"], "desired_committed");
            assert_eq!(response["result"]["Ok"]["replayed"], false);
            assert_eq!(store.snapshot().revision(), 1);
        }

        let mut store = LocalWorkloadStore::open(&path).unwrap();
        let replay = call(&mut store, context("app.alpha"), first_request.clone());
        assert_eq!(replay["result"]["Ok"]["disposition"], "desired_committed");
        assert_eq!(replay["result"]["Ok"]["replayed"], true);
        assert_eq!(store.snapshot().revision(), 1);

        let reused = submit_request("submit-1", "dashboard", 1, DIGEST_B);
        let response = call(&mut store, context("app.alpha"), reused);
        assert_eq!(response["result"]["Err"], "conflict");
        assert_eq!(store.snapshot().revision(), 1);
        assert_eq!(
            store
                .snapshot()
                .desired(&WorkloadId::parse("dashboard").unwrap())
                .unwrap()
                .artifact_digest,
            DIGEST_A
        );
        let policy_changed = call(
            &mut store,
            context_at_policy_revision("app.alpha", 2),
            first_request,
        );
        assert_eq!(policy_changed["result"]["Err"], "conflict");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn submit_cas_conflict_is_durable_and_replayed_before_new_cas_check() {
        let path = store_path();
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        let first = call(
            &mut store,
            context("app.alpha"),
            submit_request("s1", "one", 0, DIGEST_A),
        );
        assert_eq!(first["result"]["Ok"]["disposition"], "desired_committed");

        let stale = submit_request("s2", "two", 0, DIGEST_A);
        let conflict = call(&mut store, context("app.alpha"), stale.clone());
        assert_eq!(conflict["result"]["Ok"]["disposition"], "conflict");
        assert_eq!(conflict["result"]["Ok"]["replayed"], false);
        assert_eq!(store.snapshot().revision(), 1);

        drop(store);
        let mut reopened = LocalWorkloadStore::open(&path).unwrap();
        let replay = call(&mut reopened, context("app.alpha"), stale);
        assert_eq!(replay["result"]["Ok"]["disposition"], "conflict");
        assert_eq!(replay["result"]["Ok"]["replayed"], true);
        assert_eq!(reopened.snapshot().revision(), 1);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn get_and_stop_are_owner_scoped_and_stop_commits_desired_state() {
        let path = store_path();
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        let created = call(
            &mut store,
            context("app.alpha"),
            submit_request("s1", "dashboard", 0, DIGEST_A),
        );
        assert_eq!(created["result"]["Ok"]["disposition"], "desired_committed");
        let stored = store
            .snapshot()
            .desired(&WorkloadId::parse("dashboard").unwrap())
            .unwrap();
        assert!(stored
            .requirements
            .require_hard
            .contains(&WorkloadCapability::TrustedArtifactVerification));
        assert!(stored
            .requirements
            .require_hard
            .contains(&WorkloadCapability::ProcessTreeContainment));

        let get = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "g1".into(),
            operation: Operation::WorkloadGet,
            payload: StrictJson(json!({"workload_id": "dashboard"})),
        };
        let allowed = call(&mut store, context("app.alpha"), get.clone());
        assert_eq!(allowed["result"]["Ok"]["desired"]["phase"], "running");
        let denied = call(&mut store, context("app.beta"), get);
        assert_eq!(denied["result"]["Err"], "not_found");

        let stop = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "stop-1".into(),
            operation: Operation::WorkloadStop,
            payload: StrictJson(json!({
                "workload_id": "dashboard",
                "expected_workload_revision": 1,
            })),
        };
        let denied_stop = call(&mut store, context("app.beta"), stop.clone());
        assert_eq!(denied_stop["result"]["Err"], "not_found");
        let stopped = call(&mut store, context("app.alpha"), stop);
        assert_eq!(stopped["result"]["Ok"]["disposition"], "desired_committed");
        assert_eq!(stopped["result"]["Ok"]["execution"], "pending");
        assert_eq!(store.snapshot().revision(), 2);
        assert_eq!(
            store
                .snapshot()
                .desired(&WorkloadId::parse("dashboard").unwrap())
                .unwrap()
                .phase,
            DesiredPhase::Stopped
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn request_authorizer_denial_happens_before_submit_effect() {
        let path = store_path();
        let mut store = LocalWorkloadStore::open(&path).unwrap();
        let mut denied_context = context("app.alpha");
        denied_context.request_authorized = false;
        let response = call(
            &mut store,
            denied_context,
            submit_request("s1", "dashboard", 0, DIGEST_A),
        );
        assert_eq!(response["result"]["Err"], "denied");
        assert_eq!(store.snapshot().revision(), 0);
        assert!(store
            .snapshot()
            .desired(&WorkloadId::parse("dashboard").unwrap())
            .is_none());
        let _ = fs::remove_file(path);
    }
}
