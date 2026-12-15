//! Target-neutral composition for the Core services that can run outside the
//! Linux `ozmad` host. This crate contains no socket, filesystem, or process
//! implementation; the transport supplies an already-authorized request
//! context and a provider selected by trusted host composition.

use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
};
use ozmaos_core_settings_broker::{CoreSettingsHandler, SettingsProvider};
use ozmaos_session_contracts::AppSessionContext;
use serde_json::{json, Value};

pub mod file_entry_broker;
pub mod file_entry_mutation;
pub mod item_store;
pub mod status_broker;
pub mod status_profile;
pub mod workload_get;
pub mod workload_lifecycle;

pub use file_entry_broker::{
    CoreFileEntryReadHandler, FileEntry, FileEntryChange, FileEntryChangeKind, FileEntryFeedCursor,
    FileEntryFeedPage, FileEntryReadProvider, FileEntrySnapshotCursor, FileEntrySnapshotPage,
    MAX_FILE_ENTRY_PAGE,
};
pub use file_entry_mutation::{
    CoreFileEntryMutationHandler, FileEntryCreateRequest, FileEntryMoveRequest,
    FileEntryMutationProvider,
};
pub use item_store::{
    CoreItemCommittedFeedHandler, CoreItemStoreHandler, ItemCommittedFeedEntry,
    ItemCommittedFeedPage, ItemCommittedFeedProvider, ItemCommittedFeedRequest, ItemGetRequest,
    ItemGetResponse, ItemPutOutcome, ItemPutReceipt, ItemPutRequest, ItemStoreProvider, StoredItem,
    ITEM_GET_CAPABILITY, ITEM_PUT_CAPABILITY, MAX_BROKER_ITEM_BYTES,
};
pub use status_broker::{StatusProfileBrokerService, StatusReadPolicy, StatusSnapshot};
pub use status_profile::{DecodeError, IndicatorFlags};
pub use workload_get::{
    validate_workload_id, CoreWorkloadGetHandler, WorkloadBackend, WorkloadCapability,
    WorkloadDesiredPhase, WorkloadFailureCode, WorkloadGetDesired, WorkloadGetObserved,
    WorkloadGetProvider, WorkloadGetRequest, WorkloadGetResponse, WorkloadObservedPhase,
    WorkloadRequirements, MAX_WORKLOAD_ID_BYTES,
};
pub use workload_lifecycle::{
    CoreWorkloadStopHandler, CoreWorkloadSubmitHandler, WorkloadMutationDisposition,
    WorkloadMutationExecution, WorkloadMutationResponse, WorkloadStopProvider, WorkloadStopRequest,
    WorkloadSubmitProvider, WorkloadSubmitRequest, WORKLOAD_STOP_CAPABILITY,
    WORKLOAD_SUBMIT_CAPABILITY,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthSnapshot {
    pub supervisor_generation: u64,
    pub desired_workloads: usize,
    pub workload_backend: String,
}

/// Read-only Core health service scoped to a host-authorized app session.
/// Caller and owner labels come only from the authorized session context.
pub struct CoreHealthHandler {
    snapshot: HealthSnapshot,
}

/// Host policy for choosing a StatusRead profile and wall-clock value. The
/// capability grant is always taken from the request-bound authorization
/// context, so this policy cannot widen the caller's grants.
pub trait CoreStatusReadPolicy {
    fn selected_profile(&self, session: &AppSessionContext) -> Result<String, BrokerFault>;
    fn now_ms(&self, session: &AppSessionContext) -> Result<u64, BrokerFault>;
}

struct BoundStatusReadPolicy<P> {
    policy: P,
    status_grant: Vec<String>,
}

impl<P: CoreStatusReadPolicy> StatusReadPolicy<AuthorizedRequestContext<AppSessionContext>>
    for BoundStatusReadPolicy<P>
{
    fn granted_capabilities(
        &self,
        _context: &AuthorizedRequestContext<AppSessionContext>,
    ) -> &[String] {
        &self.status_grant
    }

    fn selected_profile(
        &self,
        context: &AuthorizedRequestContext<AppSessionContext>,
    ) -> Result<String, BrokerFault> {
        self.policy.selected_profile(context.session())
    }

    fn now_ms(
        &self,
        context: &AuthorizedRequestContext<AppSessionContext>,
    ) -> Result<u64, BrokerFault> {
        self.policy.now_ms(context.session())
    }
}

struct AuthorizedStatusReadRoute<P, S> {
    service: StatusProfileBrokerService<BoundStatusReadPolicy<P>, S>,
}

impl<P: CoreStatusReadPolicy, S: status_broker::StatusSnapshotProvider>
    RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for AuthorizedStatusReadRoute<P, S>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if !context
            .capability_grants()
            .iter()
            .any(|grant| grant == STATUS_READ_CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }
        self.service.handle(context, request)
    }
}

const STATUS_READ_CAPABILITY: &str = "org.ozma.status.read";

impl CoreHealthHandler {
    pub fn new(snapshot: HealthSnapshot) -> Self {
        Self { snapshot }
    }
}

pub fn health_snapshot_payload(snapshot: &HealthSnapshot) -> Value {
    json!({
        "status": "ok",
        "supervisor_generation": snapshot.supervisor_generation,
        "desired_workloads": snapshot.desired_workloads,
        "workload_backend": snapshot.workload_backend,
    })
}

impl RequestHandler<AuthorizedRequestContext<AppSessionContext>> for CoreHealthHandler {
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if request.operation != Operation::Health || !request.payload.0.is_null() {
            return Err(BrokerFault::InvalidRequest);
        }
        let mut payload = health_snapshot_payload(&self.snapshot);
        payload["owner"] = json!(context.session().owner);
        payload["caller"] = json!(context.session().app_instance);
        Ok(payload)
    }
}

/// Fail-closed Core composition for hosts that cannot build the Linux-oriented
/// `ozmad::BrokerServices` implementation. StatusRead, OzmaFS item and
/// file-entry, and workload Get/Submit/Stop routes must be installed
/// explicitly with host-authorized providers.
pub struct CoreRuntimeServices<P> {
    settings: CoreSettingsHandler<P>,
    health: CoreHealthHandler,
    status: Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    file_entries: Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    file_entry_mutations:
        Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    item_store: Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    item_committed_feed:
        Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    workload_get: Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    workload_submit: Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
    workload_stop: Option<Box<dyn RequestHandler<AuthorizedRequestContext<AppSessionContext>>>>,
}

impl<P: SettingsProvider> CoreRuntimeServices<P> {
    pub fn new(settings: P, health: HealthSnapshot) -> Self {
        Self {
            settings: CoreSettingsHandler::with_session_policy(settings),
            health: CoreHealthHandler::new(health),
            status: None,
            file_entries: None,
            file_entry_mutations: None,
            item_store: None,
            item_committed_feed: None,
            workload_get: None,
            workload_submit: None,
            workload_stop: None,
        }
    }

    /// Install the optional typed StatusRead route with a host-selected
    /// provider and profile/clock policy. Without this route StatusRead
    /// returns Unavailable; it never falls back to another provider.
    pub fn with_status_route<R, S>(
        mut self,
        policy: R,
        provider: S,
        max_age_ms: u64,
    ) -> Result<Self, BrokerFault>
    where
        R: CoreStatusReadPolicy + 'static,
        S: status_broker::StatusSnapshotProvider + 'static,
    {
        self.status = Some(Box::new(AuthorizedStatusReadRoute {
            service: StatusProfileBrokerService::with_provider(
                BoundStatusReadPolicy {
                    policy,
                    status_grant: vec![STATUS_READ_CAPABILITY.to_owned()],
                },
                provider,
                max_age_ms,
            )?,
        }));
        Ok(self)
    }

    pub fn settings_provider(&self) -> &P {
        self.settings.provider()
    }

    pub fn settings_provider_mut(&mut self) -> &mut P {
        self.settings.provider_mut()
    }

    /// Install read-only OzmaFS file-entry operations 35–37 using an explicit
    /// provider. No default provider or alternate service is consulted.
    pub fn with_file_entry_read_provider<R: FileEntryReadProvider + 'static>(
        mut self,
        provider: R,
    ) -> Self {
        self.file_entries = Some(Box::new(CoreFileEntryReadHandler::new(provider)));
        self
    }

    /// Install the optional target-neutral OzmaFS entry create/move routes.
    pub fn with_file_entry_mutation_provider<R: FileEntryMutationProvider + 'static>(
        mut self,
        provider: R,
    ) -> Self {
        self.file_entry_mutations = Some(Box::new(CoreFileEntryMutationHandler::new(provider)));
        self
    }

    /// Install the optional target-neutral OzmaFS Get/Put item routes.
    pub fn with_item_store_provider<R: ItemStoreProvider + 'static>(mut self, provider: R) -> Self {
        self.item_store = Some(Box::new(CoreItemStoreHandler::new(provider)));
        self
    }

    /// Install the owner-scoped committed-content feed route (operation 14).
    pub fn with_item_committed_feed_provider<R: ItemCommittedFeedProvider + 'static>(
        mut self,
        provider: R,
    ) -> Self {
        self.item_committed_feed = Some(Box::new(CoreItemCommittedFeedHandler::new(provider)));
        self
    }

    /// Install the optional typed WorkloadGet route with an explicit host
    /// provider. It remains unavailable unless this route is configured.
    pub fn with_workload_get_provider<R: WorkloadGetProvider + 'static>(
        mut self,
        provider: R,
    ) -> Self {
        self.workload_get = Some(Box::new(CoreWorkloadGetHandler::new(provider)));
        self
    }

    /// Install the optional typed WorkloadSubmit route. It remains unavailable
    /// unless a trusted host explicitly selects a provider.
    pub fn with_workload_submit_provider<R: WorkloadSubmitProvider + 'static>(
        mut self,
        provider: R,
    ) -> Self {
        self.workload_submit = Some(Box::new(CoreWorkloadSubmitHandler::new(provider)));
        self
    }

    /// Install the optional typed WorkloadStop route. It remains unavailable
    /// unless a trusted host explicitly selects a provider.
    pub fn with_workload_stop_provider<R: WorkloadStopProvider + 'static>(
        mut self,
        provider: R,
    ) -> Self {
        self.workload_stop = Some(Box::new(CoreWorkloadStopHandler::new(provider)));
        self
    }
}

impl<P: SettingsProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreRuntimeServices<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        match request.operation {
            Operation::Health => self.health.handle(context, request),
            Operation::StatusRead => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == STATUS_READ_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.status
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::OzmaFsEntryLookup
            | Operation::OzmaFsEntryFeed
            | Operation::OzmaFsEntrySnapshot => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == file_entry_broker::FILE_ENTRY_READ_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.file_entries
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::OzmaFsEntryCreate | Operation::OzmaFsEntryMove => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == ITEM_PUT_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.file_entry_mutations
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::OzmaFsGet | Operation::OzmaFsPut => {
                context.authorize_request(request)?;
                let capability = if request.operation == Operation::OzmaFsGet {
                    ITEM_GET_CAPABILITY
                } else {
                    ITEM_PUT_CAPABILITY
                };
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == capability)
                {
                    return Err(BrokerFault::Denied);
                }
                self.item_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::OzmaFsCommittedFeed => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == item_store::ITEM_GET_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.item_committed_feed
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::WorkloadGet => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == workload_get::WORKLOAD_GET_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.workload_get
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::WorkloadSubmit => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == workload_lifecycle::WORKLOAD_SUBMIT_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.workload_submit
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::WorkloadStop => {
                context.authorize_request(request)?;
                if !context
                    .capability_grants()
                    .iter()
                    .any(|grant| grant == workload_lifecycle::WORKLOAD_STOP_CAPABILITY)
                {
                    return Err(BrokerFault::Denied);
                }
                self.workload_stop
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .handle(context, request)
            }
            Operation::SettingsGet | Operation::SettingsPut => {
                self.settings.handle(context, request)
            }
            _ => {
                context.authorize_request(request)?;
                Err(BrokerFault::Unsupported)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmaos_core_settings_broker::{
        SettingValue, SettingsBinding, SettingsPut, SettingsReceipt, PRIVATE_SETTINGS_CAPABILITY,
    };
    use ozmaos_session_contracts::{ManifestSettingsLimits, SessionSettingsScope};
    use serde_json::json;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    #[derive(Default)]
    struct MemorySettings {
        entries: BTreeMap<(String, String, String), SettingValue>,
    }

    impl SettingsProvider for MemorySettings {
        fn get(
            &mut self,
            binding: &SettingsBinding,
            key: &str,
        ) -> Result<SettingValue, BrokerFault> {
            self.entries
                .get(&(
                    binding.app_id.clone(),
                    binding.namespace.clone(),
                    key.to_owned(),
                ))
                .cloned()
                .ok_or(BrokerFault::NotFound)
        }

        fn put(
            &mut self,
            binding: &SettingsBinding,
            request: &SettingsPut,
        ) -> Result<SettingsReceipt, BrokerFault> {
            let key = (
                binding.app_id.clone(),
                binding.namespace.clone(),
                request.key.clone(),
            );
            let current = self
                .entries
                .get(&key)
                .map(|value| value.revision)
                .unwrap_or(0);
            if request.expected_revision != current {
                return Err(BrokerFault::Conflict);
            }
            let revision = current + 1;
            self.entries.insert(
                key,
                SettingValue {
                    revision,
                    value: request.value.clone(),
                },
            );
            Ok(SettingsReceipt {
                request_id: request.request_id.clone(),
                revision,
            })
        }
    }

    fn session() -> AppSessionContext {
        AppSessionContext {
            app_instance: "instance-a".into(),
            session: "session-a".into(),
            owner: "owner-a".into(),
            artifact_sha256: Some("a".repeat(64)),
            session_log_limits: None,
            settings: Some(SessionSettingsScope {
                app_id: "org.example.app".into(),
                namespace: "private".into(),
                limits: ManifestSettingsLimits {
                    max_value_bytes: 256,
                    max_total_bytes: Some(1024),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn request(operation: Operation, request_id: &str, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: ozmaos_broker_contracts::PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            operation,
            payload: ozmaos_broker_contracts::StrictJson(payload),
        }
    }

    fn context(
        request: &BrokerRequest,
        operations: impl IntoIterator<Item = Operation>,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            session(),
            request,
            operations,
            [PRIVATE_SETTINGS_CAPABILITY.to_owned()],
        )
        .unwrap()
    }

    fn status_context(
        request: &BrokerRequest,
        status_granted: bool,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        let capabilities = status_granted
            .then(|| STATUS_READ_CAPABILITY.to_owned())
            .into_iter();
        AuthorizedRequestContext::authorize(
            session(),
            request,
            [Operation::StatusRead],
            capabilities,
        )
        .unwrap()
    }

    #[test]
    fn file_entry_route_checks_capability_before_optional_unavailable() {
        let request = request(
            Operation::OzmaFsEntryLookup,
            "file-entry-1",
            json!({"path":"/a"}),
        );
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let make_context = |granted: bool| {
            AuthorizedRequestContext::authorize(
                session(),
                &request,
                [Operation::OzmaFsEntryLookup],
                granted.then(|| file_entry_broker::FILE_ENTRY_READ_CAPABILITY.to_owned()),
            )
            .unwrap()
        };
        assert_eq!(
            services.handle(&make_context(false), &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            services.handle(&make_context(true), &request),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn item_store_route_checks_capability_before_optional_unavailable() {
        let request = request(Operation::OzmaFsGet, "item-get-1", json!({"item":"a"}));
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let make_context = |granted: bool| {
            AuthorizedRequestContext::authorize(
                session(),
                &request,
                [Operation::OzmaFsGet],
                granted.then(|| ITEM_GET_CAPABILITY.to_owned()),
            )
            .unwrap()
        };
        assert_eq!(
            services.handle(&make_context(false), &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            services.handle(&make_context(true), &request),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn file_entry_mutation_route_checks_write_grant_before_optional_unavailable() {
        let request = request(
            Operation::OzmaFsEntryCreate,
            "file-entry-create-1",
            json!({"item":"item-a","path":"/a","replace":false}),
        );
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let make_context = |granted: bool| {
            AuthorizedRequestContext::authorize(
                session(),
                &request,
                [Operation::OzmaFsEntryCreate],
                granted.then(|| ITEM_PUT_CAPABILITY.to_owned()),
            )
            .unwrap()
        };
        assert_eq!(
            services.handle(&make_context(false), &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            services.handle(&make_context(true), &request),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn committed_feed_route_is_optional_but_requires_read_grant_first() {
        let request = request(
            Operation::OzmaFsCommittedFeed,
            "item-feed-1",
            json!({"after_sequence":0,"limit":8}),
        );
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let make_context = |granted: bool| {
            AuthorizedRequestContext::authorize(
                session(),
                &request,
                [Operation::OzmaFsCommittedFeed],
                granted.then(|| ITEM_GET_CAPABILITY.to_owned()),
            )
            .unwrap()
        };
        assert_eq!(
            services.handle(&make_context(false), &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            services.handle(&make_context(true), &request),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn workload_get_route_is_optional_and_checks_capability_first() {
        let get_request = request(
            Operation::WorkloadGet,
            "workload-get-1",
            json!({"workload_id":"alpha"}),
        );
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let make_context = |granted: bool| {
            AuthorizedRequestContext::authorize(
                session(),
                &get_request,
                [Operation::WorkloadGet],
                granted.then(|| workload_get::WORKLOAD_GET_CAPABILITY.to_owned()),
            )
            .unwrap()
        };
        assert_eq!(
            services.handle(&make_context(false), &get_request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            services.handle(&make_context(true), &get_request),
            Err(BrokerFault::Unavailable)
        );

        let submit = request(
            Operation::WorkloadSubmit,
            "workload-submit-1",
            json!({
                "workload_id":"alpha",
                "expected_store_revision":0,
                "backend":"native_process",
                "artifact_digest":"a".repeat(64)
            }),
        );
        for granted in [false, true] {
            let context = AuthorizedRequestContext::authorize(
                session(),
                &submit,
                [Operation::WorkloadSubmit],
                granted.then(|| workload_lifecycle::WORKLOAD_SUBMIT_CAPABILITY.to_owned()),
            )
            .unwrap();
            assert_eq!(
                services.handle(&context, &submit),
                Err(if granted {
                    BrokerFault::Unavailable
                } else {
                    BrokerFault::Denied
                })
            );
        }

        let stop = request(
            Operation::WorkloadStop,
            "workload-stop-1",
            json!({"workload_id":"alpha","expected_workload_revision":1}),
        );
        for granted in [false, true] {
            let context = AuthorizedRequestContext::authorize(
                session(),
                &stop,
                [Operation::WorkloadStop],
                granted.then(|| workload_lifecycle::WORKLOAD_STOP_CAPABILITY.to_owned()),
            )
            .unwrap();
            assert_eq!(
                services.handle(&context, &stop),
                Err(if granted {
                    BrokerFault::Unavailable
                } else {
                    BrokerFault::Denied
                })
            );
        }
    }

    struct StatusPolicy {
        profile: String,
        now_ms: u64,
    }

    impl CoreStatusReadPolicy for StatusPolicy {
        fn selected_profile(&self, _session: &AppSessionContext) -> Result<String, BrokerFault> {
            Ok(self.profile.clone())
        }

        fn now_ms(&self, _session: &AppSessionContext) -> Result<u64, BrokerFault> {
            Ok(self.now_ms)
        }
    }

    struct CountingStatusProvider {
        calls: Rc<Cell<usize>>,
        snapshot: Option<StatusSnapshot>,
    }

    impl status_broker::StatusSnapshotProvider for CountingStatusProvider {
        fn snapshot(&self) -> Result<&StatusSnapshot, BrokerFault> {
            self.calls.set(self.calls.get() + 1);
            self.snapshot.as_ref().ok_or(BrokerFault::Unavailable)
        }

        fn classification(&self) -> &'static str {
            if self.snapshot.is_some() {
                "counting-test"
            } else {
                "unavailable"
            }
        }
    }

    fn status_request(profile: &str) -> BrokerRequest {
        request(
            Operation::StatusRead,
            "status-read-1",
            json!({"profile":profile}),
        )
    }

    fn status_policy(profile: &str) -> StatusPolicy {
        StatusPolicy {
            profile: profile.into(),
            now_ms: 1000,
        }
    }

    #[test]
    fn routes_authorized_settings_to_real_core_handler_and_keeps_scope_from_session() {
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 2,
                workload_backend: "none".into(),
            },
        );
        let put = request(
            Operation::SettingsPut,
            "put-1",
            json!({
                "key":"theme", "value":"dark", "expected_revision":0
            }),
        );
        assert_eq!(
            services.handle(&context(&put, [Operation::SettingsPut]), &put),
            Ok(json!({"request_id":"put-1","revision":1}))
        );
        let get = request(Operation::SettingsGet, "get-1", json!({"key":"theme"}));
        assert_eq!(
            services.handle(&context(&get, [Operation::SettingsGet]), &get),
            Ok(json!({"revision":1,"value":"dark"}))
        );
    }

    #[test]
    fn health_response_uses_authorized_caller_scope_and_rejects_ungranted_operation() {
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 7,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let health = request(Operation::Health, "health-1", Value::Null);
        let result = services
            .handle(&context(&health, [Operation::Health]), &health)
            .unwrap();
        assert_eq!(result["owner"], "owner-a");
        assert_eq!(result["caller"], "instance-a");
        assert_eq!(result["supervisor_generation"], 7);
        let unrelated = request(Operation::StatusRead, "unrelated-1", Value::Null);
        assert_eq!(
            services.handle(&context(&unrelated, [Operation::StatusRead]), &health),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn status_route_checks_request_capability_and_profile_before_provider_access() {
        let calls = Rc::new(Cell::new(0));
        let provider = CountingStatusProvider {
            calls: Rc::clone(&calls),
            snapshot: Some(StatusSnapshot {
                profile: "org.ozma.indicators/1".into(),
                generation: 4,
                sequence: 9,
                captured_at_ms: 900,
                flags_v1: vec![5],
            }),
        };
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        )
        .with_status_route(status_policy("org.ozma.indicators/1"), provider, 500)
        .unwrap();
        assert_eq!(calls.get(), 0, "route setup must not probe provider");

        let status = status_request("org.ozma.indicators/1");
        assert_eq!(
            services.handle(&status_context(&status, false), &status),
            Err(BrokerFault::Denied)
        );
        assert_eq!(calls.get(), 0, "missing capability must not probe provider");

        let unselected = status_request("org.ozma.other/1");
        assert_eq!(
            services.handle(&status_context(&unselected, true), &unselected),
            Err(BrokerFault::Denied)
        );
        assert_eq!(calls.get(), 0, "unselected profile must not probe provider");

        assert_eq!(
            services
                .handle(&status_context(&status, true), &status)
                .unwrap(),
            json!({
                "profile":"org.ozma.indicators/1", "generation":4, "sequence":9,
                "captured_at_ms":900,
                "flags":{"online":true,"muted":false,"charging":true}
            })
        );
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn status_route_is_optional_and_unavailable_provider_never_falls_back() {
        let mut no_route = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let request = status_request("org.ozma.indicators/1");
        assert_eq!(
            no_route.handle(&status_context(&request, false), &request),
            Err(BrokerFault::Denied),
            "missing route must still check the real capability grant"
        );
        assert_eq!(
            no_route.handle(&status_context(&request, true), &request),
            Err(BrokerFault::Unavailable)
        );

        let calls = Rc::new(Cell::new(0));
        let unavailable = CountingStatusProvider {
            calls: Rc::clone(&calls),
            snapshot: None,
        };
        let mut configured_unavailable = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 1,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        )
        .with_status_route(status_policy("org.ozma.indicators/1"), unavailable, 500)
        .unwrap();
        assert_eq!(
            configured_unavailable.handle(&status_context(&request, true), &request),
            Err(BrokerFault::Unavailable)
        );
        assert_eq!(calls.get(), 1);
    }
}
