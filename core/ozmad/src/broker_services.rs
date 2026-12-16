//! Development composition for authenticated broker service adapters.
//!
//! The listener must authorize each peer through `SessionAuthority` before
//! this handler can run. Session bindings and settings grants are supplied by
//! trusted host policy; this module never trusts owner, app, namespace, or
//! capability fields from request JSON. Runtime wiring remains a scaffold and
//! does not establish production app identity.

use crate::app_session::AppSessionContext;
use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::broker_settings::{
    handle_settings_request, settings_binding_from_host, PRIVATE_SETTINGS_CAPABILITY,
};
use crate::generation_management::{
    EffectDisposition, Failure as GenerationFailure, GenerationManager,
    Mutation as GenerationMutation,
};
use crate::ozma_log::{LocalLogStore, LogStoreError};
use crate::ozmafs::{
    DurableOpenLeaseManager, FileEntryFeedCursor, FileEntrySnapshotCursor, ItemValue,
    LocalItemStore, ObserveLeaseRequest, OpenLeaseRequest, OpenLeaseToken, OpenMode,
    SnapshotCursor, StoreError,
};
use crate::ozmafs_collaboration::{
    CollaborationError, CollaborationOpenRequest, CollaborationSessions, CollaborationToken,
    CoordinationMode, ParticipantRole,
};
use crate::ozmafs_index::{IndexCursor, LocalItemIndex};
use crate::ozmafs_residency::{
    LocalResidencyCache, ResidencyError, ResidencyItemValue, ResidencyLeaseToken, WarmBatch,
    WarmItemRequest,
};
use crate::private_settings::{HostBinding, ManifestSettingsLimits, PrivateSettingsStore};
use crate::workload::{LocalWorkloadStore, WorkloadOwnerId, WorkloadRequirements};
use crate::workload_service::{
    PolicyRequirements, WorkloadAccessOperation, WorkloadAccessPolicy, WorkloadService,
};
use ozmaos_core_runtime_services::{FileEntryCreateRequest, FileEntryMoveRequest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const MAX_BROKER_ITEM_BYTES: usize = 8 * 1024;
const MAX_BROKER_VIEW_PAGE: usize = 128;
const MAX_BROKER_WARM_BYTES: u64 = MAX_BROKER_ITEM_BYTES as u64;
const MAX_BROKER_LOG_RECORD_BYTES: usize = 8 * 1024;
const MAX_BROKER_LOG_PAGE: usize = 16;
const MAX_BROKER_LOG_RESPONSE_BYTES: usize = crate::broker::MAX_FRAME_BYTES - 512;
const MAX_BROKER_SESSION_EDIT_BYTES: usize = 16 * 1024;
const MAX_BROKER_SESSION_PAGE: usize = 128;

pub trait SettingsAccessPolicy<C> {
    /// Return a storage binding created from trusted app manifest and policy.
    fn binding_for(&self, context: &C) -> Result<HostBinding, BrokerFault>;
}

pub trait ItemStoreAccessPolicy<C> {
    /// Derive the item-store owner key only from the trusted session context.
    fn owner_for_item_store(&self, context: &C) -> Result<String, BrokerFault>;
    /// Derive lease caller identity from the trusted app-instance context.
    fn caller_for_item_store(&self, context: &C) -> Result<String, BrokerFault>;
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GenerationReconcileRequest {
    request_id: String,
    expected_generation: u64,
    plan_revision: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GenerationCancelRequest {
    request_id: String,
    expected_generation: u64,
    plan_revision: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GenerationReleaseRequest {
    request_id: String,
    expected_generation: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GenerationInspectRequest {
    request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationManagementScope {
    pub caller_id: String,
    pub binding_id: String,
    /// Supplied by a local effect adapter, never by request JSON.
    pub disposition: EffectDisposition,
}

pub trait GenerationManagementAccessPolicy<C> {
    fn scope_for(
        &self,
        context: &C,
        operation: Operation,
    ) -> Result<GenerationManagementScope, BrokerFault>;
}

/// Explicit local app/owner/operation allowlist for development integration.
/// A session authorizer must separately grant the matching broker operation.
#[derive(Debug, Clone)]
pub struct LocalGenerationManagementGrant {
    pub allowed_app_instances: Vec<String>,
    pub allowed_owners: Vec<String>,
    pub allowed_operations: Vec<Operation>,
    pub disposition: EffectDisposition,
}

impl LocalGenerationManagementGrant {
    pub fn binding_id(owner: &str, app_instance: &str) -> String {
        let mut digest = Sha256::new();
        digest.update(b"ozmaos-generation-binding-v1\0");
        digest.update(owner.as_bytes());
        digest.update([0]);
        digest.update(app_instance.as_bytes());
        format!("binding-{}", hex_digest(&digest.finalize()))
    }
}

impl GenerationManagementAccessPolicy<AppSessionContext> for LocalGenerationManagementGrant {
    fn scope_for(
        &self,
        context: &AppSessionContext,
        operation: Operation,
    ) -> Result<GenerationManagementScope, BrokerFault> {
        if !self.allowed_operations.contains(&operation)
            || !self.allowed_app_instances.contains(&context.app_instance)
            || !self.allowed_owners.contains(&context.owner)
        {
            return Err(BrokerFault::Denied);
        }
        Ok(GenerationManagementScope {
            caller_id: context.app_instance.clone(),
            binding_id: Self::binding_id(&context.owner, &context.app_instance),
            disposition: self.disposition,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemGetRequest {
    item: String,
    revision: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemPutRequest {
    item: String,
    bytes: Vec<u8>,
    expected_revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemOpenRequest {
    item: String,
    mode: OpenMode,
    ttl_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemLeaseRequest {
    token: OpenLeaseToken,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemLeaseRenewRequest {
    token: OpenLeaseToken,
    ttl_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemObserveRequest {
    token: OpenLeaseToken,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemSnapshotRequest {
    cursor: Option<SnapshotCursor>,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemCommittedFeedRequest {
    after_sequence: u64,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemIndexQueryRequest {
    prefix: String,
    cursor: Option<IndexCursor>,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntryLookupRequest {
    path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntryFeedRequest {
    cursor: Option<FileEntryFeedCursor>,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntrySnapshotRequest {
    cursor: Option<FileEntrySnapshotCursor>,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemWarmRequest {
    items: Vec<WarmItemRequest>,
    ttl_ms: u64,
    request_byte_limit: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemResidencyReadRequest {
    token: ResidencyLeaseToken,
    item: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemResidencyReleaseRequest {
    token: ResidencyLeaseToken,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemResidencyRenewRequest {
    token: ResidencyLeaseToken,
    ttl_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionOpenRequest {
    item: String,
    coordination: CoordinationMode,
    ttl_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionJoinRequest {
    token: CollaborationToken,
    role: ParticipantRole,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionProposeRequest {
    token: CollaborationToken,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionObserveRequest {
    token: CollaborationToken,
    after_sequence: u64,
    limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRevokeRequest {
    token: CollaborationToken,
    participant: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCloseRequest {
    token: CollaborationToken,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogAppendRequest {
    stream: String,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogAppendSequencedRequest {
    stream: String,
    expected_previous_sequence: u64,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogHeadRequest {
    stream: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogTailRequest {
    stream: String,
    after_sequence: u64,
    limit: usize,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
struct ItemGetResponse {
    revision: u64,
    digest: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
struct ItemOpenResponse {
    token: OpenLeaseToken,
    revision: u64,
    digest: String,
    bytes: Vec<u8>,
}

/// Compose the implemented workload and private-settings handlers behind one
/// caller-context boundary. Unsupported operations fail closed.
pub struct BrokerServices<'a, C, H, S> {
    workloads: H,
    settings: &'a mut PrivateSettingsStore,
    settings_policy: S,
    item_store: Option<&'a mut LocalItemStore>,
    #[cfg(feature = "sqlite-provider")]
    sqlite_item_store: Option<&'a mut crate::sqlite_item_store::SqliteItemStore>,
    #[cfg(feature = "sqlite-provider")]
    sqlite_open_leases: Option<Arc<Mutex<crate::sqlite_item_store::SqliteOpenLeaseManager>>>,
    log_store: Option<&'a mut LocalLogStore>,
    open_leases: Option<Arc<Mutex<DurableOpenLeaseManager>>>,
    residency_cache: Option<Arc<Mutex<LocalResidencyCache>>>,
    collaboration_sessions: Option<Arc<Mutex<CollaborationSessions>>>,
    mapped_status_handler: Option<&'a mut dyn RequestHandler<C>>,
    status_handler: Option<&'a mut dyn RequestHandler<C>>,
    mapping_bootstrap_handler: Option<&'a mut dyn RequestHandler<C>>,
    http_items_handler: Option<&'a mut dyn RequestHandler<C>>,
    generation_manager: Option<&'a mut GenerationManager>,
    generation_policy: Option<&'a dyn GenerationManagementAccessPolicy<C>>,
    _context: std::marker::PhantomData<fn(&C)>,
}

impl<'a, C, W, S> BrokerServices<'a, C, WorkloadService<'a, W>, S> {
    pub fn new(
        workload_store: &'a mut LocalWorkloadStore,
        workload_policy: W,
        settings: &'a mut PrivateSettingsStore,
        settings_policy: S,
    ) -> Self {
        Self {
            workloads: WorkloadService::new(workload_store, workload_policy),
            settings,
            settings_policy,
            item_store: None,
            #[cfg(feature = "sqlite-provider")]
            sqlite_item_store: None,
            #[cfg(feature = "sqlite-provider")]
            sqlite_open_leases: None,
            log_store: None,
            open_leases: None,
            residency_cache: None,
            collaboration_sessions: None,
            mapped_status_handler: None,
            status_handler: None,
            mapping_bootstrap_handler: None,
            http_items_handler: None,
            generation_manager: None,
            generation_policy: None,
            _context: std::marker::PhantomData,
        }
    }
}

impl<'a, C, H, S> BrokerServices<'a, C, H, S> {
    pub(crate) fn workload_handler_mut(&mut self) -> &mut H {
        &mut self.workloads
    }

    /// Compose a preselected workload handler with the settings service.
    /// Runtime callers use this to require admission for every workload route.
    pub fn with_workload_handler(
        workload_handler: H,
        settings: &'a mut PrivateSettingsStore,
        settings_policy: S,
    ) -> Self {
        Self {
            workloads: workload_handler,
            settings,
            settings_policy,
            item_store: None,
            #[cfg(feature = "sqlite-provider")]
            sqlite_item_store: None,
            #[cfg(feature = "sqlite-provider")]
            sqlite_open_leases: None,
            log_store: None,
            open_leases: None,
            residency_cache: None,
            collaboration_sessions: None,
            mapped_status_handler: None,
            status_handler: None,
            mapping_bootstrap_handler: None,
            http_items_handler: None,
            generation_manager: None,
            generation_policy: None,
            _context: std::marker::PhantomData,
        }
    }
}

impl<'a, C, H, S> BrokerServices<'a, C, H, S> {
    /// Attach the local OzmaFS provider. Route authorization still comes from
    /// the session's explicit OzmaFsGet/OzmaFsPut operation grants.
    pub fn with_item_store(mut self, store: &'a mut LocalItemStore) -> Self {
        #[cfg(feature = "sqlite-provider")]
        {
            self.sqlite_item_store = None;
        }
        self.item_store = Some(store);
        self
    }

    /// Select the optional SQLite item provider from trusted host composition.
    /// Direct get/put, snapshots, feeds, and index queries use SQLite. Open
    /// lease routes also require `with_sqlite_open_leases`; graph routes remain
    /// unavailable until SQLite implements their provider contracts.
    #[cfg(feature = "sqlite-provider")]
    pub fn with_sqlite_item_store(
        mut self,
        store: &'a mut crate::sqlite_item_store::SqliteItemStore,
    ) -> Self {
        self.item_store = None;
        self.sqlite_item_store = Some(store);
        self
    }

    /// Attach the process-local SQLite lease manager. Session revocation hooks
    /// must attach the same manager before the provider is used by a listener.
    #[cfg(feature = "sqlite-provider")]
    pub fn with_sqlite_open_leases(
        mut self,
        leases: Arc<Mutex<crate::sqlite_item_store::SqliteOpenLeaseManager>>,
    ) -> Self {
        self.sqlite_open_leases = Some(leases);
        self
    }

    /// Attach the local process-crash log provider. Broker scope is derived
    /// from the authenticated app context; it is not an authoritative audit sink.
    pub fn with_log_store(mut self, store: &'a mut LocalLogStore) -> Self {
        self.log_store = Some(store);
        self
    }

    /// Attach the runtime lease journal. Tokens are always scoped using the
    /// authenticated app-instance and owner from the request context.
    pub fn with_open_leases(mut self, leases: Arc<Mutex<DurableOpenLeaseManager>>) -> Self {
        self.open_leases = Some(leases);
        self
    }

    /// Attach the bounded process-local residency cache. Caller and owner
    /// scope still come exclusively from the authenticated app context.
    pub fn with_residency_cache(mut self, cache: Arc<Mutex<LocalResidencyCache>>) -> Self {
        self.residency_cache = Some(cache);
        self
    }

    /// Attach the volatile FS7 collaboration-session coordinator. Identity
    /// scope remains derived from the authenticated app context.
    pub fn with_collaboration_sessions(
        mut self,
        sessions: Arc<Mutex<CollaborationSessions>>,
    ) -> Self {
        self.collaboration_sessions = Some(sessions);
        self
    }

    /// Attach an explicitly selected status profile handler. The default is
    /// unavailable; this does not establish peer authentication or transport.
    pub fn with_status_handler(mut self, handler: &'a mut dyn RequestHandler<C>) -> Self {
        self.status_handler = Some(handler);
        self
    }

    /// Attach one composed mapping/status handler so both operations share a
    /// single session-bound READY state and mutable service instance.
    pub fn with_mapped_status_handler(mut self, handler: &'a mut dyn RequestHandler<C>) -> Self {
        self.mapped_status_handler = Some(handler);
        self
    }

    /// Attach a bounded mapping-bootstrap handler for one trusted local
    /// session. The default remains unavailable; attachment alone does not
    /// authenticate a peer or supply a network carrier.
    pub fn with_mapping_bootstrap_handler(
        mut self,
        handler: &'a mut dyn RequestHandler<C>,
    ) -> Self {
        self.mapping_bootstrap_handler = Some(handler);
        self
    }

    /// Attach public HTTP item/search routes behind the trusted session
    /// context. The handler derives origin policy from host configuration.
    pub fn with_http_items_handler(mut self, handler: &'a mut dyn RequestHandler<C>) -> Self {
        self.http_items_handler = Some(handler);
        self
    }

    pub fn with_generation_management(
        mut self,
        manager: &'a mut GenerationManager,
        policy: &'a dyn GenerationManagementAccessPolicy<C>,
    ) -> Self {
        self.generation_manager = Some(manager);
        self.generation_policy = Some(policy);
        self
    }
}

impl<C, H, S> RequestHandler<C> for BrokerServices<'_, C, H, S>
where
    H: RequestHandler<C>,
    S: SettingsAccessPolicy<C>,
    S: ItemStoreAccessPolicy<C>,
{
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        match request.operation {
            Operation::GenerationManagementReconcile => {
                let body: GenerationReconcileRequest = parse_payload(request)?;
                let policy = self.generation_policy.ok_or(BrokerFault::Denied)?;
                let scope = policy.scope_for(context, request.operation)?;
                let manager = self
                    .generation_manager
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?;
                if manager.binding_id() != scope.binding_id {
                    return Err(BrokerFault::Denied);
                }
                let outcome = manager
                    .mutate(
                        &scope.caller_id,
                        true,
                        GenerationMutation::Reconcile {
                            request_id: body.request_id,
                            expected_generation: body.expected_generation,
                            plan_revision: body.plan_revision,
                        },
                        scope.disposition,
                    )
                    .map_err(|_| BrokerFault::Unavailable)?;
                map_generation_outcome(outcome)
            }
            Operation::GenerationManagementInspect => {
                let body: GenerationInspectRequest = parse_payload(request)?;
                let policy = self.generation_policy.ok_or(BrokerFault::Denied)?;
                let scope = policy.scope_for(context, request.operation)?;
                let manager = self
                    .generation_manager
                    .as_deref()
                    .ok_or(BrokerFault::Unavailable)?;
                if manager.binding_id() != scope.binding_id {
                    return Err(BrokerFault::Denied);
                }
                let outcome = manager
                    .inspect(&scope.caller_id, &body.request_id, true)
                    .map_err(|_| BrokerFault::Unavailable)?;
                map_generation_outcome(outcome)
            }
            Operation::GenerationManagementCancel => {
                let body: GenerationCancelRequest = parse_payload(request)?;
                let policy = self.generation_policy.ok_or(BrokerFault::Denied)?;
                let scope = policy.scope_for(context, request.operation)?;
                let manager = self
                    .generation_manager
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?;
                if manager.binding_id() != scope.binding_id {
                    return Err(BrokerFault::Denied);
                }
                let outcome = manager
                    .mutate(
                        &scope.caller_id,
                        true,
                        GenerationMutation::Cancel {
                            request_id: body.request_id,
                            expected_generation: body.expected_generation,
                            plan_revision: body.plan_revision,
                        },
                        scope.disposition,
                    )
                    .map_err(|_| BrokerFault::Unavailable)?;
                map_generation_outcome(outcome)
            }
            Operation::GenerationManagementRelease => {
                let body: GenerationReleaseRequest = parse_payload(request)?;
                let policy = self.generation_policy.ok_or(BrokerFault::Denied)?;
                let scope = policy.scope_for(context, request.operation)?;
                let manager = self
                    .generation_manager
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?;
                if manager.binding_id() != scope.binding_id {
                    return Err(BrokerFault::Denied);
                }
                let outcome = manager
                    .mutate(
                        &scope.caller_id,
                        true,
                        GenerationMutation::Release {
                            request_id: body.request_id,
                            expected_generation: body.expected_generation,
                        },
                        scope.disposition,
                    )
                    .map_err(|_| BrokerFault::Unavailable)?;
                map_generation_outcome(outcome)
            }
            Operation::WorkloadSubmit | Operation::WorkloadGet | Operation::WorkloadStop => {
                self.workloads.handle(context, request)
            }
            Operation::MeshWorkloadSubmit
            | Operation::MeshWorkloadGet
            | Operation::MeshWorkloadStop => Err(BrokerFault::Unsupported),
            Operation::SettingsGet => {
                let host_binding = self.settings_policy.binding_for(context)?;
                let binding = settings_binding_from_host(host_binding)?;
                handle_settings_request(&mut *self.settings, &binding, request)
            }
            Operation::SettingsPut => {
                let host_binding = self.settings_policy.binding_for(context)?;
                let binding = settings_binding_from_host(host_binding)?;
                handle_settings_request(&mut *self.settings, &binding, request)
            }
            Operation::OzmaFsGet => {
                let body: ItemGetRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let value = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    store.get(&owner, &body.item, body.revision)
                } else {
                    self.item_store
                        .as_deref_mut()
                        .ok_or(BrokerFault::Unavailable)?
                        .get(&owner, &body.item, body.revision)
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let value = self
                    .item_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .get(&owner, &body.item, body.revision)
                    .map_err(map_item_store_error)?;
                if value.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                serde_json::to_value(item_get_response(value)).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsPut => {
                let body: ItemPutRequest = parse_payload(request)?;
                if body.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let result = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    store.put(
                        &owner,
                        &body.item,
                        &request.request_id,
                        body.expected_revision,
                        &body.bytes,
                    )
                } else {
                    self.item_store
                        .as_deref_mut()
                        .ok_or(BrokerFault::Unavailable)?
                        .put(
                            &owner,
                            &body.item,
                            &request.request_id,
                            body.expected_revision,
                            &body.bytes,
                        )
                };
                #[cfg(not(feature = "sqlite-provider"))]
                let result = self
                    .item_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .put(
                        &owner,
                        &body.item,
                        &request.request_id,
                        body.expected_revision,
                        &body.bytes,
                    );
                let receipt = match result {
                    Ok(receipt) => receipt,
                    Err(StoreError::Conflict { .. }) => {
                        #[cfg(feature = "sqlite-provider")]
                        let receipt = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                            store.lookup_receipt(&owner, &request.request_id)
                        } else {
                            self.item_store
                                .as_deref_mut()
                                .and_then(|store| store.lookup_receipt(&owner, &request.request_id))
                        };
                        #[cfg(not(feature = "sqlite-provider"))]
                        let receipt = self
                            .item_store
                            .as_deref_mut()
                            .and_then(|store| store.lookup_receipt(&owner, &request.request_id));
                        receipt.ok_or(BrokerFault::Unavailable)?
                    }
                    Err(StoreError::QuotaExceeded) => {
                        #[cfg(feature = "sqlite-provider")]
                        let receipt = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                            store.lookup_receipt(&owner, &request.request_id)
                        } else {
                            self.item_store
                                .as_deref_mut()
                                .and_then(|store| store.lookup_receipt(&owner, &request.request_id))
                        };
                        #[cfg(not(feature = "sqlite-provider"))]
                        let receipt = self
                            .item_store
                            .as_deref_mut()
                            .and_then(|store| store.lookup_receipt(&owner, &request.request_id));
                        match receipt {
                            Some(receipt) => receipt,
                            None => return Err(BrokerFault::ResourceExhausted),
                        }
                    }
                    Err(error) => return Err(map_item_store_error(error)),
                };
                serde_json::to_value(receipt).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsOpen => {
                let body: ItemOpenRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let opened = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    let leases = self
                        .sqlite_open_leases
                        .as_ref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases.acquire(
                        store,
                        OpenLeaseRequest {
                            caller: &caller,
                            owner: &owner,
                            item: &body.item,
                            mode: body.mode,
                            now_ms,
                            ttl_ms: body.ttl_ms,
                        },
                    )
                } else {
                    let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                    let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases.acquire(
                        store,
                        OpenLeaseRequest {
                            caller: &caller,
                            owner: &owner,
                            item: &body.item,
                            mode: body.mode,
                            now_ms,
                            ttl_ms: body.ttl_ms,
                        },
                    )
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let now_ms = leases.now_ms();
                #[cfg(not(feature = "sqlite-provider"))]
                let (token, value) = leases
                    .acquire(
                        store,
                        OpenLeaseRequest {
                            caller: &caller,
                            owner: &owner,
                            item: &body.item,
                            mode: body.mode,
                            now_ms,
                            ttl_ms: body.ttl_ms,
                        },
                    )
                    .map_err(map_item_store_error)?;
                #[cfg(feature = "sqlite-provider")]
                let (token, value) = opened;
                if value.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                serde_json::to_value(ItemOpenResponse {
                    token,
                    revision: value.revision,
                    digest: value.digest,
                    bytes: value.bytes,
                })
                .map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsRead => {
                let body: ItemLeaseRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let value = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    let leases = self
                        .sqlite_open_leases
                        .as_ref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases.read(store, &body.token, &caller, &owner, now_ms)
                } else {
                    let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                    let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases.read(store, &body.token, &caller, &owner, now_ms)
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let now_ms = leases.now_ms();
                #[cfg(not(feature = "sqlite-provider"))]
                let value = leases
                    .read(store, &body.token, &caller, &owner, now_ms)
                    .map_err(map_item_store_error)?;
                if value.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                serde_json::to_value(item_get_response(value)).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsObserve => {
                let body: ItemObserveRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let batch = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    let leases = self
                        .sqlite_open_leases
                        .as_ref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases.observe_with_receipt(
                        store,
                        &body.token,
                        ObserveLeaseRequest {
                            caller: &caller,
                            owner: &owner,
                            now_ms,
                            request_id: &request.request_id,
                            limit: body.limit,
                        },
                    )
                } else {
                    let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                    let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases.observe_with_receipt(
                        store,
                        &body.token,
                        ObserveLeaseRequest {
                            caller: &caller,
                            owner: &owner,
                            now_ms,
                            request_id: &request.request_id,
                            limit: body.limit,
                        },
                    )
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let now_ms = leases.now_ms();
                #[cfg(not(feature = "sqlite-provider"))]
                let batch = leases
                    .observe_with_receipt(
                        store,
                        &body.token,
                        ObserveLeaseRequest {
                            caller: &caller,
                            owner: &owner,
                            now_ms,
                            request_id: &request.request_id,
                            limit: body.limit,
                        },
                    )
                    .map_err(map_item_store_error)?;
                serde_json::to_value(batch).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsRenew => {
                let body: ItemLeaseRenewRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                if self.sqlite_item_store.is_some() {
                    let store = self
                        .sqlite_item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let leases = self
                        .sqlite_open_leases
                        .as_ref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    let deadline_ms = leases
                        .renew(store, &body.token, &caller, &owner, now_ms, body.ttl_ms)
                        .map_err(map_item_store_error)?;
                    return Ok(serde_json::json!({"deadline_ms": deadline_ms}));
                }
                #[cfg(feature = "sqlite-provider")]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(feature = "sqlite-provider")]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(feature = "sqlite-provider")]
                let now_ms = leases.now_ms();
                #[cfg(not(feature = "sqlite-provider"))]
                let now_ms = leases.now_ms();
                let deadline_ms = leases
                    .renew(&body.token, &caller, &owner, now_ms, body.ttl_ms)
                    .map_err(map_item_store_error)?;
                Ok(serde_json::json!({"deadline_ms": deadline_ms}))
            }
            Operation::OzmaFsRelease => {
                let body: ItemLeaseRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                if self.sqlite_item_store.is_some() {
                    let store = self
                        .sqlite_item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let leases = self
                        .sqlite_open_leases
                        .as_ref()
                        .ok_or(BrokerFault::Unavailable)?;
                    let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                    let now_ms = leases.now_ms();
                    leases
                        .release(store, &body.token, &caller, &owner, now_ms)
                        .map_err(map_item_store_error)?;
                    return Ok(serde_json::json!({"released": true}));
                }
                #[cfg(feature = "sqlite-provider")]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let leases = self.open_leases.as_ref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(feature = "sqlite-provider")]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let mut leases = leases.lock().map_err(|_| BrokerFault::Unavailable)?;
                #[cfg(feature = "sqlite-provider")]
                let now_ms = leases.now_ms();
                #[cfg(not(feature = "sqlite-provider"))]
                let now_ms = leases.now_ms();
                leases
                    .release(&body.token, &caller, &owner, now_ms)
                    .map_err(map_item_store_error)?;
                Ok(serde_json::json!({"released": true}))
            }
            Operation::OzmaFsSnapshot => {
                let body: ItemSnapshotRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_VIEW_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let page = if let Some(store) = self.sqlite_item_store.as_deref() {
                    store.snapshot(&owner, body.cursor.as_ref(), body.limit)
                } else {
                    self.item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?
                        .snapshot(&owner, body.cursor.as_ref(), body.limit)
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let page = store
                    .snapshot(&owner, body.cursor.as_ref(), body.limit)
                    .map_err(map_item_store_error)?;
                serde_json::to_value(page).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsCommittedFeed => {
                let body: ItemCommittedFeedRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_VIEW_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let page = if let Some(store) = self.sqlite_item_store.as_deref() {
                    store.committed_feed(&owner, body.after_sequence, body.limit)
                } else {
                    self.item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?
                        .committed_feed(&owner, body.after_sequence, body.limit)
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let page = store
                    .committed_feed(&owner, body.after_sequence, body.limit)
                    .map_err(map_item_store_error)?;
                serde_json::to_value(page).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsIndexQuery => {
                let body: ItemIndexQueryRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_VIEW_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let page = if let Some(store) = self.sqlite_item_store.as_deref() {
                    store.index_query(&owner, &body.prefix, body.cursor.as_ref(), body.limit)
                } else {
                    let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                    let index =
                        LocalItemIndex::rebuild(store, &owner).map_err(map_item_store_error)?;
                    index.query(store, &body.prefix, body.cursor.as_ref(), body.limit)
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let index = LocalItemIndex::rebuild(store, &owner).map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let page = index
                    .query(store, &body.prefix, body.cursor.as_ref(), body.limit)
                    .map_err(map_item_store_error)?;
                serde_json::to_value(page).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsEntryLookup => {
                let body: FileEntryLookupRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let entry = if let Some(store) = self.sqlite_item_store.as_deref() {
                    store.lookup_file_entry(&owner, &body.path)
                } else {
                    self.item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?
                        .lookup_file_entry(&owner, &body.path)
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let entry = self
                    .item_store
                    .as_deref()
                    .ok_or(BrokerFault::Unavailable)?
                    .lookup_file_entry(&owner, &body.path)
                    .map_err(map_item_store_error)?;
                serde_json::to_value(entry).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsEntryFeed => {
                let body: FileEntryFeedRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_VIEW_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let mut limit = body.limit;
                loop {
                    #[cfg(feature = "sqlite-provider")]
                    let page = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                        store.file_entry_feed(&owner, body.cursor.as_ref(), limit)
                    } else {
                        self.item_store
                            .as_deref()
                            .ok_or(BrokerFault::Unavailable)?
                            .file_entry_feed(&owner, body.cursor.as_ref(), limit)
                    }
                    .map_err(map_item_store_error)?;
                    #[cfg(not(feature = "sqlite-provider"))]
                    let page = self
                        .item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?
                        .file_entry_feed(&owner, body.cursor.as_ref(), limit)
                        .map_err(map_item_store_error)?;
                    let encoded =
                        serde_json::to_vec(&page).map_err(|_| BrokerFault::Unavailable)?;
                    if encoded.len() <= crate::broker::MAX_FRAME_BYTES / 2 {
                        return serde_json::to_value(page).map_err(|_| BrokerFault::Unavailable);
                    }
                    if limit == 1 {
                        return Err(BrokerFault::ResourceExhausted);
                    }
                    limit -= 1;
                }
            }
            Operation::OzmaFsEntrySnapshot => {
                let body: FileEntrySnapshotRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_VIEW_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let mut limit = body.limit;
                loop {
                    #[cfg(feature = "sqlite-provider")]
                    let page = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                        store.file_entry_snapshot(&owner, body.cursor.as_ref(), limit)
                    } else {
                        self.item_store
                            .as_deref()
                            .ok_or(BrokerFault::Unavailable)?
                            .file_entry_snapshot(&owner, body.cursor.as_ref(), limit)
                    }
                    .map_err(map_item_store_error)?;
                    #[cfg(not(feature = "sqlite-provider"))]
                    let page = self
                        .item_store
                        .as_deref()
                        .ok_or(BrokerFault::Unavailable)?
                        .file_entry_snapshot(&owner, body.cursor.as_ref(), limit)
                        .map_err(map_item_store_error)?;
                    let encoded =
                        serde_json::to_vec(&page).map_err(|_| BrokerFault::Unavailable)?;
                    if encoded.len() <= crate::broker::MAX_FRAME_BYTES / 2 {
                        return serde_json::to_value(page).map_err(|_| BrokerFault::Unavailable);
                    }
                    if limit == 1 {
                        return Err(BrokerFault::ResourceExhausted);
                    }
                    limit -= 1;
                }
            }
            Operation::OzmaFsEntryCreate => {
                let body: FileEntryCreateRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let entry = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    store.create_file_entry_with_request(
                        &owner,
                        &request.request_id,
                        &body.path,
                        &body.item,
                        body.replace,
                    )
                } else {
                    self.item_store
                        .as_deref_mut()
                        .ok_or(BrokerFault::Unavailable)?
                        .create_file_entry_with_request(
                            &owner,
                            &request.request_id,
                            &body.path,
                            &body.item,
                            body.replace,
                        )
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let entry = self
                    .item_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .create_file_entry_with_request(
                        &owner,
                        &request.request_id,
                        &body.path,
                        &body.item,
                        body.replace,
                    )
                    .map_err(map_item_store_error)?;
                serde_json::to_value(entry).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsEntryMove => {
                let body: FileEntryMoveRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                #[cfg(feature = "sqlite-provider")]
                let entry = if let Some(store) = self.sqlite_item_store.as_deref_mut() {
                    store.move_file_entry_with_request(
                        &owner,
                        &request.request_id,
                        &body.from,
                        &body.to,
                        body.replace,
                    )
                } else {
                    self.item_store
                        .as_deref_mut()
                        .ok_or(BrokerFault::Unavailable)?
                        .move_file_entry_with_request(
                            &owner,
                            &request.request_id,
                            &body.from,
                            &body.to,
                            body.replace,
                        )
                }
                .map_err(map_item_store_error)?;
                #[cfg(not(feature = "sqlite-provider"))]
                let entry = self
                    .item_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?
                    .move_file_entry_with_request(
                        &owner,
                        &request.request_id,
                        &body.from,
                        &body.to,
                        body.replace,
                    )
                    .map_err(map_item_store_error)?;
                serde_json::to_value(entry).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsWarm => {
                let body: ItemWarmRequest = parse_payload(request)?;
                if body.request_byte_limit == 0 || body.request_byte_limit > MAX_BROKER_WARM_BYTES {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                let cache = self
                    .residency_cache
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let mut cache = cache.lock().map_err(|_| BrokerFault::Unavailable)?;
                let batch: WarmBatch = cache
                    .warm(
                        store,
                        &caller,
                        &owner,
                        &body.items,
                        residency_now_ms(),
                        body.ttl_ms,
                        body.request_byte_limit,
                    )
                    .map_err(map_residency_error)?;
                serde_json::to_value(batch).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsResidencyRead => {
                let body: ItemResidencyReadRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let cache = self
                    .residency_cache
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let mut cache = cache.lock().map_err(|_| BrokerFault::Unavailable)?;
                let value: ResidencyItemValue = cache
                    .read(&body.token, &caller, &owner, &body.item, residency_now_ms())
                    .map_err(map_residency_error)?;
                if value.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                serde_json::to_value(value).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsResidencyRelease => {
                let body: ItemResidencyReleaseRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let cache = self
                    .residency_cache
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let mut cache = cache.lock().map_err(|_| BrokerFault::Unavailable)?;
                cache
                    .release(&body.token, &caller, &owner, residency_now_ms())
                    .map_err(map_residency_error)?;
                Ok(serde_json::json!({"released": true}))
            }
            Operation::OzmaFsResidencyRenew => {
                let body: ItemResidencyRenewRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let cache = self
                    .residency_cache
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let mut cache = cache.lock().map_err(|_| BrokerFault::Unavailable)?;
                let deadline_ms = cache
                    .renew(
                        &body.token,
                        &caller,
                        &owner,
                        residency_now_ms(),
                        body.ttl_ms,
                    )
                    .map_err(map_residency_error)?;
                Ok(serde_json::json!({"deadline_ms": deadline_ms}))
            }
            Operation::OzmaFsSessionOpen => {
                let body: SessionOpenRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let host = self.settings_policy.caller_for_item_store(context)?;
                let store = self.item_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let (token, descriptor) = sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .open(
                        store,
                        CollaborationOpenRequest {
                            owner: &owner,
                            item: &body.item,
                            host: &host,
                            mode: body.coordination,
                            now_ms: residency_now_ms(),
                            ttl_ms: body.ttl_ms,
                        },
                    )
                    .map_err(map_collaboration_error)?;
                Ok(serde_json::json!({"token": token, "descriptor": descriptor}))
            }
            Operation::OzmaFsSessionJoin => {
                let body: SessionJoinRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let participant = self.settings_policy.caller_for_item_store(context)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let descriptor = sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .join(
                        &body.token,
                        &owner,
                        &participant,
                        body.role,
                        residency_now_ms(),
                    )
                    .map_err(map_collaboration_error)?;
                serde_json::to_value(descriptor).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsSessionPropose => {
                let body: SessionProposeRequest = parse_payload(request)?;
                if body.bytes.len() > MAX_BROKER_SESSION_EDIT_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let participant = self.settings_policy.caller_for_item_store(context)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let accepted = sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .accept_edit(
                        &body.token,
                        &owner,
                        &participant,
                        &body.bytes,
                        residency_now_ms(),
                    )
                    .map_err(map_collaboration_error)?;
                let mut receipt = accepted;
                receipt.payload_hex = None;
                serde_json::to_value(receipt).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsSessionObserve => {
                let body: SessionObserveRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_SESSION_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let participant = self.settings_policy.caller_for_item_store(context)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let batch = sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .observe(
                        &body.token,
                        &owner,
                        &participant,
                        body.after_sequence,
                        body.limit,
                        residency_now_ms(),
                    )
                    .map_err(map_collaboration_error)?;
                serde_json::to_value(batch).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsSessionObservePayloads => {
                let body: SessionObserveRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_SESSION_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let participant = self.settings_policy.caller_for_item_store(context)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                let batch = sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .observe_with_payloads(
                        &body.token,
                        &owner,
                        &participant,
                        body.after_sequence,
                        body.limit,
                        residency_now_ms(),
                    )
                    .map_err(map_collaboration_error)?;
                serde_json::to_value(batch).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaFsSessionRevoke => {
                let body: SessionRevokeRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let host = self.settings_policy.caller_for_item_store(context)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .revoke(
                        &body.token,
                        &owner,
                        &host,
                        &body.participant,
                        residency_now_ms(),
                    )
                    .map_err(map_collaboration_error)?;
                Ok(serde_json::json!({"revoked": true}))
            }
            Operation::OzmaFsSessionClose => {
                let body: SessionCloseRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let host = self.settings_policy.caller_for_item_store(context)?;
                let sessions = self
                    .collaboration_sessions
                    .as_ref()
                    .ok_or(BrokerFault::Unavailable)?;
                sessions
                    .lock()
                    .map_err(|_| BrokerFault::Unavailable)?
                    .close(&body.token, &owner, &host, residency_now_ms())
                    .map_err(map_collaboration_error)?;
                Ok(serde_json::json!({"closed": true}))
            }
            Operation::OzmaLogAppend => {
                let body: LogAppendRequest = parse_payload(request)?;
                if body.payload.len() > MAX_BROKER_LOG_RECORD_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let stream = scoped_log_stream(&caller, &body.stream)?;
                let store = self
                    .log_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?;
                let receipt = store
                    .append(&owner, &stream, &request.request_id, &body.payload)
                    .map_err(map_log_append_error)?;
                serde_json::to_value(receipt).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaLogAppendSequenced => {
                let body: LogAppendSequencedRequest = parse_payload(request)?;
                if body.payload.len() > MAX_BROKER_LOG_RECORD_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let stream = scoped_log_stream(&caller, &body.stream)?;
                let store = self
                    .log_store
                    .as_deref_mut()
                    .ok_or(BrokerFault::Unavailable)?;
                let receipt = store
                    .append_sequenced(
                        &owner,
                        &stream,
                        &request.request_id,
                        body.expected_previous_sequence,
                        &body.payload,
                    )
                    .map_err(map_log_append_error)?;
                serde_json::to_value(receipt).map_err(|_| BrokerFault::Unavailable)
            }
            Operation::OzmaLogHead => {
                let body: LogHeadRequest = parse_payload(request)?;
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let stream = scoped_log_stream(&caller, &body.stream)?;
                let store = self.log_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                let latest_sequence = store.append_head(&owner, &stream).map_err(map_log_error)?;
                Ok(serde_json::json!({"latest_sequence":latest_sequence}))
            }
            Operation::OzmaLogTail => {
                let body: LogTailRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_LOG_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let stream = scoped_log_stream(&caller, &body.stream)?;
                let store = self.log_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                let mut limit = body.limit;
                loop {
                    let page = store
                        .tail(&owner, &stream, body.after_sequence, limit)
                        .map_err(map_log_error)?;
                    if log_page_fits(&page) {
                        return serde_json::to_value(page).map_err(|_| BrokerFault::Unavailable);
                    }
                    if limit == 1 {
                        return Err(BrokerFault::ResourceExhausted);
                    }
                    limit -= 1;
                }
            }
            Operation::OzmaLogExport => {
                let body: LogTailRequest = parse_payload(request)?;
                if body.limit == 0 || body.limit > MAX_BROKER_LOG_PAGE {
                    return Err(BrokerFault::InvalidRequest);
                }
                let owner = self.settings_policy.owner_for_item_store(context)?;
                let caller = self.settings_policy.caller_for_item_store(context)?;
                let stream = scoped_log_stream(&caller, &body.stream)?;
                let store = self.log_store.as_deref().ok_or(BrokerFault::Unavailable)?;
                let mut limit = body.limit;
                loop {
                    let mut export = store
                        .export_ndjson(&owner, &stream, body.after_sequence, limit)
                        .map_err(map_log_error)?;
                    export.stream = body.stream.clone();
                    let encoded =
                        serde_json::to_vec(&export).map_err(|_| BrokerFault::Unavailable)?;
                    if export.ndjson.len() <= MAX_BROKER_LOG_RESPONSE_BYTES
                        && encoded.len() <= crate::broker::MAX_FRAME_BYTES - 512
                    {
                        return serde_json::to_value(export).map_err(|_| BrokerFault::Unavailable);
                    }
                    if limit == 1 {
                        return Err(BrokerFault::ResourceExhausted);
                    }
                    limit -= 1;
                }
            }
            Operation::StatusRead => {
                if let Some(handler) = self.mapped_status_handler.as_deref_mut() {
                    handler.handle(context, request)
                } else {
                    match self.status_handler.as_deref_mut() {
                        Some(handler) => handler.handle(context, request),
                        None => Err(BrokerFault::Unavailable),
                    }
                }
            }
            Operation::MappingBootstrap => {
                if let Some(handler) = self.mapped_status_handler.as_deref_mut() {
                    handler.handle(context, request)
                } else {
                    match self.mapping_bootstrap_handler.as_deref_mut() {
                        Some(handler) => handler.handle(context, request),
                        None => Err(BrokerFault::Unavailable),
                    }
                }
            }
            Operation::OzmaFsHttpOpen | Operation::OzmaFsHttpSearch => {
                match self.http_items_handler.as_deref_mut() {
                    Some(handler) => handler.handle(context, request),
                    None => Err(BrokerFault::Unavailable),
                }
            }
            Operation::Health => Err(BrokerFault::Unsupported),
        }
    }
}

fn item_get_response(value: ItemValue) -> ItemGetResponse {
    ItemGetResponse {
        revision: value.revision,
        digest: value.digest,
        bytes: value.bytes,
    }
}

fn map_item_store_error(error: StoreError) -> BrokerFault {
    match error {
        StoreError::NotFound
        | StoreError::EntryNotFound
        | StoreError::HandleClosed
        | StoreError::IncarnationMismatch
        | StoreError::LeaseExpired => BrokerFault::NotFound,
        StoreError::LeaseDenied => BrokerFault::Denied,
        StoreError::Conflict { .. }
        | StoreError::EntryPathExists
        | StoreError::RequestIdConflict => BrokerFault::Conflict,
        StoreError::QuotaExceeded | StoreError::LeaseTableFull => BrokerFault::ResourceExhausted,
        StoreError::Invalid(_) | StoreError::InvalidPosition => BrokerFault::InvalidRequest,
        StoreError::Io(_) | StoreError::CorruptState | StoreError::ClockRegression => {
            BrokerFault::Unavailable
        }
    }
}

fn map_residency_error(error: ResidencyError) -> BrokerFault {
    match error {
        ResidencyError::Store(error) => map_item_store_error(error),
        ResidencyError::Invalid(_) => BrokerFault::InvalidRequest,
        ResidencyError::LeaseDenied => BrokerFault::Denied,
        ResidencyError::LeaseExpired => BrokerFault::NotFound,
        ResidencyError::LeaseTableFull | ResidencyError::Capacity => BrokerFault::ResourceExhausted,
        ResidencyError::CacheReserved => BrokerFault::Conflict,
        ResidencyError::ClockRegression
        | ResidencyError::CacheCorrupt
        | ResidencyError::SourceIdentityMismatch
        | ResidencyError::RandomUnavailable => BrokerFault::Unavailable,
    }
}

fn map_collaboration_error(error: CollaborationError) -> BrokerFault {
    match error {
        CollaborationError::Store(error) => map_item_store_error(error),
        CollaborationError::Invalid(_) => BrokerFault::InvalidRequest,
        CollaborationError::ClockRegression | CollaborationError::RandomUnavailable => {
            BrokerFault::Unavailable
        }
        CollaborationError::SessionCapacity
        | CollaborationError::ParticipantCapacity
        | CollaborationError::EventCapacity => BrokerFault::ResourceExhausted,
        CollaborationError::SessionNotFound | CollaborationError::SessionExpired => {
            BrokerFault::NotFound
        }
        CollaborationError::ParticipantDenied | CollaborationError::EditDenied => {
            BrokerFault::Denied
        }
    }
}

fn map_log_error(error: LogStoreError) -> BrokerFault {
    match error {
        LogStoreError::Invalid(_) | LogStoreError::InvalidCursor => BrokerFault::InvalidRequest,
        LogStoreError::RequestIdConflict => BrokerFault::Conflict,
        LogStoreError::ReceiptCapacity
        | LogStoreError::StreamCapacity
        | LogStoreError::RecordCapacity => BrokerFault::ResourceExhausted,
        LogStoreError::Io(_) | LogStoreError::CorruptState | LogStoreError::Locked => {
            BrokerFault::Unavailable
        }
    }
}

fn map_log_append_error(error: LogStoreError) -> BrokerFault {
    match error {
        // An I/O error may occur after the rename has committed. Retry the
        // same request ID and body to resolve the durable local receipt.
        LogStoreError::Io(_) => BrokerFault::Uncertain,
        error => map_log_error(error),
    }
}

fn scoped_log_stream(caller: &str, stream: &str) -> Result<String, BrokerFault> {
    if caller.is_empty()
        || caller.len() > 128
        || stream.is_empty()
        || stream.len() > 48
        || !stream
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:@".contains(&byte))
    {
        return Err(BrokerFault::InvalidRequest);
    }
    let mut digest = Sha256::new();
    digest.update(b"ozma-log-app-stream-v1\0");
    digest.update(caller.as_bytes());
    digest.update([0]);
    digest.update(stream.as_bytes());
    Ok(format!("app-{}", hex_digest(&digest.finalize())))
}

fn log_page_fits(page: &crate::ozma_log::LogPage) -> bool {
    if page
        .entries
        .iter()
        .any(|entry| entry.payload.len() > MAX_BROKER_LOG_RECORD_BYTES)
    {
        return false;
    }
    serde_json::to_vec(page)
        .map(|bytes| bytes.len() <= crate::broker::MAX_FRAME_BYTES - 512)
        .unwrap_or(false)
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn residency_now_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

fn map_generation_outcome<T: Serialize>(
    outcome: Result<T, GenerationFailure>,
) -> Result<Value, BrokerFault> {
    match outcome {
        Ok(receipt) => serde_json::to_value(receipt).map_err(|_| BrokerFault::Unavailable),
        Err(GenerationFailure::Denied) => Err(BrokerFault::Denied),
        Err(GenerationFailure::Uncertain) => Err(BrokerFault::Uncertain),
        Err(GenerationFailure::Conflict | GenerationFailure::StaleGeneration) => {
            Err(BrokerFault::Conflict)
        }
        Err(GenerationFailure::Ineligible) => Err(BrokerFault::Denied),
        Err(GenerationFailure::NotFound) => Err(BrokerFault::NotFound),
    }
}

/// Small policy adapter useful to development fixtures. Production callers
/// must replace this with authenticated launcher and manifest policy.
#[derive(Debug, Clone)]
pub struct ContextPolicy {
    pub workload_requirements: WorkloadRequirements,
    pub policy_revision: u64,
    pub settings_limits: ManifestSettingsLimits,
    pub settings_capability_granted: bool,
    pub settings_instance_continuity: bool,
}

impl WorkloadAccessPolicy<AppSessionContext> for ContextPolicy {
    fn owner_for(&self, context: &AppSessionContext) -> Result<WorkloadOwnerId, BrokerFault> {
        WorkloadOwnerId::parse(context.owner.clone()).map_err(|_| BrokerFault::Denied)
    }

    fn requirements_for_submit(
        &self,
        _context: &AppSessionContext,
        _backend: crate::workload::BackendKind,
    ) -> Result<PolicyRequirements, BrokerFault> {
        Ok(PolicyRequirements {
            policy_revision: self.policy_revision,
            requirements: self.workload_requirements.clone(),
        })
    }

    fn authorize_existing(
        &self,
        context: &AppSessionContext,
        stored_owner: &WorkloadOwnerId,
        _operation: WorkloadAccessOperation,
    ) -> Result<(), BrokerFault> {
        let caller =
            WorkloadOwnerId::parse(context.owner.clone()).map_err(|_| BrokerFault::Denied)?;
        if &caller == stored_owner {
            Ok(())
        } else {
            Err(BrokerFault::Denied)
        }
    }
}

impl SettingsAccessPolicy<AppSessionContext> for ContextPolicy {
    fn binding_for(&self, context: &AppSessionContext) -> Result<HostBinding, BrokerFault> {
        if !self.settings_capability_granted {
            return Err(BrokerFault::Denied);
        }
        let scope = context.settings.as_ref().ok_or(BrokerFault::Denied)?;
        let limits = ManifestSettingsLimits {
            max_value_bytes: scope
                .limits
                .max_value_bytes
                .min(self.settings_limits.max_value_bytes),
            max_total_bytes: min_optional_limit(
                scope.limits.max_total_bytes,
                self.settings_limits.max_total_bytes,
            ),
        };
        let granted = vec![PRIVATE_SETTINGS_CAPABILITY.to_owned()];
        HostBinding::from_trusted_host(
            &scope.app_id,
            &scope.namespace,
            &context.app_instance,
            limits,
            &granted,
            scope.instance_continuity_authorized && self.settings_instance_continuity,
        )
        .map_err(|_| BrokerFault::Denied)
    }
}

impl ItemStoreAccessPolicy<AppSessionContext> for ContextPolicy {
    fn owner_for_item_store(&self, context: &AppSessionContext) -> Result<String, BrokerFault> {
        let owner =
            WorkloadOwnerId::parse(context.owner.clone()).map_err(|_| BrokerFault::Denied)?;
        Ok(format!(
            "owner-{:x}",
            Sha256::digest(owner.as_str().as_bytes())
        ))
    }

    fn caller_for_item_store(&self, context: &AppSessionContext) -> Result<String, BrokerFault> {
        if context.app_instance.is_empty() {
            Err(BrokerFault::Denied)
        } else {
            Ok(context.app_instance.clone())
        }
    }
}

fn min_optional_limit(left: Option<usize>, right: Option<usize>) -> Option<usize> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_session::{SessionRegistry, SessionSettingsScope};
    use crate::broker::{
        serve_one, PeerCredentials, RequestAuthorizer, StrictJson, PROTOCOL_VERSION,
    };
    use crate::broker_settings::SettingsBinding;
    use crate::mapping_bootstrap::{ChannelContext, ProfileKey, Responder};
    use crate::mapping_bootstrap_broker::{MappingBootstrapBrokerService, MappingBootstrapPolicy};
    use crate::private_settings::SettingsError;
    use crate::status_broker::{StatusProfileBrokerService, StatusReadPolicy, StatusSnapshot};
    use crate::workload::{WorkloadCapability, WorkloadId};
    use serde_json::json;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn private_settings_uncertain_outcome_keeps_its_wire_fault() {
        assert_eq!(
            crate::broker_settings::map_settings_error(SettingsError::OutcomeUncertain),
            BrokerFault::Uncertain
        );
        assert_eq!(
            crate::broker_settings::map_settings_error(SettingsError::BackendUnavailable),
            BrokerFault::Unavailable
        );
    }

    struct PublicHttpTestPolicy {
        origin: crate::ozmafs_http::PublicHttpOrigin,
    }

    impl crate::ozmafs_http::PublicHttpAccessPolicy<AppSessionContext> for PublicHttpTestPolicy {
        fn grant_for_context(
            &self,
            context: &AppSessionContext,
        ) -> Result<crate::ozmafs_http::PublicHttpAccessGrant, BrokerFault> {
            if context.app_instance != "dashboard-http" {
                return Err(BrokerFault::Denied);
            }
            Ok(crate::ozmafs_http::PublicHttpAccessGrant {
                caller_id: context.app_instance.clone(),
                owner_id: context.owner.clone(),
                operations: vec![Operation::OzmaFsHttpOpen],
                origins: vec![self.origin.clone()],
            })
        }
    }

    struct DenyWorkloads;

    impl RequestHandler<AppSessionContext> for DenyWorkloads {
        fn handle(
            &mut self,
            _context: &AppSessionContext,
            _request: &BrokerRequest,
        ) -> Result<Value, BrokerFault> {
            Err(BrokerFault::Denied)
        }
    }

    fn temp_dir() -> PathBuf {
        let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ozma-broker-services-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn context(owner: &str, app_instance: &str) -> AppSessionContext {
        AppSessionContext {
            app_instance: app_instance.into(),
            session: "session-test".into(),
            owner: owner.into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: Some(SessionSettingsScope {
                app_id: "org.ozma.test".into(),
                namespace: "org.ozma.test.private".into(),
                limits: ManifestSettingsLimits {
                    max_value_bytes: 4096,
                    max_total_bytes: Some(16384),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn context_with_settings(
        owner: &str,
        app_instance: &str,
        session: &str,
        namespace: &str,
        max_value_bytes: usize,
        max_total_bytes: usize,
    ) -> AppSessionContext {
        AppSessionContext {
            app_instance: app_instance.into(),
            session: session.into(),
            owner: owner.into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: Some(SessionSettingsScope {
                app_id: "org.ozma.test".into(),
                namespace: namespace.into(),
                limits: ManifestSettingsLimits {
                    max_value_bytes,
                    max_total_bytes: Some(max_total_bytes),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn policy() -> ContextPolicy {
        ContextPolicy {
            workload_requirements: WorkloadRequirements {
                version: 1,
                require_hard: [WorkloadCapability::TrustedArtifactVerification]
                    .into_iter()
                    .collect(),
            },
            policy_revision: 1,
            settings_limits: ManifestSettingsLimits {
                max_value_bytes: 4096,
                max_total_bytes: Some(16384),
            },
            settings_capability_granted: true,
            settings_instance_continuity: true,
        }
    }

    struct TestStatusPolicy {
        granted: bool,
        profile: String,
    }

    impl StatusReadPolicy<AppSessionContext> for TestStatusPolicy {
        fn granted_capabilities(&self, _: &AppSessionContext) -> &[String] {
            if self.granted {
                static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
                GRANTS.get_or_init(|| vec!["org.ozma.status.read".into()])
            } else {
                &[]
            }
        }

        fn selected_profile(&self, _: &AppSessionContext) -> Result<String, BrokerFault> {
            Ok(self.profile.clone())
        }

        fn now_ms(&self, _: &AppSessionContext) -> Result<u64, BrokerFault> {
            Ok(1000)
        }
    }

    struct TestMappingPolicy {
        grants: Vec<String>,
        expected: ProfileKey,
        other: ProfileKey,
        now: u64,
    }

    impl MappingBootstrapPolicy<AppSessionContext> for TestMappingPolicy {
        fn granted_capabilities(&self, _: &AppSessionContext) -> &[String] {
            &self.grants
        }

        fn channel_context(
            &self,
            context: &AppSessionContext,
        ) -> Result<ChannelContext, BrokerFault> {
            Ok(ChannelContext {
                fresh: true,
                authenticated: true,
                ordered: true,
                reliable: true,
                bidirectional: true,
                attachment: format!("attachment:{}", context.app_instance),
                service_instance: format!("service:{}", context.session),
                caller_scope: format!("caller:{}:{}", context.owner, context.app_instance),
            })
        }

        fn profile_offer(
            &self,
            _: &AppSessionContext,
        ) -> Result<(Vec<ProfileKey>, ProfileKey), BrokerFault> {
            Ok((vec![self.other, self.expected], self.expected))
        }

        fn now_ms(&self, _: &AppSessionContext) -> Result<u64, BrokerFault> {
            Ok(self.now)
        }
    }

    #[test]
    fn composed_status_read_is_unavailable_without_provider_and_checks_grant() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        );
        let ctx = context("app.status", "dashboard-status");
        let req = request(
            "status-missing-provider",
            Operation::StatusRead,
            json!({"profile":"org.ozma.indicators/1"}),
        );
        assert_eq!(services.handle(&ctx, &req), Err(BrokerFault::Unavailable));
        drop(services);

        let mut workloads = LocalWorkloadStore::open(dir.join("workloads-2.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings-2.json")).unwrap();
        let mut status = StatusProfileBrokerService::new(
            TestStatusPolicy {
                granted: false,
                profile: "org.ozma.indicators/1".into(),
            },
            StatusSnapshot {
                profile: "org.ozma.indicators/1".into(),
                generation: 1,
                sequence: 1,
                captured_at_ms: 900,
                flags_v1: vec![5],
            },
            500,
        )
        .unwrap();
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_status_handler(&mut status);
        let denied = request(
            "status-denied-grant",
            Operation::StatusRead,
            json!({"profile":"org.ozma.indicators/1"}),
        );
        assert_eq!(services.handle(&ctx, &denied), Err(BrokerFault::Denied));
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn sqlite_item_provider_uses_trusted_session_owner_for_get_and_put() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut sqlite =
            crate::sqlite_item_store::SqliteItemStore::open(dir.join("items.sqlite")).unwrap();
        let sqlite_open_leases = Arc::new(Mutex::new(
            crate::sqlite_item_store::SqliteOpenLeaseManager::new(16).unwrap(),
        ));
        let alice_owner = format!("owner-{:x}", Sha256::digest("owner-alice"));
        sqlite
            .put(&alice_owner, "note", "sqlite-put", 0, b"ok")
            .unwrap();
        sqlite
            .create_file_entry(&alice_owner, "/notes/note", "note", false)
            .unwrap();
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_sqlite_item_store(&mut sqlite)
        .with_sqlite_open_leases(Arc::clone(&sqlite_open_leases));

        let alice = context("owner-alice", "dashboard-alice");
        let put = request(
            "sqlite-put",
            Operation::OzmaFsPut,
            json!({"item":"note","bytes":[111,107],"expected_revision":0}),
        );
        assert!(services.handle(&alice, &put).unwrap()["revision"].is_number());
        let get = request(
            "sqlite-get",
            Operation::OzmaFsGet,
            json!({"item":"note","revision":null}),
        );
        assert_eq!(
            services.handle(&alice, &get).unwrap()["bytes"],
            json!([111, 107])
        );
        let entry_lookup = request(
            "sqlite-entry-lookup",
            Operation::OzmaFsEntryLookup,
            json!({"path":"/notes/note"}),
        );
        assert_eq!(
            services.handle(&alice, &entry_lookup).unwrap()["item"],
            "note"
        );
        let entry_feed = request(
            "sqlite-entry-feed",
            Operation::OzmaFsEntryFeed,
            json!({"cursor":null,"limit":1}),
        );
        let entry_feed_page = services.handle(&alice, &entry_feed).unwrap();
        assert_eq!(entry_feed_page["entries"].as_array().unwrap().len(), 1);
        let entry_snapshot = request(
            "sqlite-entry-snapshot",
            Operation::OzmaFsEntrySnapshot,
            json!({"cursor":null,"limit":1}),
        );
        let entry_snapshot_page = services.handle(&alice, &entry_snapshot).unwrap();
        assert_eq!(entry_snapshot_page["entries"][0]["path"], "/notes/note");
        assert!(entry_snapshot_page["entries"][0]["item_revision"].is_number());
        assert!(entry_snapshot_page["entries"][0]
            .get("entry_id")
            .unwrap()
            .is_number());

        let alice_second_item = request(
            "sqlite-put-notebook",
            Operation::OzmaFsPut,
            json!({"item":"notebook","bytes":[110,111,116,101],"expected_revision":0}),
        );
        services.handle(&alice, &alice_second_item).unwrap();

        let bob = context("owner-bob", "dashboard-bob");
        assert_eq!(services.handle(&bob, &get), Err(BrokerFault::NotFound));
        let bob_entry_lookup = request(
            "sqlite-bob-entry-lookup",
            Operation::OzmaFsEntryLookup,
            json!({"path":"/notes/note"}),
        );
        assert_eq!(
            services.handle(&bob, &bob_entry_lookup),
            Err(BrokerFault::NotFound)
        );
        let bob_snapshot = request(
            "sqlite-bob-entry-snapshot",
            Operation::OzmaFsEntrySnapshot,
            json!({"cursor":null,"limit":1}),
        );
        let bob_snapshot_page = services.handle(&bob, &bob_snapshot).unwrap();
        assert_eq!(bob_snapshot_page["entries"], json!([]));
        let forged_owner = request(
            "sqlite-forged-owner",
            Operation::OzmaFsGet,
            json!({"item":"note","revision":null,"owner":"owner-alice"}),
        );
        assert_eq!(
            services.handle(&bob, &forged_owner),
            Err(BrokerFault::InvalidRequest)
        );
        let bob_put = request(
            "sqlite-bob-put",
            Operation::OzmaFsPut,
            json!({"item":"note-private","bytes":[115,101,99,114,101,116],"expected_revision":0}),
        );
        services.handle(&bob, &bob_put).unwrap();

        let index_query = request(
            "sqlite-index-first",
            Operation::OzmaFsIndexQuery,
            json!({"prefix":"note","cursor":null,"limit":1}),
        );
        let index_first = services.handle(&alice, &index_query).unwrap();
        assert_eq!(index_first["entries"][0]["item"], "note");
        assert!(index_first["entries"][0]["bytes"].is_number());
        assert!(index_first["entries"][0].get("payload").is_none());
        let index_cursor = index_first["next"].clone();
        assert!(!index_cursor.is_null());
        let index_next = request(
            "sqlite-index-next",
            Operation::OzmaFsIndexQuery,
            json!({"prefix":"note","cursor":index_cursor,"limit":1}),
        );
        let index_second = services
            .handle(&alice, &index_next)
            .unwrap_or_else(|error| panic!("SQLite continuation index query failed: {error:?}"));
        assert_eq!(index_second["entries"][0]["item"], "notebook");
        assert!(index_second["next"].is_null());

        let bob_index = request(
            "sqlite-bob-index",
            Operation::OzmaFsIndexQuery,
            json!({"prefix":"note","cursor":null,"limit":8}),
        );
        let bob_index_page = services.handle(&bob, &bob_index).unwrap();
        assert_eq!(bob_index_page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(bob_index_page["entries"][0]["item"], "note-private");
        assert!(bob_index_page["entries"][0]["bytes"].is_number());
        assert!(bob_index_page["entries"][0].get("payload").is_none());

        let snapshot = request(
            "sqlite-snapshot",
            Operation::OzmaFsSnapshot,
            json!({"cursor":null,"limit":1}),
        );
        let first_page = services.handle(&alice, &snapshot).unwrap();
        assert_eq!(first_page["sequence"], 2);
        assert_eq!(first_page["entries"][0]["item"], "note");
        let feed = request(
            "sqlite-feed",
            Operation::OzmaFsCommittedFeed,
            json!({"after_sequence":0,"limit":1}),
        );
        assert_eq!(services.handle(&alice, &feed).unwrap()["next_sequence"], 1);
        let bob_snapshot = request(
            "sqlite-bob-snapshot",
            Operation::OzmaFsSnapshot,
            json!({"cursor":null,"limit":1}),
        );
        assert_eq!(services.handle(&bob, &bob_snapshot).unwrap()["sequence"], 1);
        assert_eq!(
            services.handle(&bob, &bob_snapshot).unwrap()["entries"][0]["item"],
            "note-private"
        );
        let stale_cursor = index_first["next"].clone();
        let alice_new_item = request(
            "sqlite-put-after-index",
            Operation::OzmaFsPut,
            json!({"item":"z-note","bytes":[110,101,119],"expected_revision":0}),
        );
        services.handle(&alice, &alice_new_item).unwrap();
        let stale_index = request(
            "sqlite-index-stale-cursor",
            Operation::OzmaFsIndexQuery,
            json!({"prefix":"note","cursor":stale_cursor,"limit":1}),
        );
        assert_eq!(
            services.handle(&alice, &stale_index),
            Err(BrokerFault::InvalidRequest)
        );

        let open = request(
            "sqlite-open-following",
            Operation::OzmaFsOpen,
            json!({"item":"note","mode":"following","ttl_ms":5000}),
        );
        let opened = services.handle(&alice, &open).unwrap();
        assert_eq!(opened["bytes"], json!([111, 107]));
        let lease_token = opened["token"].clone();
        let bob_read = request(
            "sqlite-read-other-caller",
            Operation::OzmaFsRead,
            json!({"token":lease_token}),
        );
        assert_eq!(services.handle(&bob, &bob_read), Err(BrokerFault::Denied));

        let update_one = request(
            "sqlite-note-second",
            Operation::OzmaFsPut,
            json!({"item":"note","bytes":[116,119,111],"expected_revision":1}),
        );
        services.handle(&alice, &update_one).unwrap();
        let observe = request(
            "sqlite-observe-first",
            Operation::OzmaFsObserve,
            json!({"token":lease_token,"limit":1}),
        );
        let first_batch = services.handle(&alice, &observe).unwrap();
        assert_eq!(first_batch["changes"][0]["revision"], 5);
        assert_eq!(services.handle(&alice, &observe).unwrap(), first_batch);

        let update_two = request(
            "sqlite-note-third",
            Operation::OzmaFsPut,
            json!({"item":"note","bytes":[116,104,114,101,101],"expected_revision":5}),
        );
        services.handle(&alice, &update_two).unwrap();
        assert_eq!(services.handle(&alice, &observe).unwrap(), first_batch);
        let changed_limit = request(
            "sqlite-observe-first",
            Operation::OzmaFsObserve,
            json!({"token":lease_token,"limit":2}),
        );
        assert_eq!(
            services.handle(&alice, &changed_limit),
            Err(BrokerFault::Conflict)
        );
        let following_read = request(
            "sqlite-following-read",
            Operation::OzmaFsRead,
            json!({"token":lease_token}),
        );
        assert_eq!(
            services.handle(&alice, &following_read).unwrap()["bytes"],
            json!([116, 119, 111])
        );
        let renew = request(
            "sqlite-renew",
            Operation::OzmaFsRenew,
            json!({"token":lease_token,"ttl_ms":5000}),
        );
        assert!(services.handle(&alice, &renew).unwrap()["deadline_ms"].is_number());

        let authority = crate::app_session::SessionAuthority::new(SessionRegistry::default());
        authority
            .attach_sqlite_open_leases(Arc::clone(&sqlite_open_leases))
            .unwrap();
        let peer = current_peer();
        authority
            .bind_verified(peer, alice.clone(), vec![Operation::SettingsGet])
            .unwrap();
        authority.revoke_pid(peer.pid).unwrap();
        assert_eq!(sqlite_open_leases.lock().unwrap().active_lease_count(), 0);
        assert_eq!(
            services.handle(&alice, &following_read),
            Err(BrokerFault::NotFound)
        );

        let disabled_authority =
            crate::app_session::SessionAuthority::new(SessionRegistry::default());
        disabled_authority
            .attach_sqlite_open_leases(Arc::clone(&sqlite_open_leases))
            .unwrap();
        let disabled_context = context("owner-alice", "dashboard-disabled");
        let disabled_peer = current_peer();
        disabled_authority
            .bind_verified(
                disabled_peer,
                disabled_context.clone(),
                vec![Operation::SettingsGet],
            )
            .unwrap();
        let disabled_open = request(
            "sqlite-disabled-open",
            Operation::OzmaFsOpen,
            json!({"item":"note","mode":"pinned","ttl_ms":5000}),
        );
        let disabled_token =
            services.handle(&disabled_context, &disabled_open).unwrap()["token"].clone();
        disabled_authority.disable();
        assert_eq!(sqlite_open_leases.lock().unwrap().active_lease_count(), 0);
        let disabled_read = request(
            "sqlite-disabled-read",
            Operation::OzmaFsRead,
            json!({"token":disabled_token}),
        );
        assert_eq!(
            services.handle(&disabled_context, &disabled_read),
            Err(BrokerFault::NotFound)
        );
        drop(services);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn broker_maps_unreceipted_sqlite_receipt_capacity_to_resource_exhausted() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-receipt-capacity-v1.json"
        ))
        .unwrap();
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut sqlite =
            crate::sqlite_item_store::SqliteItemStore::open(dir.join("items.sqlite")).unwrap();
        let ctx = context("capacity-owner", "capacity-app");
        let owner = format!("owner-{:x}", Sha256::digest(&ctx.owner));
        let seed = &vector["seed_commit"];
        let unseen = &vector["unseen_put"];
        let decode = |field: &serde_json::Value| {
            field
                .as_str()
                .unwrap()
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let seed_receipt = sqlite
            .put(
                &owner,
                vector["scope"]["item"].as_str().unwrap(),
                seed["request_id"].as_str().unwrap(),
                0,
                &decode(&seed["payload_hex"]),
            )
            .unwrap();
        assert_eq!(seed_receipt.revision, Some(1));
        let filler = &vector["fixture_receipts"];
        sqlite.seed_receipt_capacity_fixture(
            &owner,
            filler["request_id_prefix"].as_str().unwrap(),
            filler["count"].as_u64().unwrap(),
        );
        let leases = Arc::new(Mutex::new(
            crate::sqlite_item_store::SqliteOpenLeaseManager::new(16).unwrap(),
        ));
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_sqlite_item_store(&mut sqlite)
        .with_sqlite_open_leases(Arc::clone(&leases));
        let replay = request(
            seed["request_id"].as_str().unwrap(),
            Operation::OzmaFsPut,
            json!({
                "item": vector["scope"]["item"],
                "bytes": decode(&seed["payload_hex"]),
                "expected_revision": 0
            }),
        );
        assert_eq!(services.handle(&ctx, &replay).unwrap()["revision"], 1);
        let denied = request(
            unseen["request_id"].as_str().unwrap(),
            Operation::OzmaFsPut,
            json!({
                "item": unseen["item"],
                "bytes": decode(&unseen["payload_hex"]),
                "expected_revision": 0
            }),
        );
        assert_eq!(
            services.handle(&ctx, &denied),
            Err(BrokerFault::ResourceExhausted)
        );
        drop(services);
        assert_eq!(
            sqlite.lookup_receipt(&owner, unseen["request_id"].as_str().unwrap()),
            None
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "sqlite-provider")]
    #[test]
    fn broker_returns_and_replays_logical_byte_quota_receipt() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/ozmafs-byte-capacity-v1.json"
        ))
        .unwrap();
        let dir = temp_dir();
        let database = dir.join("items.sqlite");
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut sqlite = crate::sqlite_item_store::SqliteItemStore::open(&database).unwrap();
        sqlite.set_logical_payload_limit_for_test(vector["logical_byte_limit"].as_u64().unwrap());
        let ctx = context("byte-capacity-owner", "byte-capacity-app");
        let owner = format!("owner-{:x}", Sha256::digest(&ctx.owner));
        let decode = |hex: &str| {
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        for commit in vector["commits"].as_array().unwrap() {
            sqlite
                .put(
                    &owner,
                    vector["scope"]["item"].as_str().unwrap(),
                    commit["request_id"].as_str().unwrap(),
                    commit["expected_revision"].as_u64().unwrap(),
                    &decode(commit["payload_hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        let leases = Arc::new(Mutex::new(
            crate::sqlite_item_store::SqliteOpenLeaseManager::new(16).unwrap(),
        ));
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_sqlite_item_store(&mut sqlite)
        .with_sqlite_open_leases(Arc::clone(&leases));
        let conflict = &vector["conflict_put"];
        let conflict_request = request(
            conflict["request_id"].as_str().unwrap(),
            Operation::OzmaFsPut,
            json!({
                "item": vector["scope"]["item"],
                "bytes": decode(conflict["payload_hex"].as_str().unwrap()),
                "expected_revision": conflict["expected_revision"]
            }),
        );
        let conflict_response = services.handle(&ctx, &conflict_request).unwrap();
        assert_eq!(
            conflict_response["outcome"]["conflict"]["current_revision"],
            2
        );
        let overflow = &vector["overflow_put"];
        let denied = request(
            overflow["request_id"].as_str().unwrap(),
            Operation::OzmaFsPut,
            json!({"item":overflow["item"],"bytes":decode(overflow["payload_hex"].as_str().unwrap()),"expected_revision":0}),
        );
        let response = services.handle(&ctx, &denied).unwrap();
        assert_eq!(response["outcome"], "quota_exceeded");
        assert_eq!(response["request_id"], overflow["request_id"]);
        assert!(response["revision"].is_null());
        drop(services);
        assert!(sqlite
            .lookup_receipt(&owner, overflow["request_id"].as_str().unwrap())
            .is_some());
        assert!(sqlite
            .lookup_receipt(&owner, conflict["request_id"].as_str().unwrap())
            .is_some());
        drop(sqlite);
        let mut reopened = crate::sqlite_item_store::SqliteItemStore::open(&database).unwrap();
        reopened.set_logical_payload_limit_for_test(vector["logical_byte_limit"].as_u64().unwrap());
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_sqlite_item_store(&mut reopened);
        assert_eq!(
            services.handle(&ctx, &conflict_request).unwrap(),
            conflict_response
        );
        assert_eq!(services.handle(&ctx, &denied).unwrap(), response);
        drop(services);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn generation_management_broker_route_uses_trusted_scope_and_local_operation_grant() {
        let dir = temp_dir();
        let ctx = context("owner-1", "app-one");
        let binding_id = LocalGenerationManagementGrant::binding_id(&ctx.owner, &ctx.app_instance);
        let manager_path = dir.join("generation-receipts.json");
        let mut manager =
            GenerationManager::initialize(&manager_path, binding_id, 4, "plan-9".into()).unwrap();

        let app_instances = vec![ctx.app_instance.clone()];
        let owners = vec![ctx.owner.clone()];
        let inspect_only = LocalGenerationManagementGrant {
            allowed_app_instances: app_instances.clone(),
            allowed_owners: owners.clone(),
            allowed_operations: vec![Operation::GenerationManagementInspect],
            disposition: EffectDisposition::Cutover,
        };
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut denied_service = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_generation_management(&mut manager, &inspect_only);
        let denied = request(
            "rpc-denied",
            Operation::GenerationManagementReconcile,
            json!({"requestId":"denied-mutation","expectedGeneration":4,"planRevision":"plan-9"}),
        );
        assert_eq!(
            denied_service.handle(&ctx, &denied),
            Err(BrokerFault::Denied)
        );
        drop(denied_service);
        assert_eq!(manager.generation(), 4);
        assert_eq!(
            manager.inspect(&ctx.app_instance, "denied-mutation", true),
            Ok(Err(GenerationFailure::NotFound))
        );

        let all_local_ops = LocalGenerationManagementGrant {
            allowed_app_instances: app_instances,
            allowed_owners: owners,
            allowed_operations: vec![
                Operation::GenerationManagementReconcile,
                Operation::GenerationManagementInspect,
            ],
            disposition: EffectDisposition::Cutover,
        };
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads-allowed.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings-allowed.json")).unwrap();
        let mut service = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_generation_management(&mut manager, &all_local_ops);
        let payload = json!({"requestId":"move","expectedGeneration":4,"planRevision":"plan-9"});
        let first = service
            .handle(
                &ctx,
                &request(
                    "rpc-first",
                    Operation::GenerationManagementReconcile,
                    payload.clone(),
                ),
            )
            .unwrap();
        assert_eq!(
            first,
            json!({"request_id":"move","generation":5,"state":"cutover"})
        );
        let replay = service
            .handle(
                &ctx,
                &request(
                    "rpc-retry",
                    Operation::GenerationManagementReconcile,
                    payload,
                ),
            )
            .unwrap();
        assert_eq!(replay, first);
        let changed_body = service.handle(
            &ctx,
            &request(
                "rpc-conflict",
                Operation::GenerationManagementReconcile,
                json!({"requestId":"move","expectedGeneration":5,"planRevision":"plan-9"}),
            ),
        );
        assert_eq!(changed_body, Err(BrokerFault::Conflict));
        let inspect = service
            .handle(
                &ctx,
                &request(
                    "rpc-inspect",
                    Operation::GenerationManagementInspect,
                    json!({"requestId":"move"}),
                ),
            )
            .unwrap();
        assert_eq!(inspect, first);
        drop(service);
        assert_eq!(manager.generation(), 5);

        let wrong_context = context("other-owner", "app-one");
        assert_eq!(
            all_local_ops.scope_for(&wrong_context, Operation::GenerationManagementInspect),
            Err(BrokerFault::Denied)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn composed_status_read_returns_flags_from_explicit_handler() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let status_snapshot = StatusSnapshot {
            profile: "org.ozma.indicators/1".into(),
            generation: 4,
            sequence: 9,
            captured_at_ms: 900,
            flags_v1: vec![5],
        };
        let status_request = request(
            "status-read",
            Operation::StatusRead,
            json!({"profile":"org.ozma.indicators/1"}),
        );
        let status_context = context("app.status", "dashboard-status");
        let mut direct = StatusProfileBrokerService::new(
            TestStatusPolicy {
                granted: true,
                profile: "org.ozma.indicators/1".into(),
            },
            status_snapshot.clone(),
            500,
        )
        .unwrap();
        let direct_response = direct.handle(&status_context, &status_request).unwrap();
        drop(direct);
        let mut status = StatusProfileBrokerService::new(
            TestStatusPolicy {
                granted: true,
                profile: "org.ozma.indicators/1".into(),
            },
            status_snapshot,
            500,
        )
        .unwrap();
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_status_handler(&mut status);
        let response = services.handle(&status_context, &status_request).unwrap();
        assert_eq!(response, direct_response);
        assert_eq!(response["flags"]["online"], true);
        assert_eq!(response["flags"]["muted"], false);
        assert_eq!(response["flags"]["charging"], true);
        assert_eq!(response["generation"], 4);
    }

    fn mapping_policy(grants: &[&str]) -> TestMappingPolicy {
        TestMappingPolicy {
            grants: grants.iter().map(|grant| (*grant).into()).collect(),
            expected: ProfileKey::from_descriptor_octets(b"dashboard-status-profile-v1"),
            other: ProfileKey::from_descriptor_octets(b"other-profile-v1"),
            now: 100,
        }
    }

    fn synthetic_mapping_context(ctx: &AppSessionContext) -> ChannelContext {
        ChannelContext {
            fresh: true,
            authenticated: true,
            ordered: true,
            reliable: true,
            bidirectional: true,
            attachment: format!("attachment:{}", ctx.app_instance),
            service_instance: format!("service:{}", ctx.session),
            caller_scope: format!("caller:{}:{}", ctx.owner, ctx.app_instance),
        }
    }

    #[test]
    fn broker_services_mapping_bootstrap_completes_exact_profile_flow() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut mapping =
            MappingBootstrapBrokerService::new(mapping_policy(&["org.ozma.mapping.bootstrap"]));
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_mapping_bootstrap_handler(&mut mapping);
        let mut ctx = context("user:alpha", "dashboard-alpha");
        ctx.settings = None;
        let peer = current_peer();
        let mut sessions = SessionRegistry::default();
        sessions
            .bind_verified(peer, ctx.clone(), vec![Operation::MappingBootstrap])
            .unwrap();

        let start = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-start",
                Operation::MappingBootstrap,
                json!({"record":null}),
            ),
        );
        let offer: Vec<u8> =
            serde_json::from_value(start["result"]["Ok"]["record"].clone()).unwrap();
        let expected = ProfileKey::from_descriptor_octets(b"dashboard-status-profile-v1");
        let mut carrier_peer = Responder::new(synthetic_mapping_context(&ctx), [expected]).unwrap();
        let select = carrier_peer.receive(&offer).unwrap();

        let selection = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-select",
                Operation::MappingBootstrap,
                json!({"record":select}),
            ),
        );
        let confirm: Vec<u8> =
            serde_json::from_value(selection["result"]["Ok"]["record"].clone()).unwrap();
        let ready = carrier_peer.receive(&confirm).unwrap();
        carrier_peer.ready_sent().unwrap();
        let activation = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-ready",
                Operation::MappingBootstrap,
                json!({"record":ready}),
            ),
        );
        assert_eq!(activation["result"]["Ok"]["ready"], true);
        assert!(activation["result"]["Ok"]["record"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn broker_services_mapping_bootstrap_denies_ungranted_mismatch_and_replay() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut mapping =
            MappingBootstrapBrokerService::new(mapping_policy(&["org.ozma.mapping.bootstrap"]));
        let mut services = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_mapping_bootstrap_handler(&mut mapping);
        let mut ctx = context("user:alpha", "dashboard-alpha");
        ctx.settings = None;
        let peer = current_peer();
        let mut sessions = SessionRegistry::default();
        sessions
            .bind_verified(peer, ctx.clone(), vec![Operation::StatusRead])
            .unwrap();
        let denied_operation = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-denied-op",
                Operation::MappingBootstrap,
                json!({"record":null}),
            ),
        );
        assert_eq!(denied_operation["result"]["Err"], "denied");

        sessions
            .bind_verified(peer, ctx.clone(), vec![Operation::MappingBootstrap])
            .unwrap();
        let start = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-start",
                Operation::MappingBootstrap,
                json!({"record":null}),
            ),
        );
        let offer: Vec<u8> =
            serde_json::from_value(start["result"]["Ok"]["record"].clone()).unwrap();
        let expected = ProfileKey::from_descriptor_octets(b"dashboard-status-profile-v1");
        let mut carrier_peer = Responder::new(synthetic_mapping_context(&ctx), [expected]).unwrap();
        let select = carrier_peer.receive(&offer).unwrap();

        let mut wrong_context = ctx.clone();
        wrong_context.owner = "user:other".into();
        sessions
            .bind_verified(peer, wrong_context, vec![Operation::MappingBootstrap])
            .unwrap();
        let mismatch = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-wrong-owner",
                Operation::MappingBootstrap,
                json!({"record":select.clone()}),
            ),
        );
        assert_eq!(mismatch["result"]["Err"], "denied");

        sessions
            .bind_verified(peer, ctx, vec![Operation::MappingBootstrap])
            .unwrap();
        let first = request(
            "map-select",
            Operation::MappingBootstrap,
            json!({"record":select.clone()}),
        );
        let confirm = rpc(&mut sessions, &mut services, &first);
        assert!(confirm["result"]["Ok"]["record"].is_array());
        let replay = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-select-replay",
                Operation::MappingBootstrap,
                json!({"record":select}),
            ),
        );
        assert_eq!(replay["result"]["Err"], "conflict");

        let restarted = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-start-again",
                Operation::MappingBootstrap,
                json!({"record":null}),
            ),
        );
        let offer: Vec<u8> =
            serde_json::from_value(restarted["result"]["Ok"]["record"].clone()).unwrap();
        let other = ProfileKey::from_descriptor_octets(b"other-profile-v1");
        let mut wrong_profile = Responder::new(
            synthetic_mapping_context(&context("user:alpha", "dashboard-alpha")),
            [other],
        )
        .unwrap();
        let select = wrong_profile.receive(&offer).unwrap();
        let mismatch = rpc(
            &mut sessions,
            &mut services,
            &request(
                "map-wrong-profile",
                Operation::MappingBootstrap,
                json!({"record":select}),
            ),
        );
        assert_eq!(mismatch["result"]["Err"], "denied");
    }

    fn request(id: &str, operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            operation,
            payload: StrictJson(payload),
        }
    }

    #[test]
    fn settings_get_rejects_caller_namespace_as_invalid_request() {
        let dir = temp_dir();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let binding = SettingsBinding {
            app_id: "org.ozma.test".into(),
            namespace: "org.ozma.test.private".into(),
            app_instance: "app-instance-test".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 4096,
                max_total_bytes: Some(16384),
            },
            instance_continuity_authorized: true,
            capability_grants: vec![PRIVATE_SETTINGS_CAPABILITY.to_owned()],
        };
        let forged_request = request(
            "forged-namespace",
            Operation::SettingsGet,
            json!({"key":"shared-key","namespace":"forged.namespace"}),
        );
        assert_eq!(
            handle_settings_request(&mut settings, &binding, &forged_request),
            Err(BrokerFault::InvalidRequest)
        );
        let request = request(
            "missing-settings-capability",
            Operation::SettingsGet,
            json!({"key":"shared-key"}),
        );
        let mut ungranted = binding;
        ungranted.capability_grants.clear();
        assert_eq!(
            handle_settings_request(&mut settings, &ungranted, &request),
            Err(BrokerFault::Denied)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn authenticated_broker_routes_http_only_with_bound_operation_and_configured_origin() {
        let dir = temp_dir();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let origin = crate::ozmafs_http::PublicHttpOrigin::new(
            "docs",
            "https://docs.example.test",
            Some("/search".into()),
        )
        .unwrap();
        let mut http = crate::ozmafs_http::PublicHttpBroker::new(
            PublicHttpTestPolicy { origin },
            Duration::from_secs(2),
        )
        .unwrap();
        let mut services = BrokerServices::<AppSessionContext, _, _>::with_workload_handler(
            DenyWorkloads,
            &mut settings,
            policy(),
        )
        .with_http_items_handler(&mut http);
        let mut sessions = crate::app_session::SessionAuthority::new(SessionRegistry::default());
        let mut http_context = context("app.alpha", "dashboard-http");
        http_context.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                http_context,
                vec![Operation::OzmaFsHttpOpen],
            )
            .unwrap();

        let operation_denied = rpc(
            &mut sessions,
            &mut services,
            &request(
                "http-no-search-grant",
                Operation::OzmaFsHttpSearch,
                json!({"origin_id":"docs","query":"x"}),
            ),
        );
        assert_eq!(operation_denied["result"]["Err"], "denied");

        let url_injection = rpc(
            &mut sessions,
            &mut services,
            &request(
                "http-url-injection",
                Operation::OzmaFsHttpOpen,
                json!({"origin_id":"docs","path":"manual","url":"https://evil.test"}),
            ),
        );
        assert_eq!(url_injection["result"]["Err"], "invalid_request");

        let unconfigured_origin = rpc(
            &mut sessions,
            &mut services,
            &request(
                "http-origin-injection",
                Operation::OzmaFsHttpOpen,
                json!({"origin_id":"evil","path":"manual"}),
            ),
        );
        assert_eq!(unconfigured_origin["result"]["Err"], "denied");

        drop(services);
        drop(settings);
        fs::remove_dir_all(dir).unwrap();
    }

    fn rpc<A: crate::broker::RequestAuthorizer, H: RequestHandler<A::Context>>(
        authorizer: &mut A,
        handler: &mut H,
        request: &BrokerRequest,
    ) -> Value {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let body = serde_json::to_vec(request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        serve_one(&mut server, authorizer, handler).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap_or_else(|error| {
            panic!(
                "broker listener response prefix for {}: {error}",
                request.request_id
            )
        });
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        serde_json::from_slice(&response).unwrap()
    }

    fn current_peer() -> PeerCredentials {
        PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    fn listener_rpc(path: &std::path::Path, request: &BrokerRequest) -> Value {
        let mut client = UnixStream::connect(path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let body = serde_json::to_vec(request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap_or_else(|error| {
            panic!(
                "listener response prefix for {}: {error}",
                request.request_id
            )
        });
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: Value = serde_json::from_slice(&response).unwrap();
        response["result"].clone()
    }

    #[test]
    fn session_denial_precedes_settings_and_workload_side_effects() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let settings_path = dir.join("settings.json");
        let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        );
        let mut sessions = SessionRegistry::default();
        // Model a process-bound app session whose grant intentionally excludes
        // both mutating routes. The peer preflight should pass, then the
        // operation-level check should deny before reaching either provider.
        sessions
            .bind_verified(
                current_peer(),
                context("app.denied", "dashboard-denied"),
                vec![Operation::SettingsGet],
            )
            .unwrap();

        let settings_put = request(
            "settings-denied",
            Operation::SettingsPut,
            json!({"key":"theme","value":"dark","expected_revision":0}),
        );
        let response = rpc(&mut sessions, &mut handler, &settings_put);
        assert_eq!(response["result"]["Err"], "denied");
        assert!(!settings_path.exists());

        let workload_submit = request(
            "workload-denied",
            Operation::WorkloadSubmit,
            json!({
                "workload_id":"dashboard",
                "expected_store_revision":0,
                "backend":"oci_container",
                "artifact_digest":DIGEST
            }),
        );
        let response = rpc(&mut sessions, &mut handler, &workload_submit);
        assert_eq!(response["result"]["Err"], "denied");
        assert_eq!(workloads.snapshot().revision(), 0);
        assert!(workloads
            .snapshot()
            .desired(&WorkloadId::parse("dashboard").unwrap())
            .is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn session_operation_scope_and_owner_scope_are_both_enforced() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        );

        let owner_a = context("app.alpha", "dashboard-alpha");
        handler
            .handle(
                &owner_a,
                &request(
                    "submit-alpha",
                    Operation::WorkloadSubmit,
                    json!({
                        "workload_id":"dashboard",
                        "expected_store_revision":0,
                        "backend":"oci_container",
                        "artifact_digest":DIGEST
                    }),
                ),
            )
            .unwrap();
        let hidden = handler.handle(
            &context("app.beta", "dashboard-beta"),
            &request(
                "get-beta",
                Operation::WorkloadGet,
                json!({"workload_id":"dashboard"}),
            ),
        );
        assert_eq!(hidden, Err(BrokerFault::NotFound));

        let peer = current_peer();
        let mut sessions = SessionRegistry::default();
        sessions
            .bind_verified(peer, owner_a.clone(), vec![Operation::SettingsPut])
            .unwrap();
        let denied = rpc(
            &mut sessions,
            &mut handler,
            &request(
                "workload-operation-denied",
                Operation::WorkloadGet,
                json!({"workload_id":"dashboard"}),
            ),
        );
        assert_eq!(denied["result"]["Err"], "denied");

        let settings = handler
            .handle(
                &owner_a,
                &request(
                    "setting-write",
                    Operation::SettingsPut,
                    json!({"key":"theme","value":"dark","expected_revision":0}),
                ),
            )
            .unwrap();
        assert_eq!(settings["revision"], 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_scope_is_per_session_and_missing_scope_denies_even_with_operation_bit() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let settings_path = dir.join("settings.json");
        let mut settings = PrivateSettingsStore::open(&settings_path).unwrap();
        let policy = policy();
        let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy.clone(),
            &mut settings,
            policy,
        );
        let session_a = context_with_settings(
            "user:alpha",
            "org.ozma.dashboard.same-build",
            "user-session-alpha",
            "org.ozma.dashboard.alpha-private",
            64,
            256,
        );
        let session_b = context_with_settings(
            "user:beta",
            "org.ozma.dashboard.same-build",
            "user-session-beta",
            "org.ozma.dashboard.beta-private",
            8,
            16,
        );
        let peer = current_peer();
        let mut session_registry = SessionRegistry::default();

        let alpha_put = request(
            "alpha-put",
            Operation::SettingsPut,
            json!({"key":"theme","value":"alpha","expected_revision":0}),
        );
        session_registry
            .bind_verified(peer, session_a.clone(), vec![Operation::SettingsPut])
            .unwrap();
        let alpha_context = session_registry.authorize(peer, &alpha_put).unwrap();
        handler.handle(&alpha_context, &alpha_put).unwrap();
        let beta_put = request(
            "beta-put",
            Operation::SettingsPut,
            json!({"key":"theme","value":"beta","expected_revision":0}),
        );
        session_registry
            .bind_verified(peer, session_b.clone(), vec![Operation::SettingsPut])
            .unwrap();
        let beta_context = session_registry.authorize(peer, &beta_put).unwrap();
        handler.handle(&beta_context, &beta_put).unwrap();
        let alpha_get = request("alpha-get", Operation::SettingsGet, json!({"key":"theme"}));
        session_registry
            .bind_verified(peer, session_a.clone(), vec![Operation::SettingsGet])
            .unwrap();
        let alpha_context = session_registry.authorize(peer, &alpha_get).unwrap();
        let alpha = handler.handle(&alpha_context, &alpha_get).unwrap();
        let beta_get = request("beta-get", Operation::SettingsGet, json!({"key":"theme"}));
        session_registry
            .bind_verified(peer, session_b.clone(), vec![Operation::SettingsGet])
            .unwrap();
        let beta_context = session_registry.authorize(peer, &beta_get).unwrap();
        let beta = handler.handle(&beta_context, &beta_get).unwrap();
        assert_eq!(alpha["value"], "alpha");
        assert_eq!(beta["value"], "beta");
        assert_eq!(alpha["revision"], 1);
        assert_eq!(beta["revision"], 1);

        assert_eq!(
            handler.handle(
                &beta_context,
                &request(
                    "beta-too-large",
                    Operation::SettingsPut,
                    json!({"key":"large","value":"value-is-over-eight","expected_revision":1}),
                ),
            ),
            Err(BrokerFault::ResourceExhausted)
        );

        let mut no_scope = context("user:gamma", "org.ozma.dashboard@gamma");
        no_scope.settings = None;
        let peer = current_peer();
        let mut sessions = SessionRegistry::default();
        sessions
            .bind_verified(peer, no_scope, vec![Operation::SettingsPut])
            .unwrap();
        let denied = rpc(
            &mut sessions,
            &mut handler,
            &request(
                "gamma-denied",
                Operation::SettingsPut,
                json!({"key":"theme","value":"dark","expected_revision":0}),
            ),
        );
        assert_eq!(denied["result"]["Err"], "denied");
        drop(handler);
        drop(settings);
        let reopened = PrivateSettingsStore::open(&settings_path).unwrap();
        let alpha_binding = HostBinding::from_trusted_host(
            "org.ozma.test",
            "org.ozma.dashboard.alpha-private",
            &session_a.app_instance,
            ManifestSettingsLimits {
                max_value_bytes: 64,
                max_total_bytes: Some(256),
            },
            &["org.ozma.app.settings.private".into()],
            true,
        )
        .unwrap();
        let beta_binding = HostBinding::from_trusted_host(
            "org.ozma.test",
            "org.ozma.dashboard.beta-private",
            &session_b.app_instance,
            ManifestSettingsLimits {
                max_value_bytes: 8,
                max_total_bytes: Some(16),
            },
            &["org.ozma.app.settings.private".into()],
            true,
        )
        .unwrap();
        assert_eq!(
            reopened.get(&alpha_binding, "theme").unwrap().value,
            "alpha"
        );
        assert_eq!(reopened.get(&beta_binding, "theme").unwrap().value, "beta");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn workload_stop_commits_stopped_desired_state_with_replay_and_cas() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        );
        let owner = context("app.alpha", "dashboard-alpha");
        handler
            .handle(
                &owner,
                &request(
                    "submit-stop-test",
                    Operation::WorkloadSubmit,
                    json!({
                        "workload_id":"dashboard", "expected_store_revision":0,
                        "backend":"oci_container", "artifact_digest":DIGEST
                    }),
                ),
            )
            .unwrap();
        let stop = request(
            "stop-dashboard",
            Operation::WorkloadStop,
            json!({
                "workload_id":"dashboard", "expected_workload_revision":1
            }),
        );
        let first = handler.handle(&owner, &stop).unwrap();
        assert_eq!(first["disposition"], "desired_committed");
        assert_eq!(first["replayed"], false);
        assert_eq!(handler.handle(&owner, &stop).unwrap()["replayed"], true);
        let stale = handler
            .handle(
                &owner,
                &request(
                    "stale-stop",
                    Operation::WorkloadStop,
                    json!({
                        "workload_id":"dashboard", "expected_workload_revision":1
                    }),
                ),
            )
            .unwrap();
        assert_eq!(stale["disposition"], "conflict");
        assert_eq!(
            workloads
                .snapshot()
                .desired(&WorkloadId::parse("dashboard").unwrap())
                .unwrap()
                .phase,
            crate::workload::DesiredPhase::Stopped
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn real_unix_listener_uses_session_authority_before_composed_services() {
        let dir = temp_dir();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.join("broker.sock");
        let listener = Arc::new(
            crate::broker_listener::BrokerListener::bind(&socket, Duration::from_secs(2)).unwrap(),
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let sessions = crate::app_session::SessionAuthority::new(SessionRegistry::default());
        let leases = Arc::new(Mutex::new(
            crate::ozmafs::DurableOpenLeaseManager::open(dir.join("ozmafs-leases"), 16).unwrap(),
        ));
        let residency_cache =
            Arc::new(Mutex::new(LocalResidencyCache::new(1024, 512, 16).unwrap()));
        let collaboration_sessions = Arc::new(Mutex::new(CollaborationSessions::new(16).unwrap()));
        sessions
            .attach_durable_open_leases(Arc::clone(&leases))
            .unwrap();
        sessions
            .attach_residency_cache(Arc::clone(&residency_cache))
            .unwrap();
        sessions
            .attach_collaboration_sessions(Arc::clone(&collaboration_sessions))
            .unwrap();
        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![
                    Operation::SettingsGet,
                    Operation::SettingsPut,
                    Operation::OzmaFsGet,
                    Operation::OzmaFsPut,
                    Operation::OzmaFsOpen,
                    Operation::OzmaFsRead,
                    Operation::OzmaFsRenew,
                    Operation::OzmaFsRelease,
                    Operation::OzmaFsWarm,
                    Operation::OzmaFsResidencyRead,
                    Operation::OzmaFsResidencyRelease,
                    Operation::OzmaFsResidencyRenew,
                    Operation::OzmaFsSessionOpen,
                    Operation::OzmaFsSessionJoin,
                    Operation::OzmaFsSessionPropose,
                    Operation::OzmaFsSessionObserve,
                    Operation::OzmaFsSessionObservePayloads,
                    Operation::OzmaFsSessionRevoke,
                    Operation::OzmaFsSessionClose,
                ],
            )
            .unwrap();

        let server_listener = Arc::clone(&listener);
        let server_shutdown = Arc::clone(&shutdown);
        let mut server_sessions = sessions.clone();
        let server_leases = Arc::clone(&leases);
        let server_residency_cache = Arc::clone(&residency_cache);
        let server_collaboration_sessions = Arc::clone(&collaboration_sessions);
        let server_dir = dir.clone();
        let server = thread::spawn(move || {
            let mut workloads =
                LocalWorkloadStore::open(server_dir.join("workloads.json")).unwrap();
            let mut settings =
                PrivateSettingsStore::open(server_dir.join("settings.json")).unwrap();
            let mut item_store = LocalItemStore::open(server_dir.join("ozmafs-items")).unwrap();
            let beta_owner = format!("owner-{:x}", Sha256::digest("app.beta".as_bytes()));
            let alpha_owner = format!("owner-{:x}", Sha256::digest("app.alpha".as_bytes()));
            item_store
                .put(&beta_owner, "private", "beta-seed", 0, b"beta secret")
                .unwrap();
            item_store
                .put(&alpha_owner, "doc-two", "alpha-seed", 0, b"alpha second")
                .unwrap();
            item_store
                .create_file_entry(&beta_owner, "/notes/private", "private", false)
                .unwrap();
            item_store
                .create_file_entry(&alpha_owner, "/notes/doc-two", "doc-two", false)
                .unwrap();
            item_store
                .create_file_entry(&alpha_owner, "/notes/doc-two-alias", "doc-two", false)
                .unwrap();
            let mut services = BrokerServices::<AppSessionContext, _, _>::new(
                &mut workloads,
                policy(),
                &mut settings,
                policy(),
            )
            .with_item_store(&mut item_store)
            .with_open_leases(server_leases)
            .with_residency_cache(server_residency_cache)
            .with_collaboration_sessions(server_collaboration_sessions);
            server_listener.run(&server_shutdown, &mut server_sessions, &mut services)
        });

        let put = listener_rpc(
            &socket,
            &request(
                "listener-settings-put",
                Operation::SettingsPut,
                json!({"key":"theme","value":"dark","expected_revision":0}),
            ),
        );
        assert!(
            put.get("Ok").is_some(),
            "unexpected settings response: {put}"
        );

        let get = listener_rpc(
            &socket,
            &request(
                "listener-settings-get",
                Operation::SettingsGet,
                json!({"key":"theme"}),
            ),
        );
        assert_eq!(get["Ok"]["value"], "dark");

        let item_put = listener_rpc(
            &socket,
            &request(
                "listener-item-put",
                Operation::OzmaFsPut,
                json!({"item":"doc","bytes":[111,107],"expected_revision":0}),
            ),
        );
        assert_eq!(item_put["Ok"]["revision"], 3);
        let item_put_replay = listener_rpc(
            &socket,
            &request(
                "listener-item-put",
                Operation::OzmaFsPut,
                json!({"item":"doc","bytes":[111,107],"expected_revision":0}),
            ),
        );
        assert_eq!(item_put_replay, item_put);
        let item_conflict = listener_rpc(
            &socket,
            &request(
                "listener-item-conflict",
                Operation::OzmaFsPut,
                json!({"item":"doc","bytes":[110,111],"expected_revision":0}),
            ),
        );
        assert_eq!(
            item_conflict["Ok"]["outcome"]["conflict"]["current_revision"],
            3
        );
        let item_get = listener_rpc(
            &socket,
            &request(
                "listener-item-get",
                Operation::OzmaFsGet,
                json!({"item":"doc"}),
            ),
        );
        assert_eq!(item_get["Ok"]["bytes"], json!([111, 107]));

        let session_open = listener_rpc(
            &socket,
            &request(
                "listener-collab-open",
                Operation::OzmaFsSessionOpen,
                json!({"item":"doc","coordination":"direct","ttl_ms":10_000}),
            ),
        );
        assert_eq!(session_open["Ok"]["descriptor"]["initial_revision"], 3);
        let collab_token = session_open["Ok"]["token"].clone();
        let mut beta_session_context = context("app.alpha", "dashboard-beta");
        beta_session_context.settings = None;
        let beta_session_ops = vec![
            Operation::OzmaFsSessionJoin,
            Operation::OzmaFsSessionPropose,
            Operation::OzmaFsSessionObserve,
        ];
        sessions
            .bind_verified(
                current_peer(),
                beta_session_context.clone(),
                beta_session_ops.clone(),
            )
            .unwrap();
        let session_join = listener_rpc(
            &socket,
            &request(
                "listener-collab-join",
                Operation::OzmaFsSessionJoin,
                json!({"token":collab_token.clone(),"role":"editor"}),
            ),
        );
        assert_eq!(session_join["Ok"]["initial_revision"], 3);
        assert_eq!(session_join["Ok"]["observation_position"], 2);

        sessions
            .bind_verified(
                current_peer(),
                beta_session_context.clone(),
                vec![Operation::OzmaFsSessionObserve],
            )
            .unwrap();
        let propose_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-collab-propose-no-grant",
                Operation::OzmaFsSessionPropose,
                json!({"token":collab_token.clone(),"bytes":[98,101,116,97]}),
            ),
        );
        assert_eq!(propose_without_grant["Err"], "denied");

        let mut other_owner_context = context("app.other", "dashboard-other");
        other_owner_context.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                other_owner_context,
                vec![Operation::OzmaFsSessionJoin],
            )
            .unwrap();
        let cross_owner_join = listener_rpc(
            &socket,
            &request(
                "listener-collab-cross-owner",
                Operation::OzmaFsSessionJoin,
                json!({"token":collab_token.clone(),"role":"editor"}),
            ),
        );
        assert_eq!(cross_owner_join["Err"], "denied");

        sessions
            .bind_verified(
                current_peer(),
                beta_session_context.clone(),
                beta_session_ops.clone(),
            )
            .unwrap();
        let accepted_edit = listener_rpc(
            &socket,
            &request(
                "listener-collab-propose",
                Operation::OzmaFsSessionPropose,
                json!({"token":collab_token.clone(),"bytes":[98,101,116,97]}),
            ),
        );
        assert_eq!(accepted_edit["Ok"]["session_only"], true);
        assert!(accepted_edit["Ok"].get("payload_hex").is_none());
        let session_observe = listener_rpc(
            &socket,
            &request(
                "listener-collab-observe",
                Operation::OzmaFsSessionObserve,
                json!({"token":collab_token.clone(),"after_sequence":0,"limit":16}),
            ),
        );
        assert_eq!(session_observe["Ok"]["events"].as_array().unwrap().len(), 2);
        assert!(session_observe["Ok"]["events"][1]["kind"]["edit"]
            .get("payload_hex")
            .is_none());
        let payload_observe_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-collab-payload-observe-no-grant",
                Operation::OzmaFsSessionObservePayloads,
                json!({"token":collab_token.clone(),"after_sequence":0,"limit":16}),
            ),
        );
        assert_eq!(payload_observe_without_grant["Err"], "denied");
        sessions
            .bind_verified(
                current_peer(),
                beta_session_context.clone(),
                vec![
                    Operation::OzmaFsSessionObserve,
                    Operation::OzmaFsSessionObservePayloads,
                ],
            )
            .unwrap();
        let payload_observe = listener_rpc(
            &socket,
            &request(
                "listener-collab-payload-observe",
                Operation::OzmaFsSessionObservePayloads,
                json!({"token":collab_token.clone(),"after_sequence":0,"limit":16}),
            ),
        );
        assert_eq!(
            payload_observe["Ok"]["events"][1]["kind"]["edit"]["payload_hex"],
            "62657461"
        );

        let mut alpha_collaboration_context = context("app.alpha", "dashboard-alpha");
        alpha_collaboration_context.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                alpha_collaboration_context.clone(),
                vec![
                    Operation::OzmaFsGet,
                    Operation::OzmaFsSessionRevoke,
                    Operation::OzmaFsSessionClose,
                    Operation::OzmaFsSessionOpen,
                ],
            )
            .unwrap();
        let no_publication = listener_rpc(
            &socket,
            &request(
                "listener-collab-no-publication",
                Operation::OzmaFsGet,
                json!({"item":"doc","revision":3}),
            ),
        );
        assert_eq!(no_publication["Ok"]["bytes"], json!([111, 107]));
        let revoked = listener_rpc(
            &socket,
            &request(
                "listener-collab-revoke",
                Operation::OzmaFsSessionRevoke,
                json!({"token":collab_token.clone(),"participant":"dashboard-beta"}),
            ),
        );
        assert_eq!(revoked["Ok"]["revoked"], true);
        sessions
            .bind_verified(
                current_peer(),
                beta_session_context.clone(),
                vec![Operation::OzmaFsSessionObserve],
            )
            .unwrap();
        let observe_after_route_revoke = listener_rpc(
            &socket,
            &request(
                "listener-collab-after-route-revoke",
                Operation::OzmaFsSessionObserve,
                json!({"token":collab_token,"after_sequence":0,"limit":16}),
            ),
        );
        assert_eq!(observe_after_route_revoke["Err"], "denied");

        sessions
            .bind_verified(
                current_peer(),
                alpha_collaboration_context.clone(),
                vec![Operation::OzmaFsSessionOpen, Operation::OzmaFsSessionClose],
            )
            .unwrap();
        let host_revoke_open = listener_rpc(
            &socket,
            &request(
                "listener-collab-revocation-hook-open",
                Operation::OzmaFsSessionOpen,
                json!({"item":"doc","coordination":"arbitrated","ttl_ms":10_000}),
            ),
        );
        let host_revoke_token = host_revoke_open["Ok"]["token"].clone();
        sessions
            .bind_verified(
                current_peer(),
                beta_session_context.clone(),
                beta_session_ops.clone(),
            )
            .unwrap();
        let host_revoke_join = listener_rpc(
            &socket,
            &request(
                "listener-collab-revocation-hook-join",
                Operation::OzmaFsSessionJoin,
                json!({"token":host_revoke_token.clone(),"role":"editor"}),
            ),
        );
        assert_eq!(host_revoke_join["Ok"]["item"], "doc");
        sessions.revoke_pid(current_peer().pid).unwrap();
        sessions
            .bind_verified(
                current_peer(),
                beta_session_context,
                vec![Operation::OzmaFsSessionPropose],
            )
            .unwrap();
        let propose_after_app_revoke = listener_rpc(
            &socket,
            &request(
                "listener-collab-after-app-revoke",
                Operation::OzmaFsSessionPropose,
                json!({"token":host_revoke_token.clone(),"bytes":[120]}),
            ),
        );
        assert_eq!(propose_after_app_revoke["Err"], "denied");
        sessions
            .bind_verified(
                current_peer(),
                alpha_collaboration_context,
                vec![Operation::OzmaFsSessionClose],
            )
            .unwrap();
        let host_close = listener_rpc(
            &socket,
            &request(
                "listener-collab-close",
                Operation::OzmaFsSessionClose,
                json!({"token":host_revoke_token}),
            ),
        );
        assert_eq!(host_close["Ok"]["closed"], true);

        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![
                    Operation::SettingsGet,
                    Operation::OzmaFsWarm,
                    Operation::OzmaFsResidencyRead,
                    Operation::OzmaFsResidencyRelease,
                    Operation::OzmaFsResidencyRenew,
                ],
            )
            .unwrap();
        let residency_warm = listener_rpc(
            &socket,
            &request(
                "listener-residency-warm",
                Operation::OzmaFsWarm,
                json!({
                    "items":[{"item":"doc","revision":null}],
                    "ttl_ms":5000,
                    "request_byte_limit":128
                }),
            ),
        );
        assert_eq!(residency_warm["Ok"]["ready_bytes"], 2);
        assert_eq!(residency_warm["Ok"]["results"][0]["ready"], true);
        let residency_token = residency_warm["Ok"]["token"].clone();
        let residency_read = listener_rpc(
            &socket,
            &request(
                "listener-residency-read",
                Operation::OzmaFsResidencyRead,
                json!({"token":residency_token.clone(),"item":"doc"}),
            ),
        );
        assert_eq!(residency_read["Ok"]["bytes"], json!([111, 107]));
        let residency_renew = listener_rpc(
            &socket,
            &request(
                "listener-residency-renew",
                Operation::OzmaFsResidencyRenew,
                json!({"token":residency_token.clone(),"ttl_ms":20000}),
            ),
        );
        assert!(
            residency_renew["Ok"]["deadline_ms"].is_number(),
            "renew response was {residency_renew}"
        );

        let mut beta_cache_context = context("app.beta", "dashboard-beta");
        beta_cache_context.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                beta_cache_context,
                vec![
                    Operation::OzmaFsResidencyRead,
                    Operation::OzmaFsResidencyRenew,
                ],
            )
            .unwrap();
        let cross_owner_residency = listener_rpc(
            &socket,
            &request(
                "listener-residency-cross-owner",
                Operation::OzmaFsResidencyRead,
                json!({"token":residency_token.clone(),"item":"doc"}),
            ),
        );
        assert_eq!(cross_owner_residency["Err"], "denied");
        let cross_owner_renewal = listener_rpc(
            &socket,
            &request(
                "listener-residency-cross-owner-renew",
                Operation::OzmaFsResidencyRenew,
                json!({"token":residency_token.clone(),"ttl_ms":20000}),
            ),
        );
        assert_eq!(cross_owner_renewal["Err"], "denied");
        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![Operation::SettingsGet, Operation::OzmaFsResidencyRead],
            )
            .unwrap();
        let renewal_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-residency-renew-without-grant",
                Operation::OzmaFsResidencyRenew,
                json!({"token":residency_token.clone(),"ttl_ms":20000}),
            ),
        );
        assert_eq!(renewal_without_grant["Err"], "denied");
        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![Operation::SettingsGet, Operation::OzmaFsResidencyRelease],
            )
            .unwrap();
        let residency_release = listener_rpc(
            &socket,
            &request(
                "listener-residency-release",
                Operation::OzmaFsResidencyRelease,
                json!({"token":residency_token}),
            ),
        );
        assert_eq!(residency_release["Ok"]["released"], true);

        let snapshot_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-snapshot-no-grant",
                Operation::OzmaFsSnapshot,
                json!({"cursor":null,"limit":128}),
            ),
        );
        assert_eq!(snapshot_without_grant["Err"], "denied");

        let index_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-index-no-grant",
                Operation::OzmaFsIndexQuery,
                json!({"prefix":"doc","cursor":null,"limit":8}),
            ),
        );
        assert_eq!(index_without_grant["Err"], "denied");
        let entry_lookup_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-entry-lookup-no-grant",
                Operation::OzmaFsEntryLookup,
                json!({"path":"/notes/doc-two"}),
            ),
        );
        assert_eq!(entry_lookup_without_grant["Err"], "denied");
        let entry_feed_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-entry-feed-no-grant",
                Operation::OzmaFsEntryFeed,
                json!({"cursor":null,"limit":8}),
            ),
        );
        assert_eq!(entry_feed_without_grant["Err"], "denied");
        let entry_snapshot_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-entry-snapshot-no-grant",
                Operation::OzmaFsEntrySnapshot,
                json!({"cursor":null,"limit":8}),
            ),
        );
        assert_eq!(entry_snapshot_without_grant["Err"], "denied");

        let mut alpha_view_context = context("app.alpha", "dashboard-alpha");
        alpha_view_context.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                alpha_view_context,
                vec![
                    Operation::OzmaFsSnapshot,
                    Operation::OzmaFsCommittedFeed,
                    Operation::OzmaFsIndexQuery,
                    Operation::OzmaFsEntryLookup,
                    Operation::OzmaFsEntryFeed,
                    Operation::OzmaFsEntrySnapshot,
                    Operation::OzmaFsPut,
                ],
            )
            .unwrap();
        let warm_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-residency-warm-no-grant",
                Operation::OzmaFsWarm,
                json!({
                    "items":[{"item":"doc","revision":null}],
                    "ttl_ms":5000,
                    "request_byte_limit":128
                }),
            ),
        );
        assert_eq!(warm_without_grant["Err"], "denied");
        let alpha_snapshot = listener_rpc(
            &socket,
            &request(
                "listener-alpha-snapshot",
                Operation::OzmaFsSnapshot,
                json!({"cursor":null,"limit":128}),
            ),
        );
        assert_eq!(alpha_snapshot["Ok"]["entries"].as_array().unwrap().len(), 2);
        assert_eq!(alpha_snapshot["Ok"]["entries"][0]["item"], "doc");
        let alpha_feed = listener_rpc(
            &socket,
            &request(
                "listener-alpha-feed",
                Operation::OzmaFsCommittedFeed,
                json!({"after_sequence":0,"limit":128}),
            ),
        );
        assert_eq!(alpha_feed["Ok"]["entries"].as_array().unwrap().len(), 2);
        assert_eq!(alpha_feed["Ok"]["entries"][0]["item"], "doc-two");
        let alpha_index = listener_rpc(
            &socket,
            &request(
                "listener-alpha-index",
                Operation::OzmaFsIndexQuery,
                json!({"prefix":"doc","cursor":null,"limit":1}),
            ),
        );
        assert_eq!(alpha_index["Ok"]["entries"].as_array().unwrap().len(), 1);
        assert!(alpha_index["Ok"]["coverage_complete"].as_bool().unwrap());
        assert_eq!(alpha_index["Ok"]["entries"][0]["item"], "doc");
        let alpha_index_cursor = alpha_index["Ok"]["next"].clone();
        assert!(!alpha_index_cursor.is_null());
        let alpha_entry = listener_rpc(
            &socket,
            &request(
                "listener-alpha-entry-lookup",
                Operation::OzmaFsEntryLookup,
                json!({"path":"/notes/doc-two"}),
            ),
        );
        assert_eq!(alpha_entry["Ok"]["path"], "/notes/doc-two");
        assert_eq!(alpha_entry["Ok"]["item"], "doc-two");
        assert!(alpha_entry["Ok"]["item_revision"].is_number());
        assert!(alpha_entry["Ok"].get("bytes").is_none());
        let alpha_entry_feed = listener_rpc(
            &socket,
            &request(
                "listener-alpha-entry-feed",
                Operation::OzmaFsEntryFeed,
                json!({"cursor":null,"limit":1}),
            ),
        );
        assert_eq!(
            alpha_entry_feed["Ok"]["entries"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            alpha_entry_feed["Ok"]["entries"][0]["path"],
            "/notes/doc-two"
        );
        let alpha_entry_cursor = alpha_entry_feed["Ok"]["next"].clone();
        assert!(!alpha_entry_cursor.is_null());
        let alpha_entry_feed_next = listener_rpc(
            &socket,
            &request(
                "listener-alpha-entry-feed-next",
                Operation::OzmaFsEntryFeed,
                json!({"cursor":alpha_entry_cursor.clone(),"limit":1}),
            ),
        );
        assert_eq!(
            alpha_entry_feed_next["Ok"]["entries"][0]["path"],
            "/notes/doc-two-alias"
        );
        assert!(alpha_entry_feed_next["Ok"]["next"].is_null());
        let alpha_entry_snapshot = listener_rpc(
            &socket,
            &request(
                "listener-alpha-entry-snapshot",
                Operation::OzmaFsEntrySnapshot,
                json!({"cursor":null,"limit":1}),
            ),
        );
        assert_eq!(
            alpha_entry_snapshot["Ok"]["entries"][0]["path"],
            "/notes/doc-two"
        );
        let snapshot_cursor = alpha_entry_snapshot["Ok"]["next"].clone();
        let alpha_entry_snapshot_next = listener_rpc(
            &socket,
            &request(
                "listener-alpha-entry-snapshot-next",
                Operation::OzmaFsEntrySnapshot,
                json!({"cursor":snapshot_cursor,"limit":1}),
            ),
        );
        assert_eq!(
            alpha_entry_snapshot_next["Ok"]["entries"][0]["path"],
            "/notes/doc-two-alias"
        );
        let observe_without_grant = listener_rpc(
            &socket,
            &request(
                "listener-observe-no-grant",
                Operation::OzmaFsObserve,
                json!({"token":{"lease_id":"bogus","incarnation":"bogus"},"limit":1}),
            ),
        );
        assert_eq!(observe_without_grant["Err"], "denied");
        let oversized_page = listener_rpc(
            &socket,
            &request(
                "listener-oversized-page",
                Operation::OzmaFsSnapshot,
                json!({"cursor":null,"limit":129}),
            ),
        );
        assert_eq!(oversized_page["Err"], "invalid_request");
        let caller_owner = listener_rpc(
            &socket,
            &request(
                "listener-caller-owner",
                Operation::OzmaFsSnapshot,
                json!({"owner":"app.beta","cursor":null,"limit":1}),
            ),
        );
        assert_eq!(caller_owner["Err"], "invalid_request");
        let get_without_get_grant = listener_rpc(
            &socket,
            &request(
                "listener-get-with-view-only-grant",
                Operation::OzmaFsGet,
                json!({"item":"private"}),
            ),
        );
        assert_eq!(get_without_get_grant["Err"], "denied");

        let mut beta_view_context = context("app.beta", "dashboard-beta");
        beta_view_context.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                beta_view_context,
                vec![
                    Operation::OzmaFsSnapshot,
                    Operation::OzmaFsCommittedFeed,
                    Operation::OzmaFsIndexQuery,
                    Operation::OzmaFsEntryLookup,
                    Operation::OzmaFsEntryFeed,
                    Operation::OzmaFsEntrySnapshot,
                ],
            )
            .unwrap();
        let beta_snapshot = listener_rpc(
            &socket,
            &request(
                "listener-beta-snapshot",
                Operation::OzmaFsSnapshot,
                json!({"cursor":null,"limit":128}),
            ),
        );
        assert_eq!(beta_snapshot["Ok"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(beta_snapshot["Ok"]["entries"][0]["item"], "private");
        let beta_feed = listener_rpc(
            &socket,
            &request(
                "listener-beta-feed",
                Operation::OzmaFsCommittedFeed,
                json!({"after_sequence":0,"limit":128}),
            ),
        );
        assert_eq!(beta_feed["Ok"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(beta_feed["Ok"]["entries"][0]["item"], "private");
        let beta_index = listener_rpc(
            &socket,
            &request(
                "listener-beta-index",
                Operation::OzmaFsIndexQuery,
                json!({"prefix":"doc","cursor":null,"limit":8}),
            ),
        );
        assert_eq!(beta_index["Ok"]["entries"].as_array().unwrap().len(), 0);
        assert!(beta_index["Ok"]["next"].is_null());
        let beta_entry = listener_rpc(
            &socket,
            &request(
                "listener-beta-entry-lookup",
                Operation::OzmaFsEntryLookup,
                json!({"path":"/notes/private"}),
            ),
        );
        assert_eq!(beta_entry["Ok"]["item"], "private");
        let beta_foreign_cursor = listener_rpc(
            &socket,
            &request(
                "listener-beta-entry-foreign-cursor",
                Operation::OzmaFsEntryFeed,
                json!({"cursor":alpha_entry_cursor,"limit":1}),
            ),
        );
        assert_eq!(beta_foreign_cursor["Err"], "invalid_request");
        let beta_cross_owner_entry = listener_rpc(
            &socket,
            &request(
                "listener-beta-cross-owner-entry-lookup",
                Operation::OzmaFsEntryLookup,
                json!({"path":"/notes/doc-two"}),
            ),
        );
        assert_eq!(beta_cross_owner_entry["Err"], "not_found");

        sessions
            .bind_verified(
                current_peer(),
                {
                    let mut alpha = context("app.alpha", "dashboard-alpha");
                    alpha.settings = None;
                    alpha
                },
                vec![Operation::OzmaFsPut, Operation::OzmaFsIndexQuery],
            )
            .unwrap();
        let alpha_new_item = listener_rpc(
            &socket,
            &request(
                "listener-alpha-index-stale-commit",
                Operation::OzmaFsPut,
                json!({"item":"doc-three","bytes":[110,101,119],"expected_revision":0}),
            ),
        );
        assert!(alpha_new_item.get("Ok").is_some());
        let stale_index_cursor = listener_rpc(
            &socket,
            &request(
                "listener-alpha-index-stale-cursor",
                Operation::OzmaFsIndexQuery,
                json!({"prefix":"doc","cursor":alpha_index_cursor,"limit":1}),
            ),
        );
        assert_eq!(stale_index_cursor["Err"], "invalid_request");

        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![
                    Operation::SettingsGet,
                    Operation::SettingsPut,
                    Operation::OzmaFsGet,
                    Operation::OzmaFsPut,
                    Operation::OzmaFsOpen,
                    Operation::OzmaFsRead,
                    Operation::OzmaFsRenew,
                    Operation::OzmaFsRelease,
                    Operation::OzmaFsObserve,
                ],
            )
            .unwrap();
        let opened = listener_rpc(
            &socket,
            &request(
                "listener-item-open",
                Operation::OzmaFsOpen,
                json!({"item":"doc","mode":"pinned","ttl_ms":5000}),
            ),
        );
        assert_eq!(opened["Ok"]["bytes"], json!([111, 107]));
        let token = opened["Ok"]["token"].clone();
        let lease_read = listener_rpc(
            &socket,
            &request(
                "listener-item-read",
                Operation::OzmaFsRead,
                json!({"token":token}),
            ),
        );
        assert_eq!(lease_read["Ok"]["bytes"], json!([111, 107]));
        let renewed = listener_rpc(
            &socket,
            &request(
                "listener-item-renew",
                Operation::OzmaFsRenew,
                json!({"token":token,"ttl_ms":5000}),
            ),
        );
        assert!(renewed.get("Ok").is_some());
        let released = listener_rpc(
            &socket,
            &request(
                "listener-item-release",
                Operation::OzmaFsRelease,
                json!({"token":token}),
            ),
        );
        assert_eq!(released["Ok"]["released"], true);
        let stale = listener_rpc(
            &socket,
            &request(
                "listener-item-stale",
                Operation::OzmaFsRead,
                json!({"token":token}),
            ),
        );
        assert_eq!(stale["Err"], "not_found");
        let expiring = listener_rpc(
            &socket,
            &request(
                "listener-item-open-expiring",
                Operation::OzmaFsOpen,
                json!({"item":"doc","mode":"pinned","ttl_ms":1}),
            ),
        );
        let expiring_token = expiring["Ok"]["token"].clone();
        thread::sleep(Duration::from_millis(5));
        let expired = listener_rpc(
            &socket,
            &request(
                "listener-item-expired",
                Operation::OzmaFsRead,
                json!({"token":expiring_token}),
            ),
        );
        assert_eq!(expired["Err"], "not_found");

        let following = listener_rpc(
            &socket,
            &request(
                "listener-item-open-following",
                Operation::OzmaFsOpen,
                json!({"item":"doc","mode":"following","ttl_ms":5000}),
            ),
        )["Ok"]["token"]
            .clone();
        assert!(listener_rpc(
            &socket,
            &request(
                "listener-item-following-write-one",
                Operation::OzmaFsPut,
                json!({"item":"doc","bytes":[66],"expected_revision":3}),
            ),
        )
        .get("Ok")
        .is_some());
        assert!(listener_rpc(
            &socket,
            &request(
                "listener-item-following-write-two",
                Operation::OzmaFsPut,
                json!({"item":"doc","bytes":[67],"expected_revision":5}),
            ),
        )
        .get("Ok")
        .is_some());
        let before_observe = listener_rpc(
            &socket,
            &request(
                "listener-item-following-read-before-observe",
                Operation::OzmaFsRead,
                json!({"token":following}),
            ),
        );
        assert_eq!(before_observe["Ok"]["bytes"], json!([111, 107]));
        let observe_request = request(
            "listener-observe-first",
            Operation::OzmaFsObserve,
            json!({"token":following,"limit":1}),
        );
        let observed_first = listener_rpc(&socket, &observe_request);
        assert_eq!(observed_first["Ok"]["changes"].as_array().unwrap().len(), 1);
        assert_eq!(observed_first["Ok"]["changes"][0]["revision"], 5);
        assert_eq!(observed_first["Ok"]["position"], 5);
        assert_eq!(observed_first["Ok"]["has_more"], true);
        assert_eq!(listener_rpc(&socket, &observe_request), observed_first);
        let changed_observe_body = listener_rpc(
            &socket,
            &request(
                "listener-observe-first",
                Operation::OzmaFsObserve,
                json!({"token":following,"limit":2}),
            ),
        );
        assert_eq!(changed_observe_body["Err"], "conflict");
        let after_first_observe = listener_rpc(
            &socket,
            &request(
                "listener-item-following-read-after-first-observe",
                Operation::OzmaFsRead,
                json!({"token":following}),
            ),
        );
        assert_eq!(after_first_observe["Ok"]["bytes"], json!([66]));
        let observed_second = listener_rpc(
            &socket,
            &request(
                "listener-observe-second",
                Operation::OzmaFsObserve,
                json!({"token":following,"limit":1}),
            ),
        );
        assert_eq!(observed_second["Ok"]["changes"][0]["revision"], 6);
        assert_eq!(observed_second["Ok"]["has_more"], false);
        let after_second_observe = listener_rpc(
            &socket,
            &request(
                "listener-item-following-read-after-second-observe",
                Operation::OzmaFsRead,
                json!({"token":following}),
            ),
        );
        assert_eq!(after_second_observe["Ok"]["bytes"], json!([67]));

        let oversized_item = listener_rpc(
            &socket,
            &request(
                "listener-item-oversized",
                Operation::OzmaFsPut,
                json!({
                    "item":"too-large",
                    "bytes":vec![0; MAX_BROKER_ITEM_BYTES + 1],
                    "expected_revision":0
                }),
            ),
        );
        assert_eq!(oversized_item["Err"], "resource_exhausted");
        let malformed_item = listener_rpc(
            &socket,
            &request(
                "listener-item-malformed",
                Operation::OzmaFsGet,
                json!({"item":"doc","owner":"app.alpha"}),
            ),
        );
        assert_eq!(malformed_item["Err"], "invalid_request");

        let mut beta_context = context("app.beta", "dashboard-beta");
        beta_context.settings = None;
        sessions
            .bind_verified(current_peer(), beta_context, vec![Operation::OzmaFsGet])
            .unwrap();
        let cross_owner = listener_rpc(
            &socket,
            &request(
                "listener-cross-owner-get",
                Operation::OzmaFsGet,
                json!({"item":"doc"}),
            ),
        );
        assert_eq!(cross_owner["Err"], "not_found");

        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![
                    Operation::SettingsGet,
                    Operation::OzmaFsOpen,
                    Operation::OzmaFsRead,
                ],
            )
            .unwrap();
        let owner_token = listener_rpc(
            &socket,
            &request(
                "listener-owner-open",
                Operation::OzmaFsOpen,
                json!({"item":"doc","mode":"pinned","ttl_ms":5000}),
            ),
        )["Ok"]["token"]
            .clone();
        sessions
            .bind_verified(
                current_peer(),
                context("app.beta", "dashboard-beta"),
                vec![
                    Operation::SettingsGet,
                    Operation::OzmaFsRead,
                    Operation::OzmaFsObserve,
                ],
            )
            .unwrap();
        let wrong_owner = listener_rpc(
            &socket,
            &request(
                "listener-owner-mismatch",
                Operation::OzmaFsRead,
                json!({"token":owner_token}),
            ),
        );
        assert_eq!(wrong_owner["Err"], "denied");
        let wrong_observe_owner = listener_rpc(
            &socket,
            &request(
                "listener-observe-owner-mismatch",
                Operation::OzmaFsObserve,
                json!({"token":following,"limit":1}),
            ),
        );
        assert_eq!(wrong_observe_owner["Err"], "denied");

        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![
                    Operation::SettingsGet,
                    Operation::OzmaFsOpen,
                    Operation::OzmaFsRead,
                    Operation::OzmaFsWarm,
                ],
            )
            .unwrap();
        let revoke_token = listener_rpc(
            &socket,
            &request(
                "listener-revoke-open",
                Operation::OzmaFsOpen,
                json!({"item":"doc","mode":"pinned","ttl_ms":5000}),
            ),
        )["Ok"]["token"]
            .clone();
        let residency_revoke_token = listener_rpc(
            &socket,
            &request(
                "listener-residency-revoke-warm",
                Operation::OzmaFsWarm,
                json!({
                    "items":[{"item":"doc","revision":null}],
                    "ttl_ms":5000,
                    "request_byte_limit":128
                }),
            ),
        )["Ok"]["token"]
            .clone();
        sessions.revoke_pid(current_peer().pid).unwrap();
        assert_eq!(
            crate::broker::RequestAuthorizer::preflight(&mut sessions.clone(), current_peer()),
            Err(BrokerFault::Denied)
        );
        assert!(leases.lock().unwrap().session_revoked("dashboard-alpha"));
        assert!(!revoke_token["lease_id"].as_str().unwrap().is_empty());
        assert_eq!(residency_cache.lock().unwrap().active_lease_count(), 0);

        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "dashboard-alpha"),
                vec![
                    Operation::SettingsGet,
                    Operation::OzmaFsObserve,
                    Operation::OzmaFsResidencyRead,
                ],
            )
            .unwrap();
        let observe_after_session_revoke = listener_rpc(
            &socket,
            &request(
                "listener-observe-first",
                Operation::OzmaFsObserve,
                json!({"token":following,"limit":1}),
            ),
        );
        assert_eq!(observe_after_session_revoke["Err"], "not_found");
        let residency_read_after_revoke = listener_rpc(
            &socket,
            &request(
                "listener-residency-read-after-revoke",
                Operation::OzmaFsResidencyRead,
                json!({"token":residency_revoke_token,"item":"doc"}),
            ),
        );
        assert_eq!(residency_read_after_revoke["Err"], "denied");
        let item_denied = listener_rpc(
            &socket,
            &request(
                "listener-item-denied",
                Operation::OzmaFsGet,
                json!({"item":"doc"}),
            ),
        );
        assert_eq!(item_denied["Err"], "denied");

        let denied = listener_rpc(
            &socket,
            &request("listener-workload-get", Operation::WorkloadGet, json!({})),
        );
        assert_eq!(denied["Err"], "denied");

        // Keep one lease active over a broker restart. The durable journal
        // advances incarnation and records it as invalidated, never restored.
        sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "restart-instance"),
                vec![
                    Operation::SettingsGet,
                    Operation::OzmaFsOpen,
                    Operation::OzmaFsRead,
                ],
            )
            .unwrap();
        let restart_token = listener_rpc(
            &socket,
            &request(
                "listener-restart-open",
                Operation::OzmaFsOpen,
                json!({"item":"doc","mode":"pinned","ttl_ms":5000}),
            ),
        )["Ok"]["token"]
            .clone();

        shutdown.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        drop(listener);

        drop(sessions);
        drop(leases);
        let leases = Arc::new(Mutex::new(
            crate::ozmafs::DurableOpenLeaseManager::open(dir.join("ozmafs-leases"), 16).unwrap(),
        ));
        assert_eq!(leases.lock().unwrap().invalidated_on_restart_count(), 1);
        let restart_socket = dir.join("broker-restarted.sock");
        let restart_listener = Arc::new(
            crate::broker_listener::BrokerListener::bind(&restart_socket, Duration::from_secs(2))
                .unwrap(),
        );
        let restart_shutdown = Arc::new(AtomicBool::new(false));
        let restart_sessions =
            crate::app_session::SessionAuthority::new(SessionRegistry::default());
        restart_sessions
            .attach_durable_open_leases(Arc::clone(&leases))
            .unwrap();
        restart_sessions
            .bind_verified(
                current_peer(),
                context("app.alpha", "restart-instance"),
                vec![Operation::SettingsGet, Operation::OzmaFsRead],
            )
            .unwrap();
        let serving = Arc::clone(&restart_listener);
        let serving_shutdown = Arc::clone(&restart_shutdown);
        let serving_leases = Arc::clone(&leases);
        let serving_dir = dir.clone();
        let mut serving_sessions = restart_sessions.clone();
        let restarted = thread::spawn(move || {
            let mut workloads =
                LocalWorkloadStore::open(serving_dir.join("workloads.json")).unwrap();
            let mut settings =
                PrivateSettingsStore::open(serving_dir.join("settings.json")).unwrap();
            let mut item_store = LocalItemStore::open(serving_dir.join("ozmafs-items")).unwrap();
            let mut services = BrokerServices::<AppSessionContext, _, _>::new(
                &mut workloads,
                policy(),
                &mut settings,
                policy(),
            )
            .with_item_store(&mut item_store)
            .with_open_leases(serving_leases);
            serving.run(&serving_shutdown, &mut serving_sessions, &mut services)
        });
        let restart_read = listener_rpc(
            &restart_socket,
            &request(
                "listener-restart-stale-read",
                Operation::OzmaFsRead,
                json!({"token":restart_token}),
            ),
        );
        assert_eq!(restart_read["Err"], "not_found");
        restart_shutdown.store(true, Ordering::Release);
        restarted.join().unwrap().unwrap();
        drop(restart_listener);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn log_routes_are_caller_scoped_grant_checked_and_export_digest_bound() {
        let dir = temp_dir();
        let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(dir.join("settings.json")).unwrap();
        let mut logs = LocalLogStore::open(dir.join("logs"), 8).unwrap();
        let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_log_store(&mut logs);
        let mut sessions = SessionRegistry::default();
        let mut app_a = context("app.alpha", "logger-instance-a");
        app_a.settings = None;
        sessions
            .bind_verified(
                current_peer(),
                app_a,
                vec![
                    Operation::OzmaLogAppend,
                    Operation::OzmaLogAppendSequenced,
                    Operation::OzmaLogHead,
                    Operation::OzmaLogTail,
                    Operation::OzmaLogExport,
                ],
            )
            .unwrap();

        let append = request(
            "log-append-once",
            Operation::OzmaLogAppend,
            json!({"stream":"events","payload":[123,34,111,107,34,58,116,114,117,101,125]}),
        );
        let first = rpc(&mut sessions, &mut handler, &append);
        assert_eq!(first["result"]["Ok"]["sequence"], 1);
        assert_eq!(first["result"]["Ok"]["replayed"], false);
        let replay = rpc(&mut sessions, &mut handler, &append);
        assert_eq!(replay["result"]["Ok"]["sequence"], 1);
        assert_eq!(replay["result"]["Ok"]["replayed"], true);

        let conflict = request(
            "log-append-once",
            Operation::OzmaLogAppend,
            json!({"stream":"events","payload":[98,97,100]}),
        );
        assert_eq!(
            rpc(&mut sessions, &mut handler, &conflict)["result"]["Err"],
            "conflict"
        );

        let head = request(
            "log-head",
            Operation::OzmaLogHead,
            json!({"stream":"events"}),
        );
        assert_eq!(
            rpc(&mut sessions, &mut handler, &head)["result"]["Ok"]["latest_sequence"],
            1
        );
        let sequenced = request(
            "sequenced-log-1",
            Operation::OzmaLogAppendSequenced,
            json!({
                "stream":"events",
                "expected_previous_sequence":1,
                "payload":[123,34,111,107,34,58,116,114,117,101,125]
            }),
        );
        let sequenced_first = rpc(&mut sessions, &mut handler, &sequenced);
        assert_eq!(sequenced_first["result"]["Ok"]["sequence"], 2);
        assert_eq!(sequenced_first["result"]["Ok"]["replayed"], false);
        let sequenced_replay = rpc(&mut sessions, &mut handler, &sequenced);
        assert_eq!(sequenced_replay["result"]["Ok"]["sequence"], 2);
        assert_eq!(sequenced_replay["result"]["Ok"]["replayed"], true);
        let identical_next = request(
            "sequenced-log-2",
            Operation::OzmaLogAppendSequenced,
            json!({
                "stream":"events",
                "expected_previous_sequence":2,
                "payload":[123,34,111,107,34,58,116,114,117,101,125]
            }),
        );
        assert_eq!(
            rpc(&mut sessions, &mut handler, &identical_next)["result"]["Ok"]["sequence"],
            3
        );
        let stale = request(
            "sequenced-log-stale",
            Operation::OzmaLogAppendSequenced,
            json!({
                "stream":"events",
                "expected_previous_sequence":1,
                "payload":[123,34,111,107,34,58,116,114,117,101,125]
            }),
        );
        assert_eq!(
            rpc(&mut sessions, &mut handler, &stale)["result"]["Err"],
            "conflict"
        );
        assert_eq!(
            rpc(&mut sessions, &mut handler, &head)["result"]["Ok"]["latest_sequence"],
            3
        );

        let tail = request(
            "log-tail",
            Operation::OzmaLogTail,
            json!({"stream":"events","after_sequence":0,"limit":4}),
        );
        let tail = rpc(&mut sessions, &mut handler, &tail);
        assert_eq!(tail["result"]["Ok"]["entries"].as_array().unwrap().len(), 3);
        assert_eq!(tail["result"]["Ok"]["entries"][0]["sequence"], 1);

        let export = request(
            "log-export",
            Operation::OzmaLogExport,
            json!({"stream":"events","after_sequence":0,"limit":4}),
        );
        let export = rpc(&mut sessions, &mut handler, &export);
        assert_eq!(export["result"]["Ok"]["records"], 3);
        let exported_bytes = export["result"]["Ok"]["ndjson"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        let exported_digest = hex_digest(&Sha256::digest(&exported_bytes));
        assert_eq!(
            export["result"]["Ok"]["sha256"], exported_digest,
            "export digest covers the exact returned NDJSON bytes"
        );
        assert!(export["result"]["Ok"]["ndjson"]
            .as_str()
            .unwrap()
            .ends_with('\n'));

        drop(handler);
        let mut denied_handler = BrokerServices::<AppSessionContext, _, _>::new(
            &mut workloads,
            policy(),
            &mut settings,
            policy(),
        )
        .with_log_store(&mut logs);
        let mut reader = SessionRegistry::default();
        let mut app_b = context("app.alpha", "logger-instance-b");
        app_b.settings = None;
        reader
            .bind_verified(current_peer(), app_b, vec![Operation::OzmaLogTail])
            .unwrap();
        assert_eq!(
            rpc(&mut reader, &mut denied_handler, &append)["result"]["Err"],
            "denied"
        );
        let isolated_tail = rpc(&mut reader, &mut denied_handler, &tail_request("events"));
        assert_eq!(
            isolated_tail["result"]["Ok"]["entries"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        fs::remove_dir_all(dir).unwrap();
    }

    fn tail_request(stream: &str) -> BrokerRequest {
        request(
            "log-tail-other-app",
            Operation::OzmaLogTail,
            json!({"stream":stream,"after_sequence":0,"limit":4}),
        )
    }
}
