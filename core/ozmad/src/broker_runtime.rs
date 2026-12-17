//! Runtime composition for the local broker.
//!
//! The health operation is authorized by the local owner UID. All app routes
//! require a process-lifetime binding in the durable session registry. This
//! module does not create those bindings; the caller must use the trusted
//! launcher and policy path before enabling app operations.

use crate::admission::StorageReservationScope;
use crate::admission::{
    AdmissionSnapshot, CapacityObservation, EnforcementStrength, LocalAdmissionController,
    MinimumEnforcement, MonotonicClock, ResourceClaim, ResourceDimension,
};
use crate::admitted_workload::WorkloadStorageScopeResolver;
use crate::admitted_workload_service::{
    AdmittedWorkloadPolicy, AdmittedWorkloadService, TrustedAdmissionPolicy,
};
use crate::app_session::{AppSessionContext, SessionAuthority};
use crate::broker::{
    BrokerFault, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, RequestHandler,
};
use crate::broker_services::{
    BrokerServices, ContextPolicy, GenerationManagementAccessPolicy, GenerationManagementScope,
    ItemStoreAccessPolicy, LocalGenerationManagementGrant, SettingsAccessPolicy,
};
use crate::linux_storage_discovery::{
    valid_absolute_mountpoint, LinuxSnapshotStoragePoolProvider, LinuxStorageSnapshotCollector,
    StoragePoolObservationProvider, StoragePoolPolicy,
};
use crate::ozmafs::{DurableOpenLeaseManager, LocalItemStore};
use crate::private_settings::{ManifestSettingsLimits, PrivateSettingsStore};
use crate::workload::{
    BackendKind, LocalWorkloadStore, WorkloadId, WorkloadOwnerId, WorkloadRequirements,
};
use crate::workload_service::WorkloadAccessPolicy;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RUNTIME_DIR: &str = "/run/ozma";
const SOCKET_PATH: &str = "/run/ozma/broker.sock";
const CAPABILITY_CONTROL_SOCKET_PATH: &str = "/run/ozma/capability-control.sock";
pub const WORKLOAD_STORAGE_SCOPE_CONFIG: &str = "/etc/ozma/workload-storage-scopes.json";
pub const STORAGE_POOL_POLICY_CONFIG: &str = "/etc/ozma/storage-pools.json";
const MAX_WORKLOAD_STORAGE_SCOPE_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_STORAGE_POOL_POLICY_CONFIG_BYTES: u64 = 64 * 1024;
const MAX_STORAGE_CLAIM_BYTES: u64 = 1_u64 << 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeContext {
    Health,
    App(Box<AppSessionContext>),
}

/// Adapt a forced-kernel status policy that accepts authenticated app
/// sessions to the runtime context. Health requests are denied and receive no
/// status capability; only the app variant reaches the inner policy.
pub struct RuntimeForcedKernelStatusPolicy<P> {
    inner: P,
    no_grants: Vec<String>,
}

impl<P> RuntimeForcedKernelStatusPolicy<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            no_grants: Vec::new(),
        }
    }
}

/// Development-only mapping offer derived from the checked-in status mapping
/// descriptor and trusted app-session identifiers.
#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
struct RuntimeStatusMappingPolicy {
    service_id: String,
    profile: String,
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
impl crate::mapping_bootstrap_broker::MappingBootstrapPolicy<RuntimeContext>
    for RuntimeStatusMappingPolicy
{
    fn granted_capabilities(&self, context: &RuntimeContext) -> &[String] {
        static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        match context {
            RuntimeContext::App(_) => GRANTS.get_or_init(|| {
                vec![crate::manifest_policy::MAPPING_BOOTSTRAP_CAPABILITY.to_owned()]
            }),
            RuntimeContext::Health => &[],
        }
    }

    fn channel_context(
        &self,
        context: &RuntimeContext,
    ) -> Result<crate::mapping_bootstrap::ChannelContext, BrokerFault> {
        let RuntimeContext::App(app) = context else {
            return Err(BrokerFault::Denied);
        };
        Ok(crate::mapping_bootstrap::ChannelContext {
            fresh: true,
            authenticated: true,
            ordered: true,
            reliable: true,
            bidirectional: true,
            attachment: app.session.clone(),
            service_instance: self.service_id.clone(),
            caller_scope: app.app_instance.clone(),
        })
    }

    fn profile_offer(
        &self,
        _: &RuntimeContext,
    ) -> Result<
        (
            Vec<crate::mapping_bootstrap::ProfileKey>,
            crate::mapping_bootstrap::ProfileKey,
        ),
        BrokerFault,
    > {
        const DESCRIPTOR: &[u8] =
            include_bytes!("../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json");
        if self.profile != "org.ozma.indicators/1" {
            return Err(BrokerFault::Denied);
        }
        let profile = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(DESCRIPTOR);
        Ok((vec![profile], profile))
    }

    fn now_ms(&self, _: &RuntimeContext) -> Result<u64, BrokerFault> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
            .map_err(|_| BrokerFault::Unavailable)
    }
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub struct RuntimeMappingStatusHandler<M, S> {
    mapping: M,
    status: S,
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
impl<M, S> RuntimeMappingStatusHandler<M, S> {
    fn new(mapping: M, status: S) -> Self {
        Self { mapping, status }
    }
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
impl<M, S> RequestHandler<RuntimeContext> for RuntimeMappingStatusHandler<M, S>
where
    M: RequestHandler<RuntimeContext>,
    S: RequestHandler<RuntimeContext>,
{
    fn handle(
        &mut self,
        context: &RuntimeContext,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        if request.operation == Operation::MappingBootstrap {
            self.mapping.handle(context, request)
        } else if request.operation == Operation::StatusRead {
            self.status.handle(context, request)
        } else {
            Err(BrokerFault::Unsupported)
        }
    }
}

impl<P: crate::forced_kernel_status_broker::ForcedKernelStatusPolicy<AppSessionContext>>
    crate::forced_kernel_status_broker::ForcedKernelStatusPolicy<RuntimeContext>
    for RuntimeForcedKernelStatusPolicy<P>
{
    fn granted_capabilities(&self, context: &RuntimeContext) -> &[String] {
        match context {
            RuntimeContext::App(app) => self.inner.granted_capabilities(app),
            RuntimeContext::Health => &self.no_grants,
        }
    }

    fn binding_for(
        &self,
        context: &RuntimeContext,
        requested_profile: &str,
    ) -> Result<crate::forced_kernel_status::StatusBinding, BrokerFault> {
        match context {
            RuntimeContext::App(app) => self.inner.binding_for(app, requested_profile),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn backend_token(
        &self,
        context: &RuntimeContext,
    ) -> Result<Option<crate::forced_kernel_status::BackendToken>, BrokerFault> {
        match context {
            RuntimeContext::App(app) => self.inner.backend_token(app),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }
}

/// Adapt a forced-kernel status source from authenticated app sessions to the
/// runtime context while denying health-context access at every source hook.
pub struct RuntimeForcedKernelStatusSource<S>(S);

impl<S> RuntimeForcedKernelStatusSource<S> {
    pub fn new(inner: S) -> Self {
        Self(inner)
    }
}

/// Validate and adapt the development QUIC source selected by a root-owned
/// policy file. The returned source is intentionally not installed by the
/// default listener: runtime authority and connection composition must be
/// supplied before this can deliver status.
#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub fn load_development_kernel_status_source(
    path: impl Into<std::path::PathBuf>,
    owner_uid: u32,
) -> Result<
    RuntimeForcedKernelStatusSource<
        crate::kernel_quic_status_source::DevelopmentKernelQuicStatusSource,
    >,
    BrokerFault,
> {
    Ok(RuntimeForcedKernelStatusSource::new(
        crate::kernel_quic_status_source::DevelopmentKernelQuicStatusSource::load_root_owned(
            path, owner_uid,
        )?,
    ))
}

#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub fn load_development_kernel_status_components(
    path: impl Into<std::path::PathBuf>,
    owner_uid: u32,
) -> Result<
    (
        RuntimeForcedKernelStatusPolicy<
            crate::kernel_quic_status_source::DevelopmentKernelStatusPolicy,
        >,
        RuntimeForcedKernelStatusSource<
            crate::kernel_quic_status_source::DevelopmentKernelQuicStatusSource,
        >,
    ),
    BrokerFault,
> {
    let path = path.into();
    let source =
        crate::kernel_quic_status_source::DevelopmentKernelQuicStatusSource::load_root_owned(
            path.clone(),
            owner_uid,
        )?;
    let policy = crate::kernel_quic_status_source::DevelopmentKernelStatusPolicy::load_root_owned(
        path, owner_uid,
    )?;
    Ok((
        RuntimeForcedKernelStatusPolicy::new(policy),
        RuntimeForcedKernelStatusSource::new(source),
    ))
}

/// Compose the signed-app MappingBootstrap and forced StatusRead operations
/// behind one session-bound READY gate. The mapping offer is the exact SDK
/// status descriptor checked into this tree; it does not authenticate a peer
/// or establish production transport authority.
#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub fn load_development_mapped_kernel_status_handler(
    path: impl Into<std::path::PathBuf>,
    owner_uid: u32,
) -> Result<impl RequestHandler<RuntimeContext>, BrokerFault> {
    let path = path.into();
    let source =
        crate::kernel_quic_status_source::DevelopmentKernelQuicStatusSource::load_root_owned(
            path.clone(),
            owner_uid,
        )?;
    let policy = crate::kernel_quic_status_source::DevelopmentKernelStatusPolicy::load_root_owned(
        path, owner_uid,
    )?;
    let service_id = policy.service_id().to_owned();
    let profile = policy.profile().to_owned();
    if profile != "org.ozma.indicators/1" {
        return Err(BrokerFault::Denied);
    }
    let ready = crate::mapping_bootstrap_broker::MappingReadyRegistry::default();
    let policy = policy.with_mapping_ready_registry(ready.clone());
    let source = source.with_mapping_ready_registry(ready.clone());
    let status = crate::forced_kernel_status_broker::ForcedKernelStatusBrokerService::with_source(
        RuntimeForcedKernelStatusPolicy::new(policy),
        RuntimeForcedKernelStatusSource::new(source),
        300_000,
    )?;
    let mapping =
        crate::mapping_bootstrap_broker::MappingBootstrapBrokerService::with_ready_registry(
            RuntimeStatusMappingPolicy {
                service_id,
                profile,
            },
            ready,
        );
    Ok(RuntimeMappingStatusHandler::new(mapping, status))
}

/// Compose the real forced-kernel broker policy with an explicitly unavailable
/// source. This is a fail-closed development selection used to verify that the
/// app route returns BackendUnavailable without consulting a userspace source.
#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub fn load_unavailable_kernel_status_components(
    path: impl Into<std::path::PathBuf>,
    owner_uid: u32,
) -> Result<
    (
        RuntimeForcedKernelStatusPolicy<
            crate::kernel_quic_status_source::DevelopmentKernelStatusPolicy,
        >,
        RuntimeForcedKernelStatusSource<
            crate::kernel_quic_status_source::UnavailableKernelQuicStatusSource,
        >,
    ),
    BrokerFault,
> {
    let policy = crate::kernel_quic_status_source::DevelopmentKernelStatusPolicy::load_root_owned(
        path, owner_uid,
    )?;
    Ok((
        RuntimeForcedKernelStatusPolicy::new(policy),
        RuntimeForcedKernelStatusSource::new(
            crate::kernel_quic_status_source::UnavailableKernelQuicStatusSource,
        ),
    ))
}

impl<S: crate::forced_kernel_status_broker::ForcedKernelStatusSource<AppSessionContext>>
    crate::forced_kernel_status_broker::ForcedKernelStatusSource<RuntimeContext>
    for RuntimeForcedKernelStatusSource<S>
{
    fn authorize_for_status_read(
        &mut self,
        context: &RuntimeContext,
        binding: &crate::forced_kernel_status::StatusBinding,
    ) -> Result<Option<crate::kernel_quic_lease::KernelQuicStatusToken>, BrokerFault> {
        match context {
            RuntimeContext::App(app) => self.0.authorize_for_status_read(app, binding),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn snapshot_for(
        &mut self,
        context: &RuntimeContext,
        binding: &crate::forced_kernel_status::StatusBinding,
        token: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
    ) -> Result<crate::status_broker::StatusSnapshot, BrokerFault> {
        match context {
            RuntimeContext::App(app) => self.0.snapshot_for(app, binding, token),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn refresh_binding_time(
        &mut self,
        context: &RuntimeContext,
        binding: &mut crate::forced_kernel_status::StatusBinding,
    ) -> Result<(), BrokerFault> {
        match context {
            RuntimeContext::App(app) => self.0.refresh_binding_time(app, binding),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn confirm_status_delivery(
        &mut self,
        context: &RuntimeContext,
        binding: &crate::forced_kernel_status::StatusBinding,
        token: Option<&crate::kernel_quic_lease::KernelQuicStatusToken>,
    ) -> Result<(), BrokerFault> {
        match context {
            RuntimeContext::App(app) => self.0.confirm_status_delivery(app, binding, token),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn classification(&self) -> &'static str {
        self.0.classification()
    }
}

pub struct RuntimeAuthorizer {
    owner_uid: u32,
    sessions: SessionAuthority,
}

pub struct RuntimeListenerConfig {
    pub generation: u64,
    pub desired_workloads: usize,
    pub workload_backend: &'static str,
    pub state_dir: std::path::PathBuf,
    pub owner_uid: u32,
    pub sessions: SessionAuthority,
    /// Trusted Core policy; per-app catalog grants are still required.
    pub settings_instance_continuity: bool,
}

pub struct RuntimeListenerServices<'a> {
    pub workload: RuntimeWorkloadServices<'a>,
    pub app_host: Option<
        crate::runtime_app_host::RuntimeAppHost<crate::runtime_app_host::CatalogLaunchPolicy>,
    >,
    pub ozmafs: RuntimeOzmaFs<'a>,
    /// Optional separately authorized mesh workload route. Mesh operations
    /// remain denied unless the host explicitly composes this handler.
    pub mesh_workloads: Option<&'a mut dyn RequestHandler<RuntimeContext>>,
    /// Explicitly verified root-pinned local mesh membership input. Holding
    /// this value preserves its revocation journal lock, but does not enable
    /// any O1 lifecycle effect by itself.
    pub mesh_membership_authority: Option<crate::mesh_runtime_policy::RootPinnedMeshRuntime>,
}

/// Dependencies consumed to construct the one mutable app/O1 runtime owner.
pub struct RuntimeWorkloadServices<'a> {
    pub workloads: &'a mut LocalWorkloadStore,
    pub settings: &'a mut PrivateSettingsStore,
    pub admission: Option<&'a mut LocalAdmissionController<RuntimeMonotonicClock>>,
    pub backend: Option<&'a mut dyn crate::workload::WorkloadBackend>,
    /// Optional root-owned workload to storage identity mapping. Capacity
    /// still requires a separate fresh local pool observation.
    pub storage_scope_resolver: Option<&'a dyn WorkloadStorageScopeResolver>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadStorageScopeConfig {
    format: u32,
    entries: Vec<WorkloadStorageScopeEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadStorageScopeEntry {
    owner: String,
    workload_id: String,
    accounting_pool_id: String,
    volume_id: String,
    maximum_storage_claim_bytes: u64,
    #[serde(default)]
    storage_claim_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoragePoolPolicyConfig {
    format: u32,
    pools: Vec<StoragePoolPolicyEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoragePoolPolicyEntry {
    accounting_pool_id: String,
    mountpoint: String,
    reserved_headroom_bytes: u64,
    max_observation_age_ms: u64,
}

#[derive(Debug, Default)]
pub struct RootWorkloadStorageScopeResolver {
    scopes: BTreeMap<(String, String), StorageReservationScope>,
    maximum_claims: BTreeMap<(String, String), u64>,
    configured_claims: BTreeMap<(String, String), u64>,
}

impl WorkloadStorageScopeResolver for RootWorkloadStorageScopeResolver {
    fn resolve(
        &self,
        owner: &WorkloadOwnerId,
        workload_id: &WorkloadId,
    ) -> Option<StorageReservationScope> {
        self.scopes
            .get(&(owner.as_str().to_owned(), workload_id.as_str().to_owned()))
            .cloned()
    }

    fn maximum_storage_claim_bytes(
        &self,
        owner: &WorkloadOwnerId,
        workload_id: &WorkloadId,
    ) -> Option<u64> {
        self.maximum_claims
            .get(&(owner.as_str().to_owned(), workload_id.as_str().to_owned()))
            .copied()
    }

    fn configured_storage_claim_bytes(
        &self,
        owner: &WorkloadOwnerId,
        workload_id: &WorkloadId,
    ) -> Option<u64> {
        self.configured_claims
            .get(&(owner.as_str().to_owned(), workload_id.as_str().to_owned()))
            .copied()
    }
}

/// Read a root-owned static mapping from workload identity to canonical pool
/// and volume identities. It never probes storage or supplies capacity.
pub fn load_root_workload_storage_scope_resolver(
    path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<RootWorkloadStorageScopeResolver>> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "storage scope config has no parent",
        )
    })?;
    let parent_metadata = match std::fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != expected_owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "storage scope config parent must be a trusted non-writable directory",
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_WORKLOAD_STORAGE_SCOPE_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "storage scope config must be a bounded trusted regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_WORKLOAD_STORAGE_SCOPE_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_WORKLOAD_STORAGE_SCOPE_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "storage scope config too large",
        ));
    }
    let config: WorkloadStorageScopeConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid storage scope config: {error}"),
        )
    })?;
    if config.format != 1 || config.entries.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported storage scope config",
        ));
    }
    let mut scopes = BTreeMap::new();
    let mut maximum_claims = BTreeMap::new();
    let mut configured_claims = BTreeMap::new();
    for entry in config.entries {
        let owner = WorkloadOwnerId::parse(entry.owner.clone())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let workload_id = entry.workload_id;
        WorkloadId::parse(workload_id.clone())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if !valid_storage_scope_token(&entry.accounting_pool_id)
            || !valid_storage_scope_token(&entry.volume_id)
            || entry.maximum_storage_claim_bytes == 0
            || entry.maximum_storage_claim_bytes > MAX_STORAGE_CLAIM_BYTES
            || entry
                .storage_claim_bytes
                .is_some_and(|claim| claim == 0 || claim > entry.maximum_storage_claim_bytes)
            || scopes
                .insert(
                    (owner.as_str().to_owned(), workload_id.clone()),
                    StorageReservationScope {
                        accounting_pool_id: entry.accounting_pool_id,
                        volume_id: entry.volume_id,
                        exclusive: true,
                    },
                )
                .is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or duplicate storage scope entry",
            ));
        }
        maximum_claims.insert(
            (owner.as_str().to_owned(), workload_id.clone()),
            entry.maximum_storage_claim_bytes,
        );
        if let Some(claim) = entry.storage_claim_bytes {
            configured_claims.insert((owner.as_str().to_owned(), workload_id), claim);
        }
    }
    Ok(Some(RootWorkloadStorageScopeResolver {
        scopes,
        maximum_claims,
        configured_claims,
    }))
}

fn valid_storage_scope_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Load root-owned pool-to-mountpoint policy used by the read-only storage
/// observation provider. This does not probe paths or enable storage claims.
pub fn load_root_storage_pool_policies(
    path: &Path,
    expected_owner_uid: u32,
) -> io::Result<Option<Vec<StoragePoolPolicy>>> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "storage pool policy has no parent",
        )
    })?;
    let parent_metadata = match std::fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != expected_owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "storage pool policy parent must be a trusted non-writable directory",
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_STORAGE_POOL_POLICY_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "storage pool policy must be a bounded trusted regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STORAGE_POOL_POLICY_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORAGE_POOL_POLICY_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "storage pool policy too large",
        ));
    }
    let config: StoragePoolPolicyConfig = serde_json::from_slice(&bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid storage pool policy: {error}"),
        )
    })?;
    if config.format != 1 || config.pools.is_empty() || config.pools.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported storage pool policy format or size",
        ));
    }
    let mut pools = BTreeMap::new();
    let mut mountpoints = std::collections::BTreeSet::new();
    for entry in config.pools {
        if !valid_storage_scope_token(&entry.accounting_pool_id)
            || !valid_absolute_mountpoint(&entry.mountpoint)
            || entry.max_observation_age_ms == 0
            || !mountpoints.insert(entry.mountpoint.clone())
            || pools
                .insert(
                    entry.accounting_pool_id.clone(),
                    StoragePoolPolicy {
                        accounting_pool_id: entry.accounting_pool_id,
                        mountpoint: entry.mountpoint,
                        reserved_headroom_bytes: entry.reserved_headroom_bytes,
                        max_observation_age_ms: entry.max_observation_age_ms,
                    },
                )
                .is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or duplicate storage pool policy",
            ));
        }
    }
    Ok(Some(pools.into_values().collect()))
}

/// Refresh only configured storage pools. A missing policy is a no-op, so it
/// cannot change CPU, memory, or process admission. Any collection/validation
/// failure forgets prior observations for the configured pools while retaining
/// reservations; the next storage claim therefore denies until a good refresh.
pub fn refresh_storage_pool_observations<C: MonotonicClock>(
    admission: &mut LocalAdmissionController<C>,
    policies: Option<&[StoragePoolPolicy]>,
    collector: &dyn LinuxStorageSnapshotCollector,
    now_unix_ms: u64,
    now_monotonic_ms: u64,
) -> io::Result<()> {
    let Some(policies) = policies.filter(|policies| !policies.is_empty()) else {
        return Ok(());
    };
    let result = (|| {
        let snapshot = collector.collect(policies, now_unix_ms).map_err(|error| {
            io::Error::other(format!("storage snapshot collection failed: {error:?}"))
        })?;
        let observations = LinuxSnapshotStoragePoolProvider::new(&snapshot)
            .observe_pools(policies, now_unix_ms, now_monotonic_ms)
            .map_err(|error| {
                io::Error::other(format!("storage pool observation rejected: {error:?}"))
            })?;
        let mut revision = admission.revision();
        for observation in observations {
            revision = admission
                .update_storage_pool(revision, observation)
                .map_err(|error| {
                    io::Error::other(format!("storage admission observation failed: {error}"))
                })?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut revision = admission.revision();
        for policy in policies {
            revision = admission
                .forget_storage_pool(revision, &policy.accounting_pool_id)
                .map_err(|clear_error| {
                    io::Error::other(format!(
                        "failed to clear stale storage observation after {error}: {clear_error}"
                    ))
                })?;
        }
        return Err(error);
    }
    Ok(())
}

const MAX_SETTINGS_CONTINUITY_POLICY_BYTES: u64 = 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsContinuityPolicyConfig {
    format: u32,
    settings_instance_continuity: bool,
}

/// Load the root-owned Core setting that may authorize settings replay across
/// app instances. Missing policy defaults off. Invalid or unsafe files fail
/// closed and never enable continuity.
pub fn load_settings_continuity_policy(path: &Path, expected_owner_uid: u32) -> io::Result<bool> {
    use std::path::Component;

    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "settings continuity policy path must be absolute and canonical",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "settings continuity policy has no parent",
        )
    })?;
    // Check every component so an ancestor symlink or writable directory
    // cannot redirect the policy lookup around the protected immediate
    // parent. Sticky shared ancestors such as /tmp are permitted, matching
    // the trusted catalog path policy; the immediate parent must be owned by
    // the configured authority and not writable by group or others.
    let mut current = std::path::PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "settings continuity policy path contains unsafe components",
                ));
            }
        }
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if current == path && error.kind() == io::ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() || (current != path && !metadata.is_dir()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "settings continuity policy path contains a symlink or non-directory ancestor",
            ));
        }
        if current == parent
            && (metadata.uid() != expected_owner_uid || metadata.mode() & 0o022 != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "settings continuity policy parent must be authority-owned and not group/world writable",
            ));
        }
        if current != parent
            && current != path
            && metadata.mode() & 0o022 != 0
            && metadata.mode() & 0o1000 == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "settings continuity policy has a writable ancestor without sticky protection",
            ));
        }
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != expected_owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_SETTINGS_CONTINUITY_POLICY_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "settings continuity policy must be a bounded root-owned regular file not writable by group or others",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_SETTINGS_CONTINUITY_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SETTINGS_CONTINUITY_POLICY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "settings continuity policy too large",
        ));
    }
    let config: SettingsContinuityPolicyConfig =
        serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid settings continuity policy: {error}"),
            )
        })?;
    if config.format != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported settings continuity policy format",
        ));
    }
    Ok(config.settings_instance_continuity)
}

/// Optional local item and open-lease providers shared by the broker routes.
pub struct RuntimeOzmaFs<'a> {
    pub item_store: Option<&'a mut LocalItemStore>,
    #[cfg(feature = "sqlite-provider")]
    pub sqlite_item_store: Option<&'a mut crate::sqlite_item_store::SqliteItemStore>,
    #[cfg(feature = "sqlite-provider")]
    pub sqlite_open_leases: Option<Arc<Mutex<crate::sqlite_item_store::SqliteOpenLeaseManager>>>,
    pub log_store: Option<&'a mut crate::ozma_log::LocalLogStore>,
    pub open_leases: Option<Arc<Mutex<DurableOpenLeaseManager>>>,
    pub residency_cache: Option<Arc<Mutex<crate::ozmafs_residency::LocalResidencyCache>>>,
    pub collaboration_sessions:
        Option<Arc<Mutex<crate::ozmafs_collaboration::CollaborationSessions>>>,
    pub generation_manager: Option<&'a mut crate::generation_management::GenerationManager>,
    pub generation_policy: Option<&'a dyn GenerationManagementAccessPolicy<RuntimeContext>>,
    pub mapped_status_handler: Option<&'a mut dyn RequestHandler<RuntimeContext>>,
    pub status_handler: Option<&'a mut dyn RequestHandler<RuntimeContext>>,
    pub http_items_handler: Option<&'a mut dyn RequestHandler<RuntimeContext>>,
}

/// Local profile selection for the opt-in synthetic status provider. The
/// broker authorizer has already checked the app's granted `StatusRead`
/// operation before this policy is consulted.
pub struct RuntimeStatusPolicy {
    profile: String,
    status_grant: Vec<String>,
}

/// Context adapter for the public-only HTTP routes. Origin records are
/// supplied by the root-owned runtime configuration loader; caller and owner
/// identifiers come only from the authenticated app session context.
pub struct RuntimePublicHttpPolicy {
    origins: Vec<crate::ozmafs_http::PublicHttpOrigin>,
}

impl RuntimePublicHttpPolicy {
    pub fn new(origins: Vec<crate::ozmafs_http::PublicHttpOrigin>) -> Result<Self, BrokerFault> {
        if origins.is_empty() || origins.len() > 64 {
            return Err(BrokerFault::InvalidRequest);
        }
        let mut ids = std::collections::BTreeSet::new();
        if origins
            .iter()
            .any(|origin| !ids.insert(origin.id().to_owned()))
        {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self { origins })
    }
}

impl crate::ozmafs_http::PublicHttpAccessPolicy<RuntimeContext> for RuntimePublicHttpPolicy {
    fn grant_for_context(
        &self,
        context: &RuntimeContext,
    ) -> Result<crate::ozmafs_http::PublicHttpAccessGrant, BrokerFault> {
        let RuntimeContext::App(context) = context else {
            return Err(BrokerFault::Denied);
        };
        if context.app_instance.is_empty() || context.owner.is_empty() {
            return Err(BrokerFault::Denied);
        }
        Ok(crate::ozmafs_http::PublicHttpAccessGrant {
            caller_id: context.app_instance.clone(),
            owner_id: context.owner.clone(),
            // SessionAuthority enforces per-app operation grants before this
            // handler runs. The app must also negotiate the manifest capability
            // and appear in the root-owned catalog's allowed operation list.
            operations: vec![Operation::OzmaFsHttpOpen, Operation::OzmaFsHttpSearch],
            origins: self.origins.clone(),
        })
    }
}

impl RuntimeStatusPolicy {
    pub fn new(profile: String) -> Self {
        Self {
            profile,
            status_grant: vec![crate::manifest_policy::STATUS_READ_CAPABILITY.to_owned()],
        }
    }
}

impl crate::status_broker::StatusReadPolicy<RuntimeContext> for RuntimeStatusPolicy {
    fn granted_capabilities(&self, context: &RuntimeContext) -> &[String] {
        match context {
            RuntimeContext::App(_) => &self.status_grant,
            RuntimeContext::Health => &[],
        }
    }

    fn selected_profile(&self, context: &RuntimeContext) -> Result<String, BrokerFault> {
        match context {
            RuntimeContext::App(_) => Ok(self.profile.clone()),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn now_ms(&self, context: &RuntimeContext) -> Result<u64, BrokerFault> {
        if matches!(context, RuntimeContext::Health) {
            return Err(BrokerFault::Denied);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
            .map_err(|_| BrokerFault::Unavailable)
    }
}

impl RuntimeAuthorizer {
    pub fn new(owner_uid: u32, sessions: SessionAuthority) -> Self {
        Self {
            owner_uid,
            sessions,
        }
    }
}

impl RequestAuthorizer for RuntimeAuthorizer {
    type Context = RuntimeContext;

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        if peer.uid == self.owner_uid {
            return Ok(());
        }
        self.sessions.preflight(peer)
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &BrokerRequest,
    ) -> Result<Self::Context, BrokerFault> {
        if request.operation == Operation::Health {
            if request.payload.0 != Value::Null {
                return Err(BrokerFault::Denied);
            }
            if peer.uid == self.owner_uid {
                return Ok(RuntimeContext::Health);
            }
            return self
                .sessions
                .authorize(peer, request)
                .map(Box::new)
                .map(RuntimeContext::App);
        }
        self.sessions
            .authorize(peer, request)
            .map(Box::new)
            .map(RuntimeContext::App)
    }
}

#[derive(Clone)]
struct RuntimePolicy(ContextPolicy);

#[derive(Clone)]
pub struct RuntimeGenerationPolicy(LocalGenerationManagementGrant);

impl RuntimeGenerationPolicy {
    pub fn from_local_grant(grant: LocalGenerationManagementGrant) -> Self {
        Self(grant)
    }
}

impl GenerationManagementAccessPolicy<RuntimeContext> for RuntimeGenerationPolicy {
    fn scope_for(
        &self,
        context: &RuntimeContext,
        operation: Operation,
    ) -> Result<GenerationManagementScope, BrokerFault> {
        match context {
            RuntimeContext::App(context) => {
                GenerationManagementAccessPolicy::scope_for(&self.0, context, operation)
            }
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }
}

impl WorkloadAccessPolicy<RuntimeContext> for RuntimePolicy {
    fn owner_for(&self, context: &RuntimeContext) -> Result<WorkloadOwnerId, BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0.owner_for(context),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn requirements_for_submit(
        &self,
        context: &RuntimeContext,
        backend: crate::workload::BackendKind,
    ) -> Result<crate::workload_service::PolicyRequirements, BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0.requirements_for_submit(context, backend),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn authorize_existing(
        &self,
        context: &RuntimeContext,
        stored_owner: &WorkloadOwnerId,
        operation: crate::workload_service::WorkloadAccessOperation,
    ) -> Result<(), BrokerFault> {
        match context {
            RuntimeContext::App(context) => {
                self.0.authorize_existing(context, stored_owner, operation)
            }
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }
}

impl SettingsAccessPolicy<RuntimeContext> for RuntimePolicy {
    fn binding_for(
        &self,
        context: &RuntimeContext,
    ) -> Result<crate::private_settings::HostBinding, BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0.binding_for(context),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }
}

impl ItemStoreAccessPolicy<RuntimeContext> for RuntimePolicy {
    fn owner_for_item_store(&self, context: &RuntimeContext) -> Result<String, BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0.owner_for_item_store(context),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn caller_for_item_store(&self, context: &RuntimeContext) -> Result<String, BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0.caller_for_item_store(context),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }
}

pub struct RuntimeHandler<'a> {
    generation: u64,
    desired_workloads: usize,
    workload_backend: &'static str,
    services: BrokerServices<'a, RuntimeContext, RuntimeWorkloads<'a>, RuntimePolicy>,
    mesh_workloads: Option<&'a mut dyn RequestHandler<RuntimeContext>>,
}

#[derive(Clone, Copy)]
struct RuntimeHandlerMetadata {
    generation: u64,
    desired_workloads: usize,
    workload_backend: &'static str,
}

/// A clock that is valid only for this Supervisor process epoch. Persistent
/// admission journals convert prior active leases into recovery holds.
#[derive(Clone)]
pub struct RuntimeMonotonicClock(Instant);

impl RuntimeMonotonicClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for RuntimeMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for RuntimeMonotonicClock {
    fn now_ms(&self) -> u64 {
        self.0.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}

enum RuntimeWorkloads<'a> {
    Deny,
    Admitted(AdmittedWorkloadService<'a, RuntimeMonotonicClock, RuntimeAdmissionPolicy>),
}

impl RuntimeWorkloads<'_> {
    fn with_workload_store<R>(
        &mut self,
        operation: impl FnOnce(&mut LocalWorkloadStore) -> R,
    ) -> Option<R> {
        match self {
            Self::Deny => None,
            Self::Admitted(service) => Some(service.with_workload_store(operation)),
        }
    }

    fn with_admission_controller<R>(
        &mut self,
        operation: impl FnOnce(&mut LocalAdmissionController<RuntimeMonotonicClock>) -> R,
    ) -> Option<R> {
        match self {
            Self::Deny => None,
            Self::Admitted(service) => service.with_admission_controller(operation),
        }
    }
}

impl RequestHandler<RuntimeContext> for RuntimeWorkloads<'_> {
    fn handle(
        &mut self,
        context: &RuntimeContext,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        match self {
            Self::Deny => Err(BrokerFault::Denied),
            Self::Admitted(service) => {
                let reply = service.handle(context, request)?;
                if request.operation == Operation::WorkloadSubmit
                    && reply["admission"]["disposition"]["kind"] == "denied"
                {
                    return Err(BrokerFault::Denied);
                }
                Ok(reply)
            }
        }
    }
}

#[derive(Clone)]
struct RuntimeAdmissionPolicy(RuntimePolicy);

impl AdmittedWorkloadPolicy<RuntimeContext> for RuntimeAdmissionPolicy {
    fn owner(&self, context: &RuntimeContext) -> Result<WorkloadOwnerId, BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0 .0.owner_for(context),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }

    fn for_submit(
        &self,
        context: &RuntimeContext,
        backend: BackendKind,
        artifact_digest: &str,
    ) -> Result<TrustedAdmissionPolicy, BrokerFault> {
        let app = match context {
            RuntimeContext::App(app) => app,
            RuntimeContext::Health => return Err(BrokerFault::Denied),
        };
        if !app
            .artifact_sha256
            .as_deref()
            .is_some_and(|bound| bound.eq_ignore_ascii_case(artifact_digest))
        {
            return Err(BrokerFault::Denied);
        }
        let requirements = self
            .0
             .0
            .requirements_for_submit(app, backend)?
            .requirements;
        // These claims are local policy constants. Request JSON cannot set
        // resource quantities, minimum enforcement, owner, TTL, or requirements.
        let claims = [
            (ResourceDimension::CpuMillis, 100),
            (ResourceDimension::MemoryBytes, 64 * 1024 * 1024),
            (ResourceDimension::ProcessCount, 1),
        ]
        .into_iter()
        .map(|(dimension, units)| {
            (
                dimension,
                ResourceClaim {
                    units,
                    minimum_enforcement: MinimumEnforcement::Hard,
                },
            )
        })
        .collect();
        Ok(TrustedAdmissionPolicy {
            requirements,
            expected_admission_revision: None,
            lease_ttl_ms: 30_000,
            claims,
        })
    }

    fn authorize_existing(
        &self,
        context: &RuntimeContext,
        owner: &WorkloadOwnerId,
    ) -> Result<(), BrokerFault> {
        match context {
            RuntimeContext::App(context) => self.0 .0.authorize_existing(
                context,
                owner,
                crate::workload_service::WorkloadAccessOperation::Read,
            ),
            RuntimeContext::Health => Err(BrokerFault::Denied),
        }
    }
}

impl<'a> RuntimeHandler<'a> {
    /// Execute a bounded operation with the workload store already held by
    /// this runtime owner. Used by a future O1 lifecycle adapter only while
    /// this handler is borrowed on the serialized owner thread.
    #[allow(dead_code)] // Production O1 dependencies are not composed yet.
    pub(crate) fn with_workload_store<R>(
        &mut self,
        operation: impl FnOnce(&mut LocalWorkloadStore) -> R,
    ) -> Option<R> {
        self.services
            .workload_handler_mut()
            .with_workload_store(operation)
    }

    fn with_admission_controller<R>(
        &mut self,
        operation: impl FnOnce(&mut LocalAdmissionController<RuntimeMonotonicClock>) -> R,
    ) -> Option<R> {
        self.services
            .workload_handler_mut()
            .with_admission_controller(operation)
    }

    pub fn with_mesh_workload_handler(
        mut self,
        handler: &'a mut dyn RequestHandler<RuntimeContext>,
    ) -> Self {
        self.mesh_workloads = Some(handler);
        self
    }

    pub fn with_status_handler(
        mut self,
        handler: &'a mut dyn RequestHandler<RuntimeContext>,
    ) -> Self {
        self.services = self.services.with_status_handler(handler);
        self
    }

    pub fn with_mapped_status_handler(
        mut self,
        handler: &'a mut dyn RequestHandler<RuntimeContext>,
    ) -> Self {
        self.services = self.services.with_mapped_status_handler(handler);
        self
    }

    pub fn with_http_items_handler(
        mut self,
        handler: &'a mut dyn RequestHandler<RuntimeContext>,
    ) -> Self {
        self.services = self.services.with_http_items_handler(handler);
        self
    }

    pub fn with_item_store(mut self, store: &'a mut LocalItemStore) -> Self {
        self.services = self.services.with_item_store(store);
        self
    }

    #[cfg(feature = "sqlite-provider")]
    pub fn with_sqlite_item_store(
        mut self,
        store: &'a mut crate::sqlite_item_store::SqliteItemStore,
    ) -> Self {
        self.services = self.services.with_sqlite_item_store(store);
        self
    }

    #[cfg(feature = "sqlite-provider")]
    pub fn with_sqlite_open_leases(
        mut self,
        leases: Arc<Mutex<crate::sqlite_item_store::SqliteOpenLeaseManager>>,
    ) -> Self {
        self.services = self.services.with_sqlite_open_leases(leases);
        self
    }

    pub fn with_log_store(mut self, store: &'a mut crate::ozma_log::LocalLogStore) -> Self {
        self.services = self.services.with_log_store(store);
        self
    }

    pub fn with_open_leases(mut self, leases: Arc<Mutex<DurableOpenLeaseManager>>) -> Self {
        self.services = self.services.with_open_leases(leases);
        self
    }

    pub fn with_residency_cache(
        mut self,
        cache: Arc<Mutex<crate::ozmafs_residency::LocalResidencyCache>>,
    ) -> Self {
        self.services = self.services.with_residency_cache(cache);
        self
    }

    pub fn with_collaboration_sessions(
        mut self,
        sessions: Arc<Mutex<crate::ozmafs_collaboration::CollaborationSessions>>,
    ) -> Self {
        self.services = self.services.with_collaboration_sessions(sessions);
        self
    }

    pub fn with_generation_management(
        mut self,
        manager: &'a mut crate::generation_management::GenerationManager,
        policy: &'a dyn GenerationManagementAccessPolicy<RuntimeContext>,
    ) -> Self {
        self.services = self.services.with_generation_management(manager, policy);
        self
    }

    pub fn new(
        generation: u64,
        desired_workloads: usize,
        workload_backend: &'static str,
        workloads: &'a mut LocalWorkloadStore,
        settings: &'a mut PrivateSettingsStore,
    ) -> Self {
        Self::new_with_settings_continuity(
            RuntimeHandlerMetadata {
                generation,
                desired_workloads,
                workload_backend,
            },
            workloads,
            settings,
            false,
        )
    }

    fn new_with_settings_continuity(
        metadata: RuntimeHandlerMetadata,
        workloads: &'a mut LocalWorkloadStore,
        settings: &'a mut PrivateSettingsStore,
        continuity: bool,
    ) -> Self {
        let policy = runtime_policy(continuity);
        let services =
            BrokerServices::with_workload_handler(RuntimeWorkloads::Deny, settings, policy.clone());
        let _ = workloads;
        Self {
            generation: metadata.generation,
            desired_workloads: metadata.desired_workloads,
            workload_backend: metadata.workload_backend,
            services,
            mesh_workloads: None,
        }
    }

    /// Build an explicitly admitted runtime handler. The caller must provide
    /// a controller with locally sourced observations and truthful enforcement
    /// strengths. A controller without current observations or hard
    /// enforcement for every claimed dimension denies all workload routes.
    pub fn with_admission(
        generation: u64,
        desired_workloads: usize,
        workload_backend: &'static str,
        workloads: &'a mut LocalWorkloadStore,
        settings: &'a mut PrivateSettingsStore,
        admission: &'a mut LocalAdmissionController<RuntimeMonotonicClock>,
    ) -> Self {
        let policy = runtime_policy(false);
        let workload_handler = if runtime_admission_ready(admission) {
            let admitted_policy = RuntimeAdmissionPolicy(policy.clone());
            RuntimeWorkloads::Admitted(AdmittedWorkloadService::new(
                Some(admission),
                workloads,
                admitted_policy,
            ))
        } else {
            RuntimeWorkloads::Deny
        };
        let services = BrokerServices::with_workload_handler(workload_handler, settings, policy);
        Self {
            generation,
            desired_workloads,
            workload_backend,
            services,
            mesh_workloads: None,
        }
    }

    /// Build the admitted workload handler with the enforcing backend used by
    /// one-pass mutation reconciliation. The caller must supply trusted,
    /// locally observed capacity and a backend selected by root policy.
    pub fn with_admission_backend(
        generation: u64,
        desired_workloads: usize,
        workload_backend: &'static str,
        workloads: &'a mut LocalWorkloadStore,
        settings: &'a mut PrivateSettingsStore,
        admission: &'a mut LocalAdmissionController<RuntimeMonotonicClock>,
        backend: &'a mut dyn crate::workload::WorkloadBackend,
    ) -> Self {
        Self::with_admission_backend_and_settings_continuity(
            RuntimeHandlerMetadata {
                generation,
                desired_workloads,
                workload_backend,
            },
            workloads,
            settings,
            admission,
            backend,
            None,
            false,
        )
    }

    fn with_admission_backend_and_settings_continuity(
        metadata: RuntimeHandlerMetadata,
        workloads: &'a mut LocalWorkloadStore,
        settings: &'a mut PrivateSettingsStore,
        admission: &'a mut LocalAdmissionController<RuntimeMonotonicClock>,
        backend: &'a mut dyn crate::workload::WorkloadBackend,
        storage_scope_resolver: Option<&'a dyn WorkloadStorageScopeResolver>,
        continuity: bool,
    ) -> Self {
        let policy = runtime_policy(continuity);
        let workload_handler = if runtime_admission_ready(admission) {
            let admitted_policy = RuntimeAdmissionPolicy(policy.clone());
            let service = AdmittedWorkloadService::new(Some(admission), workloads, admitted_policy)
                .with_backend(backend);
            let service = if let Some(resolver) = storage_scope_resolver {
                service.with_storage_scope_resolver(resolver)
            } else {
                service
            };
            RuntimeWorkloads::Admitted(service)
        } else {
            RuntimeWorkloads::Deny
        };
        let services = BrokerServices::with_workload_handler(workload_handler, settings, policy);
        Self {
            generation: metadata.generation,
            desired_workloads: metadata.desired_workloads,
            workload_backend: metadata.workload_backend,
            services,
            mesh_workloads: None,
        }
    }
}

fn runtime_admission_ready(
    admission: &mut LocalAdmissionController<RuntimeMonotonicClock>,
) -> bool {
    let Ok(snapshot) = admission.snapshot() else {
        return false;
    };
    admission_snapshot_ready(&snapshot)
}

fn admission_snapshot_ready(snapshot: &AdmissionSnapshot) -> bool {
    [
        ResourceDimension::CpuMillis,
        ResourceDimension::MemoryBytes,
        ResourceDimension::ProcessCount,
    ]
    .into_iter()
    .all(|dimension| {
        matches!(
            snapshot.observed.get(&dimension),
            Some(CapacityObservation::Known(_))
        ) && snapshot.enforcement.get(&dimension) == Some(&EnforcementStrength::Hard)
    })
}

const APP_HOST_ADMISSION_CALLER: &str = "runtime-app-host-v1";

fn app_admission_request(
    admission: &mut LocalAdmissionController<RuntimeMonotonicClock>,
    spec: &crate::runtime_app_host::CatalogAppReservation,
    request_id: String,
) -> io::Result<crate::admission::LocalAdmissionRequest> {
    let snapshot = admission.snapshot().map_err(admission_io_error)?;
    let cpu_millis = (u128::from(spec.limits.cpu_quota_us) * 1_000)
        .div_ceil(u128::from(spec.limits.cpu_period_us));
    let cpu_millis = u64::try_from(cpu_millis)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "catalog CPU claim overflows"))?;
    let hard = MinimumEnforcement::Hard;
    Ok(crate::admission::LocalAdmissionRequest {
        request_id,
        workload_id: spec.workload_id.clone(),
        expected_revision: snapshot.revision,
        lease_ttl_ms: crate::admission::MAX_LEASE_TTL_MS,
        claims: BTreeMap::from([
            (
                ResourceDimension::CpuMillis,
                ResourceClaim {
                    units: cpu_millis,
                    minimum_enforcement: hard,
                },
            ),
            (
                ResourceDimension::MemoryBytes,
                ResourceClaim {
                    units: spec.limits.memory_max_bytes,
                    minimum_enforcement: hard,
                },
            ),
            (
                ResourceDimension::ProcessCount,
                ResourceClaim {
                    units: spec.limits.pids_max,
                    minimum_enforcement: hard,
                },
            ),
        ]),
        storage: None,
    })
}

fn release_recovered_catalog_holds(
    admission: &mut LocalAdmissionController<RuntimeMonotonicClock>,
    recovery_complete: bool,
    inventory: &[crate::cgroup_v2::WorkloadCgroupInventory],
) -> io::Result<()> {
    if !recovery_complete
        || inventory
            .iter()
            .any(|child| child.class == crate::cgroup_v2::WorkloadCgroupClass::TrustedApp)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "app host recovery has not proved an empty trusted-app inventory",
        ));
    }
    release_all_app_host_holds(admission).map_err(admission_io_error)
}

fn release_all_app_host_holds(
    admission: &mut LocalAdmissionController<RuntimeMonotonicClock>,
) -> Result<(), crate::admission::AdmissionError> {
    let snapshot = admission.snapshot()?;
    for reservation in snapshot.reservations {
        if reservation.caller_id != APP_HOST_ADMISSION_CALLER {
            continue;
        }
        if !reservation.workload_id.starts_with("catalog-app-")
            || !reservation.request_id.starts_with("app-run-")
            || reservation.storage.is_some()
        {
            return Err(crate::admission::AdmissionError::IdempotencyConflict);
        }
        if matches!(
            reservation.state,
            crate::admission::ReservationState::Active
                | crate::admission::ReservationState::RecoveryHold
                | crate::admission::ReservationState::Committed
        ) {
            let revision = admission.revision();
            admission.release(
                APP_HOST_ADMISSION_CALLER,
                revision,
                &reservation.reservation_id,
            )?;
        }
    }
    Ok(())
}

fn release_catalog_workloads(
    admission: &mut LocalAdmissionController<RuntimeMonotonicClock>,
    specs: &[crate::runtime_app_host::CatalogAppReservation],
) -> Result<(), crate::admission::AdmissionError> {
    let expected: BTreeMap<_, _> = specs
        .iter()
        .map(|spec| (spec.workload_id.as_str(), spec))
        .collect();
    let snapshot = admission.snapshot()?;
    for reservation in snapshot.reservations {
        if reservation.caller_id != APP_HOST_ADMISSION_CALLER {
            continue;
        }
        let Some(spec) = expected.get(reservation.workload_id.as_str()) else {
            continue;
        };
        let request = app_admission_request(admission, spec, reservation.request_id.clone())
            .map_err(|_| crate::admission::AdmissionError::Invalid("catalog reservation limits"))?;
        if reservation.claims != request.claims || reservation.storage.is_some() {
            return Err(crate::admission::AdmissionError::IdempotencyConflict);
        }
        if matches!(
            reservation.state,
            crate::admission::ReservationState::Active
                | crate::admission::ReservationState::RecoveryHold
                | crate::admission::ReservationState::Committed
        ) {
            admission.release(
                APP_HOST_ADMISSION_CALLER,
                admission.revision(),
                &reservation.reservation_id,
            )?;
        }
    }
    Ok(())
}

fn audit_shared_workload_inventory(
    admission: &mut LocalAdmissionController<RuntimeMonotonicClock>,
    host: &crate::runtime_app_host::RuntimeAppHost<crate::runtime_app_host::CatalogLaunchPolicy>,
) -> io::Result<Vec<crate::cgroup_v2::WorkloadCgroupInventory>> {
    let inventory = host.workload_inventory()?;
    let specs = host.catalog_reservations()?;
    let active_apps: BTreeMap<_, _> = host
        .active_workload_cgroups()
        .into_iter()
        .map(|(app_id, cgroup)| (cgroup, app_id))
        .collect();
    let snapshot = admission.snapshot().map_err(admission_io_error)?;
    let inventory_app_ids: std::collections::BTreeSet<_> = inventory
        .iter()
        .filter(|child| child.class == crate::cgroup_v2::WorkloadCgroupClass::TrustedApp)
        .map(|child| child.id.as_str())
        .collect();
    if active_apps
        .keys()
        .any(|cgroup_id| !inventory_app_ids.contains(cgroup_id.as_str()))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "active app launcher record has no cgroup inventory entry",
        ));
    }

    for child in &inventory {
        match child.class {
            crate::cgroup_v2::WorkloadCgroupClass::TrustedApp => {
                let app_id = active_apps.get(&child.id).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "app cgroup has no active launcher owner",
                    )
                })?;
                let spec = specs
                    .iter()
                    .find(|spec| &spec.app_id == app_id)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "app cgroup has no trusted catalog generation",
                        )
                    })?;
                if child.limits != spec.limits {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "app cgroup limits differ from the trusted catalog",
                    ));
                }
                let claims = claims_for_cgroup_limits(spec.limits)?;
                require_committed_reservation(
                    &snapshot.reservations,
                    APP_HOST_ADMISSION_CALLER,
                    &spec.workload_id,
                    &claims,
                )?;
            }
            crate::cgroup_v2::WorkloadCgroupClass::NativeWorkload => {
                let mut matches = snapshot.reservations.iter().filter(|reservation| {
                    reservation.workload_id.len() <= crate::admission::MAX_WORKLOAD_ID_BYTES
                        && crate::native_process::cgroup_leaf(&reservation.workload_id) == child.id
                        && matches!(
                            reservation.state,
                            crate::admission::ReservationState::RecoveryHold
                                | crate::admission::ReservationState::Committed
                        )
                });
                let reservation = matches.next().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "native workload cgroup has no live admission reservation",
                    )
                })?;
                if matches.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "native workload cgroup maps to multiple admission reservations",
                    ));
                }
                let required = claims_for_cgroup_limits(child.limits)?;
                if required.iter().any(|(dimension, minimum)| {
                    reservation.claims.get(dimension).is_none_or(|claim| {
                        claim.minimum_enforcement != MinimumEnforcement::Hard
                            || claim.units < minimum.units
                    })
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "native workload cgroup exceeds its hard admission reservation",
                    ));
                }
            }
        }
    }
    Ok(inventory)
}

fn claims_for_cgroup_limits(
    limits: crate::cgroup_v2::Limits,
) -> io::Result<BTreeMap<ResourceDimension, ResourceClaim>> {
    let cpu_millis =
        (u128::from(limits.cpu_quota_us) * 1_000).div_ceil(u128::from(limits.cpu_period_us));
    let cpu_millis = u64::try_from(cpu_millis)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cgroup CPU claim overflows"))?;
    let claim = |units| ResourceClaim {
        units,
        minimum_enforcement: MinimumEnforcement::Hard,
    };
    Ok(BTreeMap::from([
        (ResourceDimension::CpuMillis, claim(cpu_millis)),
        (
            ResourceDimension::MemoryBytes,
            claim(limits.memory_max_bytes),
        ),
        (ResourceDimension::ProcessCount, claim(limits.pids_max)),
    ]))
}

fn require_committed_reservation(
    reservations: &[crate::admission::LocalReservation],
    caller_id: &str,
    workload_id: &str,
    claims: &BTreeMap<ResourceDimension, ResourceClaim>,
) -> io::Result<()> {
    let mut matches = reservations.iter().filter(|reservation| {
        reservation.caller_id == caller_id
            && reservation.workload_id == workload_id
            && matches!(
                reservation.state,
                crate::admission::ReservationState::RecoveryHold
                    | crate::admission::ReservationState::Committed
            )
    });
    let reservation = matches.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "app cgroup has no committed catalog admission reservation",
        )
    })?;
    if matches.next().is_some() || reservation.claims != *claims || reservation.storage.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "app cgroup admission reservation conflicts with trusted catalog limits",
        ));
    }
    Ok(())
}

fn admission_io_error(error: crate::admission::AdmissionError) -> io::Error {
    io::Error::other(error.to_string())
}

fn runtime_policy(settings_instance_continuity: bool) -> RuntimePolicy {
    RuntimePolicy(ContextPolicy {
        workload_requirements: WorkloadRequirements {
            version: 1,
            require_hard: [
                crate::workload::WorkloadCapability::TrustedArtifactVerification,
                crate::workload::WorkloadCapability::ProcessTreeContainment,
            ]
            .into_iter()
            .collect(),
        },
        policy_revision: 1,
        settings_limits: ManifestSettingsLimits {
            max_value_bytes: 64 * 1024,
            max_total_bytes: Some(1024 * 1024),
        },
        // A settings scope is attached only after the manifest and local
        // catalog grants intersect in CatalogLaunchPolicy. Broker
        // operation binding still limits each session to its granted ops.
        settings_capability_granted: true,
        settings_instance_continuity,
    })
}

impl RequestHandler<RuntimeContext> for RuntimeHandler<'_> {
    fn handle(
        &mut self,
        context: &RuntimeContext,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        match context {
            RuntimeContext::Health => Ok(json!({
                "status": "ok",
                "supervisor_generation": self.generation,
                "desired_workloads": self.desired_workloads,
                "workload_backend": self.workload_backend
            })),
            RuntimeContext::App(_) if request.operation == Operation::Health => {
                Ok(json!({"status":"ok"}))
            }
            RuntimeContext::App(_) => match request.operation {
                Operation::MeshWorkloadSubmit
                | Operation::MeshWorkloadGet
                | Operation::MeshWorkloadStop => self
                    .mesh_workloads
                    .as_deref_mut()
                    .ok_or(BrokerFault::Denied)?
                    .handle(context, request),
                _ => self.services.handle(context, request),
            },
        }
    }
}

/// The single mutable owner for the local broker loop. Broker app operations
/// and forwarded O1 control requests are serialized through this object, so
/// its private RuntimeHandler and O1 authority cannot be concurrently mutated
/// by independent request loops. O1's production handler remains deny-only.
pub struct RuntimeWorkloadOwner<'a> {
    runtime: RuntimeHandler<'a>,
    o1: crate::o1_runtime_authority::RuntimeO1Owner,
    app_host: Option<
        crate::runtime_app_host::RuntimeAppHost<crate::runtime_app_host::CatalogLaunchPolicy>,
    >,
    apps_started: bool,
}

impl<'a> RuntimeWorkloadOwner<'a> {
    fn new(runtime: RuntimeHandler<'a>, o1: crate::o1_runtime_authority::RuntimeO1Owner) -> Self {
        Self {
            runtime,
            o1,
            app_host: None,
            apps_started: false,
        }
    }

    fn with_app_host(
        mut self,
        app_host: crate::runtime_app_host::RuntimeAppHost<
            crate::runtime_app_host::CatalogLaunchPolicy,
        >,
    ) -> Self {
        self.app_host = Some(app_host);
        self
    }

    /// Development composition seam for an O1 capacity reservation. This is
    /// called only while the broker/control loop holds this serialized owner,
    /// and borrows the already-installed LocalAdmissionController from the
    /// ordinary RuntimeHandler. It must not be used to enable lifecycle effects
    /// until trusted grant/freshness inputs and cleanup proofs are composed.
    pub fn reserve_o1_capacity(
        &mut self,
        links: &mut crate::o1_capacity_link::O1CapacityLinkJournal,
        graph: &mut crate::local_lease_coordinator::LocalLeaseCoordinator,
        request: crate::resource_graph_lease::ResourceLeaseRequest,
        max_observation_age_ms: u64,
    ) -> Result<
        (String, crate::resource_graph_lease::ResourceLease),
        crate::o1_capacity_link::O1CapacityLinkError,
    > {
        self.runtime
            .with_admission_controller(|admission| {
                links.reserve(admission, graph, request, max_observation_age_ms)
            })
            .unwrap_or(Err(
                crate::o1_capacity_link::O1CapacityLinkError::RecoveryRequired,
            ))
    }

    fn start_autostart_apps(&mut self) -> io::Result<()> {
        if self.apps_started {
            return Ok(());
        }
        self.apps_started = true;
        let result = (|| -> io::Result<()> {
            let Some(host) = self.app_host.as_mut() else {
                return Ok(());
            };
            let reservations = host.catalog_reservations()?;
            if !host.recovery_complete() {
                if reservations.is_empty() {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "catalog app cgroup recovery is incomplete",
                ));
            }
            let app_ids = host.take_autostart_app_ids();
            self.runtime
                .with_admission_controller(|admission| -> io::Result<()> {
                    let inventory = audit_shared_workload_inventory(admission, host)?;
                    release_recovered_catalog_holds(
                        admission,
                        host.recovery_complete(),
                        &inventory,
                    )?;
                    if reservations.is_empty() {
                        return Ok(());
                    }
                    for app_id in app_ids {
                        let spec = reservations
                            .iter()
                            .find(|spec| spec.app_id == app_id)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "autostart app has no trusted reservation identity",
                                )
                            })?;
                        let request_id = crate::runtime_app_host::new_app_reservation_request_id()?;
                        let request = app_admission_request(admission, spec, request_id)?;
                        let receipt = admission
                            .admit(APP_HOST_ADMISSION_CALLER, request)
                            .map_err(admission_io_error)?;
                        let reservation_id = match receipt.disposition {
                            crate::admission::AdmissionDisposition::Granted(reservation) => {
                                reservation.reservation_id
                            }
                            crate::admission::AdmissionDisposition::Denied(denial) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    format!("app resource admission denied: {denial:?}"),
                                ));
                            }
                        };
                        admission
                            .commit_reservation(APP_HOST_ADMISSION_CALLER, &reservation_id)
                            .map_err(admission_io_error)?;
                        // The committed hold is durable before the launcher can
                        // create a cgroup or release its child past the barrier.
                        let pid = host.launch(&app_id)?;
                        eprintln!(
                            "ozmad-app-host: catalog validation passed; autostart launch returned success app_id={app_id} pid={pid}"
                        );
                    }
                    Ok(())
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "durable hard admission is unavailable for catalog apps",
                    )
                })?
        })();
        if result.is_err() {
            if let Some(host) = self.app_host.as_mut() {
                host.disable_sessions();
                let _ = host.shutdown(Duration::from_secs(2));
            }
        }
        result
    }

    fn reap_apps_and_release_holds(&mut self) {
        let Some(host) = self.app_host.as_mut() else {
            return;
        };
        let reaped = match host.reap_exited(Duration::from_secs(2)) {
            Ok(reaped) => reaped,
            Err(error) => {
                eprintln!("ozmad-app-host: reap uncertain; admission holds retained: {error}");
                return;
            }
        };
        if reaped.is_empty() {
            return;
        }
        let specs = match host.catalog_reservations() {
            Ok(specs) => specs,
            Err(error) => {
                eprintln!("ozmad-app-host: catalog identity unavailable; admission holds retained: {error}");
                return;
            }
        };
        let active: std::collections::BTreeSet<_> =
            host.active_app_ids().map(str::to_owned).collect();
        let released: Vec<_> = reaped
            .into_iter()
            .map(|(_, app_id)| app_id)
            .filter(|app_id| !active.contains(app_id))
            .filter_map(|app_id| specs.iter().find(|spec| spec.app_id == app_id).cloned())
            .collect();
        if released.is_empty() {
            return;
        }
        let result = self.runtime.with_admission_controller(|admission| {
            audit_shared_workload_inventory(admission, host)?;
            release_catalog_workloads(admission, &released).map_err(admission_io_error)
        });
        if !matches!(result, Some(Ok(()))) {
            eprintln!("ozmad-app-host: durable admission release failed; holds retained or recovery required");
        }
    }

    fn shutdown_app_host(&mut self) -> io::Result<()> {
        let Some(host) = self.app_host.as_mut() else {
            return Ok(());
        };
        host.shutdown(Duration::from_secs(2))?;
        if !host.recovery_complete() {
            // No trusted catalog or completed launcher recovery means there
            // is no proof that prior app cgroups were cleaned. Preserve all
            // app-host holds without turning optional app failure into a
            // health-listener failure.
            return Ok(());
        }
        let inventory = host.workload_inventory()?;
        if inventory
            .iter()
            .any(|child| child.class == crate::cgroup_v2::WorkloadCgroupClass::TrustedApp)
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "app cgroup remains after launcher shutdown; admission holds retained",
            ));
        }
        let released = self
            .runtime
            .with_admission_controller(release_all_app_host_holds);
        match released {
            Some(result) => result.map_err(admission_io_error),
            None => Ok(()),
        }
    }
}

impl RequestHandler<RuntimeContext> for RuntimeWorkloadOwner<'_> {
    fn handle(
        &mut self,
        context: &RuntimeContext,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        self.reap_apps_and_release_holds();
        if matches!(
            request.operation,
            Operation::WorkloadSubmit | Operation::WorkloadGet | Operation::WorkloadStop
        ) {
            let Some(host) = self.app_host.as_ref() else {
                return Err(BrokerFault::Unavailable);
            };
            let audited = self.runtime.with_admission_controller(|admission| {
                audit_shared_workload_inventory(admission, host)
            });
            if !matches!(audited, Some(Ok(_))) {
                return Err(BrokerFault::Unavailable);
            }
        }
        self.runtime.handle(context, request)
    }
}

impl crate::capability_control_protocol::CapabilityControlOwner for RuntimeWorkloadOwner<'_> {
    type Context = <crate::o1_runtime_authority::RuntimeO1Owner as crate::capability_control_protocol::CapabilityControlOwner>::Context;

    fn preflight(
        &mut self,
        peer: crate::broker::AuthenticatedPeerCredentials,
    ) -> Result<(), BrokerFault> {
        self.reap_apps_and_release_holds();
        crate::capability_control_protocol::CapabilityControlOwner::preflight(&mut self.o1, peer)
    }

    fn authorize(
        &mut self,
        peer: crate::broker::AuthenticatedPeerCredentials,
        request: &crate::capability_control_protocol::CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        self.reap_apps_and_release_holds();
        crate::capability_control_protocol::CapabilityControlOwner::authorize(
            &mut self.o1,
            peer,
            request,
        )
    }

    fn handle(
        &mut self,
        context: &Self::Context,
        request: &crate::capability_control_protocol::CapabilityControlRequest,
    ) -> Result<crate::broker::StrictJson, BrokerFault> {
        self.reap_apps_and_release_holds();
        crate::capability_control_protocol::CapabilityControlOwner::handle(
            &mut self.o1,
            context,
            request,
        )
    }
}

/// Serve health and the existing settings/workload service composition. App
/// operations are denied unless a durable process-lifetime session binding
/// exists. The registry is intentionally not populated here.
pub fn run_local_runtime_listener(
    shutdown: &AtomicBool,
    config: RuntimeListenerConfig,
    services: RuntimeListenerServices<'_>,
) -> io::Result<()> {
    let RuntimeListenerServices {
        workload,
        app_host,
        ozmafs,
        mesh_workloads,
        mesh_membership_authority,
    } = services;
    let RuntimeWorkloadServices {
        workloads,
        settings,
        admission,
        backend,
        storage_scope_resolver,
    } = workload;
    // Keep the accepted credential/revocation verifier and journal lock for
    // the listener lifetime. O1 remains effectless until the shared dispatch,
    // lease, workload and worker owners are composed.
    let _mesh_membership_authority = mesh_membership_authority;
    crate::broker_health::ensure_runtime_directories(RUNTIME_DIR)?;
    let listener =
        crate::broker_listener::BrokerListener::bind(SOCKET_PATH, Duration::from_secs(2))?;
    let control_listener = crate::broker_listener::BrokerListener::bind(
        CAPABILITY_CONTROL_SOCKET_PATH,
        Duration::from_secs(2),
    )?;
    let (control_forwarder, control_owner) =
        crate::capability_control_protocol::bounded_runtime_forwarder(16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "O1 request queue capacity must be positive",
            )
        })?;
    let mut authorizer = RuntimeAuthorizer::new(config.owner_uid, config.sessions);
    let handler = match (admission, backend) {
        (Some(admission), Some(backend)) => {
            RuntimeHandler::with_admission_backend_and_settings_continuity(
                RuntimeHandlerMetadata {
                    generation: config.generation,
                    desired_workloads: config.desired_workloads,
                    workload_backend: config.workload_backend,
                },
                workloads,
                settings,
                admission,
                backend,
                storage_scope_resolver,
                config.settings_instance_continuity,
            )
        }
        _ => RuntimeHandler::new_with_settings_continuity(
            RuntimeHandlerMetadata {
                generation: config.generation,
                desired_workloads: config.desired_workloads,
                workload_backend: config.workload_backend,
            },
            workloads,
            settings,
            config.settings_instance_continuity,
        ),
    };
    let handler = if let Some(mesh_handler) = mesh_workloads {
        handler.with_mesh_workload_handler(mesh_handler)
    } else {
        handler
    };
    #[cfg(feature = "sqlite-provider")]
    let mut handler = if let Some(store) = ozmafs.sqlite_item_store {
        handler.with_sqlite_item_store(store)
    } else if let Some(store) = ozmafs.item_store {
        handler.with_item_store(store)
    } else {
        handler
    };
    #[cfg(not(feature = "sqlite-provider"))]
    let mut handler = match ozmafs.item_store {
        Some(store) => handler.with_item_store(store),
        None => handler,
    };
    if let Some(leases) = ozmafs.open_leases {
        handler = handler.with_open_leases(leases);
    }
    #[cfg(feature = "sqlite-provider")]
    if let Some(leases) = ozmafs.sqlite_open_leases {
        handler = handler.with_sqlite_open_leases(leases);
    }
    if let Some(store) = ozmafs.log_store {
        handler = handler.with_log_store(store);
    }
    if let Some(cache) = ozmafs.residency_cache {
        handler = handler.with_residency_cache(cache);
    }
    if let Some(collaboration) = ozmafs.collaboration_sessions {
        handler = handler.with_collaboration_sessions(collaboration);
    }
    if let Some(status_handler) = ozmafs.status_handler {
        handler = handler.with_status_handler(status_handler);
    }
    if let Some(mapped_status_handler) = ozmafs.mapped_status_handler {
        handler = handler.with_mapped_status_handler(mapped_status_handler);
    }
    if let Some(http_items_handler) = ozmafs.http_items_handler {
        handler = handler.with_http_items_handler(http_items_handler);
    }
    if let (Some(manager), Some(policy)) = (ozmafs.generation_manager, ozmafs.generation_policy) {
        handler = handler.with_generation_management(manager, policy);
    }
    let o1_owner = match crate::o1_runtime_authority::load_runtime_owner(&config.state_dir) {
        Ok(owner) => {
            eprintln!("ozmad-broker: O1 trust inputs loaded; lifecycle effects remain disabled");
            owner
        }
        Err(error) => {
            eprintln!("ozmad-broker: O1 trust inputs unavailable; authority disabled: {error}");
            crate::o1_runtime_authority::RuntimeO1Owner::fail_closed()
        }
    };
    let mut handler = RuntimeWorkloadOwner::new(handler, o1_owner);
    if let Some(app_host) = app_host {
        handler = handler.with_app_host(app_host);
    }
    let control_transport = crate::broker_listener::ForwardedCapabilityControlTransport {
        listener: control_listener,
        forwarder: control_forwarder,
        request_owner: control_owner,
    };
    let result = listener.run_with_forwarded_capability_control(
        shutdown,
        &mut authorizer,
        &mut handler,
        |handler| {
            if let Err(error) = handler.start_autostart_apps() {
                // Catalog/app startup is an optional provider failure. Keep
                // health available; the shared session authority is disabled
                // and uncertain committed holds remain durable.
                eprintln!("ozmad-broker: app autostart unavailable; app sessions disabled: {error}");
            }
            eprintln!("ozmad-broker: owner-UID read-only health socket ready; app access follows catalog and session policy");
            eprintln!("ozmad-broker: fail-closed O1 socket ready; authority remains disabled");
            Ok(())
        },
        control_transport,
    );
    let shutdown_result = handler.shutdown_app_host();
    match (result, shutdown_result) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_session::{AppSessionContext, SessionRegistry, SessionSettingsScope};
    use crate::broker::{Operation, StrictJson, PROTOCOL_VERSION};
    use crate::status_broker::StatusReadPolicy;

    #[derive(Clone)]
    struct StorageTestClock(u64);
    impl MonotonicClock for StorageTestClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    struct FakeLinuxSnapshotCollector(crate::linux_storage_discovery::LinuxStorageSnapshot);
    impl LinuxStorageSnapshotCollector for FakeLinuxSnapshotCollector {
        fn collect(
            &self,
            _: &[StoragePoolPolicy],
            _: u64,
        ) -> Result<
            crate::linux_storage_discovery::LinuxStorageSnapshot,
            crate::linux_storage_discovery::DiscoveryError,
        > {
            Ok(self.0.clone())
        }
    }

    fn fixture_pool_snapshot(
        observed_at: u64,
        freshness_ms: u64,
        include_capacity: bool,
    ) -> crate::linux_storage_discovery::LinuxStorageSnapshot {
        use crate::linux_storage_discovery::{discover_linux_storage, FilesystemCapacity};
        use std::collections::BTreeMap;
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/storage");
        let capacity = if include_capacity {
            BTreeMap::from([(
                "/data with space".to_owned(),
                FilesystemCapacity {
                    observed_at_unix_ms: observed_at,
                    freshness_ms,
                    block_size_bytes: 4096,
                    total_blocks: 1000,
                    free_blocks: 250,
                    available_blocks: 200,
                    total_inodes: 100,
                    free_inodes: 24,
                },
            )])
        } else {
            BTreeMap::new()
        };
        discover_linux_storage(
            &fixtures.join("sys"),
            &fixtures.join("proc"),
            &capacity,
            observed_at + 1,
            freshness_ms,
        )
        .unwrap()
    }

    fn storage_test_admission() -> LocalAdmissionController<StorageTestClock> {
        let mut admission = LocalAdmissionController::new(
            StorageTestClock(10),
            BTreeMap::from([
                (ResourceDimension::CpuMillis, EnforcementStrength::Hard),
                (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
                (ResourceDimension::ProcessCount, EnforcementStrength::Hard),
                (ResourceDimension::StorageBytes, EnforcementStrength::Hard),
            ]),
        );
        admission
            .update_observations(
                0,
                BTreeMap::from([
                    (
                        ResourceDimension::CpuMillis,
                        CapacityObservation::Known(1000),
                    ),
                    (
                        ResourceDimension::MemoryBytes,
                        CapacityObservation::Known(1_000_000),
                    ),
                    (
                        ResourceDimension::ProcessCount,
                        CapacityObservation::Known(10),
                    ),
                    (
                        ResourceDimension::StorageBytes,
                        CapacityObservation::Unknown(
                            crate::admission::UnknownCapacityReason::NotObserved,
                        ),
                    ),
                ]),
            )
            .unwrap();
        admission
    }

    fn storage_test_request(
        id: &str,
        revision: u64,
        volume: &str,
    ) -> crate::admission::LocalAdmissionRequest {
        crate::admission::LocalAdmissionRequest {
            request_id: id.into(),
            workload_id: format!("workload-{id}"),
            expected_revision: revision,
            lease_ttl_ms: 1000,
            claims: BTreeMap::from([(
                ResourceDimension::StorageBytes,
                ResourceClaim {
                    units: 1,
                    minimum_enforcement: MinimumEnforcement::Hard,
                },
            )]),
            storage: Some(StorageReservationScope {
                accounting_pool_id: "pool-main".into(),
                volume_id: volume.into(),
                exclusive: true,
            }),
        }
    }

    fn policy_temp_path(label: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "ozma-settings-continuity-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        directory.join("policy.json")
    }

    #[test]
    fn continuity_policy_defaults_disabled_when_missing() {
        let path = policy_temp_path("missing");
        assert!(!load_settings_continuity_policy(&path, unsafe { libc::geteuid() }).unwrap());
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn continuity_policy_accepts_root_owned_opt_in() {
        use std::os::unix::fs::PermissionsExt;
        let path = policy_temp_path("valid");
        std::fs::write(
            &path,
            br#"{"format":1,"settings_instance_continuity":true}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_settings_continuity_policy(&path, unsafe { libc::geteuid() }).unwrap());
        let directory = path.parent().unwrap().to_owned();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn continuity_policy_rejects_group_or_world_writable_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = policy_temp_path("unsafe");
        std::fs::write(
            &path,
            br#"{"format":1,"settings_instance_continuity":true}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            load_settings_continuity_policy(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let directory = path.parent().unwrap().to_owned();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn continuity_policy_rejects_writable_parent_directory() {
        use std::os::unix::fs::PermissionsExt;
        let path = policy_temp_path("unsafe-parent");
        std::fs::write(
            &path,
            br#"{"format":1,"settings_instance_continuity":true}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let directory = path.parent().unwrap().to_owned();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            load_settings_continuity_policy(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn continuity_policy_rejects_symlink_in_ancestor_path() {
        use std::os::unix::fs::PermissionsExt;

        let base = policy_temp_path("symlink-ancestor");
        let root = base.parent().unwrap().to_owned();
        let real = root.join("real");
        let nested = real.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let path = alias.join("nested").join("policy.json");
        std::fs::write(
            &path,
            br#"{"format":1,"settings_instance_continuity":true}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_settings_continuity_policy(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(alias).unwrap();
        std::fs::remove_dir(nested).unwrap();
        std::fs::remove_dir(real).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn continuity_policy_rejects_writable_non_sticky_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        let base = policy_temp_path("writable-ancestor");
        let root = base.parent().unwrap().to_owned();
        let writable = root.join("writable");
        let nested = writable.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = nested.join("policy.json");
        std::fs::write(
            &path,
            br#"{"format":1,"settings_instance_continuity":true}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_settings_continuity_policy(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(nested).unwrap();
        std::fs::remove_dir(writable).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn root_storage_scope_config_maps_only_configured_workloads() {
        use std::os::unix::fs::PermissionsExt;
        let path = policy_temp_path("storage-scope");
        assert!(
            load_root_workload_storage_scope_resolver(&path, unsafe { libc::geteuid() })
                .unwrap()
                .is_none()
        );
        std::fs::write(
            &path,
            br#"{"format":1,"entries":[{"owner":"user:alice","workload_id":"dashboard","accounting_pool_id":"pool-main","volume_id":"dashboard-data","maximum_storage_claim_bytes":1048576,"storage_claim_bytes":4096}]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let resolver = load_root_workload_storage_scope_resolver(&path, unsafe { libc::geteuid() })
            .unwrap()
            .unwrap();
        let scope = resolver
            .resolve(
                &WorkloadOwnerId::parse("user:alice").unwrap(),
                &WorkloadId::parse("dashboard").unwrap(),
            )
            .unwrap();
        assert_eq!(scope.accounting_pool_id, "pool-main");
        assert_eq!(scope.volume_id, "dashboard-data");
        assert!(scope.exclusive);
        assert_eq!(
            resolver.maximum_storage_claim_bytes(
                &WorkloadOwnerId::parse("user:alice").unwrap(),
                &WorkloadId::parse("dashboard").unwrap(),
            ),
            Some(1_048_576)
        );
        assert_eq!(
            resolver.configured_storage_claim_bytes(
                &WorkloadOwnerId::parse("user:alice").unwrap(),
                &WorkloadId::parse("dashboard").unwrap(),
            ),
            Some(4096)
        );
        assert!(resolver
            .resolve(
                &WorkloadOwnerId::parse("user:alice").unwrap(),
                &WorkloadId::parse("other").unwrap(),
            )
            .is_none());
        assert!(resolver
            .resolve(
                &WorkloadOwnerId::parse("user:bob").unwrap(),
                &WorkloadId::parse("dashboard").unwrap(),
            )
            .is_none());
        let directory = path.parent().unwrap().to_owned();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn root_storage_scope_config_rejects_duplicate_and_unknown_entries() {
        use std::os::unix::fs::PermissionsExt;
        let path = policy_temp_path("storage-scope-invalid");
        std::fs::write(
            &path,
            br#"{"format":1,"entries":[{"owner":"user:alice","workload_id":"dashboard","accounting_pool_id":"pool-a","volume_id":"vol-a","maximum_storage_claim_bytes":10},{"owner":"user:alice","workload_id":"dashboard","accounting_pool_id":"pool-b","volume_id":"vol-b","maximum_storage_claim_bytes":10}]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_root_workload_storage_scope_resolver(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::write(
            &path,
            br#"{"format":1,"entries":[{"owner":"user:alice","workload_id":"dashboard","accounting_pool_id":"pool-a","volume_id":"vol-a","maximum_storage_claim_bytes":10,"client_supplied":true}]}"#,
        )
        .unwrap();
        assert_eq!(
            load_root_workload_storage_scope_resolver(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::write(
            &path,
            br#"{"format":1,"entries":[{"owner":"user:alice","workload_id":"dashboard","accounting_pool_id":"pool-a","volume_id":"vol-a","maximum_storage_claim_bytes":0}]}"#,
        )
        .unwrap();
        assert_eq!(
            load_root_workload_storage_scope_resolver(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::write(
            &path,
            br#"{"format":1,"entries":[{"owner":"user:alice","workload_id":"dashboard","accounting_pool_id":"pool-a","volume_id":"vol-a","maximum_storage_claim_bytes":10,"storage_claim_bytes":11}]}"#,
        )
        .unwrap();
        assert_eq!(
            load_root_workload_storage_scope_resolver(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let directory = path.parent().unwrap().to_owned();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn root_storage_pool_policy_loads_only_unique_safe_mountpoints() {
        use std::os::unix::fs::PermissionsExt;
        let path = policy_temp_path("storage-pools");
        assert!(
            load_root_storage_pool_policies(&path, unsafe { libc::geteuid() })
                .unwrap()
                .is_none()
        );
        std::fs::write(
            &path,
            br#"{"format":1,"pools":[{"accounting_pool_id":"pool-main","mountpoint":"/srv/ozma-data","reserved_headroom_bytes":4096,"max_observation_age_ms":5000}]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let policies = load_root_storage_pool_policies(&path, unsafe { libc::geteuid() })
            .unwrap()
            .unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].accounting_pool_id, "pool-main");
        assert_eq!(policies[0].mountpoint, "/srv/ozma-data");
        assert_eq!(policies[0].reserved_headroom_bytes, 4096);
        assert_eq!(policies[0].max_observation_age_ms, 5000);

        for invalid in [
            br#"{"format":1,"pools":[{"accounting_pool_id":"pool-main","mountpoint":"/srv/../etc","reserved_headroom_bytes":0,"max_observation_age_ms":5000}]}"#.as_slice(),
            br#"{"format":1,"pools":[{"accounting_pool_id":"pool-main","mountpoint":"/srv//data/","reserved_headroom_bytes":0,"max_observation_age_ms":5000}]}"#.as_slice(),
            br#"{"format":1,"pools":[{"accounting_pool_id":"pool-main","mountpoint":"/srv/data","reserved_headroom_bytes":0,"max_observation_age_ms":0}]}"#.as_slice(),
            br#"{"format":1,"pools":[{"accounting_pool_id":"pool-a","mountpoint":"/srv/data","reserved_headroom_bytes":0,"max_observation_age_ms":5000},{"accounting_pool_id":"pool-b","mountpoint":"/srv/data","reserved_headroom_bytes":0,"max_observation_age_ms":5000}]}"#.as_slice(),
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert_eq!(
                load_root_storage_pool_policies(&path, unsafe { libc::geteuid() })
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        let directory = path.parent().unwrap().to_owned();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn configured_pool_refresh_reaches_admission_and_missing_config_is_a_noop() {
        let policy = StoragePoolPolicy {
            accounting_pool_id: "pool-main".into(),
            mountpoint: "/data with space".into(),
            reserved_headroom_bytes: 1024,
            max_observation_age_ms: 2000,
        };
        let snapshot = fixture_pool_snapshot(123_000, 5_000, true);
        let collector = FakeLinuxSnapshotCollector(snapshot);
        let mut admission = storage_test_admission();
        let initial_revision = admission.revision();
        refresh_storage_pool_observations(&mut admission, None, &collector, 123_500, 10).unwrap();
        assert_eq!(admission.revision(), initial_revision);
        assert_eq!(
            admission.snapshot().unwrap().observed[&ResourceDimension::MemoryBytes],
            CapacityObservation::Known(1_000_000)
        );

        refresh_storage_pool_observations(
            &mut admission,
            Some(std::slice::from_ref(&policy)),
            &collector,
            123_500,
            10,
        )
        .unwrap();
        let snapshot = admission.snapshot().unwrap();
        assert_eq!(
            snapshot.observed[&ResourceDimension::CpuMillis],
            CapacityObservation::Known(1000)
        );
        assert_eq!(
            snapshot.observed[&ResourceDimension::MemoryBytes],
            CapacityObservation::Known(1_000_000)
        );
        assert_eq!(
            snapshot.observed[&ResourceDimension::ProcessCount],
            CapacityObservation::Known(10)
        );
        let receipt = admission
            .admit(
                "owner",
                storage_test_request("pool-refresh", admission.revision(), "volume-a"),
            )
            .unwrap();
        assert!(matches!(
            receipt.disposition,
            crate::admission::AdmissionDisposition::Granted(_)
        ));
    }

    #[test]
    fn stale_or_unknown_pool_refresh_clears_storage_only_and_denies_new_claims() {
        let policy = StoragePoolPolicy {
            accounting_pool_id: "pool-main".into(),
            mountpoint: "/data with space".into(),
            reserved_headroom_bytes: 1024,
            max_observation_age_ms: 1000,
        };
        let mut admission = storage_test_admission();
        let fresh = FakeLinuxSnapshotCollector(fixture_pool_snapshot(123_000, 5_000, true));
        refresh_storage_pool_observations(
            &mut admission,
            Some(std::slice::from_ref(&policy)),
            &fresh,
            123_500,
            10,
        )
        .unwrap();
        let held = admission
            .admit(
                "owner",
                storage_test_request("held", admission.revision(), "volume-held"),
            )
            .unwrap();
        assert!(matches!(
            held.disposition,
            crate::admission::AdmissionDisposition::Granted(_)
        ));

        for (id, stale_snapshot, now) in [
            (
                "stale-refresh",
                fixture_pool_snapshot(120_000, 100, true),
                123_500,
            ),
            (
                "unknown-refresh",
                fixture_pool_snapshot(123_500, 1000, false),
                123_500,
            ),
        ] {
            let collector = FakeLinuxSnapshotCollector(stale_snapshot);
            assert!(refresh_storage_pool_observations(
                &mut admission,
                Some(std::slice::from_ref(&policy)),
                &collector,
                now,
                10,
            )
            .is_err());
            let snapshot = admission.snapshot().unwrap();
            assert_eq!(
                snapshot.observed[&ResourceDimension::CpuMillis],
                CapacityObservation::Known(1000)
            );
            assert_eq!(
                snapshot.observed[&ResourceDimension::MemoryBytes],
                CapacityObservation::Known(1_000_000)
            );
            assert_eq!(
                snapshot.observed[&ResourceDimension::ProcessCount],
                CapacityObservation::Known(10)
            );
            assert_eq!(snapshot.reserved[&ResourceDimension::StorageBytes], 1);
            let denied = admission
                .admit(
                    "other",
                    storage_test_request(id, admission.revision(), "volume-new"),
                )
                .unwrap();
            assert!(matches!(
                denied.disposition,
                crate::admission::AdmissionDisposition::Denied(
                    crate::admission::AdmissionDenial::StorageObservationUnknown { .. }
                )
            ));
        }
    }

    #[test]
    fn runtime_status_policy_is_app_scoped_and_profile_bound() {
        let policy = RuntimeStatusPolicy::new("org.ozma.indicators/1".into());
        let app = RuntimeContext::App(Box::new(AppSessionContext {
            app_instance: "app@status-test".into(),
            session: "session-status-test".into(),
            owner: "user:status-test".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        }));
        assert_eq!(
            policy.granted_capabilities(&app),
            &[crate::manifest_policy::STATUS_READ_CAPABILITY.to_owned()]
        );
        assert_eq!(
            policy.selected_profile(&app).unwrap(),
            "org.ozma.indicators/1"
        );
        assert!(policy.now_ms(&app).is_ok());
        assert!(policy
            .granted_capabilities(&RuntimeContext::Health)
            .is_empty());
        assert_eq!(
            policy.selected_profile(&RuntimeContext::Health),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            policy.now_ms(&RuntimeContext::Health),
            Err(BrokerFault::Denied)
        );
    }

    fn request(operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "runtime-test".into(),
            operation,
            payload: StrictJson(payload),
        }
    }

    #[test]
    fn runtime_workload_owner_serializes_broker_and_fail_closed_o1_calls() {
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "ozma-runtime-workload-owner-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut workloads = LocalWorkloadStore::open(directory.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(directory.join("settings.json")).unwrap();
        let runtime = RuntimeHandler::new(7, 3, "test", &mut workloads, &mut settings);
        let mut owner = RuntimeWorkloadOwner::new(
            runtime,
            crate::o1_runtime_authority::RuntimeO1Owner::fail_closed(),
        );

        let health = RequestHandler::handle(
            &mut owner,
            &RuntimeContext::Health,
            &request(Operation::Health, json!({})),
        )
        .unwrap();
        assert_eq!(health["status"], "ok");

        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        assert_eq!(
            crate::capability_control_protocol::CapabilityControlOwner::preflight(
                &mut owner,
                crate::broker::test_authenticated_peer_credentials(peer),
            ),
            Err(BrokerFault::Denied),
            "the same production owner processes O1, which remains fail-closed"
        );

        drop(owner);
        std::fs::remove_dir_all(directory).unwrap();
    }

    struct MeshRouteEcho;
    impl RequestHandler<RuntimeContext> for MeshRouteEcho {
        fn handle(
            &mut self,
            context: &RuntimeContext,
            request: &BrokerRequest,
        ) -> Result<Value, BrokerFault> {
            let RuntimeContext::App(app) = context else {
                return Err(BrokerFault::Denied);
            };
            Ok(json!({"route":"mesh", "owner":app.owner, "operation":request.operation}))
        }
    }

    #[test]
    fn mesh_runtime_route_is_opt_in_and_separate_from_legacy_workloads() {
        use std::os::unix::fs::PermissionsExt;
        let directory =
            std::env::temp_dir().join(format!("ozma-runtime-mesh-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let context = RuntimeContext::App(Box::new(AppSessionContext {
            app_instance: "app@mesh".into(),
            session: "session-mesh".into(),
            owner: "tenant.app".into(),
            artifact_sha256: Some("aa".repeat(32)),
            session_log_limits: None,
            settings: None,
        }));
        let mesh_request = request(
            Operation::MeshWorkloadSubmit,
            json!({
                "expected_store_revision":0, "workload_id":"demo", "backend":"wasm", "artifact_digest":"aa".repeat(32)
            }),
        );
        let mut workloads = LocalWorkloadStore::open(directory.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(directory.join("settings.json")).unwrap();
        let mut handler = RuntimeHandler::new(1, 0, "test", &mut workloads, &mut settings);
        assert_eq!(
            handler.handle(&context, &mesh_request),
            Err(BrokerFault::Denied)
        );
        drop(handler);

        let mut workloads = LocalWorkloadStore::open(directory.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(directory.join("settings.json")).unwrap();
        let mut mesh = MeshRouteEcho;
        let mut handler = RuntimeHandler::new(1, 0, "test", &mut workloads, &mut settings)
            .with_mesh_workload_handler(&mut mesh);
        let routed = handler.handle(&context, &mesh_request).unwrap();
        assert_eq!(routed["route"], "mesh");
        assert_eq!(routed["owner"], "tenant.app");
        assert_eq!(
            handler.handle(&context, &request(Operation::WorkloadSubmit, json!({}))),
            Err(BrokerFault::Denied),
            "the optional mesh handler must not replace the legacy workload handler"
        );
        drop(handler);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn health_remains_owner_scoped_and_other_routes_require_session_binding() {
        let mut authorizer = RuntimeAuthorizer::new(
            42,
            SessionAuthority::new(crate::app_session::SessionRegistry::default()),
        );
        let owner = PeerCredentials {
            pid: 1,
            uid: 42,
            gid: 42,
        };
        assert_eq!(
            authorizer.authorize(owner, &request(Operation::Health, Value::Null)),
            Ok(RuntimeContext::Health)
        );
        assert_eq!(
            authorizer.authorize(owner, &request(Operation::SettingsGet, json!({"key":"k"}))),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            authorizer.authorize(
                PeerCredentials { uid: 7, ..owner },
                &request(Operation::Health, Value::Null)
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            authorizer.authorize(owner, &request(Operation::Health, json!({"extra":true}))),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn preflight_allows_owner_or_bound_app_but_keeps_operation_check() {
        let app_peer = PeerCredentials {
            pid: std::process::id(),
            uid: 7,
            gid: 7,
        };
        let mut sessions = SessionRegistry::default();
        sessions
            .bind_verified(
                app_peer,
                AppSessionContext {
                    app_instance: "org.ozma.app.instance".into(),
                    session: "test-session".into(),
                    owner: "user:test".into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
                vec![Operation::SettingsGet],
            )
            .unwrap();
        let mut authorizer = RuntimeAuthorizer::new(42, SessionAuthority::new(sessions));
        let owner = PeerCredentials {
            pid: 1,
            uid: 42,
            gid: 42,
        };
        assert_eq!(authorizer.preflight(owner), Ok(()));
        assert_eq!(authorizer.preflight(app_peer), Ok(()));
        assert_eq!(
            authorizer.preflight(PeerCredentials { uid: 8, ..app_peer }),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            authorizer.authorize(
                app_peer,
                &request(Operation::SettingsPut, json!({"key":"k"}))
            ),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn app_health_grant_still_rejects_non_null_payload() {
        let sessions = SessionAuthority::new(SessionRegistry::default());
        let peer = PeerCredentials {
            pid: unsafe { libc::getpid() as u32 },
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        let context = AppSessionContext {
            app_instance: "app@runtime-test".into(),
            session: "session-runtime-test".into(),
            owner: "owner:runtime-test".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        };
        sessions
            .bind_verified(peer, context.clone(), vec![Operation::Health])
            .unwrap();
        let mut authorizer = RuntimeAuthorizer::new(peer.uid.wrapping_add(1), sessions);
        assert_eq!(
            authorizer.authorize(peer, &request(Operation::Health, Value::Null)),
            Ok(RuntimeContext::App(Box::new(context)))
        );
        assert_eq!(
            authorizer.authorize(peer, &request(Operation::Health, json!({"extra":true}))),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn launcher_shared_authority_binds_before_access_and_revokes_runtime_access() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "ozma-shared-session-authority-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("sessions.json");
        let authority = SessionAuthority::new(
            SessionRegistry::open_durable(&path, unsafe { libc::geteuid() }).unwrap(),
        );
        let mut authorizer = RuntimeAuthorizer::new(unsafe { libc::geteuid() }, authority.clone());
        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let context = AppSessionContext {
            app_instance: "dashboard@runtime-test".into(),
            session: "session-runtime-test".into(),
            owner: "user:runtime-test".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        };
        let request = request(Operation::WorkloadGet, json!({"workload_id":"dashboard"}));

        authority
            .bind_verified(peer, context.clone(), vec![Operation::WorkloadGet])
            .unwrap();
        assert_eq!(
            authorizer.authorize(peer, &request),
            Ok(RuntimeContext::App(Box::new(context)))
        );

        authority.revoke_pid(peer.pid).unwrap();
        assert_eq!(
            authorizer.authorize(peer, &request),
            Err(BrokerFault::Denied)
        );
        drop(authorizer);
        drop(authority);

        let mut reopened =
            SessionRegistry::open_durable(&path, unsafe { libc::geteuid() }).unwrap();
        assert_eq!(reopened.authorize(peer, &request), Err(BrokerFault::Denied));
        drop(reopened);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unavailable_shared_authority_cannot_mint_bindings() {
        let authority = SessionAuthority::unavailable();
        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        assert_eq!(
            authority.bind_verified(
                peer,
                AppSessionContext {
                    app_instance: "dashboard@runtime-test".into(),
                    session: "session-runtime-test".into(),
                    owner: "user:runtime-test".into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
                vec![Operation::WorkloadGet],
            ),
            Err(BrokerFault::Unavailable)
        );
    }

    #[test]
    fn authenticated_session_dispatches_owner_scoped_workload_lifecycle() {
        use crate::admission::{CapacityObservation, EnforcementStrength, ResourceDimension};
        use crate::broker::{RequestAuthorizer, RequestHandler};
        use crate::workload::{
            BackendCapabilities, DesiredPhase, EnforcementLevel, LocalWorkloadStore,
            WorkloadCapability, WorkloadId, WorkloadObserved,
        };
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        #[derive(Default)]
        struct TestBackend {
            observed: BTreeMap<WorkloadId, WorkloadObserved>,
            running_apply_calls: usize,
            stopped_apply_calls: usize,
        }
        impl crate::workload::WorkloadBackend for TestBackend {
            fn capabilities(&self) -> BackendCapabilities {
                let mut capabilities = BackendCapabilities::default();
                capabilities.declare(
                    WorkloadCapability::TrustedArtifactVerification,
                    EnforcementLevel::Hard,
                );
                capabilities.declare(
                    WorkloadCapability::ProcessTreeContainment,
                    EnforcementLevel::Hard,
                );
                capabilities
            }

            fn inspect(
                &mut self,
                id: &WorkloadId,
            ) -> Result<WorkloadObserved, crate::workload::WorkloadError> {
                Ok(self.observed.get(id).cloned().unwrap_or(WorkloadObserved {
                    phase: crate::workload::ObservedPhase::Stopped,
                    applied_revision: None,
                    failure: None,
                }))
            }

            fn apply(
                &mut self,
                desired: &crate::workload::WorkloadDesired,
            ) -> Result<(), crate::workload::WorkloadError> {
                if desired.phase == DesiredPhase::Prepared {
                    return Err(crate::workload::WorkloadError::Lost);
                }
                match desired.phase {
                    DesiredPhase::Prepared => return Err(crate::workload::WorkloadError::Lost),
                    DesiredPhase::Running => self.running_apply_calls += 1,
                    DesiredPhase::Stopped => self.stopped_apply_calls += 1,
                }
                self.observed.insert(
                    desired.id.clone(),
                    WorkloadObserved {
                        phase: match desired.phase {
                            DesiredPhase::Prepared => crate::workload::ObservedPhase::Absent,
                            DesiredPhase::Running => crate::workload::ObservedPhase::Running,
                            DesiredPhase::Stopped => crate::workload::ObservedPhase::Stopped,
                        },
                        applied_revision: Some(desired.revision),
                        failure: None,
                    },
                );
                Ok(())
            }
        }

        // A transport can lose its response after the handler has committed
        // the desired mutation. Keep the exact handler and authenticated
        // context, return Unavailable once after commit, then pass the retry
        // through the same dispatch path.
        struct LoseFirstReply<'a, H> {
            inner: &'a mut H,
            lose_next: bool,
            lost_response: Option<Value>,
        }
        impl<H: RequestHandler<RuntimeContext>> RequestHandler<RuntimeContext> for LoseFirstReply<'_, H> {
            fn handle(
                &mut self,
                context: &RuntimeContext,
                request: &BrokerRequest,
            ) -> Result<Value, BrokerFault> {
                let response = self.inner.handle(context, request)?;
                if self.lose_next {
                    self.lose_next = false;
                    self.lost_response = Some(response);
                    Err(BrokerFault::Unavailable)
                } else {
                    Ok(response)
                }
            }
        }

        let directory = std::env::temp_dir().join(format!(
            "ozma-runtime-workload-session-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();

        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let authority = SessionAuthority::new(SessionRegistry::default());
        authority
            .bind_verified(
                peer,
                AppSessionContext {
                    app_instance: "dashboard.runtime-lifecycle".into(),
                    session: "session-runtime-lifecycle".into(),
                    owner: "user:runtime-lifecycle".into(),
                    artifact_sha256: Some("a".repeat(64)),
                    session_log_limits: None,
                    settings: Some(SessionSettingsScope {
                        app_id: "org.ozma.dashboard".into(),
                        namespace: "org.ozma.dashboard.private".into(),
                        limits: ManifestSettingsLimits {
                            max_value_bytes: 2048,
                            max_total_bytes: Some(4096),
                        },
                        instance_continuity_authorized: false,
                    }),
                },
                vec![
                    Operation::Health,
                    Operation::WorkloadSubmit,
                    Operation::WorkloadGet,
                    Operation::WorkloadStop,
                    Operation::SettingsGet,
                ],
            )
            .unwrap();

        let mut authorizer = RuntimeAuthorizer::new(peer.uid.wrapping_add(1), authority.clone());
        let mut workloads = LocalWorkloadStore::open(directory.join("workloads.json")).unwrap();
        let mut settings = PrivateSettingsStore::open(directory.join("settings.json")).unwrap();
        let mut backend = TestBackend::default();
        let clock = RuntimeMonotonicClock::new();
        let enforcement = BTreeMap::from([
            (ResourceDimension::CpuMillis, EnforcementStrength::Hard),
            (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
            (ResourceDimension::ProcessCount, EnforcementStrength::Hard),
            (ResourceDimension::StorageBytes, EnforcementStrength::Hard),
        ]);
        let mut admission = LocalAdmissionController::new(clock, enforcement);
        admission
            .update_observations(
                0,
                BTreeMap::from([
                    (
                        ResourceDimension::CpuMillis,
                        CapacityObservation::Known(1_000),
                    ),
                    (
                        ResourceDimension::MemoryBytes,
                        CapacityObservation::Known(256 * 1024 * 1024),
                    ),
                    (
                        ResourceDimension::ProcessCount,
                        CapacityObservation::Known(64),
                    ),
                    (
                        ResourceDimension::StorageBytes,
                        CapacityObservation::Known(1024 * 1024 * 1024),
                    ),
                ]),
            )
            .unwrap();
        let expected_workload_store = &workloads as *const LocalWorkloadStore;
        let mut handler = RuntimeHandler::with_admission_backend(
            1,
            0,
            "test-admitted",
            &mut workloads,
            &mut settings,
            &mut admission,
            &mut backend,
        );
        let borrowed_workload_store = handler
            .with_workload_store(|store| store as *mut LocalWorkloadStore as *const _)
            .expect("admitted runtime exposes its owner-held workload store");
        assert_eq!(borrowed_workload_store, expected_workload_store);

        let mut app_health = request(Operation::Health, Value::Null);
        app_health.request_id = "runtime-app-health".into();
        let context = authorizer.authorize(peer, &app_health).unwrap();
        assert_eq!(
            handler.handle(&context, &app_health).unwrap(),
            json!({"status":"ok"})
        );
        let mut malformed_health = request(Operation::Health, json!({"debug":true}));
        malformed_health.request_id = "runtime-app-health-malformed".into();
        assert_eq!(
            authorizer.authorize(peer, &malformed_health),
            Err(BrokerFault::Denied)
        );

        let mut submit = request(
            Operation::WorkloadSubmit,
            json!({
                "workload_id": "dashboard",
                "expected_store_revision": 0,
                "backend": "native_process",
                "artifact_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        );
        submit.request_id = "runtime-submit".into();
        let context = authorizer.authorize(peer, &submit).unwrap();

        let mut mismatched_digest = submit.clone();
        mismatched_digest.request_id = "runtime-submit-wrong-digest".into();
        mismatched_digest.payload = crate::broker::StrictJson(json!({
            "workload_id":"dashboard-wrong-digest",
            "expected_store_revision":0,
            "backend":"native_process",
            "artifact_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }));
        assert_eq!(
            handler.handle(&context, &mismatched_digest),
            Err(BrokerFault::Denied)
        );
        let mut legacy_context = context.clone();
        if let RuntimeContext::App(app) = &mut legacy_context {
            app.artifact_sha256 = None;
        }
        assert_eq!(
            handler.handle(&legacy_context, &submit),
            Err(BrokerFault::Denied)
        );

        let mut dispatch = LoseFirstReply {
            inner: &mut handler,
            lose_next: true,
            lost_response: None,
        };
        assert_eq!(
            dispatch.handle(&context, &submit),
            Err(BrokerFault::Unavailable)
        );
        let committed_response = dispatch.lost_response.clone().unwrap();
        assert_eq!(
            committed_response["admission"]["disposition"]["kind"],
            "granted"
        );
        assert_eq!(
            committed_response["workload"]["disposition"],
            "desired_committed"
        );
        assert_eq!(committed_response["execution"], "running");

        let replay_response = dispatch.handle(&context, &submit).unwrap();
        assert_eq!(replay_response["workload"]["replayed"], true);
        assert_eq!(
            replay_response["reservation_id"],
            committed_response["reservation_id"]
        );
        assert_eq!(
            replay_response["workload"]["store_revision"],
            committed_response["workload"]["store_revision"]
        );
        drop(dispatch);

        // Reusing the same dispatch request ID with different workload
        // content must fail before creating a second desired record or
        // reconciling a second backend effect.
        let mut changed_submit = submit.clone();
        changed_submit.payload = crate::broker::StrictJson(json!({
            "workload_id":"dashboard-other",
            "expected_store_revision":1,
            "backend":"native_process",
            "artifact_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }));
        let changed_context = authorizer.authorize(peer, &changed_submit).unwrap();
        assert_eq!(
            handler.handle(&changed_context, &changed_submit),
            Err(BrokerFault::Conflict)
        );
        let mut changed_get = request(
            Operation::WorkloadGet,
            json!({"workload_id":"dashboard-other"}),
        );
        changed_get.request_id = "runtime-get-changed-submit".into();
        let changed_get_context = authorizer.authorize(peer, &changed_get).unwrap();
        assert_eq!(
            handler.handle(&changed_get_context, &changed_get),
            Err(BrokerFault::NotFound)
        );

        let mut forged_policy = submit.clone();
        forged_policy.request_id = "forged-policy".into();
        forged_policy.payload = crate::broker::StrictJson(json!({
            "workload_id":"dashboard-forged",
            "expected_store_revision":1,
            "backend":"native_process",
            "artifact_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "owner":"user:attacker",
            "lease_ttl_ms":1,
            "claims":{"memory_bytes":{"units":1,"minimum_enforcement":"observe_only"}},
            "requirements":{"version":1,"require_hard":[]}
        }));
        assert_eq!(
            handler.handle(&context, &forged_policy),
            Err(BrokerFault::InvalidRequest)
        );

        let mut get = request(Operation::WorkloadGet, json!({"workload_id": "dashboard"}));
        get.request_id = "runtime-get".into();
        let context = authorizer.authorize(peer, &get).unwrap();
        let result = handler.handle(&context, &get).unwrap();
        assert_eq!(result["desired"]["phase"], "running");

        // Settings reach the provider only through the manifest/local scope
        // carried by this authenticated process binding.
        let mut settings_get = request(Operation::SettingsGet, json!({"key":"theme"}));
        settings_get.request_id = "runtime-settings-get".into();
        let settings_context = authorizer.authorize(peer, &settings_get).unwrap();
        assert_eq!(
            handler.handle(&settings_context, &settings_get),
            Err(BrokerFault::NotFound)
        );

        let mut stop = request(
            Operation::WorkloadStop,
            json!({
                "workload_id": "dashboard",
                "expected_workload_revision": 1
            }),
        );
        stop.request_id = "runtime-stop".into();
        let context = authorizer.authorize(peer, &stop).unwrap();
        let result = handler.handle(&context, &stop).unwrap();
        assert_eq!(result["disposition"], "desired_committed");
        assert_eq!(result["capacity"], "released");
        drop(handler);
        let snapshot_before_revoked_submit = workloads.snapshot();
        let backend_counts_before_revoked_submit =
            (backend.running_apply_calls, backend.stopped_apply_calls);
        // Revocation is checked at dispatch authorization time. A later
        // request from this peer must be rejected before the workload handler
        // can mutate desired state or call the backend.
        authority.revoke_pid(peer.pid).unwrap();
        let mut revoked_submit = request(
            Operation::WorkloadSubmit,
            json!({
                "workload_id":"dashboard-after-revoke",
                "expected_store_revision":2,
                "backend":"native_process",
                "artifact_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        );
        revoked_submit.request_id = "runtime-submit-after-revoke".into();
        assert_eq!(
            authorizer.authorize(peer, &revoked_submit),
            Err(BrokerFault::Denied)
        );
        assert_eq!(workloads.snapshot(), snapshot_before_revoked_submit);
        assert_eq!(
            (backend.running_apply_calls, backend.stopped_apply_calls),
            backend_counts_before_revoked_submit
        );
        assert_eq!(
            workloads
                .snapshot()
                .desired(&WorkloadId::parse("dashboard").unwrap())
                .unwrap()
                .phase,
            DesiredPhase::Stopped
        );
        assert_eq!(workloads.snapshot().revision(), 2);
        assert!(workloads
            .snapshot()
            .desired(&WorkloadId::parse("dashboard-other").unwrap())
            .is_none());
        assert_eq!(backend.observed.len(), 1);
        assert_eq!(backend.running_apply_calls, 1);
        assert_eq!(backend.stopped_apply_calls, 1);

        drop(workloads);
        drop(settings);
        drop(authorizer);
        drop(authority);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn workload_routes_deny_without_admission_and_when_capacity_is_unknown() {
        use crate::admission::{EnforcementStrength, ResourceDimension};
        use crate::broker::RequestHandler;
        use crate::workload::LocalWorkloadStore;
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "ozma-runtime-admission-deny-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();

        let context = RuntimeContext::App(Box::new(AppSessionContext {
            app_instance: "dashboard.admission-deny".into(),
            session: "session-admission-deny".into(),
            owner: "user:admission-deny".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        }));
        let submit = request(
            Operation::WorkloadSubmit,
            json!({
                "workload_id":"dashboard",
                "expected_store_revision":0,
                "backend":"native_process",
                "artifact_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        );

        let mut unconfigured_store =
            LocalWorkloadStore::open(directory.join("unconfigured.json")).unwrap();
        let mut unconfigured_settings =
            PrivateSettingsStore::open(directory.join("unconfigured-settings.json")).unwrap();
        let mut unconfigured = RuntimeHandler::new(
            1,
            0,
            "unconfigured",
            &mut unconfigured_store,
            &mut unconfigured_settings,
        );
        assert_eq!(
            unconfigured.handle(&context, &submit),
            Err(BrokerFault::Denied)
        );
        drop(unconfigured);
        assert!(unconfigured_store
            .snapshot()
            .owner(&crate::workload::WorkloadId::parse("dashboard").unwrap())
            .is_none());

        let mut unknown_store = LocalWorkloadStore::open(directory.join("unknown.json")).unwrap();
        let mut unknown_settings =
            PrivateSettingsStore::open(directory.join("unknown-settings.json")).unwrap();
        let enforcement = BTreeMap::from([
            (ResourceDimension::CpuMillis, EnforcementStrength::Hard),
            (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
            (ResourceDimension::ProcessCount, EnforcementStrength::Hard),
            (ResourceDimension::StorageBytes, EnforcementStrength::Hard),
        ]);
        let mut admission =
            LocalAdmissionController::new(RuntimeMonotonicClock::new(), enforcement);
        let mut handler = RuntimeHandler::with_admission(
            1,
            0,
            "test-unknown-capacity",
            &mut unknown_store,
            &mut unknown_settings,
            &mut admission,
        );
        assert_eq!(handler.handle(&context, &submit), Err(BrokerFault::Denied));

        drop(handler);
        assert!(unknown_store
            .snapshot()
            .owner(&crate::workload::WorkloadId::parse("dashboard").unwrap())
            .is_none());

        drop(unknown_store);
        drop(unknown_settings);
        drop(unconfigured_store);
        drop(unconfigured_settings);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn failed_durable_revocation_denies_through_every_authority_clone() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!(
            "ozma-session-revoke-failure-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sessions = SessionRegistry::open_durable(directory.join("sessions.json"), unsafe {
            libc::geteuid()
        })
        .unwrap();
        let authority = SessionAuthority::new(sessions);
        let mut authorizer = RuntimeAuthorizer::new(unsafe { libc::geteuid() }, authority.clone());
        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        authority
            .bind_verified(
                peer,
                AppSessionContext {
                    app_instance: "dashboard@revoke-failure".into(),
                    session: "session-revoke-failure".into(),
                    owner: "user:revoke-failure".into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
                vec![Operation::WorkloadGet],
            )
            .unwrap();
        let request = request(Operation::WorkloadGet, json!({"workload_id":"dashboard"}));
        assert!(authorizer.authorize(peer, &request).is_ok());

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            authority.revoke_pid(peer.pid),
            Err(BrokerFault::Unavailable)
        );
        assert!(!authority.is_available());
        assert_eq!(
            authorizer.authorize(peer, &request),
            Err(BrokerFault::Denied)
        );

        drop(authorizer);
        drop(authority);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn catalog_cgroup_limits_round_cpu_up_and_keep_exact_memory_and_pids() {
        let claims = claims_for_cgroup_limits(crate::cgroup_v2::Limits {
            cpu_quota_us: 50_001,
            cpu_period_us: 100_000,
            memory_max_bytes: 17_000_001,
            pids_max: 37,
        })
        .unwrap();
        assert_eq!(claims[&ResourceDimension::CpuMillis].units, 501);
        assert_eq!(claims[&ResourceDimension::MemoryBytes].units, 17_000_001);
        assert_eq!(claims[&ResourceDimension::ProcessCount].units, 37);
        assert!(claims
            .values()
            .all(|claim| claim.minimum_enforcement == MinimumEnforcement::Hard));
    }

    #[test]
    fn only_committed_or_recovery_hold_reservations_cover_live_cgroups() {
        let limits = crate::cgroup_v2::Limits {
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 1 << 20,
            pids_max: 8,
        };
        let claims = claims_for_cgroup_limits(limits).unwrap();
        let reservation = |state| crate::admission::LocalReservation {
            reservation_id: "local-1".into(),
            caller_id: "native-owner".into(),
            request_id: "request-1".into(),
            workload_id: "workload-1".into(),
            revision: 1,
            expires_at_ms: 100,
            claims: claims.clone(),
            storage: None,
            state,
        };
        assert!(require_committed_reservation(
            &[reservation(crate::admission::ReservationState::Committed)],
            "native-owner",
            "workload-1",
            &claims,
        )
        .is_ok());
        assert!(require_committed_reservation(
            &[reservation(
                crate::admission::ReservationState::RecoveryHold
            )],
            "native-owner",
            "workload-1",
            &claims,
        )
        .is_ok());
        assert!(require_committed_reservation(
            &[reservation(crate::admission::ReservationState::Active)],
            "native-owner",
            "workload-1",
            &claims,
        )
        .is_err());
    }

    #[test]
    fn catalog_recovery_releases_old_holds_only_after_proving_no_app_cgroups() {
        let mut admission = LocalAdmissionController::new(
            RuntimeMonotonicClock::new(),
            BTreeMap::from([
                (ResourceDimension::CpuMillis, EnforcementStrength::Hard),
                (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
                (ResourceDimension::ProcessCount, EnforcementStrength::Hard),
                (ResourceDimension::StorageBytes, EnforcementStrength::Hard),
            ]),
        );
        admission
            .update_observations(
                0,
                BTreeMap::from([
                    (
                        ResourceDimension::CpuMillis,
                        CapacityObservation::Known(4000),
                    ),
                    (
                        ResourceDimension::MemoryBytes,
                        CapacityObservation::Known(1 << 30),
                    ),
                    (
                        ResourceDimension::ProcessCount,
                        CapacityObservation::Known(4096),
                    ),
                    (
                        ResourceDimension::StorageBytes,
                        CapacityObservation::Unknown(
                            crate::admission::UnknownCapacityReason::NotObserved,
                        ),
                    ),
                ]),
            )
            .unwrap();
        let spec = crate::runtime_app_host::CatalogAppReservation {
            app_id: "dashboard".into(),
            workload_id: "catalog-app-generation-a".into(),
            limits: crate::cgroup_v2::Limits {
                cpu_quota_us: 50_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 1 << 20,
                pids_max: 8,
            },
            autostart: true,
        };
        let request =
            app_admission_request(&mut admission, &spec, "app-run-test-initial".into()).unwrap();
        let receipt = admission.admit(APP_HOST_ADMISSION_CALLER, request).unwrap();
        let crate::admission::AdmissionDisposition::Granted(reservation) = receipt.disposition
        else {
            panic!("fixture admission should grant");
        };
        admission
            .commit_reservation(APP_HOST_ADMISSION_CALLER, &reservation.reservation_id)
            .unwrap();

        let lingering_app_cgroup = crate::cgroup_v2::WorkloadCgroupInventory {
            id: "app-0123456789abcdef0123456789abcdef".into(),
            class: crate::cgroup_v2::WorkloadCgroupClass::TrustedApp,
            limits: spec.limits,
            processes: Vec::new(),
            populated: false,
        };
        assert!(
            release_recovered_catalog_holds(&mut admission, true, &[lingering_app_cgroup],)
                .is_err()
        );
        assert!(release_recovered_catalog_holds(&mut admission, false, &[]).is_err());
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|saved| saved.reservation_id == reservation.reservation_id)
                .unwrap()
                .state,
            crate::admission::ReservationState::Committed
        );

        // The current trusted catalog may have no entries (or only generation
        // B); successful recovery plus an empty app inventory proves that all
        // app-host-owned generation A holds are safe to retire.
        release_recovered_catalog_holds(&mut admission, true, &[]).unwrap();
        assert_eq!(
            admission
                .snapshot()
                .unwrap()
                .reservations
                .iter()
                .find(|saved| saved.reservation_id == reservation.reservation_id)
                .unwrap()
                .state,
            crate::admission::ReservationState::Released
        );
    }
}
