//! Fail-closed runtime owner for a recovered trusted app launcher.
//!
//! The Supervisor accepts an optional root-owned local catalog with a pinned
//! ML-DSA-65 signer. Missing or rejected configuration disables app sessions;
//! a valid catalog is verified through fresh host challenges and a durable
//! replay journal before explicitly autostarted entries run. The broker uses
//! the same durable session authority as the recovered singleton launcher.
//! If the catalog is absent, this host revokes app sessions but does not
//! recover stale app cgroups because no trusted UID range or resource limits
//! are available; orphaned processes may remain until host-level cleanup.
//! The replay journal covers process crashes, not privileged rollback of its
//! backing storage.

use crate::app_session::{AppSessionContext, SessionAuthority, SessionLogLimits, SessionRegistry};
use crate::broker::{BrokerFault, Operation};
use crate::cgroup_v2::{CgroupManager, Limits, WorkloadUidAllocator};
use crate::manifest_policy::{
    authorize_manifest_launch, LocalAppGrantPolicy, LocalSettingsGrant, ManifestLaunchRequest,
    VerifiedLaunchPolicy,
};
use crate::portable_app::{
    HostCapabilities, ManifestTrustKey, ReplayGuard, SignedManifestEnvelope,
};
use crate::private_settings::ManifestSettingsLimits;
use crate::trusted_launcher::{
    AppLaunchPolicy, LaunchAuthorization, TrustedAppLauncher, TrustedAppSpec,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const MAX_APP_CATALOG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_APP_CATALOG_ENTRIES: usize = 256;
const APP_CGROUP_ROOT: &str = "/sys/fs/cgroup/ozma-workloads";
const APP_STATE_DIR: &str = "/var/lib/ozma/app-host";
const MANIFEST_REPLAY_PATH: &str = "/var/lib/ozma/app-host/manifest-replay-v1.json";
const APP_CATALOG_PATH: &str = "/etc/ozma/apps-v1.json";

/// Launcher lifecycle shared by the local runtime and broker.
///
/// `disabled` is the runtime default while trusted app configuration is
/// absent. It cannot launch, and its empty session authority denies app
/// requests. `recover` is deliberately explicit and requires trusted local
/// specifications and a host policy implementation.
pub struct RuntimeAppHost<P> {
    devices: crate::seat_devices::SeatDevices,
    focused: BTreeMap<String, crate::broker::PeerCredentials>,
    launcher: Option<TrustedAppLauncher>,
    policy: Option<P>,
    sessions: SessionAuthority,
    autostart_app_ids: Vec<String>,
}

#[cfg(feature = "qemu-smoke")]
impl RuntimeAppHost<CatalogLaunchPolicy> {
    /// Private in-memory registry for the isolated input guest. No launch
    /// policy, cgroup owner or shared runtime state is attached.
    pub fn input_guest(
        context: AppSessionContext,
        lease: crate::account_lease::Requirement,
    ) -> io::Result<Self> {
        let sessions = SessionAuthority::new(SessionRegistry::default());
        let peer = crate::broker::PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        sessions
            .bind_for_launch(peer, context, vec![Operation::Health], Some(lease))
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        Ok(Self {
            launcher: None,
            policy: None,
            sessions,
            autostart_app_ids: Vec::new(),
            devices: Default::default(),
            focused: Default::default(),
        })
    }
}

impl<P: AppLaunchPolicy> RuntimeAppHost<P> {
    /// Construct the no-app runtime. No process binding can be minted through
    /// the host and every launch attempt fails closed.
    pub fn disabled() -> Self {
        Self::disabled_with_session_authority(SessionAuthority::new(SessionRegistry::default()))
    }

    /// Construct a disabled host around the durable session authority already
    /// opened by the runtime. This is the safe default for broker composition
    /// until a trusted launcher configuration exists. Existing bindings are
    /// revoked from process-local authority before the broker receives a
    /// clone, since no recovered launcher owns those processes in this mode.
    pub fn disabled_with_session_authority(sessions: SessionAuthority) -> Self {
        sessions.disable();
        Self {
            devices: Default::default(),
            focused: Default::default(),
            launcher: None,
            policy: None,
            sessions,
            autostart_app_ids: Vec::new(),
        }
    }

    /// Recover a singleton runtime launcher before serving broker requests.
    /// Callers must provide verified, locally trusted specs and a policy that
    /// derives authorization from host state rather than app request data.
    pub fn recover(
        cgroups: CgroupManager,
        uid_allocator: WorkloadUidAllocator,
        limits: Limits,
        lock_path: impl Into<PathBuf>,
        sessions: SessionAuthority,
        specs: Vec<TrustedAppSpec>,
        policy: P,
    ) -> io::Result<Self> {
        let mut launcher = TrustedAppLauncher::new_recovered_with_session_authority(
            cgroups,
            uid_allocator,
            limits,
            sessions.clone(),
            lock_path,
        )?;
        for spec in specs {
            if let Err(error) = launcher.register(spec) {
                sessions.disable();
                return Err(error);
            }
        }
        Ok(Self {
            devices: Default::default(),
            focused: Default::default(),
            launcher: Some(launcher),
            policy: Some(policy),
            sessions,
            autostart_app_ids: Vec::new(),
        })
    }

    /// Load the optional root-owned runtime catalog. A missing catalog creates
    /// a disabled host. A present catalog is fully validated before any
    /// launcher is recovered; only entries explicitly marked `autostart` are
    /// launched. The signed manifest is reverified with a fresh kernel nonce
    /// for each launch attempt and accepted challenges are journaled durably.
    pub fn load_system(
        sessions: SessionAuthority,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_workload_capabilities(sessions, false)
    }

    /// Load the system catalog with workload capabilities enabled only when
    /// the caller has already validated both the execution backend and the
    /// local resource admission authority.
    pub fn load_system_with_workload_capabilities(
        sessions: SessionAuthority,
        workload_capabilities_enabled: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_capabilities(sessions, workload_capabilities_enabled, false)
    }

    /// Load the system catalog with optional operation families exposed only
    /// when their backing providers were initialized before app startup.
    pub fn load_system_with_capabilities(
        sessions: SessionAuthority,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_provider_capabilities(
            sessions,
            workload_capabilities_enabled,
            log_capabilities_enabled,
            false,
            false,
        )
    }

    /// Load the catalog with provider capability families exposed only when
    /// their runtime backing providers have already initialized successfully.
    pub fn load_system_with_provider_capabilities(
        sessions: SessionAuthority,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
        collaboration_capabilities_enabled: bool,
        generation_management_capabilities_enabled: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_provider_capabilities_and_status(
            sessions,
            workload_capabilities_enabled,
            log_capabilities_enabled,
            collaboration_capabilities_enabled,
            generation_management_capabilities_enabled,
            false,
        )
    }

    /// Load the catalog with the local status capability exposed only when
    /// the explicitly configured status provider is ready.
    pub fn load_system_with_provider_capabilities_and_status(
        sessions: SessionAuthority,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
        collaboration_capabilities_enabled: bool,
        generation_management_capabilities_enabled: bool,
        status_capabilities_enabled: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_provider_capabilities_and_services(
            sessions,
            workload_capabilities_enabled,
            log_capabilities_enabled,
            collaboration_capabilities_enabled,
            generation_management_capabilities_enabled,
            status_capabilities_enabled,
            false,
        )
    }

    /// Also expose the public HTTP capability only when the trusted origin
    /// allowlist and broker handler are ready.
    pub fn load_system_with_provider_capabilities_and_services(
        sessions: SessionAuthority,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
        collaboration_capabilities_enabled: bool,
        generation_management_capabilities_enabled: bool,
        status_capabilities_enabled: bool,
        public_http_capabilities_enabled: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_provider_capabilities_and_services_mode(
            sessions,
            ProviderCapabilities {
                workload: workload_capabilities_enabled,
                log: log_capabilities_enabled,
                collaboration: collaboration_capabilities_enabled,
                generation_management: generation_management_capabilities_enabled,
                status: status_capabilities_enabled,
                public_http: public_http_capabilities_enabled,
                mapping_bootstrap: false,
            },
            true,
        )
    }

    /// Validate and recover the optional system catalog without launching
    /// autostart entries. The caller must invoke [`Self::launch_autostart`]
    /// only after the broker request loop is ready to serve those apps.
    pub fn load_system_with_provider_capabilities_and_services_deferred(
        sessions: SessionAuthority,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
        collaboration_capabilities_enabled: bool,
        generation_management_capabilities_enabled: bool,
        status_capabilities_enabled: bool,
        public_http_capabilities_enabled: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_provider_capabilities_and_services_deferred_and_mapping(
            sessions,
            ProviderCapabilities {
                workload: workload_capabilities_enabled,
                log: log_capabilities_enabled,
                collaboration: collaboration_capabilities_enabled,
                generation_management: generation_management_capabilities_enabled,
                status: status_capabilities_enabled,
                public_http: public_http_capabilities_enabled,
                mapping_bootstrap: false,
            },
        )
    }

    /// Also expose the mapping-bootstrap capability only when the composed
    /// mapping/status broker handler is installed.
    pub fn load_system_with_provider_capabilities_and_services_deferred_and_mapping(
        sessions: SessionAuthority,
        provider_capabilities: ProviderCapabilities,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        Self::load_system_with_provider_capabilities_and_services_mode(
            sessions,
            provider_capabilities,
            false,
        )
    }

    fn load_system_with_provider_capabilities_and_services_mode(
        sessions: SessionAuthority,
        provider_capabilities: ProviderCapabilities,
        launch_autostart: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        let shared_sessions = sessions.clone();
        let result = Self::load_system_inner(sessions, provider_capabilities, launch_autostart);
        if result.is_err() {
            shared_sessions.disable();
        }
        result
    }

    fn load_system_inner(
        sessions: SessionAuthority,
        provider_capabilities: ProviderCapabilities,
        launch_autostart: bool,
    ) -> io::Result<RuntimeAppHost<CatalogLaunchPolicy>> {
        let owner_uid = unsafe { libc::geteuid() };
        let state_dir = Path::new(APP_STATE_DIR);
        ensure_private_app_state_dir(state_dir, owner_uid)?;
        let Some(catalog) = read_trusted_app_catalog(Path::new(APP_CATALOG_PATH), owner_uid)?
        else {
            sessions.disable();
            cleanup_unconfigured_app_cgroups(owner_uid)?;
            return Ok(RuntimeAppHost::disabled_with_session_authority(sessions));
        };
        let root_key = ManifestTrustKey::from_algorithm_hex(
            &catalog.signer_algorithm,
            &catalog.signer_public_key_hex,
        )
        .map_err(|_| invalid_catalog("invalid portable-app signer key"))?;
        let replay_guard = ReplayGuard::open_durable_with_trust(
            Path::new(MANIFEST_REPLAY_PATH),
            owner_uid,
            &root_key,
            catalog.replay_capacity,
        )
        .map_err(|_| invalid_catalog("durable manifest replay guard unavailable"))?;

        let cgroups = CgroupManager::open_delegated(APP_CGROUP_ROOT, owner_uid)?;
        let allocator = WorkloadUidAllocator::open(
            state_dir.join("uid-assignments-v1.json"),
            catalog.uid_range_start,
            catalog.uid_range_end,
            owner_uid,
        )?;
        let launch_policy = CatalogLaunchPolicy::new_with_all_provider_capabilities(
            catalog,
            root_key,
            replay_guard,
            provider_capabilities,
        );
        let specs = launch_policy.trusted_specs()?;
        let autostart = launch_policy.autostart_ids();
        let limits = launch_policy.limits;
        let mut host = RuntimeAppHost::recover(
            cgroups,
            allocator,
            limits,
            state_dir.join("launcher.lock"),
            sessions,
            specs,
            launch_policy,
        )?;
        host.autostart_app_ids = autostart;
        if launch_autostart {
            host.launch_autostart()?;
        }
        Ok(host)
    }

    /// Launch only the catalog entries explicitly marked for autostart.
    /// This is idempotent: a failed launch disables the shared session
    /// authority, and no entry is attempted again by a repeated call.
    pub fn launch_autostart(&mut self) -> io::Result<()> {
        let app_ids = std::mem::take(&mut self.autostart_app_ids);
        for app_id in app_ids {
            match self.launch(&app_id) {
                Ok(pid) => eprintln!(
                    "ozmad-app-host: catalog validation passed; autostart launch returned success app_id={app_id} pid={pid}"
                ),
                Err(error) => {
                    let _ = self.shutdown(Duration::from_secs(2));
                    self.sessions.disable();
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("configured app {app_id} failed autostart: {error}"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Clone this exact authority into the broker authorizer.
    pub fn session_authority(&self) -> SessionAuthority {
        self.sessions.clone()
    }

    /// Launch a trusted, pre-registered application.
    pub fn launch(&mut self, app_id: &str) -> io::Result<u32> {
        let (Some(launcher), Some(policy)) = (&mut self.launcher, &mut self.policy) else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "runtime app host is disabled",
            ));
        };
        launcher.launch(app_id, policy)
    }

    /// Called only by the trusted device owner with fresh descriptors.
    pub fn provision_seat(
        &mut self,
        resource: &str,
        devices: Vec<crate::seat_devices::Device>,
    ) -> io::Result<()> {
        self.devices.provision(resource, devices)
    }

    pub(crate) fn discard_unused_seat(&mut self, resource: &str) {
        self.devices.discard_unused(resource);
    }
    pub(crate) fn has_seat_focus(&self, peer: crate::broker::PeerCredentials) -> bool {
        self.focused.values().any(|holder| *holder == peer)
    }

    /// The compositor supplies credentials from the local transport. The
    /// account, session and generation are resolved by the launcher registry.
    pub fn focus_seat(
        &mut self,
        peer: crate::broker::PeerCredentials,
    ) -> io::Result<Vec<std::os::fd::OwnedFd>> {
        let (context, required) = self
            .sessions
            .seat_binding(peer)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let fds = self.devices.grant(&context, &required)?;
        self.focused.insert(context.session, peer);
        Ok(fds)
    }

    pub fn unfocus_seat(&mut self, session: &str) -> io::Result<()> {
        self.focused.remove(session);
        self.devices
            .reconcile(&self.focused.keys().cloned().collect())
    }

    /// Undo a failed descriptor transfer even if the binding expired during sendmsg.
    pub fn withdraw_peer_seat(&mut self, peer: crate::broker::PeerCredentials) -> io::Result<()> {
        self.focused.retain(|_, holder| *holder != peer);
        self.devices
            .reconcile(&self.focused.keys().cloned().collect())
    }

    pub fn reconcile_account_leases(&mut self, timeout: Duration) -> io::Result<()> {
        self.focused.retain(|session, peer| {
            self.sessions
                .seat_binding(*peer)
                .is_ok_and(|(ctx, _)| ctx.session == *session)
        });
        let devices = self
            .devices
            .reconcile(&self.focused.keys().cloned().collect());
        if let Some(launcher) = &mut self.launcher {
            launcher.reconcile_account_leases(timeout)?;
        }
        devices
    }

    pub fn active_pids(&self) -> impl Iterator<Item = u32> + '_ {
        self.launcher
            .iter()
            .flat_map(TrustedAppLauncher::active_pids)
    }

    pub fn shutdown(&mut self, timeout: Duration) -> io::Result<()> {
        self.focused.clear();
        let devices = self.devices.reconcile(&BTreeSet::new());
        if let Some(launcher) = &mut self.launcher {
            launcher.shutdown(timeout)?;
        }
        devices
    }
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeAppCatalog {
    format: u32,
    #[serde(default = "default_app_signer_algorithm")]
    signer_algorithm: String,
    signer_public_key_hex: String,
    uid_range_start: u32,
    uid_range_end: u32,
    limits: Limits,
    replay_capacity: usize,
    apps: Vec<RuntimeAppCatalogEntry>,
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeAppCatalogEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_lease: Option<crate::account_lease::Requirement>,
    app_id: String,
    executable: PathBuf,
    executable_sha256: String,
    arguments: Vec<String>,
    environment: BTreeMap<String, String>,
    manifest: SignedManifestEnvelope,
    allowed_operations: Vec<Operation>,
    owner: String,
    app_instance: String,
    settings: Option<CatalogSettingsGrant>,
    autostart: bool,
}

#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct CatalogSettingsGrant {
    namespace: String,
    limits: ManifestSettingsLimits,
    instance_continuity_authorized: bool,
}

pub struct CatalogLaunchPolicy {
    signer: ManifestTrustKey,
    replay_guard: ReplayGuard,
    entries: BTreeMap<String, RuntimeAppCatalogEntry>,
    limits: Limits,
    workload_capabilities_enabled: bool,
    log_capabilities_enabled: bool,
    collaboration_capabilities_enabled: bool,
    generation_management_capabilities_enabled: bool,
    status_capabilities_enabled: bool,
    public_http_capabilities_enabled: bool,
    mapping_bootstrap_capabilities_enabled: bool,
}

/// Host capability families exposed only after their runtime providers are
/// initialized and attached to the broker.
#[derive(Clone, Copy)]
pub struct ProviderCapabilities {
    pub workload: bool,
    pub log: bool,
    pub collaboration: bool,
    pub generation_management: bool,
    pub status: bool,
    pub public_http: bool,
    pub mapping_bootstrap: bool,
}

impl CatalogLaunchPolicy {
    #[cfg(test)]
    fn new(
        catalog: RuntimeAppCatalog,
        signer: impl Into<ManifestTrustKey>,
        replay_guard: ReplayGuard,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
    ) -> Self {
        Self::new_with_collaboration(
            catalog,
            signer,
            replay_guard,
            workload_capabilities_enabled,
            log_capabilities_enabled,
            false,
            false,
        )
    }

    #[cfg(test)]
    fn new_with_collaboration(
        catalog: RuntimeAppCatalog,
        signer: impl Into<ManifestTrustKey>,
        replay_guard: ReplayGuard,
        workload_capabilities_enabled: bool,
        log_capabilities_enabled: bool,
        collaboration_capabilities_enabled: bool,
        generation_management_capabilities_enabled: bool,
    ) -> Self {
        Self::new_with_all_provider_capabilities(
            catalog,
            signer,
            replay_guard,
            ProviderCapabilities {
                workload: workload_capabilities_enabled,
                log: log_capabilities_enabled,
                collaboration: collaboration_capabilities_enabled,
                generation_management: generation_management_capabilities_enabled,
                status: false,
                public_http: false,
                mapping_bootstrap: false,
            },
        )
    }

    fn new_with_all_provider_capabilities(
        catalog: RuntimeAppCatalog,
        signer: impl Into<ManifestTrustKey>,
        replay_guard: ReplayGuard,
        providers: ProviderCapabilities,
    ) -> Self {
        let limits = catalog.limits;
        let entries = catalog
            .apps
            .iter()
            .map(|entry| (entry.app_id.clone(), entry))
            .collect::<BTreeMap<_, _>>();
        let entries = entries
            .into_iter()
            .map(|(app_id, entry)| (app_id, clone_catalog_entry(entry)))
            .collect();
        Self {
            signer: signer.into(),
            replay_guard,
            entries,
            limits,
            workload_capabilities_enabled: providers.workload,
            log_capabilities_enabled: providers.log,
            collaboration_capabilities_enabled: providers.collaboration,
            generation_management_capabilities_enabled: providers.generation_management,
            status_capabilities_enabled: providers.status,
            public_http_capabilities_enabled: providers.public_http,
            mapping_bootstrap_capabilities_enabled: providers.mapping_bootstrap,
        }
    }

    fn trusted_specs(&self) -> io::Result<Vec<TrustedAppSpec>> {
        self.entries
            .values()
            .map(|entry| {
                TrustedAppSpec::new(
                    entry.app_id.clone(),
                    entry.executable.clone(),
                    entry.executable_sha256.clone(),
                    entry.arguments.clone(),
                    entry.environment.clone(),
                    entry.allowed_operations.clone(),
                )
            })
            .collect()
    }

    fn autostart_ids(&self) -> Vec<String> {
        self.entries
            .values()
            .filter(|entry| entry.autostart)
            .map(|entry| entry.app_id.clone())
            .collect()
    }
}

impl AppLaunchPolicy for CatalogLaunchPolicy {
    fn account_lease(&self, app_id: &str) -> Option<crate::account_lease::Requirement> {
        self.entries.get(app_id)?.account_lease.clone()
    }

    fn authorize_launch(&mut self, app_id: &str) -> Result<LaunchAuthorization, BrokerFault> {
        let entry = self.entries.get(app_id).ok_or(BrokerFault::Denied)?;
        if let Some(required) = &entry.account_lease {
            check_account_lease(&entry.owner, required, "launch")?;
        }
        let digest = decode_digest(&entry.executable_sha256).map_err(|_| BrokerFault::Denied)?;
        let nonce = kernel_nonce().map_err(|_| BrokerFault::Unavailable)?;
        let context = AppSessionContext {
            app_instance: entry.app_instance.clone(),
            session: format!(
                "runtime-{}",
                hex(&kernel_nonce().map_err(|_| BrokerFault::Unavailable)?)
            ),
            owner: entry.owner.clone(),
            artifact_sha256: None,
            settings: None,
            session_log_limits: None,
        };
        let local_policy = LocalAppGrantPolicy {
            app_id: entry.app_id.clone(),
            allowed_operations: entry.allowed_operations.clone(),
            settings: entry.settings.as_ref().map(|settings| LocalSettingsGrant {
                namespace: settings.namespace.clone(),
                limits: settings.limits.clone(),
                instance_continuity_authorized: settings.instance_continuity_authorized,
            }),
        };
        let mut supported = BTreeSet::from([
            crate::portable_app::PRIVATE_SETTINGS_CAPABILITY.to_owned(),
            crate::manifest_policy::OZMAFS_READ_CAPABILITY.to_owned(),
            crate::manifest_policy::OZMAFS_WRITE_CAPABILITY.to_owned(),
        ]);
        if self.status_capabilities_enabled {
            supported.insert(crate::manifest_policy::STATUS_READ_CAPABILITY.to_owned());
        }
        if self.mapping_bootstrap_capabilities_enabled {
            supported.insert(crate::manifest_policy::MAPPING_BOOTSTRAP_CAPABILITY.to_owned());
        }
        if self.public_http_capabilities_enabled {
            supported.insert(crate::manifest_policy::OZMAFS_HTTP_READ_CAPABILITY.to_owned());
        }
        if self.workload_capabilities_enabled {
            supported.extend([
                crate::manifest_policy::WORKLOAD_SUBMIT_CAPABILITY.to_owned(),
                crate::manifest_policy::WORKLOAD_GET_CAPABILITY.to_owned(),
                crate::manifest_policy::WORKLOAD_STOP_CAPABILITY.to_owned(),
            ]);
        }
        if self.log_capabilities_enabled {
            supported.extend([
                crate::manifest_policy::OZMA_LOG_APPEND_CAPABILITY.to_owned(),
                crate::manifest_policy::OZMA_LOG_READ_CAPABILITY.to_owned(),
            ]);
        }
        if self.collaboration_capabilities_enabled {
            supported.extend([
                crate::manifest_policy::OZMAFS_SESSION_READ_CAPABILITY.to_owned(),
                crate::manifest_policy::OZMAFS_SESSION_PAYLOAD_READ_CAPABILITY.to_owned(),
                crate::manifest_policy::OZMAFS_SESSION_WRITE_CAPABILITY.to_owned(),
            ]);
        }
        if self.generation_management_capabilities_enabled {
            supported.insert(crate::manifest_policy::GENERATION_MANAGEMENT_CAPABILITY.to_owned());
        }
        let host_capabilities = HostCapabilities {
            supported,
            max_log_bytes: crate::portable_app::MAX_APP_LOG_BYTES,
            log_limits: SessionLogLimits {
                max_record_bytes: 8192,
                max_records_per_minute: 100,
                max_total_bytes_per_minute: crate::portable_app::MAX_APP_LOG_BYTES,
            },
            max_setting_value_bytes: crate::portable_app::MAX_APP_SETTING_BYTES,
        };
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &entry.manifest,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &self.signer,
                host_capabilities: &host_capabilities,
                local_policy: &local_policy,
                context,
            },
            &mut self.replay_guard,
        )
        .map_err(|_| BrokerFault::Denied)?;
        let mut verified = VerifiedLaunchPolicy::default();
        verified.insert(authorization);
        verified.authorize_launch(app_id)
    }
}

fn clone_catalog_entry(entry: &RuntimeAppCatalogEntry) -> RuntimeAppCatalogEntry {
    RuntimeAppCatalogEntry {
        account_lease: entry.account_lease.clone(),
        app_id: entry.app_id.clone(),
        executable: entry.executable.clone(),
        executable_sha256: entry.executable_sha256.clone(),
        arguments: entry.arguments.clone(),
        environment: entry.environment.clone(),
        manifest: entry.manifest.clone(),
        allowed_operations: entry.allowed_operations.clone(),
        owner: entry.owner.clone(),
        app_instance: entry.app_instance.clone(),
        settings: entry
            .settings
            .as_ref()
            .map(|settings| CatalogSettingsGrant {
                namespace: settings.namespace.clone(),
                limits: settings.limits.clone(),
                instance_continuity_authorized: settings.instance_continuity_authorized,
            }),
        autostart: entry.autostart,
    }
}

fn read_trusted_app_catalog(path: &Path, owner_uid: u32) -> io::Result<Option<RuntimeAppCatalog>> {
    let Some(bytes) = read_private_policy(path, owner_uid)? else {
        return Ok(None);
    };
    let catalog: RuntimeAppCatalog = serde_json::from_slice(&bytes)
        .map_err(|_| invalid_catalog("catalog JSON is invalid or contains unknown fields"))?;
    validate_catalog(&catalog)?;
    Ok(Some(catalog))
}

pub(crate) fn read_private_policy(path: &Path, owner_uid: u32) -> io::Result<Option<Vec<u8>>> {
    if !path.is_absolute() {
        return Err(invalid_catalog("catalog path must be absolute"));
    }
    let mut current = PathBuf::from("/");
    let parent = path
        .parent()
        .ok_or_else(|| invalid_catalog("catalog path has no parent"))?;
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            _ => return Err(invalid_catalog("catalog path contains traversal")),
        }
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() || (current != path && !metadata.is_dir()) {
            return Err(invalid_catalog(
                "catalog path contains unsafe owner, mode, or type",
            ));
        }
        if current == parent && (metadata.uid() != owner_uid || metadata.mode() & 0o022 != 0) {
            return Err(invalid_catalog(
                "catalog directory must be owner-owned and not group/world writable",
            ));
        }
        if current != parent
            && current != path
            && metadata.mode() & 0o022 != 0
            && metadata.mode() & 0o1000 == 0
        {
            return Err(invalid_catalog(
                "catalog ancestor is writable without sticky protection",
            ));
        }
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_APP_CATALOG_BYTES
    {
        return Err(invalid_catalog(
            "catalog must be bounded root-owned regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_APP_CATALOG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APP_CATALOG_BYTES {
        return Err(invalid_catalog("catalog exceeds size limit"));
    }
    Ok(Some(bytes))
}

#[derive(Default)]
struct LeaseFloor {
    revision: u64,
    observed: u64,
    now: u64,
}

impl LeaseFloor {
    fn check(
        &mut self,
        path: &Path,
        account: &str,
        required: &crate::account_lease::Requirement,
        operation: &str,
        clock: impl FnOnce() -> Result<u64, BrokerFault>,
    ) -> Result<(), BrokerFault> {
        let bytes = read_private_policy(path, unsafe { libc::geteuid() })
            .map_err(|_| BrokerFault::Denied)?
            .ok_or(BrokerFault::Denied)?;
        // StrictJson also rejects duplicate keys inside the role map.
        let raw: crate::broker::StrictJson =
            serde_json::from_slice(&bytes).map_err(|_| BrokerFault::Denied)?;
        let snapshot: crate::account_lease::Snapshot =
            serde_json::from_value(raw.0).map_err(|_| BrokerFault::Denied)?;
        let now = clock()?;
        if now < self.now
            || snapshot.revision < self.revision
            || snapshot.observed_at < self.observed
        {
            return Err(BrokerFault::Denied);
        }
        snapshot.validate(now)?;
        self.now = now;
        self.revision = snapshot.revision;
        self.observed = snapshot.observed_at;
        // Permanent reservations still require a live authority. A stalled
        // publisher must not leave an obsolete assignment usable forever.
        if now - snapshot.observed_at >= 60_000 {
            return Err(BrokerFault::Denied);
        }
        snapshot.authorize(account, required, operation, now)
    }
}

pub(crate) fn check_account_lease(
    account: &str,
    required: &crate::account_lease::Requirement,
    operation: &str,
) -> Result<(), BrokerFault> {
    #[cfg(test)]
    if let Some(result) = TEST_LEASE_SOURCE.with(|source| {
        source
            .borrow_mut()
            .as_mut()
            .map(|(path, now, floor)| floor.check(path, account, required, operation, || Ok(*now)))
    }) {
        return result;
    }
    static FLOOR: std::sync::LazyLock<std::sync::Mutex<LeaseFloor>> =
        std::sync::LazyLock::new(Default::default);
    FLOOR.lock().map_err(|_| BrokerFault::Denied)?.check(
        Path::new("/etc/ozma/account-leases-v1.json"),
        account,
        required,
        operation,
        || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| BrokerFault::Denied)?
                .as_millis()
                .try_into()
                .map_err(|_| BrokerFault::Denied)
        },
    )
}

#[cfg(test)]
thread_local! {
    static TEST_LEASE_SOURCE:std::cell::RefCell<Option<(PathBuf,u64,LeaseFloor)>>=const {std::cell::RefCell::new(None)};
}

fn validate_catalog(catalog: &RuntimeAppCatalog) -> io::Result<()> {
    if catalog.format != 1
        || catalog.signer_algorithm != "ml-dsa-65-v1"
        || catalog.apps.is_empty()
        || catalog.apps.len() > MAX_APP_CATALOG_ENTRIES
        || !(1..=16_384).contains(&catalog.replay_capacity)
    {
        return Err(invalid_catalog(
            "invalid catalog format, entry count, or replay capacity",
        ));
    }
    catalog.limits.validate()?;
    if catalog.uid_range_start < 10_000
        || catalog.uid_range_end < catalog.uid_range_start
        || catalog.uid_range_end == u32::MAX
        || (catalog.uid_range_start..=catalog.uid_range_end).contains(&65_534)
        || catalog.uid_range_end as u64 - catalog.uid_range_start as u64 > 65_535
    {
        return Err(invalid_catalog("invalid app UID range"));
    }
    let signer = ManifestTrustKey::from_algorithm_hex(
        &catalog.signer_algorithm,
        &catalog.signer_public_key_hex,
    )
    .map_err(|_| invalid_catalog("invalid portable-app signer key"))?;
    let signer_fingerprint = signer.fingerprint();
    let mut app_ids = BTreeSet::new();
    for entry in &catalog.apps {
        if !app_ids.insert(entry.app_id.as_str())
            || entry.manifest.envelope_version != 3
            || entry.manifest.app_id != entry.app_id
            || entry.manifest.executable_sha256 != decode_digest(&entry.executable_sha256)?
            || entry.manifest.signer_fingerprint != signer_fingerprint
            || entry.allowed_operations.is_empty()
            || !entry.executable.is_absolute()
            || entry.owner.is_empty()
            || entry.app_instance.is_empty()
        {
            return Err(invalid_catalog(
                "invalid app identity, manifest binding, or local grants",
            ));
        }
        if let Some(settings) = &entry.settings {
            settings
                .limits
                .validate()
                .map_err(|_| invalid_catalog("invalid local settings limits"))?;
        }
        // Reuse the launcher constructor's bounded argument/environment and
        // ID validation before any executable is activated.
        TrustedAppSpec::new(
            entry.app_id.clone(),
            entry.executable.clone(),
            entry.executable_sha256.clone(),
            entry.arguments.clone(),
            entry.environment.clone(),
            entry.allowed_operations.clone(),
        )?;
    }
    if catalog.signer_algorithm == "ml-dsa-65-v1" && catalog.replay_capacity > 1024 {
        return Err(invalid_catalog(
            "ML-DSA app catalogs support replay capacity up to 1024",
        ));
    }
    Ok(())
}

fn default_app_signer_algorithm() -> String {
    "ml-dsa-65-v1".to_owned()
}

fn ensure_private_app_state_dir(path: &Path, owner_uid: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| invalid_catalog("app state path has no parent"))?;
            let parent_metadata = fs::symlink_metadata(parent)?;
            if !parent_metadata.is_dir()
                || parent_metadata.file_type().is_symlink()
                || parent_metadata.uid() != owner_uid
                || parent_metadata.mode() & 0o022 != 0
            {
                return Err(invalid_catalog(
                    "app state parent must be non-writable and owner-owned",
                ));
            }
            fs::create_dir(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(invalid_catalog(
            "app host state directory must be private and owner-owned",
        ));
    }
    Ok(())
}

/// Remove stale app processes left by a previous configured runtime even if
/// the catalog has since been removed. The caller serves no app routes in
/// this branch, so revoking the shared authority before cleanup is sufficient
/// to prevent those processes from using the broker during recovery.
fn cleanup_unconfigured_app_cgroups(owner_uid: u32) -> io::Result<()> {
    match fs::symlink_metadata(APP_CGROUP_ROOT) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let manager = CgroupManager::open_delegated(APP_CGROUP_ROOT, owner_uid)?;
    manager
        .cleanup_stale_app_workloads(Duration::from_secs(2))
        .map(|_| ())
}

fn decode_digest(value: &str) -> io::Result<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid_catalog("executable digest must be 32-byte hex"));
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid_catalog("executable digest must be 32-byte hex"))?;
    }
    Ok(digest)
}

fn kernel_nonce() -> io::Result<[u8; 32]> {
    let mut nonce = [0; 32];
    let mut filled = 0;
    while filled < nonce.len() {
        // SAFETY: the output pointer is valid for the remaining buffer length.
        let result = unsafe {
            libc::getrandom(nonce[filled..].as_mut_ptr().cast(), nonce.len() - filled, 0)
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty getrandom read",
            ));
        }
        filled += result as usize;
    }
    Ok(nonce)
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn invalid_catalog(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// Explicit policy denial useful to hosts that have not installed a launch
/// policy yet. Kept as a helper so configuration gaps do not invite permissive
/// fallback implementations.
pub struct DenyAppLaunchPolicy;

impl AppLaunchPolicy for DenyAppLaunchPolicy {
    fn authorize_launch(
        &mut self,
        _app_id: &str,
    ) -> Result<crate::trusted_launcher::LaunchAuthorization, BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{BrokerRequest, PeerCredentials, RequestAuthorizer, StrictJson};
    use crate::broker_runtime::RuntimeAuthorizer;
    use crate::manifest_policy::STATUS_READ_CAPABILITY;
    use crate::portable_app::{PortableAppManifest, SettingsManifest, PRIVATE_SETTINGS_CAPABILITY};
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    use ed25519_dalek::SigningKey;
    use serde_json::Value;
    use std::os::unix::fs::PermissionsExt;

    fn private_test_dir(name: &str) -> PathBuf {
        let parent = std::env::temp_dir();
        let path = parent.join(format!("runtime-app-host-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn catalog_fixture() -> (RuntimeAppCatalog, SigningKey) {
        let key = SigningKey::from_bytes(&[17; 32]);
        let manifest = PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.test".into(),
            // Keep the common fixture independent of opt-in provider families.
            // Individual capability tests should add the capability they need
            // so readiness gating in one provider cannot deny unrelated apps.
            required_capabilities: vec![],
            optional_capabilities: vec![PRIVATE_SETTINGS_CAPABILITY.into()],
            settings: Some(SettingsManifest {
                namespace: "org.ozma.test.private".into(),
                max_value_bytes: 4096,
            }),
            max_log_bytes: 8192,
            log_limits: None,
        };
        let digest = [0xabu8; 32];
        let envelope =
            SignedManifestEnvelope::sign_reusable_for_development(&manifest, digest, &key).unwrap();
        (
            RuntimeAppCatalog {
                format: 1,
                signer_algorithm: "ed25519-v1".into(),
                signer_public_key_hex: hex(key.verifying_key().as_bytes()),
                uid_range_start: 60_000,
                uid_range_end: 60_100,
                limits: Limits {
                    cpu_quota_us: 50_000,
                    cpu_period_us: 100_000,
                    memory_max_bytes: 64 * 1024 * 1024,
                    pids_max: 8,
                },
                replay_capacity: 16,
                apps: vec![RuntimeAppCatalogEntry {
                    account_lease: None,
                    app_id: "org.ozma.test".into(),
                    executable: PathBuf::from("/usr/bin/true"),
                    executable_sha256: hex(&digest),
                    arguments: vec![],
                    environment: BTreeMap::new(),
                    manifest: envelope,
                    allowed_operations: vec![Operation::Health, Operation::SettingsGet],
                    owner: "owner:local".into(),
                    app_instance: "org.ozma.test.configured".into(),
                    settings: Some(CatalogSettingsGrant {
                        namespace: "org.ozma.test.private".into(),
                        limits: ManifestSettingsLimits {
                            max_value_bytes: 2048,
                            max_total_bytes: Some(4096),
                        },
                        instance_continuity_authorized: false,
                    }),
                    autostart: false,
                }],
            },
            key,
        )
    }

    #[test]
    fn catalog_selects_ml_dsa_trust_and_rejects_legacy_envelope_downgrade() {
        let (mut catalog, _) = catalog_fixture();
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[77; 32]).unwrap();
        let digest = decode_digest(&catalog.apps[0].executable_sha256).unwrap();
        catalog.signer_algorithm = "ml-dsa-65-v1".into();
        catalog.signer_public_key_hex = hex(key.public_key().as_ref());
        catalog.apps[0].manifest = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
            &PortableAppManifest {
                manifest_version: 1,
                app_id: catalog.apps[0].app_id.clone(),
                required_capabilities: vec![],
                optional_capabilities: vec![PRIVATE_SETTINGS_CAPABILITY.into()],
                settings: Some(SettingsManifest {
                    namespace: "org.ozma.test.private".into(),
                    max_value_bytes: 4096,
                }),
                max_log_bytes: 8192,
                log_limits: None,
            },
            digest,
            &key,
        )
        .unwrap();
        assert!(validate_catalog(&catalog).is_ok());
        catalog.apps[0].manifest.envelope_version = 2;
        assert!(validate_catalog(&catalog).is_err());
    }

    fn set_log_capability_manifest(
        catalog: &mut RuntimeAppCatalog,
        key: &SigningKey,
        required_capabilities: Vec<String>,
        optional_capabilities: Vec<String>,
    ) {
        let manifest = PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.test".into(),
            required_capabilities,
            optional_capabilities,
            settings: None,
            max_log_bytes: 8192,
            log_limits: Some(SessionLogLimits {
                max_record_bytes: 2048,
                max_records_per_minute: 50,
                max_total_bytes_per_minute: 4096,
            }),
        };
        catalog.apps[0].manifest =
            SignedManifestEnvelope::sign_reusable_for_development(&manifest, [0xabu8; 32], key)
                .unwrap();
        catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::OzmaLogAppend,
            Operation::OzmaLogTail,
            Operation::OzmaLogExport,
        ];
    }

    fn set_status_capability_manifest(
        catalog: &mut RuntimeAppCatalog,
        key: &SigningKey,
        required_capabilities: Vec<String>,
        optional_capabilities: Vec<String>,
    ) {
        let manifest = PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.test".into(),
            required_capabilities,
            optional_capabilities,
            settings: None,
            max_log_bytes: 8192,
            log_limits: None,
        };
        catalog.apps[0].manifest =
            SignedManifestEnvelope::sign_reusable_for_development(&manifest, [0xabu8; 32], key)
                .unwrap();
        catalog.apps[0].allowed_operations = vec![Operation::Health, Operation::StatusRead];
    }

    fn set_collaboration_capability_manifest(
        catalog: &mut RuntimeAppCatalog,
        key: &SigningKey,
        required_capabilities: Vec<String>,
        optional_capabilities: Vec<String>,
    ) {
        let manifest = PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.test".into(),
            required_capabilities,
            optional_capabilities,
            settings: None,
            max_log_bytes: 8192,
            log_limits: None,
        };
        catalog.apps[0].manifest =
            SignedManifestEnvelope::sign_reusable_for_development(&manifest, [0xabu8; 32], key)
                .unwrap();
        catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::OzmaFsSessionOpen,
            Operation::OzmaFsSessionJoin,
            Operation::OzmaFsSessionPropose,
            Operation::OzmaFsSessionObserve,
            Operation::OzmaFsSessionObservePayloads,
            Operation::OzmaFsSessionRevoke,
            Operation::OzmaFsSessionClose,
        ];
    }

    fn write_catalog(dir: &Path, catalog: &RuntimeAppCatalog) -> PathBuf {
        let path = dir.join("apps-v1.json");
        fs::write(&path, serde_json::to_vec(catalog).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn disabled_host_cannot_launch_or_authorize_app_routes() {
        let mut host = RuntimeAppHost::<DenyAppLaunchPolicy>::disabled();
        assert_eq!(
            host.launch("anything").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(host.active_pids().count(), 0);
        let mut authorizer = RuntimeAuthorizer::new(42, host.session_authority());
        let request = BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: "disabled-runtime".into(),
            operation: crate::broker::Operation::SettingsGet,
            payload: StrictJson(Value::Null),
        };
        assert_eq!(
            authorizer.authorize(
                PeerCredentials {
                    pid: 1,
                    uid: 42,
                    gid: 42,
                },
                &request,
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            authorizer.authorize(
                PeerCredentials {
                    pid: 1,
                    uid: 42,
                    gid: 42,
                },
                &BrokerRequest {
                    protocol_version: crate::broker::PROTOCOL_VERSION,
                    request_id: "disabled-health".into(),
                    operation: crate::broker::Operation::Health,
                    payload: StrictJson(Value::Null),
                },
            ),
            Ok(crate::broker_runtime::RuntimeContext::Health)
        );
    }

    #[test]
    fn disabled_host_revokes_any_existing_session_authority_clone() {
        let sessions = SessionAuthority::new(SessionRegistry::default());
        let peer = PeerCredentials {
            pid: unsafe { libc::getpid() as u32 },
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        sessions
            .bind_verified(
                peer,
                crate::app_session::AppSessionContext {
                    app_instance: "app".into(),
                    session: "session".into(),
                    owner: "owner".into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
                vec![crate::broker::Operation::SettingsGet],
            )
            .unwrap();
        let stale_clone = sessions.clone();
        let host = RuntimeAppHost::<DenyAppLaunchPolicy>::disabled_with_session_authority(sessions);
        let mut authorizer =
            RuntimeAuthorizer::new(unsafe { libc::getuid() }, host.session_authority());
        let request = BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: "revoked-disabled-session".into(),
            operation: crate::broker::Operation::SettingsGet,
            payload: StrictJson(Value::Null),
        };
        assert_eq!(
            authorizer.authorize(peer, &request),
            Err(BrokerFault::Denied)
        );
        assert!(!stale_clone.is_available());
    }

    #[test]
    fn absent_catalog_is_a_normal_no_app_state() {
        let dir = private_test_dir("absent");
        let missing = dir.join("missing.json");
        assert!(
            read_trusted_app_catalog(&missing, unsafe { libc::geteuid() })
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn catalog_rejects_manifest_binding_mismatch_and_group_readable_secrets() {
        let dir = private_test_dir("invalid");
        let (mut catalog, _) = catalog_fixture();
        catalog.apps[0].manifest.executable_sha256 = [0; 32];
        let path = write_catalog(&dir, &catalog);
        assert_eq!(
            read_trusted_app_catalog(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let (catalog, _) = catalog_fixture();
        let path = write_catalog(&dir, &catalog);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            read_trusted_app_catalog(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn root_catalog_rejects_legacy_ed25519_envelopes() {
        let dir = private_test_dir("valid");
        let (catalog, _) = catalog_fixture();
        let path = write_catalog(&dir, &catalog);
        assert_eq!(
            read_trusted_app_catalog(&path, unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn root_catalog_accepts_ml_dsa_v3_manifest_and_local_scope() {
        let dir = private_test_dir("valid-ml-dsa");
        let (mut catalog, _) = catalog_fixture();
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[88; 32]).unwrap();
        let digest = decode_digest(&catalog.apps[0].executable_sha256).unwrap();
        catalog.signer_algorithm = "ml-dsa-65-v1".into();
        catalog.signer_public_key_hex = hex(key.public_key().as_ref());
        catalog.apps[0].manifest = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
            &PortableAppManifest {
                manifest_version: 1,
                app_id: catalog.apps[0].app_id.clone(),
                required_capabilities: vec![],
                optional_capabilities: vec![PRIVATE_SETTINGS_CAPABILITY.into()],
                settings: Some(SettingsManifest {
                    namespace: "org.ozma.test.private".into(),
                    max_value_bytes: 4096,
                }),
                max_log_bytes: 8192,
                log_limits: None,
            },
            digest,
            &key,
        )
        .unwrap();
        let path = write_catalog(&dir, &catalog);
        let loaded = read_trusted_app_catalog(&path, unsafe { libc::geteuid() })
            .unwrap()
            .unwrap();
        assert_eq!(loaded.apps.len(), 1);
        assert!(!loaded.apps[0].autostart);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_read_capability_is_absent_without_provider_and_granted_when_ready() {
        let (mut missing_provider_catalog, key) = catalog_fixture();
        set_status_capability_manifest(
            &mut missing_provider_catalog,
            &key,
            vec![STATUS_READ_CAPABILITY.into()],
            vec![],
        );
        let mut missing_provider = CatalogLaunchPolicy::new_with_collaboration(
            missing_provider_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
            false,
            false,
        );
        assert!(matches!(
            missing_provider.authorize_launch("org.ozma.test"),
            Err(BrokerFault::Denied)
        ));

        let (mut ready_catalog, key) = catalog_fixture();
        set_status_capability_manifest(
            &mut ready_catalog,
            &key,
            vec![STATUS_READ_CAPABILITY.into()],
            vec![],
        );
        let mut provider_ready = CatalogLaunchPolicy::new_with_all_provider_capabilities(
            ready_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            ProviderCapabilities {
                workload: false,
                log: false,
                collaboration: false,
                generation_management: false,
                status: true,
                public_http: false,
                mapping_bootstrap: false,
            },
        );
        assert_eq!(
            provider_ready
                .authorize_launch("org.ozma.test")
                .unwrap()
                .operations,
            vec![Operation::Health, Operation::StatusRead]
        );
    }

    #[test]
    fn mapping_bootstrap_capability_requires_composed_handler_and_local_operation_grant() {
        let (mut denied_catalog, key) = catalog_fixture();
        set_status_capability_manifest(
            &mut denied_catalog,
            &key,
            vec![
                crate::manifest_policy::MAPPING_BOOTSTRAP_CAPABILITY.into(),
                crate::manifest_policy::STATUS_READ_CAPABILITY.into(),
            ],
            vec![],
        );
        denied_catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::MappingBootstrap,
            Operation::StatusRead,
        ];
        let mut denied_without_handler = CatalogLaunchPolicy::new_with_all_provider_capabilities(
            denied_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            ProviderCapabilities {
                workload: false,
                log: false,
                collaboration: false,
                generation_management: false,
                status: false,
                public_http: false,
                mapping_bootstrap: false,
            },
        );
        assert!(matches!(
            denied_without_handler.authorize_launch("org.ozma.test"),
            Err(BrokerFault::Denied)
        ));

        let (mut mapping_only_catalog, key) = catalog_fixture();
        set_status_capability_manifest(
            &mut mapping_only_catalog,
            &key,
            vec![
                crate::manifest_policy::MAPPING_BOOTSTRAP_CAPABILITY.into(),
                crate::manifest_policy::STATUS_READ_CAPABILITY.into(),
            ],
            vec![],
        );
        mapping_only_catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::MappingBootstrap,
            Operation::StatusRead,
        ];
        let mut mapping_without_status = CatalogLaunchPolicy::new_with_all_provider_capabilities(
            mapping_only_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            ProviderCapabilities {
                workload: false,
                log: false,
                collaboration: false,
                generation_management: false,
                status: false,
                public_http: false,
                mapping_bootstrap: true,
            },
        );
        assert!(matches!(
            mapping_without_status.authorize_launch("org.ozma.test"),
            Err(BrokerFault::Denied)
        ));

        let (mut catalog, key) = catalog_fixture();
        set_status_capability_manifest(
            &mut catalog,
            &key,
            vec![
                crate::manifest_policy::MAPPING_BOOTSTRAP_CAPABILITY.into(),
                crate::manifest_policy::STATUS_READ_CAPABILITY.into(),
            ],
            vec![],
        );
        catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::MappingBootstrap,
            Operation::StatusRead,
        ];
        let mut handler_ready = CatalogLaunchPolicy::new_with_all_provider_capabilities(
            catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            ProviderCapabilities {
                workload: false,
                log: false,
                collaboration: false,
                generation_management: false,
                status: true,
                public_http: false,
                mapping_bootstrap: true,
            },
        );
        assert_eq!(
            handler_ready
                .authorize_launch("org.ozma.test")
                .unwrap()
                .operations,
            vec![
                Operation::Health,
                Operation::StatusRead,
                Operation::MappingBootstrap,
            ]
        );
    }

    #[test]
    fn catalog_health_remains_available_without_status_profile_provider() {
        let (catalog, key) = catalog_fixture();
        let mut policy = CatalogLaunchPolicy::new(
            catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
        );
        let authorization = policy.authorize_launch("org.ozma.test").unwrap();
        assert!(authorization.operations.contains(&Operation::Health));
        assert!(!authorization.operations.contains(&Operation::StatusRead));
    }

    #[test]
    fn account_reservation_fences_catalog_and_live_broker() {
        let dir = private_test_dir("seat-reservation");
        let path = dir.join("leases.json");
        let (mut catalog, key) = catalog_fixture();
        catalog.apps[0].account_lease = Some(crate::account_lease::Requirement {
            scope: "host".into(),
            resource: "seat:0".into(),
            role: "occupant".into(),
            generation: 2,
        });
        let mut policy = CatalogLaunchPolicy::new(
            catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(8),
            false,
            false,
        );
        TEST_LEASE_SOURCE
            .with(|s| *s.borrow_mut() = Some((path.clone(), 100, LeaseFloor::default())));
        let app = "org.ozma.test";
        assert!(policy.authorize_launch(app).is_err());
        let mut snapshot: Value =
            serde_json::from_str(include_str!("../tests/fixtures/account-leases-v1.json")).unwrap();
        let save = |value: &Value| fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        save(&snapshot);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let auth = policy.authorize_launch(app).unwrap();
        use crate::seat_devices::{Device, SeatDevices};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
        let mut devices = SeatDevices::with_revoke(|_| {
            if ATTEMPTS.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Ok(())
            }
        });
        let device = || Device::Evdev(std::fs::File::open("/dev/null").unwrap().into());
        devices.provision("seat:0", vec![device()]).unwrap();
        let req = policy.account_lease(app).unwrap();
        let mut wrong = auth.context.clone();
        wrong.owner = "Y".into();
        assert!(devices.grant(&wrong, &req).is_err());
        let focused = BTreeSet::from([auth.context.session.clone()]);
        let _fds = devices.grant(&auth.context, &req).unwrap();
        assert!(devices.grant(&auth.context, &req).is_err());
        devices.reconcile(&focused).unwrap();
        assert!(devices.reconcile(&BTreeSet::new()).is_err());
        assert!(devices.provision("seat:0", vec![device()]).is_err());
        devices.reconcile(&focused).unwrap();
        assert!(devices.grant(&auth.context, &req).is_err());
        devices.provision("seat:0", vec![device()]).unwrap();
        let _second = devices.grant(&auth.context, &req).unwrap();
        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        let mut sessions = SessionAuthority::new(SessionRegistry::default());
        sessions
            .bind_for_launch(
                peer,
                auth.context,
                auth.operations,
                policy.account_lease(app),
            )
            .unwrap();
        let request = BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: "test".into(),
            operation: Operation::SettingsGet,
            payload: StrictJson(Value::Null),
        };
        assert!(sessions.authorize(peer, &request).is_ok());
        let original = snapshot.clone();
        let (bound, grant) = sessions.seat_binding(peer).unwrap();
        assert_eq!(bound.owner, "owner:local");
        assert_eq!(grant.generation, 2);
        let mut host = RuntimeAppHost::<CatalogLaunchPolicy> {
            launcher: None,
            policy: None,
            sessions: sessions.clone(),
            autostart_app_ids: Vec::new(),
            focused: Default::default(),
            devices: SeatDevices::with_revoke(|_| Ok(())),
        };
        use std::os::unix::net::UnixStream;
        host.provision_seat("seat:0", vec![device()]).unwrap();
        let (server, client) = UnixStream::pair().unwrap();
        drop(client);
        assert!(crate::seat_handoff::handoff(&server, &mut host).is_err());
        assert!(host.focused.is_empty());
        host.provision_seat("seat:0", vec![device()]).unwrap();
        let (server, _client) = UnixStream::pair().unwrap();
        crate::seat_handoff::handoff(&server, &mut host).unwrap();
        assert_eq!(host.focused.get(&bound.session), Some(&peer));
        assert!(crate::seat_handoff::handoff(&server, &mut host).is_err());
        assert!(sessions
            .seat_binding(PeerCredentials {
                uid: peer.uid + 1,
                ..peer
            })
            .is_err());
        snapshot["leases"][1]["account"] = "owner:local".into();
        save(&snapshot);
        assert!(sessions.authorize(peer, &request).is_err());
        snapshot = original.clone();
        snapshot["revision"] = 4.into();
        snapshot["leases"][0]["generation"] = 4.into();
        save(&snapshot);
        devices.reconcile(&focused).unwrap();
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 3);
        host.reconcile_account_leases(Duration::from_secs(1))
            .unwrap();
        assert!(host.focused.is_empty());
        assert!(sessions.seat_binding(peer).is_err());
        assert!(sessions.authorize(peer, &request).is_err());
        save(&original);
        assert!(sessions.authorize(peer, &request).is_err());
        let mut floor = LeaseFloor::default();
        let mut req = policy.account_lease(app).unwrap();
        assert!(floor
            .check(&path, "owner:local", &req, "use", || Ok(60100))
            .is_err());
        req.resource = "seat:1".into();
        req.generation = 3;
        req.role = "auditor".into();
        let mut floor = LeaseFloor::default();
        assert!(floor.check(&path, "Y", &req, "read", || Ok(109)).is_ok());
        assert!(floor.check(&path, "Y", &req, "read", || Ok(110)).is_err());
        assert!(floor.check(&path, "Y", &req, "read", || Ok(109)).is_err());
        TEST_LEASE_SOURCE.with(|s| *s.borrow_mut() = None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn catalog_policy_uses_fresh_kernel_challenges_and_intersects_local_settings_grant() {
        let (catalog, key) = catalog_fixture();
        let signer = key.verifying_key();
        let mut policy =
            CatalogLaunchPolicy::new(catalog, signer, ReplayGuard::with_capacity(4), false, false);
        let first = policy.authorize_launch("org.ozma.test").unwrap();
        let second = policy.authorize_launch("org.ozma.test").unwrap();
        assert_ne!(first.context.session, second.context.session);
        assert_eq!(first.context.owner, "owner:local");
        assert_eq!(
            first.operations,
            vec![Operation::Health, Operation::SettingsGet]
        );
        let settings = first.context.settings.unwrap();
        assert_eq!(settings.namespace, "org.ozma.test.private");
        assert_eq!(settings.limits.max_value_bytes, 2048);
        assert!(policy.authorize_launch("unknown-app").is_err());
    }

    #[test]
    fn catalog_policy_denies_tampered_manifest_signature() {
        let (mut catalog, key) = catalog_fixture();
        catalog.apps[0].manifest.signature[0] ^= 1;
        let mut policy = CatalogLaunchPolicy::new(
            catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
        );
        assert!(matches!(
            policy.authorize_launch("org.ozma.test"),
            Err(BrokerFault::Denied)
        ));
    }

    #[test]
    fn catalog_log_capabilities_require_an_initialized_provider() {
        let (mut required_catalog, key) = catalog_fixture();
        set_log_capability_manifest(
            &mut required_catalog,
            &key,
            vec![crate::manifest_policy::OZMA_LOG_APPEND_CAPABILITY.into()],
            vec![crate::manifest_policy::OZMA_LOG_READ_CAPABILITY.into()],
        );
        let mut no_provider = CatalogLaunchPolicy::new(
            required_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
        );
        assert!(matches!(
            no_provider.authorize_launch("org.ozma.test"),
            Err(BrokerFault::Denied)
        ));

        let (mut optional_catalog, key) = catalog_fixture();
        set_log_capability_manifest(
            &mut optional_catalog,
            &key,
            vec![],
            vec![
                crate::manifest_policy::OZMA_LOG_APPEND_CAPABILITY.into(),
                crate::manifest_policy::OZMA_LOG_READ_CAPABILITY.into(),
            ],
        );
        let mut no_provider = CatalogLaunchPolicy::new(
            optional_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
        );
        let denied_optional = no_provider.authorize_launch("org.ozma.test").unwrap();
        assert_eq!(denied_optional.operations, vec![Operation::Health]);
        assert_eq!(denied_optional.context.session_log_limits, None);

        let (mut enabled_catalog, key) = catalog_fixture();
        set_log_capability_manifest(
            &mut enabled_catalog,
            &key,
            vec![],
            vec![
                crate::manifest_policy::OZMA_LOG_APPEND_CAPABILITY.into(),
                crate::manifest_policy::OZMA_LOG_READ_CAPABILITY.into(),
            ],
        );
        let mut provider_ready = CatalogLaunchPolicy::new(
            enabled_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            true,
        );
        let allowed = provider_ready.authorize_launch("org.ozma.test").unwrap();
        assert_eq!(
            allowed.operations,
            vec![
                Operation::Health,
                Operation::OzmaLogAppend,
                Operation::OzmaLogAppendSequenced,
                Operation::OzmaLogHead,
                Operation::OzmaLogTail,
                Operation::OzmaLogExport,
            ]
        );
        assert_eq!(
            allowed.context.session_log_limits,
            Some(SessionLogLimits {
                max_record_bytes: 2048,
                max_records_per_minute: 50,
                max_total_bytes_per_minute: 4096,
            })
        );
    }

    #[test]
    fn catalog_collaboration_capabilities_require_the_ready_provider() {
        let read = crate::manifest_policy::OZMAFS_SESSION_READ_CAPABILITY;
        let payload_read = crate::manifest_policy::OZMAFS_SESSION_PAYLOAD_READ_CAPABILITY;
        let write = crate::manifest_policy::OZMAFS_SESSION_WRITE_CAPABILITY;

        let (mut required_catalog, key) = catalog_fixture();
        set_collaboration_capability_manifest(
            &mut required_catalog,
            &key,
            vec![write.into()],
            vec![read.into(), payload_read.into()],
        );
        let mut no_provider = CatalogLaunchPolicy::new_with_collaboration(
            required_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
            false,
            false,
        );
        assert!(matches!(
            no_provider.authorize_launch("org.ozma.test"),
            Err(BrokerFault::Denied)
        ));

        let (mut optional_catalog, key) = catalog_fixture();
        set_collaboration_capability_manifest(
            &mut optional_catalog,
            &key,
            vec![],
            vec![read.into(), write.into(), payload_read.into()],
        );
        let mut no_provider = CatalogLaunchPolicy::new(
            optional_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
        );
        let without_provider = no_provider.authorize_launch("org.ozma.test").unwrap();
        assert_eq!(without_provider.operations, vec![Operation::Health]);

        let (mut ready_catalog, key) = catalog_fixture();
        set_collaboration_capability_manifest(
            &mut ready_catalog,
            &key,
            vec![],
            vec![read.into(), write.into(), payload_read.into()],
        );
        let mut provider_ready = CatalogLaunchPolicy::new_with_collaboration(
            ready_catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
            true,
            false,
        );
        let with_provider = provider_ready.authorize_launch("org.ozma.test").unwrap();
        assert_eq!(
            with_provider.operations,
            vec![
                Operation::Health,
                Operation::OzmaFsSessionOpen,
                Operation::OzmaFsSessionJoin,
                Operation::OzmaFsSessionPropose,
                Operation::OzmaFsSessionObserve,
                Operation::OzmaFsSessionObservePayloads,
                Operation::OzmaFsSessionRevoke,
                Operation::OzmaFsSessionClose,
            ]
        );
    }

    #[test]
    fn catalog_generation_management_capability_requires_explicit_provider_config() {
        let gen = crate::manifest_policy::GENERATION_MANAGEMENT_CAPABILITY;
        let (mut catalog, key) = catalog_fixture();
        set_collaboration_capability_manifest(&mut catalog, &key, vec![], vec![gen.into()]);
        catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::GenerationManagementReconcile,
            Operation::GenerationManagementInspect,
            Operation::GenerationManagementCancel,
            Operation::GenerationManagementRelease,
        ];
        let mut no_provider = CatalogLaunchPolicy::new_with_collaboration(
            catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
            false,
            false,
        );
        assert_eq!(
            no_provider
                .authorize_launch("org.ozma.test")
                .unwrap()
                .operations,
            vec![Operation::Health]
        );
        let (mut catalog, key) = catalog_fixture();
        set_collaboration_capability_manifest(&mut catalog, &key, vec![], vec![gen.into()]);
        catalog.apps[0].allowed_operations = vec![
            Operation::Health,
            Operation::GenerationManagementReconcile,
            Operation::GenerationManagementInspect,
            Operation::GenerationManagementCancel,
            Operation::GenerationManagementRelease,
        ];
        let mut enabled = CatalogLaunchPolicy::new_with_collaboration(
            catalog,
            key.verifying_key(),
            ReplayGuard::with_capacity(4),
            false,
            false,
            false,
            true,
        );
        assert_eq!(
            enabled
                .authorize_launch("org.ozma.test")
                .unwrap()
                .operations,
            vec![
                Operation::Health,
                Operation::GenerationManagementReconcile,
                Operation::GenerationManagementInspect,
                Operation::GenerationManagementCancel,
                Operation::GenerationManagementRelease,
            ]
        );
    }
}
