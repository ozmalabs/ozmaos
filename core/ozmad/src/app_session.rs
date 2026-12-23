//! Local app/session authority registry scaffold for the Linux broker.
//!
//! A trusted launcher or policy authority must establish the binding before
//! calling `bind_verified`. Unix UID/PID credentials alone never mint an app
//! identity here. The registry supports in-memory fixtures and durable
//! single-writer local persistence. `SessionAuthority` shares one durable
//! registry between the trusted launcher and broker authorizer; runtime startup
//! does not instantiate the launcher or supply production policy. Its context
//! value types are re-exported from the target-neutral session contracts crate.

use crate::broker::{BrokerFault, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer};
pub use ozmaos_session_contracts::{
    AppSessionContext, ManifestSettingsLimits, SessionLogLimits, SessionSettingsScope,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_lease: Option<crate::account_lease::Requirement>,
    uid: u32,
    pid_start_time: u64,
    context: AppSessionContext,
    allowed: Vec<Operation>,
}

/// In-memory bindings created by an external trusted launcher/policy layer.
#[derive(Debug, Default)]
pub struct SessionRegistry {
    by_pid: BTreeMap<u32, Binding>,
    durable: Option<DurableRegistry>,
}

/// Shared process-local handle used by the trusted launcher and broker
/// authorizer. Only the launcher-side component should call bind/revoke; the
/// broker receives a clone for authorization. A failed durable revocation
/// disables authorization through every clone.
#[derive(Clone)]
pub struct SessionAuthority {
    registry: Arc<Mutex<SessionRegistry>>,
    unavailable: Arc<AtomicBool>,
    open_leases: Arc<Mutex<Option<Arc<Mutex<crate::ozmafs::DurableOpenLeaseManager>>>>>,
    #[cfg(feature = "sqlite-provider")]
    sqlite_open_leases:
        Arc<Mutex<Option<Arc<Mutex<crate::sqlite_item_store::SqliteOpenLeaseManager>>>>>,
    residency_cache: Arc<Mutex<Option<Arc<Mutex<crate::ozmafs_residency::LocalResidencyCache>>>>>,
    collaboration_sessions:
        Arc<Mutex<Option<Arc<Mutex<crate::ozmafs_collaboration::CollaborationSessions>>>>>,
}

impl SessionAuthority {
    pub(crate) fn seat_binding(
        &self,
        peer: PeerCredentials,
    ) -> Result<(AppSessionContext, crate::account_lease::Requirement), BrokerFault> {
        if !self.is_available() {
            return Err(BrokerFault::Denied);
        }
        let registry = self.registry.lock().map_err(|_| BrokerFault::Denied)?;
        registry.preflight_peer(peer)?;
        let binding = registry.by_pid.get(&peer.pid).ok_or(BrokerFault::Denied)?;
        Ok((
            binding.context.clone(),
            binding.account_lease.clone().ok_or(BrokerFault::Denied)?,
        ))
    }

    pub fn open_durable(path: impl Into<PathBuf>, owner_uid: u32) -> Result<Self, BrokerFault> {
        SessionRegistry::open_durable(path, owner_uid).map(Self::new)
    }

    pub fn new(registry: SessionRegistry) -> Self {
        Self {
            registry: Arc::new(Mutex::new(registry)),
            unavailable: Arc::new(AtomicBool::new(false)),
            open_leases: Arc::new(Mutex::new(None)),
            #[cfg(feature = "sqlite-provider")]
            sqlite_open_leases: Arc::new(Mutex::new(None)),
            residency_cache: Arc::new(Mutex::new(None)),
            collaboration_sessions: Arc::new(Mutex::new(None)),
        }
    }

    /// Construct an authority that fails closed after durable registry setup
    /// failed. This lets health remain available without permitting a later
    /// caller to mint in-memory app bindings accidentally.
    pub fn unavailable() -> Self {
        Self {
            registry: Arc::new(Mutex::new(SessionRegistry::default())),
            unavailable: Arc::new(AtomicBool::new(true)),
            open_leases: Arc::new(Mutex::new(None)),
            #[cfg(feature = "sqlite-provider")]
            sqlite_open_leases: Arc::new(Mutex::new(None)),
            residency_cache: Arc::new(Mutex::new(None)),
            collaboration_sessions: Arc::new(Mutex::new(None)),
        }
    }

    /// Attach the durable lease manager used by ordinary session revocation
    /// and registry shutdown. Every SessionAuthority clone shares the hook.
    pub fn attach_durable_open_leases(
        &self,
        manager: Arc<Mutex<crate::ozmafs::DurableOpenLeaseManager>>,
    ) -> Result<(), BrokerFault> {
        let mut attached = self
            .open_leases
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?;
        if let Some(existing) = attached.as_ref() {
            return if Arc::ptr_eq(existing, &manager) {
                Ok(())
            } else {
                Err(BrokerFault::InvalidRequest)
            };
        }
        *attached = Some(manager);
        Ok(())
    }

    /// Attach the process-local SQLite lease manager so app-session teardown
    /// revokes SQLite handles before the authenticated binding is removed.
    #[cfg(feature = "sqlite-provider")]
    pub fn attach_sqlite_open_leases(
        &self,
        manager: Arc<Mutex<crate::sqlite_item_store::SqliteOpenLeaseManager>>,
    ) -> Result<(), BrokerFault> {
        let mut attached = self
            .sqlite_open_leases
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?;
        if let Some(existing) = attached.as_ref() {
            return if Arc::ptr_eq(existing, &manager) {
                Ok(())
            } else {
                Err(BrokerFault::InvalidRequest)
            };
        }
        *attached = Some(manager);
        Ok(())
    }

    /// Attach the volatile residency cache so ordinary app-session teardown
    /// drops every reservation held by that authenticated app instance.
    pub fn attach_residency_cache(
        &self,
        cache: Arc<Mutex<crate::ozmafs_residency::LocalResidencyCache>>,
    ) -> Result<(), BrokerFault> {
        let mut attached = self
            .residency_cache
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?;
        if let Some(existing) = attached.as_ref() {
            return if Arc::ptr_eq(existing, &cache) {
                Ok(())
            } else {
                Err(BrokerFault::InvalidRequest)
            };
        }
        *attached = Some(cache);
        Ok(())
    }

    /// Attach FS7 session state so trusted app revocation removes its
    /// participant authority and closes sessions hosted by that app instance.
    pub fn attach_collaboration_sessions(
        &self,
        sessions: Arc<Mutex<crate::ozmafs_collaboration::CollaborationSessions>>,
    ) -> Result<(), BrokerFault> {
        let mut attached = self
            .collaboration_sessions
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?;
        if let Some(existing) = attached.as_ref() {
            return if Arc::ptr_eq(existing, &sessions) {
                Ok(())
            } else {
                Err(BrokerFault::InvalidRequest)
            };
        }
        *attached = Some(sessions);
        Ok(())
    }

    pub fn bind_verified(
        &self,
        peer: PeerCredentials,
        context: AppSessionContext,
        allowed: Vec<Operation>,
    ) -> Result<(), BrokerFault> {
        self.bind_for_launch(peer, context, allowed, None)
    }

    pub(crate) fn bind_for_launch(
        &self,
        peer: PeerCredentials,
        context: AppSessionContext,
        allowed: Vec<Operation>,
        lease: Option<crate::account_lease::Requirement>,
    ) -> Result<(), BrokerFault> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(BrokerFault::Unavailable);
        }
        let mut registry = match self.registry.lock() {
            Ok(registry) => registry,
            Err(_) => {
                self.unavailable.store(true, Ordering::Release);
                return Err(BrokerFault::Unavailable);
            }
        };
        registry.bind_for_launch(peer, context, allowed, lease)
    }

    /// Revoke and durably persist before returning. Any failure poisons every
    /// shared handle so the broker denies all future app operations.
    pub fn revoke_pid(&self, pid: u32) -> Result<(), BrokerFault> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(BrokerFault::Unavailable);
        }
        let result = (|| {
            let mut registry = self.registry.lock().map_err(|_| BrokerFault::Unavailable)?;
            let Some(binding) = registry.by_pid.get(&pid) else {
                return Ok(());
            };
            let app_instance = binding.context.app_instance.clone();
            self.revoke_attached_leases(&app_instance)?;
            registry.revoke_pid_checked(pid).map(|_| ())
        })();
        if result.is_err() {
            self.unavailable.store(true, Ordering::Release);
        }
        result
    }

    /// Revoke every app binding in a host-issued session before its processes
    /// are stopped. This is a local trusted-control operation; it is not a
    /// broker request and the session identifier must come from local policy.
    pub fn revoke_session(&self, session: &str) -> Result<Vec<u32>, BrokerFault> {
        if session.is_empty()
            || session.len() > 128
            || session.bytes().any(|b| b.is_ascii_control())
        {
            return Err(BrokerFault::InvalidRequest);
        }
        if self.unavailable.load(Ordering::Acquire) {
            return Err(BrokerFault::Unavailable);
        }
        let result = (|| {
            // Keep the registry locked from selection through publication.
            // Otherwise a PID rebound to another session after this snapshot
            // could be revoked by the old session's logout operation.
            let mut registry = self.registry.lock().map_err(|_| BrokerFault::Unavailable)?;
            let pids = registry
                .by_pid
                .iter()
                .filter_map(|(pid, binding)| (binding.context.session == session).then_some(*pid))
                .collect::<Vec<_>>();
            for pid in &pids {
                let binding = registry.by_pid.get(pid).ok_or(BrokerFault::Unavailable)?;
                self.revoke_attached_leases(&binding.context.app_instance)?;
            }
            registry.revoke_session_checked(session)
        })();
        if result.is_err() {
            self.unavailable.store(true, Ordering::Release);
        }
        result
    }

    fn revoke_attached_leases(&self, app_instance: &str) -> Result<(), BrokerFault> {
        let manager = self
            .open_leases
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?
            .clone();
        if let Some(manager) = manager {
            let mut manager = manager.lock().map_err(|_| BrokerFault::Unavailable)?;
            let now_ms = manager.now_ms();
            manager
                .revoke_session(app_instance, now_ms)
                .map_err(|_| BrokerFault::Unavailable)?;
        }
        #[cfg(feature = "sqlite-provider")]
        self.revoke_attached_sqlite_leases(app_instance)?;
        let cache = self
            .residency_cache
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?
            .clone();
        if let Some(cache) = cache {
            cache
                .lock()
                .map_err(|_| BrokerFault::Unavailable)?
                .revoke_caller(app_instance);
        }
        let collaboration = self
            .collaboration_sessions
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?
            .clone();
        if let Some(collaboration) = collaboration {
            collaboration
                .lock()
                .map_err(|_| BrokerFault::Unavailable)?
                .revoke_participant(app_instance)
                .map_err(|_| BrokerFault::Unavailable)?;
        }
        Ok(())
    }

    #[cfg(feature = "sqlite-provider")]
    fn revoke_attached_sqlite_leases(&self, app_instance: &str) -> Result<(), BrokerFault> {
        let manager = self
            .sqlite_open_leases
            .lock()
            .map_err(|_| BrokerFault::Unavailable)?
            .clone();
        if let Some(manager) = manager {
            let mut manager = manager.lock().map_err(|_| BrokerFault::Unavailable)?;
            let now_ms = manager.now_ms();
            manager
                .revoke_session(app_instance, now_ms)
                .map_err(|_| BrokerFault::Unavailable)?;
        }
        Ok(())
    }

    /// Durably revoke the authenticated app-instance's open leases before
    /// removing its peer/session binding. If either durable write fails, all
    /// session authority clones fail closed.
    pub fn revoke_pid_with_open_leases(
        &self,
        pid: u32,
        leases: &mut crate::ozmafs::DurableOpenLeaseManager,
        now_ms: u64,
    ) -> Result<(), BrokerFault> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(BrokerFault::Unavailable);
        }
        let mut registry = match self.registry.lock() {
            Ok(registry) => registry,
            Err(_) => {
                self.unavailable.store(true, Ordering::Release);
                return Err(BrokerFault::Unavailable);
            }
        };
        let Some(binding) = registry.by_pid.get(&pid) else {
            return Ok(());
        };
        let app_instance = binding.context.app_instance.clone();
        if leases.revoke_session(&app_instance, now_ms).is_err() {
            self.unavailable.store(true, Ordering::Release);
            return Err(BrokerFault::Unavailable);
        }
        #[cfg(feature = "sqlite-provider")]
        if self.revoke_attached_sqlite_leases(&app_instance).is_err() {
            self.unavailable.store(true, Ordering::Release);
            return Err(BrokerFault::Unavailable);
        }
        let cache = match self.residency_cache.lock() {
            Ok(cache) => cache.clone(),
            Err(_) => {
                self.unavailable.store(true, Ordering::Release);
                return Err(BrokerFault::Unavailable);
            }
        };
        if let Some(cache) = cache {
            match cache.lock() {
                Ok(mut cache) => {
                    cache.revoke_caller(&app_instance);
                }
                Err(_) => {
                    self.unavailable.store(true, Ordering::Release);
                    return Err(BrokerFault::Unavailable);
                }
            }
        }
        let collaboration = match self.collaboration_sessions.lock() {
            Ok(sessions) => sessions.clone(),
            Err(_) => {
                self.unavailable.store(true, Ordering::Release);
                return Err(BrokerFault::Unavailable);
            }
        };
        if let Some(collaboration) = collaboration {
            match collaboration.lock() {
                Ok(mut collaboration) => {
                    if collaboration.revoke_participant(&app_instance).is_err() {
                        self.unavailable.store(true, Ordering::Release);
                        return Err(BrokerFault::Unavailable);
                    }
                }
                Err(_) => {
                    self.unavailable.store(true, Ordering::Release);
                    return Err(BrokerFault::Unavailable);
                }
            }
        }
        let result = registry.revoke_pid_checked(pid).map(|_| ());
        if result.is_err() {
            self.unavailable.store(true, Ordering::Release);
        }
        result
    }

    pub fn is_available(&self) -> bool {
        !self.unavailable.load(Ordering::Acquire)
    }

    /// Permanently deny app authorization through every clone. Used when a
    /// trusted launcher cannot establish exclusive ownership or complete
    /// startup recovery before serving app requests.
    pub fn disable(&self) {
        self.unavailable.store(true, Ordering::Release);
        let app_instances = self
            .registry
            .lock()
            .map(|registry| {
                registry
                    .by_pid
                    .values()
                    .map(|binding| binding.context.app_instance.clone())
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default();
        if let Ok(manager) = self.open_leases.lock() {
            if let Some(manager) = manager.as_ref() {
                if let Ok(mut manager) = manager.lock() {
                    let now_ms = manager.now_ms();
                    for app_instance in &app_instances {
                        if manager.revoke_session(app_instance, now_ms).is_err() {
                            break;
                        }
                    }
                }
            }
        }
        #[cfg(feature = "sqlite-provider")]
        if let Ok(manager) = self.sqlite_open_leases.lock() {
            if let Some(manager) = manager.as_ref() {
                if let Ok(mut manager) = manager.lock() {
                    let now_ms = manager.now_ms();
                    for app_instance in &app_instances {
                        if manager.revoke_session(app_instance, now_ms).is_err() {
                            break;
                        }
                    }
                }
            }
        }
        if let Ok(cache) = self.residency_cache.lock() {
            if let Some(cache) = cache.as_ref() {
                if let Ok(mut cache) = cache.lock() {
                    for app_instance in &app_instances {
                        cache.revoke_caller(app_instance);
                    }
                }
            }
        }
        if let Ok(collaboration) = self.collaboration_sessions.lock() {
            if let Some(collaboration) = collaboration.as_ref() {
                if let Ok(mut collaboration) = collaboration.lock() {
                    for app_instance in &app_instances {
                        if collaboration.revoke_participant(app_instance).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct DurableRegistry {
    path: PathBuf,
    owner_uid: u32,
    _lock: File,
}

impl Drop for DurableRegistry {
    fn drop(&mut self) {
        // Explicitly release the single-writer lock before callers reopen the
        // registry in-process (including tests and orderly broker shutdown).
        unsafe {
            libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRegistry {
    version: u32,
    bindings: BTreeMap<u32, Binding>,
}

impl SessionRegistry {
    /// Open a single-writer, private registry that survives broker restarts.
    /// Stale PID/process-lifetime entries are discarded before the registry is
    /// returned. The parent directory must be private and owned by owner_uid.
    pub fn open_durable(path: impl Into<PathBuf>, owner_uid: u32) -> Result<Self, BrokerFault> {
        let path = path.into();
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent_md = fs::metadata(parent).map_err(|_| BrokerFault::Unavailable)?;
        if !parent_md.is_dir()
            || parent_md.uid() != owner_uid
            || parent_md.mode() & 0o022 != 0
            || parent_md.mode() & 0o300 != 0o300
        {
            return Err(BrokerFault::Denied);
        }
        let lock_path = path.with_extension("sessions.lock");
        let lock = open_lock(&lock_path, owner_uid).map_err(|_| BrokerFault::Unavailable)?;
        let mut registry = Self {
            by_pid: read_registry(&path, owner_uid).map_err(|_| BrokerFault::Unavailable)?,
            durable: Some(DurableRegistry {
                path,
                owner_uid,
                _lock: lock,
            }),
        };
        registry.by_pid.retain(|pid, binding| {
            process_start_time(*pid).is_ok_and(|start| start == binding.pid_start_time)
        });
        registry.persist()?;
        Ok(registry)
    }

    /// Bind a peer only after the caller has authenticated the app instance,
    /// user session, and owner under its own trusted launch policy.
    ///
    /// This method does not perform that authentication. Its caller is part of
    /// the trusted computing base. Rebinding a PID replaces its prior session.
    pub fn bind_verified(
        &mut self,
        peer: PeerCredentials,
        context: AppSessionContext,
        allowed: Vec<Operation>,
    ) -> Result<(), BrokerFault> {
        self.bind_for_launch(peer, context, allowed, None)
    }

    fn bind_for_launch(
        &mut self,
        peer: PeerCredentials,
        context: AppSessionContext,
        allowed: Vec<Operation>,
        account_lease: Option<crate::account_lease::Requirement>,
    ) -> Result<(), BrokerFault> {
        validate_context(&context)?;
        if let Some(required) = &account_lease {
            crate::runtime_app_host::check_account_lease(&context.owner, required, "launch")?;
        }
        if peer.pid == 0 || allowed.is_empty() {
            return Err(BrokerFault::InvalidRequest);
        }
        if let Some(settings) = &context.settings {
            settings
                .validate_contract()
                .map_err(|_| BrokerFault::InvalidRequest)?;
            if !allowed.iter().any(|operation| {
                matches!(operation, Operation::SettingsGet | Operation::SettingsPut)
            }) {
                return Err(BrokerFault::InvalidRequest);
            }
        }
        let pid_start_time = process_start_time(peer.pid).map_err(|_| BrokerFault::Denied)?;
        let mut candidate = self.by_pid.clone();
        candidate.insert(
            peer.pid,
            Binding {
                account_lease,
                uid: peer.uid,
                pid_start_time,
                context,
                allowed,
            },
        );
        self.persist_candidate(&candidate)?;
        self.by_pid = candidate;
        Ok(())
    }

    /// Check the process-lifetime binding without authorizing a particular
    /// operation. The broker uses this before reading an untrusted frame so
    /// peers with no app session cannot occupy its serial request loop.
    fn preflight_peer(&self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        let binding = self.by_pid.get(&peer.pid).ok_or(BrokerFault::Denied)?;
        if binding.uid != peer.uid
            || process_start_time(peer.pid).map_err(|_| BrokerFault::Denied)?
                != binding.pid_start_time
        {
            return Err(BrokerFault::Denied);
        }
        if let Some(required) = &binding.account_lease {
            crate::runtime_app_host::check_account_lease(&binding.context.owner, required, "use")?;
        }
        Ok(())
    }

    /// Persist revocation before replacing in-memory state. `false` means the
    /// PID was absent or the durable update failed; callers must treat a failed
    /// revocation as an authority failure and stop serving the registry.
    pub fn revoke_pid(&mut self, pid: u32) -> bool {
        self.revoke_pid_checked(pid).unwrap_or(false)
    }

    fn revoke_pid_checked(&mut self, pid: u32) -> Result<bool, BrokerFault> {
        if !self.by_pid.contains_key(&pid) {
            return Ok(false);
        }
        let mut candidate = self.by_pid.clone();
        candidate.remove(&pid);
        self.persist_candidate(&candidate)?;
        self.by_pid = candidate;
        Ok(true)
    }

    /// Remove all bindings for one trusted host session in one durable
    /// publication. Callers hold the authority lock while revoking attached
    /// handles and publishing this change, so a concurrent rebind cannot be
    /// swept into the logout.
    fn revoke_session_checked(&mut self, session: &str) -> Result<Vec<u32>, BrokerFault> {
        let pids = self
            .by_pid
            .iter()
            .filter_map(|(pid, binding)| (binding.context.session == session).then_some(*pid))
            .collect::<Vec<_>>();
        if pids.is_empty() {
            return Ok(pids);
        }
        let mut candidate = self.by_pid.clone();
        for pid in &pids {
            candidate.remove(pid);
        }
        self.persist_candidate(&candidate)?;
        self.by_pid = candidate;
        Ok(pids)
    }

    fn persist(&self) -> Result<(), BrokerFault> {
        self.persist_candidate(&self.by_pid)
    }

    fn persist_candidate(&self, bindings: &BTreeMap<u32, Binding>) -> Result<(), BrokerFault> {
        let Some(durable) = &self.durable else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(&PersistedRegistry {
            version: 1,
            bindings: bindings.clone(),
        })
        .map_err(|_| BrokerFault::Unavailable)?;
        if bytes.len() as u64 > MAX_REGISTRY_BYTES {
            return Err(BrokerFault::ResourceExhausted);
        }
        atomic_write(&durable.path, durable.owner_uid, &bytes).map_err(|_| BrokerFault::Unavailable)
    }
}

fn read_registry(path: &Path, owner_uid: u32) -> io::Result<BTreeMap<u32, Binding>> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe session registry",
        ));
    }
    if metadata.len() > MAX_REGISTRY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "session registry too large",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_REGISTRY_BYTES + 1).read_to_end(&mut bytes)?;
    let persisted: PersistedRegistry = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "corrupt session registry"))?;
    if persisted.version != 1 || persisted.bindings.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported session registry",
        ));
    }
    if persisted.bindings.iter().any(|(pid, binding)| {
        *pid == 0 || binding.allowed.is_empty() || validate_context(&binding.context).is_err()
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid session binding",
        ));
    }
    Ok(persisted.bindings)
}

fn open_lock(path: &Path, owner_uid: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe session lock",
        ));
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn atomic_write(path: &Path, owner_uid: u32, bytes: &[u8]) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(
        ".sessions-{}-{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let result = (|| {
        let mut file = options.open(&temp)?;
        if file.metadata()?.uid() != owner_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong session owner",
            ));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

impl RequestAuthorizer for SessionRegistry {
    type Context = AppSessionContext;

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        self.preflight_peer(peer)
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &BrokerRequest,
    ) -> Result<Self::Context, BrokerFault> {
        self.preflight_peer(peer)?;
        let binding = self.by_pid.get(&peer.pid).ok_or(BrokerFault::Denied)?;
        if !binding.allowed.contains(&request.operation) {
            return Err(BrokerFault::Denied);
        }
        Ok(binding.context.clone())
    }
}

impl RequestAuthorizer for SessionAuthority {
    type Context = AppSessionContext;

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        if !self.is_available() {
            return Err(BrokerFault::Denied);
        }
        let registry = self.registry.lock().map_err(|_| BrokerFault::Denied)?;
        registry.preflight_peer(peer)
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &BrokerRequest,
    ) -> Result<Self::Context, BrokerFault> {
        if !self.is_available() {
            return Err(BrokerFault::Denied);
        }
        let mut registry = self.registry.lock().map_err(|_| BrokerFault::Denied)?;
        registry.authorize(peer, request)
    }
}

fn validate_context(context: &AppSessionContext) -> Result<(), BrokerFault> {
    context
        .validate_contract()
        .map_err(|_| BrokerFault::InvalidRequest)
}

/// Linux `/proc/<pid>/stat` field 22 binds a session to one process lifetime,
/// preventing a stale PID record from authorizing a later process.
fn process_start_time(pid: u32) -> std::io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let end = stat.rfind(')').ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed proc stat")
    })?;
    let fields: Vec<&str> = stat[end + 1..].split_whitespace().collect();
    fields
        .get(19)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "short proc stat"))?
        .parse()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid start time"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerCredentials {
        PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    fn context() -> AppSessionContext {
        AppSessionContext {
            app_instance: "dashboard@instance-1".into(),
            session: "user-session-2".into(),
            owner: "user:42".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        }
    }

    #[test]
    fn legacy_context_without_executable_digest_deserializes_unbound() {
        let legacy = serde_json::json!({
            "app_instance": "dashboard@legacy",
            "session": "legacy-session",
            "owner": "user:legacy",
            "settings": null
        });
        let context: AppSessionContext = serde_json::from_value(legacy).unwrap();
        assert_eq!(context.artifact_sha256, None);
    }

    fn request(operation: Operation) -> BrokerRequest {
        BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: "r1".into(),
            operation,
            payload: crate::broker::StrictJson(serde_json::Value::Null),
        }
    }

    #[test]
    fn binds_exact_process_lifetime_and_operation_scope() {
        let peer = peer();
        let mut registry = SessionRegistry::default();
        registry
            .bind_verified(peer, context(), vec![Operation::SettingsGet])
            .unwrap();
        assert_eq!(registry.preflight_peer(peer), Ok(()));
        assert_eq!(
            registry.authorize(peer, &request(Operation::SettingsGet)),
            Ok(context())
        );
        assert_eq!(
            registry.preflight_peer(PeerCredentials {
                uid: peer.uid + 1,
                ..peer
            }),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            registry.authorize(peer, &request(Operation::SettingsPut)),
            Err(BrokerFault::Denied)
        );
        assert!(registry.revoke_pid(peer.pid));
        assert_eq!(
            registry.authorize(peer, &request(Operation::SettingsGet)),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn mapping_bootstrap_session_grant_does_not_imply_status_read() {
        let peer = peer();
        let mut registry = SessionRegistry::default();
        registry
            .bind_verified(peer, context(), vec![Operation::MappingBootstrap])
            .unwrap();
        assert_eq!(
            registry.authorize(peer, &request(Operation::MappingBootstrap)),
            Ok(context())
        );
        assert_eq!(
            registry.authorize(peer, &request(Operation::StatusRead)),
            Err(BrokerFault::Denied),
            "MappingBootstrap grant must not authorize StatusRead"
        );
    }

    #[test]
    fn disabling_recovery_authority_affects_every_clone() {
        let authority = SessionAuthority::new(SessionRegistry::default());
        let clone = authority.clone();
        assert!(authority.is_available());
        clone.disable();
        assert!(!authority.is_available());
        assert!(!clone.is_available());
    }

    #[test]
    fn session_revocation_removes_matching_binding_before_logout_work() {
        let peer = peer();
        let authority = SessionAuthority::new(SessionRegistry::default());
        let broker_authority = authority.clone();
        authority
            .bind_verified(peer, context(), vec![Operation::SettingsGet])
            .unwrap();

        assert_eq!(
            authority.revoke_session("user-session-2"),
            Ok(vec![peer.pid])
        );
        assert_eq!(
            crate::broker::RequestAuthorizer::preflight(&mut broker_authority.clone(), peer),
            Err(BrokerFault::Denied)
        );
        assert_eq!(authority.revoke_session("user-session-2"), Ok(Vec::new()));
    }

    #[test]
    fn registry_session_revocation_is_scoped_and_published_as_one_change() {
        let mut registry = SessionRegistry::default();
        let mut other_session = context();
        other_session.session = "other-session".into();
        for (pid, binding_context) in [(101, context()), (202, other_session), (303, context())] {
            registry.by_pid.insert(
                pid,
                Binding {
                    account_lease: None,
                    uid: 1000,
                    pid_start_time: u64::from(pid),
                    context: binding_context,
                    allowed: vec![Operation::Health],
                },
            );
        }

        assert_eq!(
            registry.revoke_session_checked("user-session-2"),
            Ok(vec![101, 303])
        );
        assert_eq!(
            registry.by_pid.keys().copied().collect::<Vec<_>>(),
            vec![202]
        );
        assert_eq!(registry.by_pid[&202].context.session, "other-session");
    }

    #[test]
    fn rejects_uid_mismatch_and_invalid_context() {
        let peer = peer();
        let mut registry = SessionRegistry::default();
        let mut invalid = context();
        invalid.owner.clear();
        assert_eq!(
            registry.bind_verified(peer, invalid, vec![Operation::Health]),
            Err(BrokerFault::InvalidRequest)
        );
        registry
            .bind_verified(peer, context(), vec![Operation::Health])
            .unwrap();
        let wrong_uid = PeerCredentials {
            uid: peer.uid.wrapping_add(1),
            ..peer
        };
        assert_eq!(
            registry.authorize(wrong_uid, &request(Operation::Health)),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn settings_scope_cannot_be_bound_without_a_settings_operation() {
        let mut registry = SessionRegistry::default();
        let mut scoped = context();
        scoped.settings = Some(SessionSettingsScope {
            app_id: "org.ozma.dashboard".into(),
            namespace: "org.ozma.dashboard.private".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 1024,
                max_total_bytes: Some(8192),
            },
            instance_continuity_authorized: true,
        });
        assert_eq!(
            registry.bind_verified(peer(), scoped, vec![Operation::WorkloadGet]),
            Err(BrokerFault::InvalidRequest)
        );
    }

    #[test]
    fn durable_registry_recovers_only_the_same_live_process_binding() {
        use std::os::unix::fs::PermissionsExt;
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ozma-session-registry-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("sessions.json");
        let owner = unsafe { libc::geteuid() };
        let peer = peer();
        let mut scoped_context = context();
        scoped_context.settings = Some(SessionSettingsScope {
            app_id: "org.ozma.dashboard".into(),
            namespace: "org.ozma.dashboard.user-private".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 512,
                max_total_bytes: Some(4096),
            },
            instance_continuity_authorized: true,
        });
        let mut registry = SessionRegistry::open_durable(&path, owner).unwrap();
        registry
            .bind_verified(peer, scoped_context.clone(), vec![Operation::SettingsGet])
            .unwrap();
        // Release the exclusive registry lock before reopening it in this
        // process; the second open intentionally exercises broker restart.
        drop(registry);
        let mut recovered = SessionRegistry::open_durable(&path, owner).unwrap();
        assert_eq!(
            recovered.authorize(peer, &request(Operation::SettingsGet)),
            Ok(scoped_context)
        );
        assert_eq!(
            recovered.authorize(peer, &request(Operation::SettingsPut)),
            Err(BrokerFault::Denied)
        );
        assert!(recovered.revoke_pid(peer.pid));
        drop(recovered);
        let mut recovered = SessionRegistry::open_durable(&path, owner).unwrap();
        assert_eq!(
            recovered.authorize(peer, &request(Operation::SettingsGet)),
            Err(BrokerFault::Denied)
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
