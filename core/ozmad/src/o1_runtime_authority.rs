//! Root-owned production inputs for the O1 serialized runtime owner.
//!
//! Loading this authority only enables controller, dispatch, and O1 grant
//! verification. It does not enable lifecycle effects; those remain behind
//! the separately composed workload adapter.

use crate::broker::{AuthenticatedPeerCredentials, BrokerFault, StrictJson};
use crate::capability_control_authority::{
    AuthorizedCapabilityControl, DenyAllCapabilityControlAuthorizer,
    TrustedCapabilityControlAuthorizer,
};
use crate::capability_control_protocol::{
    CapabilityControlAuthorizer, CapabilityControlHandler, CapabilityControlOperation,
    CapabilityControlRequest,
};
use crate::capability_control_receipts::{O1EndpointReceiptHandler, O1EndpointReceiptJournal};
use crate::capability_dispatch::QualifiedRef;
use crate::capability_worker_control::CapabilityWorkerControl;
use crate::controller_peer_policy::ControllerPeerPolicy;
use crate::o1_control_grants::O1ControlGrantRegistry;
use serde::Deserialize;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAX_CONFIG_BYTES: u64 = 16 * 1024;
pub const RUNTIME_CONFIG_PATH: &str = "/etc/ozma/o1-runtime.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct O1RuntimeConfig {
    format: u32,
    issuer: QualifiedRef,
    authorization_provider: QualifiedRef,
    controller_peer_policy: PathBuf,
}

pub type ProductionO1Authorizer =
    TrustedCapabilityControlAuthorizer<CapabilityWorkerControl, O1ControlGrantRegistry>;

/// One concrete owner-loop authorizer type for configured and fail-closed
/// startup. Missing trust state never changes to a permissive default.
pub enum RuntimeO1Authorizer {
    DenyAll(DenyAllCapabilityControlAuthorizer),
    Trusted(Box<ProductionO1Authorizer>),
}

/// Keeps the verified local membership authority in the same serialized
/// owner as O1 authorization. Membership and its durable revocation head are
/// rechecked before every controller preflight and request authorization.
#[cfg(unix)]
pub struct MembershipGatedO1Authorizer<A> {
    inner: A,
    membership: Option<crate::mesh_runtime_policy::RootPinnedMeshRuntime>,
    revocation_updates: Option<crate::o1_revocation_update::O1RevocationUpdateOwner>,
}

#[cfg(unix)]
impl<A> MembershipGatedO1Authorizer<A> {
    pub fn new(
        inner: A,
        membership: Option<crate::mesh_runtime_policy::RootPinnedMeshRuntime>,
    ) -> Self {
        Self {
            inner,
            membership,
            revocation_updates: None,
        }
    }

    pub fn with_revocation_updates(
        inner: A,
        membership: Option<crate::mesh_runtime_policy::RootPinnedMeshRuntime>,
        revocation_updates: crate::o1_revocation_update::O1RevocationUpdateOwner,
    ) -> Self {
        Self {
            inner,
            membership,
            revocation_updates: Some(revocation_updates),
        }
    }

    fn verify_membership(&mut self) -> Result<(), BrokerFault> {
        let membership = self.membership.as_mut().ok_or(BrokerFault::Denied)?;
        membership
            .verify_current_membership(std::time::SystemTime::now())
            .map_err(|_| BrokerFault::Denied)
    }

    fn with_ordered_membership<R>(
        &mut self,
        operation: impl FnOnce(&mut A) -> Result<R, BrokerFault>,
    ) -> Result<R, BrokerFault> {
        let ordering = self
            .revocation_updates
            .as_ref()
            .map(crate::o1_revocation_update::O1RevocationUpdateOwner::ordering_lock);
        let _submission_guard = match ordering.as_ref() {
            Some(ordering) => Some(ordering.lock().map_err(|_| BrokerFault::Denied)?),
            None => None,
        };
        self.drain_pending_revocations()?;
        self.verify_membership()?;
        operation(&mut self.inner)
    }

    fn drain_pending_revocations(&mut self) -> Result<(), BrokerFault> {
        let Some(updates) = &mut self.revocation_updates else {
            return Ok(());
        };
        loop {
            match updates.try_recv() {
                Ok(pending) => {
                    let result = match pending.decode() {
                        Ok(snapshot) => self
                            .membership
                            .as_mut()
                            .ok_or(BrokerFault::Denied)
                            .and_then(|membership| {
                                membership
                                    .accept_signed_revocation_snapshot(
                                        &snapshot,
                                        std::time::SystemTime::now(),
                                    )
                                    .map_err(|_| BrokerFault::Denied)
                            }),
                        Err(()) => Err(BrokerFault::Denied),
                    };
                    pending.respond(match result {
                        Ok(()) => crate::o1_revocation_update::O1RevocationUpdateResult::Accepted,
                        Err(_) => crate::o1_revocation_update::O1RevocationUpdateResult::Denied,
                    });
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => return Ok(()),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Err(BrokerFault::Denied)
                }
            }
        }
    }

    fn process_pending_revocation_updates(&mut self) -> Result<(), BrokerFault> {
        let ordering = self
            .revocation_updates
            .as_ref()
            .map(crate::o1_revocation_update::O1RevocationUpdateOwner::ordering_lock);
        let _submission_guard = match ordering.as_ref() {
            Some(ordering) => Some(ordering.lock().map_err(|_| BrokerFault::Denied)?),
            None => None,
        };
        self.drain_pending_revocations()
    }
}

#[cfg(unix)]
impl MembershipGatedO1Authorizer<RuntimeO1Authorizer> {
    fn with_dispatch_owner<R>(
        &mut self,
        operation: impl FnOnce(&mut CapabilityWorkerControl) -> R,
    ) -> Option<R> {
        self.inner.with_dispatch_owner(operation)
    }

    /// Revalidate mesh membership and authenticate the controller against the
    /// current dispatch before the registry creates an O1 token. A framed
    /// delivery endpoint remains a separate composition step.
    #[allow(dead_code)] // Called only by the future authenticated grant transport.
    pub(crate) fn issue_control_grant(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &crate::capability_control_protocol::O1ControlGrantIssueRequest,
    ) -> Result<crate::o1_control_grants::O1ControlGrantToken, BrokerFault> {
        self.with_ordered_membership(|inner| inner.issue_control_grant(peer, request))
    }
}

#[cfg(unix)]
impl<A: CapabilityControlAuthorizer> CapabilityControlAuthorizer
    for MembershipGatedO1Authorizer<A>
{
    type Context = A::Context;

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        self.with_ordered_membership(|inner| inner.preflight(peer))
    }

    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        self.with_ordered_membership(|inner| inner.authorize(peer, request))
    }

    fn process_pending_owner_updates(&mut self) -> Result<(), BrokerFault> {
        self.process_pending_revocation_updates()
    }
}

#[cfg(unix)]
impl crate::o1_grant_issue_protocol::O1ControlGrantIssuer
    for MembershipGatedO1Authorizer<RuntimeO1Authorizer>
{
    fn issue(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &crate::capability_control_protocol::O1ControlGrantIssueRequest,
    ) -> Result<crate::o1_control_grants::O1ControlGrantToken, BrokerFault> {
        self.issue_control_grant(peer, request)
    }
}

impl CapabilityControlAuthorizer for RuntimeO1Authorizer {
    type Context = AuthorizedCapabilityControl;

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        match self {
            Self::DenyAll(_) => Err(BrokerFault::Denied),
            Self::Trusted(authorizer) => authorizer.preflight(peer),
        }
    }

    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        match self {
            Self::DenyAll(_) => Err(BrokerFault::Denied),
            Self::Trusted(authorizer) => authorizer.authorize(peer, request),
        }
    }
}

impl RuntimeO1Authorizer {
    /// Borrow the one dispatch owner held by production authorization. This
    /// is only exposed to the serialized O1 callback so future lifecycle
    /// composition cannot reopen the same journal independently.
    fn with_dispatch_owner<R>(
        &mut self,
        operation: impl FnOnce(&mut CapabilityWorkerControl) -> R,
    ) -> Option<R> {
        match self {
            Self::DenyAll(_) => None,
            Self::Trusted(authorizer) => Some(operation(&mut authorizer.dispatches)),
        }
    }

    #[allow(dead_code)] // Called only by the future authenticated grant transport.
    fn issue_control_grant(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &crate::capability_control_protocol::O1ControlGrantIssueRequest,
    ) -> Result<crate::o1_control_grants::O1ControlGrantToken, BrokerFault> {
        let Self::Trusted(authorizer) = self else {
            return Err(BrokerFault::Denied);
        };
        authorizer.grant_verifier.issue_for_authenticated_request(
            &mut authorizer.peer_policy,
            &mut authorizer.dispatches,
            peer,
            request,
        )
    }
}

/// Production O1 endpoint remains no-effect until a lifecycle backend and
/// trusted admission context are composed. With trusted authorization loaded,
/// denied terminal responses are journaled for exact retries.
pub struct RuntimeO1Handler {
    receipts: Option<O1EndpointReceiptJournal>,
    host_leases: Option<O1HostLeaseOwner>,
}

struct O1HostLeaseOwner {
    graph: crate::resource_graph_lease::DurableResourceGraphLeaseModel,
    links: crate::o1_capacity_link::O1CapacityLinkJournal,
}

impl RuntimeO1Handler {
    pub fn fail_closed() -> Self {
        Self {
            receipts: None,
            host_leases: None,
        }
    }

    pub fn authorized(receipts: O1EndpointReceiptJournal) -> Self {
        Self {
            receipts: Some(receipts),
            host_leases: None,
        }
    }

    fn with_host_lease_owner(mut self, host_leases: O1HostLeaseOwner) -> Self {
        self.host_leases = Some(host_leases);
        self
    }

    /// Run the O1 endpoint on the broker's serialized runtime owner. Observe
    /// borrows the existing workload snapshot; mutating operations reach the
    /// journaled no-effect handler until trusted lifecycle context and effects
    /// are composed.
    pub(crate) fn handle_with_runtime(
        &mut self,
        authorizer: &mut MembershipGatedO1Authorizer<RuntimeO1Authorizer>,
        runtime: &mut crate::broker_runtime::RuntimeHandler<'_>,
        context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        authorizer
            .with_dispatch_owner(|dispatch_owner| {
                self.handle_with_dispatch_owner(dispatch_owner, runtime, context, request)
            })
            .unwrap_or(Err(BrokerFault::Denied))
    }

    fn handle_with_dispatch_owner(
        &mut self,
        dispatch_owner: &mut CapabilityWorkerControl,
        runtime: &mut crate::broker_runtime::RuntimeHandler<'_>,
        context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        let current_dispatch = dispatch_owner
            .resolve_for_control(&context.dispatch.record.dispatch_id)
            .map_err(|_| BrokerFault::Denied)?;
        if current_dispatch != context.dispatch {
            return Err(BrokerFault::Denied);
        }
        let Some(receipts) = &mut self.receipts else {
            return Err(BrokerFault::Denied);
        };
        if request.operation == CapabilityControlOperation::Capabilities {
            let capabilities = runtime
                .workload_backend_capabilities()
                .ok_or(BrokerFault::Unavailable)?;
            let capabilities =
                serde_json::to_value(capabilities).map_err(|_| BrokerFault::BackendUnavailable)?;
            let enforcement = capabilities
                .get("enforcement")
                .cloned()
                .ok_or(BrokerFault::BackendUnavailable)?;
            let mut read_only = ReadOnlyCapabilities(StrictJson(enforcement));
            return O1EndpointReceiptHandler::new(&mut read_only, receipts)
                .handle(context, request);
        }
        if request.operation == CapabilityControlOperation::Observe {
            let observation = runtime
                .with_workload_store(|store| {
                    dispatch_owner.observe_from_snapshot(
                        store.snapshot(),
                        &context.dispatch.record.dispatch_id,
                    )
                })
                .flatten()
                .ok_or(BrokerFault::Denied)?;
            let mut read_only = ReadOnlyObservation(observation);
            return O1EndpointReceiptHandler::new(&mut read_only, receipts)
                .handle(context, request);
        }
        if request.operation == CapabilityControlOperation::Reconcile {
            let observation = runtime
                .with_workload_store(|store| {
                    dispatch_owner.observe_from_snapshot(
                        store.snapshot(),
                        &context.dispatch.record.dispatch_id,
                    )
                })
                .flatten()
                .ok_or(BrokerFault::Denied)?;
            let host_lease = self
                .host_leases
                .as_ref()
                .map(|owner| owner.observe(&context.dispatch.record));
            let host_lease_current = host_lease
                .as_ref()
                .is_some_and(|value| value["status"] == "observed_current");
            let host_lease_authority_complete = host_lease.as_ref().is_some_and(|value| {
                value["bindings"]["dispatch_workload_owner_binding"] == "verified"
            });
            let recovery_required = observation.recovery_required
                || !host_lease_current
                || !host_lease_authority_complete;
            let response = StrictJson(serde_json::json!({
                "recovery": {
                    "required": recovery_required,
                    "readmission": "unsupported",
                    "host_lease_validation": if host_lease_current {
                        "partial"
                    } else {
                        "unavailable_or_mismatched"
                    },
                    "host_lease_owner_binding": "unsupported",
                    "next_action": if recovery_required {
                        "signed_revocation_or_operator_recovery"
                    } else {
                        "none"
                    },
                    "replacement_started": false,
                },
                "observation": observation,
                "host_lease": host_lease,
            }));
            let mut read_only = ReadOnlyReconcile(response);
            return O1EndpointReceiptHandler::new(&mut read_only, receipts)
                .handle(context, request);
        }
        let mut no_effect = NoLifecycleEffects;
        O1EndpointReceiptHandler::new(&mut no_effect, receipts).handle(context, request)
    }
}

impl O1HostLeaseOwner {
    fn open(state_dir: &Path, owner_uid: u32) -> io::Result<Self> {
        use crate::o1_control_grants::O1ControlClock;
        let graph =
            crate::resource_graph_lease::DurableResourceGraphLeaseModel::open_on_kernel_boot(
                state_dir.join("resource-graph-v1.json"),
                owner_uid,
                4096,
            )
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "O1 lease graph unavailable")
            })?;
        let links = crate::o1_capacity_link::O1CapacityLinkJournal::open(
            state_dir.join("o1-capacity-link-v1.json"),
            owner_uid,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "O1 capacity link unavailable"))?;
        let _ = crate::o1_control_grants::KernelO1ControlClock.boot_epoch()?;
        Ok(Self { graph, links })
    }

    fn observe(
        &self,
        dispatch: &crate::capability_dispatch::CapabilityDispatchRecord,
    ) -> serde_json::Value {
        use crate::o1_capacity_link::O1CapacityLinkPhase;
        use crate::o1_control_grants::O1ControlClock;
        use crate::resource_graph_lease::LeasePhase;

        let clock = crate::o1_control_grants::KernelO1ControlClock;
        let now_ms = match clock.now_ms() {
            Ok(now_ms) => now_ms,
            Err(_) => return serde_json::json!({"status":"time_unavailable"}),
        };
        let Some(link) = self.links.observe(&dispatch.dispatch_id) else {
            return serde_json::json!({"status":"link_missing"});
        };
        let Some(lease) = self.graph.lease(&dispatch.ozma_resource_lease_id) else {
            return serde_json::json!({
                "status":"lease_missing",
                "link":link,
            });
        };
        let binding_matches = self.links.lease_binding_matches(
            &dispatch.dispatch_id,
            &dispatch.ozma_resource_lease_id,
            lease,
        );
        let boot_epoch_matches = self
            .graph
            .lease_boot_epoch_matches(&dispatch.ozma_resource_lease_id);
        let dispatch_fence_matches = lease.fencing_token == dispatch.ozma_resource_fencing_epoch;
        let active = matches!(lease.phase, LeasePhase::Active);
        let unexpired = lease.expires_at_ms > now_ms;
        let link_is_current = link.phase == O1CapacityLinkPhase::GraphLinked
            && link.lease_id.as_deref() == Some(dispatch.ozma_resource_lease_id.as_str());
        let status = if binding_matches
            && dispatch_fence_matches
            && boot_epoch_matches
            && active
            && unexpired
            && link_is_current
        {
            "observed_current"
        } else {
            "recovery_required"
        };
        serde_json::json!({
            "status": status,
            "request_id": dispatch.dispatch_id,
            "lease_id": lease.lease_id,
            "owner": lease.owner,
            "workload_digest": lease.workload_digest,
            "policy_digest": lease.policy_digest,
            "issuer": lease.issuer,
            "node_id": lease.node_id,
            "lease_epoch": lease.lease_epoch,
            "fencing_token": lease.fencing_token,
            "boot_epoch_matches": boot_epoch_matches,
            "expires_at_ms": lease.expires_at_ms,
            "active": active,
            "unexpired": unexpired,
            "link": link,
            "bindings": {
                "capacity_link_matches_graph_lease": binding_matches,
                "dispatch_fencing_epoch_matches": dispatch_fence_matches,
                "dispatch_workload_owner_binding": "unsupported",
            },
        })
    }
}

impl CapabilityControlHandler<AuthorizedCapabilityControl> for RuntimeO1Handler {
    fn handle(
        &mut self,
        context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        let Some(receipts) = &mut self.receipts else {
            return Err(BrokerFault::Denied);
        };
        let mut no_effect = NoLifecycleEffects;
        O1EndpointReceiptHandler::new(&mut no_effect, receipts).handle(context, request)
    }
}

struct NoLifecycleEffects;

struct ReadOnlyObservation(crate::capability_worker_control::CapabilityWorkloadObservation);

struct ReadOnlyCapabilities(StrictJson);

struct ReadOnlyReconcile(StrictJson);

impl CapabilityControlHandler<AuthorizedCapabilityControl> for ReadOnlyCapabilities {
    fn handle(
        &mut self,
        _context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        if request.operation != CapabilityControlOperation::Capabilities {
            return Err(BrokerFault::Denied);
        }
        Ok(self.0.clone())
    }
}

impl CapabilityControlHandler<AuthorizedCapabilityControl> for ReadOnlyObservation {
    fn handle(
        &mut self,
        _context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        if request.operation != CapabilityControlOperation::Observe {
            return Err(BrokerFault::Denied);
        }
        serde_json::to_value(&self.0)
            .map(StrictJson)
            .map_err(|_| BrokerFault::BackendUnavailable)
    }
}

impl CapabilityControlHandler<AuthorizedCapabilityControl> for ReadOnlyReconcile {
    fn handle(
        &mut self,
        _context: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        if request.operation != CapabilityControlOperation::Reconcile {
            return Err(BrokerFault::Denied);
        }
        Ok(self.0.clone())
    }
}

impl CapabilityControlHandler<AuthorizedCapabilityControl> for NoLifecycleEffects {
    fn handle(
        &mut self,
        _context: &AuthorizedCapabilityControl,
        _request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

/// Resolve authority and endpoint receipt state as one optional owner-loop
/// package. Callers should substitute deny-all startup on any error.
#[cfg(unix)]
pub fn load_runtime_owner(state_dir: &Path) -> io::Result<(RuntimeO1Authorizer, RuntimeO1Handler)> {
    load_runtime_owner_from(Path::new(RUNTIME_CONFIG_PATH), state_dir)
}

#[cfg(unix)]
fn load_runtime_owner_from(
    config_path: &Path,
    state_dir: &Path,
) -> io::Result<(RuntimeO1Authorizer, RuntimeO1Handler)> {
    let authorizer = load_root_owned(config_path, state_dir)?;
    let receipts = O1EndpointReceiptJournal::open(state_dir.join("o1-endpoint-receipts.json"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "O1 receipts unavailable"))?;
    let host_leases = O1HostLeaseOwner::open(state_dir, unsafe { libc::geteuid() })?;
    Ok((
        RuntimeO1Authorizer::Trusted(Box::new(authorizer)),
        RuntimeO1Handler::authorized(receipts).with_host_lease_owner(host_leases),
    ))
}

#[cfg(not(unix))]
pub fn load_runtime_owner(
    _state_dir: &Path,
) -> io::Result<(RuntimeO1Authorizer, RuntimeO1Handler)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "O1 requires Unix",
    ))
}

/// Load the production O1 trust inputs. Every file is selected by local
/// configuration or the trusted Ozmad state directory; request data cannot
/// choose paths, issuer, provider, or peer policy.
#[cfg(unix)]
pub fn load_root_owned(config_path: &Path, state_dir: &Path) -> io::Result<ProductionO1Authorizer> {
    use std::os::unix::fs::MetadataExt;

    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "O1 runtime authority requires root",
        ));
    }
    let parent = config_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "O1 config has no parent"))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "O1 config parent is not a private root-owned directory",
        ));
    }
    let metadata = fs::symlink_metadata(config_path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "O1 runtime configuration is not a bounded root-owned regular file",
        ));
    }
    let state_metadata = fs::symlink_metadata(state_dir)?;
    if !state_metadata.is_dir()
        || state_metadata.file_type().is_symlink()
        || state_metadata.uid() != 0
        || state_metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "O1 state directory is not private and root-owned",
        ));
    }
    let bytes = fs::read(config_path)?;
    let config: O1RuntimeConfig = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid O1 runtime config"))?;
    if config.format != 1
        || config.issuer.validate().is_err()
        || config.authorization_provider.validate().is_err()
        || !config.controller_peer_policy.is_absolute()
        || config
            .controller_peer_policy
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid O1 runtime authority fields",
        ));
    }

    let peer_policy = ControllerPeerPolicy::load_root_owned(&config.controller_peer_policy)?;
    let dispatches = CapabilityWorkerControl::open(state_dir.join("o1-dispatches.json"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid O1 dispatch owner"))?;
    let grant_verifier = O1ControlGrantRegistry::open_root_owned(
        state_dir.join("o1-control-grants.json"),
        state_dir.join("o1-control-token-keys.json"),
        config.issuer,
        config.authorization_provider.clone(),
    )
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "O1 grants or keyring unavailable",
        )
    })?;

    Ok(TrustedCapabilityControlAuthorizer {
        peer_policy,
        dispatches,
        grant_verifier,
        authorization_provider: config.authorization_provider,
    })
}

#[cfg(not(unix))]
pub fn load_root_owned(
    _config_path: &Path,
    _state_dir: &Path,
) -> io::Result<ProductionO1Authorizer> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "O1 runtime authority requires Unix peer credentials",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(unix)]
    use std::sync::Arc;

    #[cfg(unix)]
    struct CountingAuthorizer(Arc<AtomicUsize>);

    #[cfg(unix)]
    impl CapabilityControlAuthorizer for CountingAuthorizer {
        type Context = ();

        fn preflight(&mut self, _peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn authorize(
            &mut self,
            _peer: AuthenticatedPeerCredentials,
            _request: &CapabilityControlRequest,
        ) -> Result<Self::Context, BrokerFault> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[cfg(unix)]
    struct CapabilityReportBackend;

    #[cfg(unix)]
    impl crate::workload::WorkloadBackend for CapabilityReportBackend {
        fn capabilities(&self) -> crate::workload::BackendCapabilities {
            use crate::workload::{BackendCapabilities, EnforcementLevel, WorkloadCapability};
            let mut capabilities = BackendCapabilities::default();
            capabilities.declare(
                WorkloadCapability::TrustedArtifactVerification,
                EnforcementLevel::Hard,
            );
            capabilities.declare(
                WorkloadCapability::ProcessTreeContainment,
                EnforcementLevel::Unsupported,
            );
            capabilities
        }

        fn inspect(
            &mut self,
            _id: &crate::workload::WorkloadId,
        ) -> Result<crate::workload::WorkloadObserved, crate::workload::WorkloadError> {
            Ok(crate::workload::WorkloadObserved::absent())
        }

        fn apply(
            &mut self,
            _desired: &crate::workload::WorkloadDesired,
        ) -> Result<(), crate::workload::WorkloadError> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_membership_denies_before_controller_preflight() {
        let calls = Arc::new(AtomicUsize::new(0));
        let inner = CountingAuthorizer(calls.clone());
        let mut gated = MembershipGatedO1Authorizer::new(inner, None);
        let peer =
            crate::broker::test_authenticated_peer_credentials(crate::broker::PeerCredentials {
                pid: 77,
                uid: 41001,
                gid: 41001,
            });

        assert!(matches!(gated.preflight(peer), Err(BrokerFault::Denied)));
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let mut issuer = MembershipGatedO1Authorizer::new(
            RuntimeO1Authorizer::DenyAll(DenyAllCapabilityControlAuthorizer),
            None,
        );
        let request = crate::capability_control_protocol::O1ControlGrantIssueRequest {
            schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
            request_id: "issue-without-membership".into(),
            operation: CapabilityControlOperation::Start,
            dispatch_id: "dispatch-1".into(),
            ttl_ms: 5000,
        };
        let peer =
            crate::broker::test_authenticated_peer_credentials(crate::broker::PeerCredentials {
                pid: 77,
                uid: 41001,
                gid: 41001,
            });
        assert!(matches!(
            issuer.issue_control_grant(peer, &request),
            Err(BrokerFault::Denied)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn missing_membership_denies_queued_revocation_update_and_control_before_inner_auth() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (sender, updates) =
            crate::o1_revocation_update::bounded_o1_revocation_update_queue(2).unwrap();
        let mut gated = MembershipGatedO1Authorizer::with_revocation_updates(
            CountingAuthorizer(calls.clone()),
            None,
            updates,
        );
        let reply = sender.try_submit_signed_snapshot(b"{}".to_vec()).unwrap();
        let peer =
            crate::broker::test_authenticated_peer_credentials(crate::broker::PeerCredentials {
                pid: 77,
                uid: 41001,
                gid: 41001,
            });
        assert_eq!(gated.preflight(peer), Err(BrokerFault::Denied));
        assert_eq!(
            reply.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(crate::o1_revocation_update::O1RevocationUpdateResult::Denied)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(unix)]
    #[test]
    fn read_only_observation_and_backend_capabilities_are_receipted_and_mutations_stay_denied() {
        use crate::capability_control_authority::ResolvedCapabilityDispatch;
        use crate::capability_control_protocol::{
            CapabilityControlContext, CapabilityControlRequest, CapabilityDispatchTarget,
            OzmadControlAuthorizationContext, CAPABILITY_CONTROL_SCHEMA_VERSION,
        };
        use crate::capability_control_receipts::{
            O1EndpointReceiptHandler, O1EndpointReceiptJournal, O1ReceiptDisposition,
        };
        use crate::capability_dispatch::{
            CapabilityDispatchRecord, DispatchLifecycle, QualifiedRef, SdkLeaseScope,
            SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::controller_peer_policy::ControllerPeerContext;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        fn request(
            operation: CapabilityControlOperation,
            request_id: &str,
        ) -> CapabilityControlRequest {
            CapabilityControlRequest {
                schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
                request_id: request_id.into(),
                operation,
                context: CapabilityControlContext {
                    ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
                },
                payload: CapabilityDispatchTarget {
                    dispatch_id: "dispatch-1".into(),
                },
            }
        }

        let directory = std::env::temp_dir().join(format!(
            "ozma-o1-observe-receipts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let mut receipts = O1EndpointReceiptJournal::open(directory.join("receipts.json")).unwrap();
        let record = CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: "controller-east".into(),
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            },
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid-lease".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                }),
            }],
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
        };
        let context = AuthorizedCapabilityControl {
            controller: ControllerPeerContext {
                controller_id: "controller-east".into(),
                peer_uid: 41001,
                peer_gid: 41001,
                operation: CapabilityControlOperation::Observe,
                dispatch_id: "dispatch-1".into(),
            },
            dispatch: ResolvedCapabilityDispatch {
                record,
                lifecycle: DispatchLifecycle::default(),
                recovery_required: false,
            },
            authorization_provider: QualifiedRef {
                mesh: "test-mesh".into(),
                id: "test-provider".into(),
            },
        };
        let observation = crate::capability_worker_control::CapabilityWorkloadObservation {
            dispatch_id: "dispatch-1".into(),
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
            desired_revision: Some(7),
            process: None,
            lifecycle: DispatchLifecycle::default(),
            recovery_required: false,
        };
        let mut read_only = ReadOnlyObservation(observation);
        let observe = request(CapabilityControlOperation::Observe, "observe-1");
        let mut first = O1EndpointReceiptHandler::new(&mut read_only, &mut receipts);
        let first_result = first.handle(&context, &observe).unwrap();
        assert_eq!(first.disposition, O1ReceiptDisposition::Executed);
        assert_eq!(first_result.0["dispatch_id"], "dispatch-1");
        drop(first);

        let mut replay = O1EndpointReceiptHandler::new(&mut read_only, &mut receipts);
        let replay_result = replay.handle(&context, &observe).unwrap();
        assert_eq!(replay.disposition, O1ReceiptDisposition::Replayed);
        assert_eq!(replay_result, first_result);
        drop(replay);
        assert_eq!(receipts.record_count(), 1);

        assert!(matches!(
            read_only.handle(
                &context,
                &request(CapabilityControlOperation::Start, "start-1")
            ),
            Err(BrokerFault::Denied)
        ));
        drop(read_only);
        drop(receipts);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn runtime_owner_receipts_no_effect_denial_for_mutating_request() {
        use crate::admission::{
            CapacityObservation, EnforcementStrength, LocalAdmissionController, ResourceDimension,
        };
        use crate::capability_control_protocol::{
            CapabilityControlContext, CapabilityControlRequest, CapabilityDispatchTarget,
            OzmadControlAuthorizationContext, CAPABILITY_CONTROL_SCHEMA_VERSION,
        };
        use crate::capability_control_receipts::{O1EndpointReceiptJournal, O1ReceiptBegin};
        use crate::capability_dispatch::{
            CapabilityDispatchRecord, CapabilityDispatchStore, QualifiedRef, SdkLeaseScope,
            SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::controller_peer_policy::ControllerPeerContext;
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "ozma-o1-runtime-denied-retry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();

        let dispatch_path = directory.join("dispatches.json");
        let record = CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: "controller-east".into(),
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            },
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid-lease".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                }),
            }],
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
        };
        let mut dispatch_store = CapabilityDispatchStore::open(&dispatch_path).unwrap();
        dispatch_store.prepare("prepare-1", record).unwrap();
        dispatch_store
            .record_launch_issued("launch-issued-1", "dispatch-1", 1)
            .unwrap();
        dispatch_store
            .record_start_intent("start-intent-1", "dispatch-1", 1, "resource-lease-1", 1)
            .unwrap();
        dispatch_store
            .record_uncertain("start-uncertain-1", "dispatch-1")
            .unwrap();
        drop(dispatch_store);

        let mut dispatch_owner = CapabilityWorkerControl::open(&dispatch_path).unwrap();
        let dispatch = dispatch_owner.resolve_for_control("dispatch-1").unwrap();
        assert!(dispatch.recovery_required);
        let mut context = AuthorizedCapabilityControl {
            controller: ControllerPeerContext {
                controller_id: "controller-east".into(),
                peer_uid: 41001,
                peer_gid: 41001,
                operation: CapabilityControlOperation::Start,
                dispatch_id: "dispatch-1".into(),
            },
            dispatch,
            authorization_provider: QualifiedRef {
                mesh: "test-mesh".into(),
                id: "test-provider".into(),
            },
        };
        let receipts = O1EndpointReceiptJournal::open(directory.join("receipts.json")).unwrap();
        let mut handler = RuntimeO1Handler::authorized(receipts);
        let mut workloads =
            crate::workload::LocalWorkloadStore::open(directory.join("workloads.json")).unwrap();
        let before = workloads.snapshot().clone();
        let mut settings =
            crate::private_settings::PrivateSettingsStore::open(directory.join("settings.json"))
                .unwrap();
        let enforcement = BTreeMap::from([
            (ResourceDimension::CpuMillis, EnforcementStrength::Hard),
            (ResourceDimension::MemoryBytes, EnforcementStrength::Hard),
            (ResourceDimension::ProcessCount, EnforcementStrength::Hard),
            (ResourceDimension::StorageBytes, EnforcementStrength::Hard),
        ]);
        let mut admission = LocalAdmissionController::new(
            crate::broker_runtime::RuntimeMonotonicClock::new(),
            enforcement,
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
                        CapacityObservation::Known(16),
                    ),
                    (
                        ResourceDimension::StorageBytes,
                        CapacityObservation::Known(1_000_000),
                    ),
                ]),
            )
            .unwrap();
        let mut backend = CapabilityReportBackend;
        let mut runtime = crate::broker_runtime::RuntimeHandler::with_admission_backend(
            1,
            0,
            "test-admitted",
            &mut workloads,
            &mut settings,
            &mut admission,
            &mut backend,
        );

        // Exercise the production owner join: the current dispatch and the
        // already-owned workload snapshot are combined, then the exact
        // observation response is receipted and replayed without mutation.
        context.controller.operation = CapabilityControlOperation::Observe;
        let observe_request = CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "observe-current-workload".into(),
            operation: CapabilityControlOperation::Observe,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        };
        assert_eq!(
            dispatch_owner.resolve_for_control("dispatch-1").unwrap(),
            context.dispatch
        );
        assert!(runtime
            .with_workload_store(|store| {
                dispatch_owner.observe_from_snapshot(store.snapshot(), "dispatch-1")
            })
            .flatten()
            .is_some());
        let observed = handler
            .handle_with_dispatch_owner(
                &mut dispatch_owner,
                &mut runtime,
                &context,
                &observe_request,
            )
            .unwrap();
        assert_eq!(observed.0["dispatch_id"], "dispatch-1");
        assert_eq!(observed.0["ozma_workload_id"], "workload-1");
        assert_eq!(observed.0["desired_revision"], serde_json::Value::Null);
        assert_eq!(
            handler.receipts.as_ref().unwrap().record_count(),
            1,
            "Observe must commit its response receipt"
        );
        assert_eq!(
            handler
                .handle_with_dispatch_owner(
                    &mut dispatch_owner,
                    &mut runtime,
                    &context,
                    &observe_request,
                )
                .unwrap(),
            observed,
            "exact Observe retry must replay the original snapshot"
        );
        let observe_bytes = observe_request.receipt_identity_bytes().unwrap();
        assert!(matches!(
            handler
                .receipts
                .as_mut()
                .unwrap()
                .begin(
                    &context.receipt_scope().unwrap(),
                    &observe_request.request_id,
                    &observe_bytes,
                )
                .unwrap(),
            O1ReceiptBegin::Replay(_)
        ));
        assert_eq!(handler.receipts.as_ref().unwrap().record_count(), 1);
        assert_eq!(
            runtime
                .with_workload_store(|store| store.snapshot().clone())
                .unwrap(),
            before
        );

        context.controller.operation = CapabilityControlOperation::Reconcile;
        let reconcile_request = CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "reconcile-current-workload".into(),
            operation: CapabilityControlOperation::Reconcile,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        };
        let reconciled = handler
            .handle_with_dispatch_owner(
                &mut dispatch_owner,
                &mut runtime,
                &context,
                &reconcile_request,
            )
            .unwrap();
        assert_eq!(reconciled.0["recovery"]["required"], true);
        assert_eq!(reconciled.0["recovery"]["readmission"], "unsupported");
        assert_eq!(
            reconciled.0["recovery"]["host_lease_validation"],
            "unavailable_or_mismatched"
        );
        assert_eq!(
            reconciled.0["recovery"]["host_lease_owner_binding"],
            "unsupported"
        );
        assert!(reconciled.0["host_lease"].is_null());
        assert_eq!(reconciled.0["recovery"]["replacement_started"], false);
        assert_eq!(reconciled.0["observation"]["recovery_required"], true);
        assert_eq!(handler.receipts.as_ref().unwrap().record_count(), 2);
        assert_eq!(
            handler
                .handle_with_dispatch_owner(
                    &mut dispatch_owner,
                    &mut runtime,
                    &context,
                    &reconcile_request,
                )
                .unwrap(),
            reconciled,
            "exact Reconcile retry must replay the original recovery report"
        );
        assert_eq!(handler.receipts.as_ref().unwrap().record_count(), 2);
        assert_eq!(
            runtime
                .with_workload_store(|store| store.snapshot().clone())
                .unwrap(),
            before,
            "read-only recovery reporting must not mutate workload state"
        );

        context.controller.operation = CapabilityControlOperation::Capabilities;
        let capabilities_request = CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "capabilities-current-backend".into(),
            operation: CapabilityControlOperation::Capabilities,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        };
        let capabilities = handler
            .handle_with_dispatch_owner(
                &mut dispatch_owner,
                &mut runtime,
                &context,
                &capabilities_request,
            )
            .unwrap();
        assert_eq!(capabilities.0["trusted_artifact_verification"], "hard");
        assert_eq!(capabilities.0["process_tree_containment"], "unsupported");
        assert_eq!(handler.receipts.as_ref().unwrap().record_count(), 3);
        assert_eq!(
            handler
                .handle_with_dispatch_owner(
                    &mut dispatch_owner,
                    &mut runtime,
                    &context,
                    &capabilities_request,
                )
                .unwrap(),
            capabilities,
            "exact Capabilities retry replays the original backend report"
        );
        assert_eq!(handler.receipts.as_ref().unwrap().record_count(), 3);

        context.controller.operation = CapabilityControlOperation::Start;
        let request = CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "start-denied-retry".into(),
            operation: CapabilityControlOperation::Start,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        };

        assert_eq!(
            handler.handle_with_dispatch_owner(
                &mut dispatch_owner,
                &mut runtime,
                &context,
                &request,
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            handler.handle_with_dispatch_owner(
                &mut dispatch_owner,
                &mut runtime,
                &context,
                &request,
            ),
            Err(BrokerFault::Denied)
        );
        let request_bytes = request.receipt_identity_bytes().unwrap();
        assert!(matches!(
            handler
                .receipts
                .as_mut()
                .unwrap()
                .begin(
                    &context.receipt_scope().unwrap(),
                    &request.request_id,
                    &request_bytes,
                )
                .unwrap(),
            O1ReceiptBegin::Replay(_)
        ));
        drop(runtime);
        assert_eq!(workloads.snapshot(), &before);
        drop(handler);
        drop(dispatch_owner);
        drop(workloads);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn missing_o1_trust_input_fails_before_creating_dispatch_or_receipt_state() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "ozma-o1-missing-trust-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let config_parent = root.join("etc/ozma");
        let state = root.join("var/lib/ozma");
        fs::create_dir_all(&config_parent).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("etc"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config_parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("var"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("var/lib"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(load_runtime_owner_from(&config_parent.join("o1-runtime.json"), &state).is_err());
        assert!(!state.join("o1-dispatches.json").exists());
        assert!(!state.join("o1-endpoint-receipts.json").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_contract_is_strict_and_undeployed_shape_is_single_version() {
        let valid = br#"{"format":1,"issuer":{"mesh":"ozma","id":"controller"},"authorization_provider":{"mesh":"ozma","id":"ozmad"},"controller_peer_policy":"/etc/ozma/controller-peers.json"}"#;
        let parsed: O1RuntimeConfig = serde_json::from_slice(valid).unwrap();
        assert_eq!(parsed.format, 1);
        assert_eq!(parsed.authorization_provider.id, "ozmad");

        let with_unknown_field = br#"{"format":1,"issuer":{"mesh":"ozma","id":"controller"},"authorization_provider":{"mesh":"ozma","id":"ozmad"},"controller_peer_policy":"/etc/ozma/controller-peers.json","legacy_path":"/tmp/old.json"}"#;
        assert!(serde_json::from_slice::<O1RuntimeConfig>(with_unknown_field).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_lease_observation_joins_link_graph_and_dispatch_without_readmission() {
        use crate::admission::{
            CapacityObservation, EnforcementStrength, LocalAdmissionController, ResourceDimension,
        };
        use crate::capability_dispatch::{
            CapabilityDispatchRecord, QualifiedRef, SdkLeaseScope, SdkLeaseScopeKind,
            SdkServiceDispatchLease,
        };
        use crate::o1_control_grants::O1ControlClock;
        use crate::resource_graph_lease::{
            DurableResourceGraphLeaseModel, ResourceBudgetObservation,
        };
        use std::collections::BTreeMap;
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "ozma-o1-host-lease-observe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let clock = crate::o1_control_grants::KernelO1ControlClock;
        let boot_epoch = clock.boot_epoch().unwrap();
        let now_ms = clock.now_ms().unwrap();
        let mut graph = DurableResourceGraphLeaseModel::open_for_boot(
            directory.join("resource-graph-v1.json"),
            uid,
            4096,
            boot_epoch,
            now_ms,
        )
        .unwrap();
        graph
            .observe_node(ResourceBudgetObservation {
                node_id: "node-a".into(),
                budget: crate::placement_model::ResourceVector {
                    cpu_millis: 1000,
                    memory_bytes: 1_000_000,
                    process_count: 16,
                },
                observed_at_ms: now_ms,
                age_ms_at_receipt: None,
            })
            .unwrap();
        let mut graph = crate::local_lease_coordinator::LocalLeaseCoordinator::new(graph);
        let dimensions = [
            ResourceDimension::CpuMillis,
            ResourceDimension::MemoryBytes,
            ResourceDimension::ProcessCount,
            ResourceDimension::StorageBytes,
        ];
        let enforcement = dimensions
            .iter()
            .map(|dimension| (*dimension, EnforcementStrength::Hard))
            .collect();
        let mut admission = LocalAdmissionController::open_persistent(
            directory.join("admission-v1.json"),
            crate::broker_runtime::RuntimeMonotonicClock::new(),
            enforcement,
        )
        .unwrap();
        admission
            .update_observations(
                admission.revision(),
                BTreeMap::from([
                    (
                        ResourceDimension::CpuMillis,
                        CapacityObservation::Known(900),
                    ),
                    (
                        ResourceDimension::MemoryBytes,
                        CapacityObservation::Known(900_000),
                    ),
                    (
                        ResourceDimension::ProcessCount,
                        CapacityObservation::Known(12),
                    ),
                    (
                        ResourceDimension::StorageBytes,
                        CapacityObservation::Known(1_000_000),
                    ),
                ]),
            )
            .unwrap();
        let mut links = crate::o1_capacity_link::O1CapacityLinkJournal::open(
            directory.join("o1-capacity-link-v1.json"),
            uid,
        )
        .unwrap();
        let request = crate::resource_graph_lease::ResourceLeaseRequest {
            request_id: "dispatch-lease-observe".into(),
            owner: "tenant.app".into(),
            workload_digest: "a".repeat(64),
            policy_digest: "b".repeat(64),
            issuer: "controller.test".into(),
            claim: crate::placement_model::ResourceVector {
                cpu_millis: 100,
                memory_bytes: 4096,
                process_count: 2,
            },
            permitted_operations: ["start".into(), "stop".into()].into(),
            ttl_ms: 30_000,
        };
        let (_, lease) = links
            .reserve(&mut admission, &mut graph, request, 60_000)
            .unwrap();
        drop(links);
        drop(graph);
        drop(admission);

        let owner = O1HostLeaseOwner::open(&directory, uid).unwrap();
        let dispatch = CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: "controller-east".into(),
            dispatch_id: "dispatch-lease-observe".into(),
            manifest_digest: "c".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            },
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid-lease".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(QualifiedRef {
                    mesh: "mesh-a".into(),
                    id: "session-1".into(),
                }),
            }],
            ozma_workload_id: "workload-1".into(),
            ozma_resource_lease_id: lease.lease_id.clone(),
            ozma_resource_fencing_epoch: lease.fencing_token,
        };
        let observed = owner.observe(&dispatch);
        assert_eq!(observed["status"], "observed_current");
        assert_eq!(observed["lease_id"], lease.lease_id);
        assert_eq!(observed["lease_epoch"], lease.lease_epoch);
        assert_eq!(observed["fencing_token"], lease.fencing_token);
        assert_eq!(
            observed["bindings"]["capacity_link_matches_graph_lease"],
            true
        );
        assert_eq!(observed["bindings"]["dispatch_fencing_epoch_matches"], true);
        assert_eq!(
            observed["bindings"]["dispatch_workload_owner_binding"],
            "unsupported"
        );
        let mut stale_fence = dispatch.clone();
        stale_fence.ozma_resource_fencing_epoch += 1;
        assert_eq!(owner.observe(&stale_fence)["status"], "recovery_required");
        let mut missing_lease = dispatch.clone();
        missing_lease.ozma_resource_lease_id = "resource-lease-missing".into();
        assert_eq!(owner.observe(&missing_lease)["status"], "lease_missing");
        let mut missing_link = dispatch.clone();
        missing_link.dispatch_id = "dispatch-link-missing".into();
        assert_eq!(owner.observe(&missing_link)["status"], "link_missing");
        assert!(O1HostLeaseOwner::open(&directory, uid).is_err());
        drop(owner);
        fs::remove_dir_all(directory).unwrap();
    }
}
