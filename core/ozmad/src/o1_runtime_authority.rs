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
    CapabilityControlAuthorizer, CapabilityControlHandler, CapabilityControlRequest,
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

/// Production O1 endpoint remains no-effect until a lifecycle backend and
/// trusted admission context are composed. With trusted authorization loaded,
/// denied terminal responses are journaled for exact retries.
pub struct RuntimeO1Handler {
    receipts: Option<O1EndpointReceiptJournal>,
}

impl RuntimeO1Handler {
    pub fn fail_closed() -> Self {
        Self { receipts: None }
    }

    pub fn authorized(receipts: O1EndpointReceiptJournal) -> Self {
        Self {
            receipts: Some(receipts),
        }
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

/// The production O1 request owner keeps authorization and receipt/handler
/// state in one serialized object. Its trusted authorizer owns the single
/// `CapabilityWorkerControl`; a future lifecycle handler must use this owner's
/// control rather than reopen the dispatch journal.
pub struct RuntimeO1Owner {
    authorizer: RuntimeO1Authorizer,
    handler: RuntimeO1Handler,
}

impl RuntimeO1Owner {
    pub fn fail_closed() -> Self {
        Self {
            authorizer: RuntimeO1Authorizer::DenyAll(DenyAllCapabilityControlAuthorizer),
            handler: RuntimeO1Handler::fail_closed(),
        }
    }
}

impl crate::capability_control_protocol::CapabilityControlOwner for RuntimeO1Owner {
    type Context = AuthorizedCapabilityControl;

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        self.authorizer.preflight(peer)
    }

    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        self.authorizer.authorize(peer, request)
    }

    fn handle(
        &mut self,
        context: &Self::Context,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        self.handler.handle(context, request)
    }
}

struct NoLifecycleEffects;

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
pub fn load_runtime_owner(state_dir: &Path) -> io::Result<RuntimeO1Owner> {
    let authorizer = load_root_owned(Path::new(RUNTIME_CONFIG_PATH), state_dir)?;
    let receipts = O1EndpointReceiptJournal::open(state_dir.join("o1-endpoint-receipts.json"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "O1 receipts unavailable"))?;
    Ok(RuntimeO1Owner {
        authorizer: RuntimeO1Authorizer::Trusted(Box::new(authorizer)),
        handler: RuntimeO1Handler::authorized(receipts),
    })
}

#[cfg(not(unix))]
pub fn load_runtime_owner(_state_dir: &Path) -> io::Result<RuntimeO1Owner> {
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
    // CapabilityWorkerControl is the sole owner of `o1-dispatches.json` for
    // this authorization/read scaffold. The separate no-effect endpoint
    // handler does not receive this control value; lifecycle integration still
    // requires an explicit combined-owner access/transfer path.
    let dispatches = CapabilityWorkerControl::open(state_dir.join("o1-dispatches.json"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid O1 dispatch store"))?;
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
    use crate::capability_control_authority::ResolvedCapabilityDispatch;
    use crate::capability_control_protocol::{
        CapabilityControlContext, CapabilityControlOperation, CapabilityDispatchTarget,
        OzmadControlAuthorizationContext,
    };
    use crate::capability_dispatch::{
        CapabilityDispatchRecord, DispatchLifecycle, SdkLeaseScope, SdkLeaseScopeKind, SdkLeaseUse,
        SdkServiceDispatchLease,
    };
    use crate::controller_peer_policy::ControllerPeerContext;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    fn authorized_context() -> AuthorizedCapabilityControl {
        let principal = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "user-1".into(),
        };
        let instance = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "instance-1".into(),
        };
        let session = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        };
        AuthorizedCapabilityControl {
            controller: ControllerPeerContext {
                controller_id: "controller-1".into(),
                peer_uid: 1,
                peer_gid: 1,
                operation: CapabilityControlOperation::Capabilities,
                dispatch_id: "dispatch-1".into(),
            },
            dispatch: ResolvedCapabilityDispatch {
                record: CapabilityDispatchRecord {
                    schema_version: 6,
                    controller_id: "controller-1".into(),
                    dispatch_id: "dispatch-1".into(),
                    manifest_digest: "a".repeat(64),
                    template_id: "grid.read".into(),
                    principal: principal.clone(),
                    instance,
                    session: session.clone(),
                    sdk_leases: vec![SdkServiceDispatchLease {
                        resource_id: "pty".into(),
                        lease_id: "lease-1".into(),
                        use_kind: SdkLeaseUse::Exclusive,
                        epoch: Some(1),
                        scope_kind: SdkLeaseScopeKind::Session,
                        scope: SdkLeaseScope::Qualified(session),
                    }],
                    ozma_workload_id: "workload-1".into(),
                    ozma_resource_lease_id: "resource-lease-1".into(),
                    ozma_resource_fencing_epoch: 1,
                },
                lifecycle: DispatchLifecycle::default(),
                recovery_required: false,
            },
            authorization_provider: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "ozmad".into(),
            },
        }
    }

    fn request() -> CapabilityControlRequest {
        CapabilityControlRequest {
            schema_version: crate::capability_control_protocol::CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "deny-no-effect".into(),
            operation: CapabilityControlOperation::Capabilities,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        }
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

    #[test]
    #[cfg(unix)]
    fn authorized_o1_endpoint_records_denial_without_enabling_effects() {
        use std::os::unix::fs::PermissionsExt;

        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "ozma-o1-runtime-authority-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let receipts = O1EndpointReceiptJournal::open(directory.join("receipts.json")).unwrap();
        let mut handler = RuntimeO1Handler::authorized(receipts);
        let context = authorized_context();
        let request = request();

        assert_eq!(handler.handle(&context, &request), Err(BrokerFault::Denied));
        // The same terminal denial is replayed from the durable receipt; the
        // no-effect handler is never replaced with an effectful backend here.
        assert_eq!(handler.handle(&context, &request), Err(BrokerFault::Denied));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn runtime_o1_owner_serializes_fail_closed_authorization_and_handler() {
        use crate::capability_control_protocol::bounded_runtime_forwarder;
        use std::time::{Duration, Instant};

        let (sender, mut request_owner) = bounded_runtime_forwarder(1).unwrap();
        let reply = sender
            .try_submit(
                crate::broker::test_authenticated_peer_credentials(
                    crate::broker::PeerCredentials {
                        pid: 10,
                        uid: 20,
                        gid: 20,
                    },
                ),
                request(),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
        let mut o1_owner = RuntimeO1Owner::fail_closed();

        request_owner
            .handle_next(Duration::ZERO, &mut o1_owner)
            .unwrap();

        assert_eq!(
            reply.recv_timeout(Duration::ZERO).unwrap().result,
            Err(BrokerFault::Denied)
        );
    }
}
