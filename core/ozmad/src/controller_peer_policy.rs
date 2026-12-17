//! Root-owned mapping from local kernel peer credentials to controller IDs.
//!
//! This is the first O1 trust boundary only. It authorizes a controller
//! identity and operation; it does not resolve dispatch, SDK identity/session,
//! leases, provider grants, generation, or artifact authority. Callers must
//! perform those lookups from trusted records before effects.

use crate::broker::{AuthenticatedPeerCredentials, BrokerFault, PeerCredentials};
use crate::capability_control_protocol::{
    CapabilityControlAuthorizer, CapabilityControlOperation, CapabilityControlRequest,
};
use crate::capability_dispatch::CapabilityDispatchRecord;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::Path;

const MAX_POLICY_BYTES: u64 = 64 * 1024;
const MAX_BINDINGS: usize = 1024;
const MAX_CONTROLLER_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    format: u32,
    bindings: Vec<PolicyBinding>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBinding {
    uid: u32,
    gid: u32,
    controller_id: String,
    operations: BTreeSet<CapabilityControlOperation>,
}

#[derive(Debug, Clone)]
struct Binding {
    uid: u32,
    gid: u32,
    controller_id: String,
    operations: BTreeSet<CapabilityControlOperation>,
}

/// Validated local controller allowlist. Load it from a root-owned, bounded
/// file; a missing or invalid policy must leave O1 unavailable.
#[derive(Debug, Clone)]
pub struct ControllerPeerPolicy {
    bindings: Vec<Binding>,
}

/// Authority derived from one authenticated kernel peer and one policy row.
/// It is not a resolved dispatch or provider grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerPeerContext {
    pub controller_id: String,
    pub peer_uid: u32,
    pub peer_gid: u32,
    pub operation: CapabilityControlOperation,
    pub dispatch_id: String,
}

/// Context suitable for minting an O1 grant. This can only be created by
/// `ControllerPeerPolicy::authorize_dispatch`, after peer policy and the
/// persisted dispatch identity have both been checked. It intentionally has
/// no deserialization or public constructor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedControllerPeerContext(ControllerPeerContext);

impl VerifiedControllerPeerContext {
    pub(crate) fn controller(&self) -> &ControllerPeerContext {
        &self.0
    }
}

impl ControllerPeerPolicy {
    #[cfg(test)]
    pub(crate) fn test_policy() -> Self {
        Self::test_policy_for_peer(41001, 41001)
    }

    #[cfg(test)]
    pub(crate) fn test_policy_for_peer(uid: u32, gid: u32) -> Self {
        Self::from_policy_file(PolicyFile {
            format: 1,
            bindings: vec![PolicyBinding {
                uid,
                gid,
                controller_id: "controller-east".into(),
                operations: BTreeSet::from([
                    CapabilityControlOperation::Capabilities,
                    CapabilityControlOperation::Observe,
                    CapabilityControlOperation::Reconcile,
                    CapabilityControlOperation::Start,
                    CapabilityControlOperation::Stop,
                    CapabilityControlOperation::Cancel,
                    CapabilityControlOperation::Revoke,
                ]),
            }],
        })
        .expect("valid test policy")
    }

    /// Synthetic controller peer binding for the opt-in native QEMU O1
    /// lifecycle fixture. Production always loads a root-owned policy file.
    #[cfg(feature = "qemu-smoke")]
    pub(crate) fn qemu_fixture_policy(uid: u32, gid: u32, controller_id: &str) -> Self {
        Self::from_policy_file(PolicyFile {
            format: 1,
            bindings: vec![PolicyBinding {
                uid,
                gid,
                controller_id: controller_id.into(),
                operations: BTreeSet::from([
                    CapabilityControlOperation::Capabilities,
                    CapabilityControlOperation::Prepare,
                    CapabilityControlOperation::Start,
                    CapabilityControlOperation::Observe,
                    CapabilityControlOperation::Stop,
                    CapabilityControlOperation::Cancel,
                    CapabilityControlOperation::Reconcile,
                    CapabilityControlOperation::Revoke,
                ]),
            }],
        })
        .expect("valid QEMU fixture policy")
    }

    pub fn load_root_owned(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "O1 controller peer policy requires root",
            ));
        }
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "policy path has no parent")
        })?;
        let parent_metadata = std::fs::symlink_metadata(parent)?;
        if !parent_metadata.is_dir()
            || parent_metadata.file_type().is_symlink()
            || parent_metadata.uid() != 0
            || parent_metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "O1 controller policy directory must be root-owned and not group/world writable",
            ));
        }

        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let file = options.open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
            || metadata.len() > MAX_POLICY_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "O1 controller policy must be a bounded root-owned regular file",
            ));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "O1 controller policy exceeds size limit",
            ));
        }
        let parsed: PolicyFile = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid O1 controller policy: {error}"),
            )
        })?;
        Self::from_policy_file(parsed)
    }

    fn from_policy_file(file: PolicyFile) -> io::Result<Self> {
        if file.format != 1 || file.bindings.is_empty() || file.bindings.len() > MAX_BINDINGS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported or empty O1 controller policy",
            ));
        }
        let mut bindings = Vec::with_capacity(file.bindings.len());
        let mut keys = BTreeSet::new();
        let mut controller_ids = BTreeSet::new();
        for binding in file.bindings {
            if !valid_controller_id(&binding.controller_id)
                || binding.operations.is_empty()
                || !keys.insert((binding.uid, binding.gid))
                || !controller_ids.insert(binding.controller_id.clone())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or duplicate O1 controller peer binding",
                ));
            }
            bindings.push(Binding {
                uid: binding.uid,
                gid: binding.gid,
                controller_id: binding.controller_id,
                operations: binding.operations,
            });
        }
        Ok(Self { bindings })
    }

    fn binding(&self, peer: PeerCredentials) -> Option<&Binding> {
        self.bindings
            .iter()
            .find(|binding| binding.uid == peer.uid && binding.gid == peer.gid)
    }

    /// Bind the authenticated local controller to the exact persisted
    /// dispatch selected by the request. This still does not establish that
    /// lifecycle state is current or that a provider grant is valid.
    pub(crate) fn authorize_dispatch(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
        record: &CapabilityDispatchRecord,
    ) -> Result<VerifiedControllerPeerContext, BrokerFault> {
        request.validate()?;
        self.authorize_intent(
            peer,
            request.operation,
            &request.payload.dispatch_id,
            record,
        )
    }

    /// Authenticate an issuance intent before an O1 token exists. All
    /// controller and dispatch identity still comes from the kernel peer,
    /// policy row, and persisted record.
    pub(crate) fn authorize_intent(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        operation: CapabilityControlOperation,
        dispatch_id: &str,
        record: &CapabilityDispatchRecord,
    ) -> Result<VerifiedControllerPeerContext, BrokerFault> {
        let context = self.authorize_fields(peer, operation, dispatch_id)?;
        record.validate().map_err(|_| BrokerFault::Denied)?;
        if context.controller_id != record.controller_id
            || context.dispatch_id != record.dispatch_id
        {
            return Err(BrokerFault::Denied);
        }
        Ok(VerifiedControllerPeerContext(context))
    }
}

impl CapabilityControlAuthorizer for ControllerPeerPolicy {
    type Context = ControllerPeerContext;

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        self.binding(peer.credentials())
            .map(|_| ())
            .ok_or(BrokerFault::Denied)
    }

    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        request.validate()?;
        self.authorize_fields(peer, request.operation, &request.payload.dispatch_id)
    }
}

impl ControllerPeerPolicy {
    fn authorize_fields(
        &self,
        peer: AuthenticatedPeerCredentials,
        operation: CapabilityControlOperation,
        dispatch_id: &str,
    ) -> Result<ControllerPeerContext, BrokerFault> {
        let peer = peer.credentials();
        let binding = self.binding(peer).ok_or(BrokerFault::Denied)?;
        if !binding.operations.contains(&operation) {
            return Err(BrokerFault::Denied);
        }
        Ok(ControllerPeerContext {
            controller_id: binding.controller_id.clone(),
            peer_uid: peer.uid,
            peer_gid: peer.gid,
            operation,
            dispatch_id: dispatch_id.to_owned(),
        })
    }
}

fn valid_controller_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CONTROLLER_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_dispatch::{QualifiedRef, SdkLeaseScopeKind, SdkServiceDispatchLease};

    fn policy() -> ControllerPeerPolicy {
        ControllerPeerPolicy::from_policy_file(PolicyFile {
            format: 1,
            bindings: vec![PolicyBinding {
                uid: 41001,
                gid: 41001,
                controller_id: "controller-east".into(),
                operations: BTreeSet::from([
                    CapabilityControlOperation::Capabilities,
                    CapabilityControlOperation::Start,
                ]),
            }],
        })
        .unwrap()
    }

    fn raw_peer() -> PeerCredentials {
        PeerCredentials {
            pid: 100,
            uid: 41001,
            gid: 41001,
        }
    }

    fn peer() -> AuthenticatedPeerCredentials {
        crate::broker::test_authenticated_peer_credentials(raw_peer())
    }

    fn request(operation: CapabilityControlOperation) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
            },
            schema_version: crate::capability_control_protocol::CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "request-1".into(),
            operation,
            payload: crate::capability_control_protocol::CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        }
    }

    fn dispatch(controller_id: &str) -> CapabilityDispatchRecord {
        let session = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        };
        CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: controller_id.into(),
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
            session: session.clone(),
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "pty".into(),
                lease_id: "sdk-lease-1".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(session),
            }],
            ozma_workload_id: "mesh-workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
        }
    }

    #[test]
    fn authorizes_only_configured_peer_operation_and_controller_dispatch_pair() {
        let mut policy = policy();
        assert!(policy.preflight(peer()).is_ok());
        assert_eq!(
            policy
                .authorize_dispatch(
                    peer(),
                    &request(CapabilityControlOperation::Start),
                    &dispatch("controller-east")
                )
                .unwrap()
                .controller()
                .controller_id,
            "controller-east"
        );
        assert_eq!(
            policy.authorize_dispatch(
                peer(),
                &request(CapabilityControlOperation::Start),
                &dispatch("controller-west"),
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            policy.authorize(peer(), &request(CapabilityControlOperation::Revoke)),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            policy.preflight(crate::broker::test_authenticated_peer_credentials(
                PeerCredentials {
                    uid: 7,
                    ..raw_peer()
                },
            )),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn rejects_duplicate_peers_and_controller_ids() {
        let binding = PolicyBinding {
            uid: 41001,
            gid: 41001,
            controller_id: "controller-east".into(),
            operations: BTreeSet::from([CapabilityControlOperation::Start]),
        };
        for bindings in [
            vec![binding.clone(), binding.clone()],
            vec![
                binding.clone(),
                PolicyBinding {
                    uid: 41002,
                    gid: 41002,
                    controller_id: "controller-east".into(),
                    operations: BTreeSet::from([CapabilityControlOperation::Start]),
                },
            ],
        ] {
            assert!(ControllerPeerPolicy::from_policy_file(PolicyFile {
                format: 1,
                bindings
            })
            .is_err());
        }
    }
}
