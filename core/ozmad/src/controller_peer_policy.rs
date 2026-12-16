//! Root-owned mapping from local kernel peer credentials to controller IDs.
//!
//! This is the first O1 trust boundary only. It authorizes a controller
//! identity and operation; it does not resolve dispatch, SDK identity/session,
//! leases, provider grants, generation, or artifact authority. Callers must
//! perform those lookups from trusted records before effects.

use crate::broker::{BrokerFault, PeerCredentials};
use crate::capability_control_protocol::{
    CapabilityControlAuthorizer, CapabilityControlOperation, CapabilityControlRequest,
};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::Path;

const MAX_POLICY_BYTES: u64 = 64 * 1024;
const MAX_BINDINGS: usize = 1024;
const MAX_CONTROLLER_ID_BYTES: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    format: u32,
    bindings: Vec<PolicyBinding>,
}

#[derive(Debug, Deserialize)]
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

impl ControllerPeerPolicy {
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
}

impl CapabilityControlAuthorizer for ControllerPeerPolicy {
    type Context = ControllerPeerContext;

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        self.binding(peer).map(|_| ()).ok_or(BrokerFault::Denied)
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        request.validate()?;
        let binding = self.binding(peer).ok_or(BrokerFault::Denied)?;
        if !binding.operations.contains(&request.operation) {
            return Err(BrokerFault::Denied);
        }
        Ok(ControllerPeerContext {
            controller_id: binding.controller_id.clone(),
            peer_uid: peer.uid,
            peer_gid: peer.gid,
            operation: request.operation,
            dispatch_id: request.payload.dispatch_id.clone(),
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
