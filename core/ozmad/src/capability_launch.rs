//! Server-side, one-use launch-handle issuance for O1 capability workers.
//!
//! The registry keeps only digests and trusted bindings. Raw handles are
//! returned once inside `LaunchSecret`, which is not serializable and is
//! consumed by the workload backend. This module does not provide the worker
//! socket handshake; callers must authenticate the peer before consuming a
//! handle and bind the resulting session to the recorded generation.

use crate::workload::{LaunchSecret, WorkloadId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const MAX_LIVE_HANDLES: usize = 4096;
const MAX_ISSUED_GENERATIONS: usize = 8192;
const HANDLE_BYTES: usize = 32;
const HANDLE_HEX_BYTES: usize = HANDLE_BYTES * 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityLaunchBinding {
    pub dispatch_id: String,
    pub generation: u64,
    pub workload_id: String,
    pub sdk_lease_id: String,
    pub resource_lease_id: String,
    pub resource_fencing_epoch: u64,
}

impl CapabilityLaunchBinding {
    fn validate(&self) -> Result<(), CapabilityLaunchError> {
        if !valid_id(&self.dispatch_id)
            || self.generation == 0
            || WorkloadId::parse(self.workload_id.clone()).is_err()
            || !valid_id(&self.sdk_lease_id)
            || !valid_id(&self.resource_lease_id)
            || self.resource_fencing_epoch == 0
        {
            return Err(CapabilityLaunchError::InvalidBinding);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityLaunchError {
    InvalidSocket,
    InvalidBinding,
    GenerationAlreadyIssued,
    Revoked,
    Full,
    InvalidHandle,
    EntropyUnavailable,
    InvalidSecret,
}

impl std::fmt::Display for CapabilityLaunchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidSocket => "invalid capability worker socket path",
            Self::InvalidBinding => "invalid capability launch binding",
            Self::GenerationAlreadyIssued => "launch handle already issued for generation",
            Self::Revoked => "capability launch authority is revoked",
            Self::Full => "capability launch handle registry is full",
            Self::InvalidHandle => "capability launch handle is invalid or stale",
            Self::EntropyUnavailable => "secure capability launch entropy unavailable",
            Self::InvalidSecret => "invalid capability launch secret",
        })
    }
}

impl std::error::Error for CapabilityLaunchError {}

/// Bounded volatile issuer. Dropping it invalidates all unconsumed handles,
/// which is the fail-closed behavior on an Ozmad restart before adoption.
pub struct CapabilityLaunchRegistry {
    socket_path: String,
    handles: BTreeMap<[u8; 32], CapabilityLaunchBinding>,
    issued_generations: BTreeSet<(String, u64)>,
    revoked_generations: BTreeSet<(String, u64)>,
    revoked_dispatches: BTreeSet<String>,
}

impl CapabilityLaunchRegistry {
    pub fn new(socket_path: String) -> Result<Self, CapabilityLaunchError> {
        if socket_path.is_empty()
            || socket_path.len() > 107
            || !Path::new(&socket_path).is_absolute()
            || socket_path.contains('\0')
        {
            return Err(CapabilityLaunchError::InvalidSocket);
        }
        Ok(Self {
            socket_path,
            handles: BTreeMap::new(),
            issued_generations: BTreeSet::new(),
            revoked_generations: BTreeSet::new(),
            revoked_dispatches: BTreeSet::new(),
        })
    }

    /// Mint a fresh random handle after the caller has committed and authorized
    /// the exact dispatch generation. No JSON or caller-provided token enters
    /// the registry.
    pub(crate) fn mint(
        &mut self,
        binding: CapabilityLaunchBinding,
    ) -> Result<LaunchSecret, CapabilityLaunchError> {
        binding.validate()?;
        let generation_key = (binding.dispatch_id.clone(), binding.generation);
        if self.revoked_dispatches.contains(&binding.dispatch_id)
            || self.revoked_generations.contains(&generation_key)
        {
            return Err(CapabilityLaunchError::Revoked);
        }
        if self.issued_generations.contains(&generation_key) {
            return Err(CapabilityLaunchError::GenerationAlreadyIssued);
        }
        if self.handles.len() >= MAX_LIVE_HANDLES
            || self.issued_generations.len() >= MAX_ISSUED_GENERATIONS
        {
            return Err(CapabilityLaunchError::Full);
        }

        let mut token = random_handle()?;
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if self.handles.contains_key(&digest) {
            return Err(CapabilityLaunchError::EntropyUnavailable);
        }
        let secret = LaunchSecret::new(self.socket_path.clone(), std::mem::take(&mut *token))
            .map_err(|_| CapabilityLaunchError::InvalidSecret)?;
        self.issued_generations.insert(generation_key);
        self.handles.insert(digest, binding);
        Ok(secret)
    }

    /// Consume a presented handle once. The accepted worker socket must be
    /// authenticated separately before this method is called.
    pub fn consume(
        &mut self,
        token: &str,
    ) -> Result<CapabilityLaunchBinding, CapabilityLaunchError> {
        if token.len() != HANDLE_HEX_BYTES || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(CapabilityLaunchError::InvalidHandle);
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.handles
            .remove(&digest)
            .ok_or(CapabilityLaunchError::InvalidHandle)
    }

    /// Revoke all not-yet-consumed launch handles for one dispatch.
    pub fn revoke_dispatch(&mut self, dispatch_id: &str) -> Result<usize, CapabilityLaunchError> {
        if !valid_id(dispatch_id) {
            return Err(CapabilityLaunchError::InvalidBinding);
        }
        if !self.revoked_dispatches.contains(dispatch_id)
            && self.revoked_dispatches.len() + self.revoked_generations.len()
                >= MAX_ISSUED_GENERATIONS
        {
            return Err(CapabilityLaunchError::Full);
        }
        self.revoked_dispatches.insert(dispatch_id.to_owned());
        let before = self.handles.len();
        self.handles
            .retain(|_, binding| binding.dispatch_id != dispatch_id);
        Ok(before - self.handles.len())
    }

    /// Fence one generation and invalidate its pending launch handle.
    pub fn fence_generation(
        &mut self,
        dispatch_id: &str,
        generation: u64,
    ) -> Result<usize, CapabilityLaunchError> {
        if !valid_id(dispatch_id) || generation == 0 {
            return Err(CapabilityLaunchError::InvalidBinding);
        }
        let generation_key = (dispatch_id.to_owned(), generation);
        if !self.revoked_generations.contains(&generation_key)
            && self.revoked_dispatches.len() + self.revoked_generations.len()
                >= MAX_ISSUED_GENERATIONS
        {
            return Err(CapabilityLaunchError::Full);
        }
        self.revoked_generations.insert(generation_key);
        let before = self.handles.len();
        self.handles.retain(|_, binding| {
            binding.dispatch_id != dispatch_id || binding.generation != generation
        });
        Ok(before - self.handles.len())
    }

    pub fn pending_handles(&self) -> usize {
        self.handles.len()
    }
}

fn random_handle() -> Result<Zeroizing<String>, CapabilityLaunchError> {
    let mut random = [0_u8; HANDLE_BYTES];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| CapabilityLaunchError::EntropyUnavailable)?;
    let mut encoded = Zeroizing::new(String::with_capacity(HANDLE_HEX_BYTES));
    for byte in random {
        write!(encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    random.zeroize();
    Ok(encoded)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(generation: u64) -> CapabilityLaunchBinding {
        CapabilityLaunchBinding {
            dispatch_id: "dispatch-a".into(),
            generation,
            workload_id: "workload-a".into(),
            sdk_lease_id: "sdk-lease-a".into(),
            resource_lease_id: "resource-lease-a".into(),
            resource_fencing_epoch: 11,
        }
    }

    fn token(secret: &LaunchSecret) -> String {
        secret
            .environment()
            .into_iter()
            .find(|(key, _)| *key == LaunchSecret::HANDLE_ENV)
            .unwrap()
            .1
            .to_owned()
    }

    #[test]
    fn launch_handle_is_random_redacted_bound_and_consumed_once() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let expected = binding(7);
        let secret = registry.mint(expected.clone()).unwrap();
        let handle = token(&secret);
        assert_eq!(handle.len(), HANDLE_HEX_BYTES);
        assert!(!format!("{secret:?}").contains(&handle));
        assert_eq!(registry.pending_handles(), 1);
        assert_eq!(registry.consume(&handle), Ok(expected));
        assert_eq!(
            registry.consume(&handle),
            Err(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(registry.pending_handles(), 0);
    }

    #[test]
    fn generation_cannot_be_reissued_and_revoke_invalidates_pending_handle() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let secret = registry.mint(binding(7)).unwrap();
        let handle = token(&secret);
        assert_eq!(
            registry.mint(binding(7)).err(),
            Some(CapabilityLaunchError::GenerationAlreadyIssued)
        );
        assert_eq!(registry.fence_generation("dispatch-a", 7), Ok(1));
        assert_eq!(
            registry.consume(&handle),
            Err(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(
            registry.mint(binding(7)).err(),
            Some(CapabilityLaunchError::Revoked)
        );
    }

    #[test]
    fn dispatch_revocation_invalidates_handles_across_generations() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let first = registry.mint(binding(7)).unwrap();
        let second = registry.mint(binding(8)).unwrap();
        assert_eq!(registry.revoke_dispatch("dispatch-a"), Ok(2));
        assert_eq!(
            registry.consume(&token(&first)),
            Err(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(
            registry.consume(&token(&second)),
            Err(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(
            registry.mint(binding(9)).err(),
            Some(CapabilityLaunchError::Revoked)
        );
    }
}
