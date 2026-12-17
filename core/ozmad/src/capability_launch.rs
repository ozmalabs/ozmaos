//! Server-side launch and reconnect credential issuance for O1 capability workers.
//!
//! The registry keeps only digests and trusted bindings. Raw handles are
//! One-shot launch handles remain volatile. Reconnect handles are separate,
//! passed only to the child and journaled by digest by the backend. The worker-channel module consumes
//! handles after checking kernel peer credentials through a host policy and
//! binds the resulting revocable session to the recorded generation.

use crate::broker::PeerCredentials;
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
const MAX_LIVE_SESSIONS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityLaunchBinding {
    pub dispatch_id: String,
    pub generation: u64,
    pub workload_id: String,
    /// Digest of the authenticated manifest resolved before admission.
    pub manifest_digest: String,
    /// SDK lease identity/scope bindings remain distinct from the OS resource
    /// lease. This authenticates identity evidence only; kind-specific grants
    /// are not resolved or delivered by this launch binding.
    pub sdk_leases: Vec<crate::capability_dispatch::SdkServiceDispatchLease>,
    pub resource_lease_id: String,
    pub resource_fencing_epoch: u64,
}

impl CapabilityLaunchBinding {
    pub(crate) fn validate(&self) -> Result<(), CapabilityLaunchError> {
        let mut resources = std::collections::BTreeSet::new();
        if !valid_id(&self.dispatch_id)
            || self.generation == 0
            || WorkloadId::parse(self.workload_id.clone()).is_err()
            || self.manifest_digest.len() != 64
            || !self
                .manifest_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.sdk_leases.is_empty()
            || self.sdk_leases.len() > 256
            || self.sdk_leases.iter().any(|lease| {
                !valid_id(&lease.resource_id)
                    || !valid_id(&lease.lease_id)
                    || (!matches!(
                        (lease.use_kind, lease.epoch),
                        (
                            crate::capability_dispatch::SdkLeaseUse::Exclusive,
                            Some(epoch)
                        ) if epoch > 0
                    ) && !matches!(
                        (lease.use_kind, lease.epoch),
                        (crate::capability_dispatch::SdkLeaseUse::Shared, None)
                    ))
                    || lease.scope.validate().is_err()
                    || !resources.insert(&lease.resource_id)
            })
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
    ReplacementEpochNotAdvanced,
    Revoked,
    Full,
    InvalidHandle,
    PeerDenied,
    EntropyUnavailable,
    InvalidSecret,
}

impl std::fmt::Display for CapabilityLaunchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidSocket => "invalid capability worker socket path",
            Self::InvalidBinding => "invalid capability launch binding",
            Self::GenerationAlreadyIssued => "launch handle already issued for generation",
            Self::ReplacementEpochNotAdvanced => {
                "replacement generation must advance the resource fencing epoch"
            }
            Self::Revoked => "capability launch authority is revoked",
            Self::Full => "capability launch handle registry is full",
            Self::InvalidHandle => "capability launch handle is invalid or stale",
            Self::PeerDenied => "capability worker peer is not authorized",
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
    latest_dispatch_generation: BTreeMap<String, (u64, u64)>,
    revoked_generations: BTreeSet<(String, u64)>,
    revoked_dispatches: BTreeSet<String>,
    sessions: BTreeMap<[u8; 32], StoredSession>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredSession {
    binding: CapabilityLaunchBinding,
    peer: PeerCredentials,
}

/// Server-side authenticated worker session. The opaque session key is never
/// serialized or returned to the worker; the open Unix stream carries the
/// session, and Ozmad rechecks it before accepting worker evidence.
pub struct CapabilityWorkerSession {
    key: [u8; 32],
    binding: CapabilityLaunchBinding,
    peer: PeerCredentials,
    reconnected: bool,
}

impl CapabilityWorkerSession {
    pub fn binding(&self) -> &CapabilityLaunchBinding {
        &self.binding
    }

    pub fn peer(&self) -> PeerCredentials {
        self.peer
    }

    /// True only when this session was issued after the trusted retained-worker
    /// adoption path, rather than a fresh one-use launch handle.
    pub fn was_reconnected(&self) -> bool {
        self.reconnected
    }
}

impl std::fmt::Debug for CapabilityWorkerSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapabilityWorkerSession")
            .field("key", &"[REDACTED]")
            .field("binding", &self.binding)
            .field("peer", &self.peer)
            .field("reconnected", &self.reconnected)
            .finish()
    }
}

/// Host policy must bind socket credentials and the issued launch record to a
/// worker identity. A handle alone does not override a peer-policy denial.
pub trait CapabilityWorkerPeerPolicy {
    fn authorize_peer(&mut self, peer: PeerCredentials, binding: &CapabilityLaunchBinding) -> bool;

    /// Reconnect is a separate authority path so a retained worker may be
    /// checked against a held recovery candidate without broadening ordinary
    /// one-shot launch authentication.
    fn authorize_reconnect_peer(
        &mut self,
        peer: PeerCredentials,
        binding: &CapabilityLaunchBinding,
    ) -> bool {
        self.authorize_peer(peer, binding)
    }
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
            latest_dispatch_generation: BTreeMap::new(),
            revoked_generations: BTreeSet::new(),
            revoked_dispatches: BTreeSet::new(),
            sessions: BTreeMap::new(),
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
        if let Some((latest_generation, latest_epoch)) =
            self.latest_dispatch_generation.get(&binding.dispatch_id)
        {
            if binding.generation <= *latest_generation
                || binding.resource_fencing_epoch <= *latest_epoch
            {
                return Err(CapabilityLaunchError::ReplacementEpochNotAdvanced);
            }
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
        let mut reconnect = random_handle()?;
        let secret = LaunchSecret::new_with_reconnect(
            self.socket_path.clone(),
            std::mem::take(&mut *token),
            std::mem::take(&mut *reconnect),
        )
        .map_err(|_| CapabilityLaunchError::InvalidSecret)?;
        self.issued_generations.insert(generation_key);
        self.latest_dispatch_generation.insert(
            binding.dispatch_id.clone(),
            (binding.generation, binding.resource_fencing_epoch),
        );
        self.handles.insert(digest, binding);
        Ok(secret)
    }

    /// Consume a presented handle after evaluating kernel credentials against
    /// trusted host policy. The returned session remains revocable in this
    /// registry and is tied to these exact socket peer credentials.
    pub fn authenticate(
        &mut self,
        token: &str,
        peer: PeerCredentials,
        policy: &mut impl CapabilityWorkerPeerPolicy,
    ) -> Result<CapabilityWorkerSession, CapabilityLaunchError> {
        let binding = self.binding_for_handle(token)?;
        if !policy.authorize_peer(peer, &binding) {
            return Err(CapabilityLaunchError::PeerDenied);
        }
        self.consume_authenticated_handle(token, peer, &binding)
    }

    pub(crate) fn binding_for_handle(
        &self,
        token: &str,
    ) -> Result<CapabilityLaunchBinding, CapabilityLaunchError> {
        let digest = handle_digest(token)?;
        self.handles
            .get(&digest)
            .cloned()
            .ok_or(CapabilityLaunchError::InvalidHandle)
    }

    pub(crate) fn consume_authenticated_handle(
        &mut self,
        token: &str,
        peer: PeerCredentials,
        expected_binding: &CapabilityLaunchBinding,
    ) -> Result<CapabilityWorkerSession, CapabilityLaunchError> {
        let digest = handle_digest(token)?;
        let binding = self
            .handles
            .get(&digest)
            .cloned()
            .filter(|binding| binding == expected_binding)
            .ok_or(CapabilityLaunchError::InvalidHandle)?;
        if self.sessions.len() >= MAX_LIVE_SESSIONS {
            return Err(CapabilityLaunchError::Full);
        }
        let session_key: [u8; 32] = Sha256::digest(random_handle()?.as_bytes()).into();
        if self.sessions.contains_key(&session_key) {
            return Err(CapabilityLaunchError::EntropyUnavailable);
        }
        self.handles
            .remove(&digest)
            .ok_or(CapabilityLaunchError::InvalidHandle)?;
        self.sessions.insert(
            session_key,
            StoredSession {
                binding: binding.clone(),
                peer,
            },
        );
        Ok(CapabilityWorkerSession {
            key: session_key,
            binding,
            peer,
            reconnected: false,
        })
    }

    /// Establish the fresh volatile session after a trusted recovery owner has
    /// authenticated the durable reconnect credential. The caller must keep
    /// this session private until receipt commit, lease readmission, and
    /// backend activation all succeed.
    #[cfg(feature = "qemu-smoke")]
    pub(crate) fn open_reconnected_session(
        &mut self,
        binding: CapabilityLaunchBinding,
        peer: PeerCredentials,
    ) -> Result<CapabilityWorkerSession, CapabilityLaunchError> {
        binding.validate()?;
        let generation_key = (binding.dispatch_id.clone(), binding.generation);
        if self.revoked_dispatches.contains(&binding.dispatch_id)
            || self.revoked_generations.contains(&generation_key)
            || self.sessions.values().any(|session| {
                session.binding.dispatch_id == binding.dispatch_id
                    && session.binding.generation == binding.generation
            })
        {
            return Err(CapabilityLaunchError::Revoked);
        }
        if self.sessions.len() >= MAX_LIVE_SESSIONS {
            return Err(CapabilityLaunchError::Full);
        }
        let session_key: [u8; 32] = Sha256::digest(random_handle()?.as_bytes()).into();
        if self.sessions.contains_key(&session_key) {
            return Err(CapabilityLaunchError::EntropyUnavailable);
        }
        self.issued_generations.insert(generation_key);
        self.latest_dispatch_generation.insert(
            binding.dispatch_id.clone(),
            (binding.generation, binding.resource_fencing_epoch),
        );
        self.sessions.insert(
            session_key,
            StoredSession {
                binding: binding.clone(),
                peer,
            },
        );
        Ok(CapabilityWorkerSession {
            key: session_key,
            binding,
            peer,
            reconnected: true,
        })
    }

    pub fn session_is_active(
        &self,
        session: &CapabilityWorkerSession,
        peer: PeerCredentials,
    ) -> bool {
        session.peer == peer
            && self.sessions.get(&session.key)
                == Some(&StoredSession {
                    binding: session.binding.clone(),
                    peer,
                })
    }

    /// Check and run one effect while borrowing the session registry mutably.
    /// If the caller serializes registry access with a mutex, revocation cannot
    /// pass between this check and the effect callback.
    pub fn with_active_session<T>(
        &mut self,
        session: &CapabilityWorkerSession,
        peer: PeerCredentials,
        effect: impl FnOnce(&CapabilityLaunchBinding) -> T,
    ) -> Result<T, CapabilityLaunchError> {
        if !self.session_is_active(session, peer) {
            return Err(CapabilityLaunchError::PeerDenied);
        }
        Ok(effect(&session.binding))
    }

    pub fn close_session(&mut self, session: &CapabilityWorkerSession) -> bool {
        self.sessions.remove(&session.key).is_some()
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
        let before = self.handles.len() + self.sessions.len();
        self.handles
            .retain(|_, binding| binding.dispatch_id != dispatch_id);
        self.sessions
            .retain(|_, session| session.binding.dispatch_id != dispatch_id);
        Ok(before - self.handles.len() - self.sessions.len())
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
        let before = self.handles.len() + self.sessions.len();
        self.handles.retain(|_, binding| {
            binding.dispatch_id != dispatch_id || binding.generation != generation
        });
        self.sessions.retain(|_, session| {
            session.binding.dispatch_id != dispatch_id || session.binding.generation != generation
        });
        Ok(before - self.handles.len() - self.sessions.len())
    }

    pub fn pending_handles(&self) -> usize {
        self.handles.len()
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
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

fn handle_digest(token: &str) -> Result<[u8; 32], CapabilityLaunchError> {
    if token.len() != HANDLE_HEX_BYTES || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CapabilityLaunchError::InvalidHandle);
    }
    Ok(Sha256::digest(token.as_bytes()).into())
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

    struct CurrentUidPolicy;

    impl CapabilityWorkerPeerPolicy for CurrentUidPolicy {
        fn authorize_peer(
            &mut self,
            peer: PeerCredentials,
            binding: &CapabilityLaunchBinding,
        ) -> bool {
            peer.uid == unsafe { libc::geteuid() } && binding.dispatch_id == "dispatch-a"
        }
    }

    fn peer() -> PeerCredentials {
        PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    fn binding(generation: u64) -> CapabilityLaunchBinding {
        CapabilityLaunchBinding {
            dispatch_id: "dispatch-a".into(),
            generation,
            workload_id: "workload-a".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-lease-a".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-a".into(),
                            id: "session-a".into(),
                        },
                    ),
                },
                crate::capability_dispatch::SdkServiceDispatchLease {
                    resource_id: "host-keys".into(),
                    lease_id: "sdk-lease-b".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Principal,
                    scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                        crate::capability_dispatch::QualifiedRef {
                            mesh: "mesh-a".into(),
                            id: "principal-a".into(),
                        },
                    ),
                },
            ],
            resource_lease_id: "resource-lease-a".into(),
            resource_fencing_epoch: 10 + generation,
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
    fn launch_handle_is_random_redacted_bound_and_authenticated_once() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let expected = binding(7);
        let secret = registry.mint(expected.clone()).unwrap();
        let handle = token(&secret);
        let reconnect = secret
            .environment()
            .into_iter()
            .find(|(key, _)| *key == LaunchSecret::RECONNECT_HANDLE_ENV)
            .unwrap()
            .1
            .to_owned();
        assert_eq!(handle.len(), HANDLE_HEX_BYTES);
        assert_eq!(reconnect.len(), HANDLE_HEX_BYTES);
        assert_ne!(handle, reconnect);
        assert!(!format!("{secret:?}").contains(&handle));
        assert_eq!(registry.pending_handles(), 1);
        let session = registry
            .authenticate(&handle, peer(), &mut CurrentUidPolicy)
            .unwrap();
        assert_eq!(session.binding(), &expected);
        assert!(!session.was_reconnected());
        assert!(registry.session_is_active(&session, peer()));
        assert_eq!(registry.active_sessions(), 1);
        assert_eq!(
            registry
                .authenticate(&handle, peer(), &mut CurrentUidPolicy)
                .err(),
            Some(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(registry.pending_handles(), 0);
        assert_eq!(registry.fence_generation("dispatch-a", 7), Ok(1));
        assert!(!registry.session_is_active(&session, peer()));
        assert_eq!(registry.active_sessions(), 0);
    }

    #[cfg(feature = "qemu-smoke")]
    #[test]
    fn retained_worker_session_is_marked_reconnected() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let expected = binding(7);
        let session = registry
            .open_reconnected_session(expected.clone(), peer())
            .unwrap();
        assert!(session.was_reconnected());
        assert_eq!(session.binding(), &expected);
        assert!(registry.session_is_active(&session, peer()));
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
            registry
                .authenticate(&handle, peer(), &mut CurrentUidPolicy)
                .err(),
            Some(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(
            registry.mint(binding(7)).err(),
            Some(CapabilityLaunchError::Revoked)
        );
    }

    #[test]
    fn replacement_generation_requires_a_new_resource_epoch_and_keeps_lease_domains_distinct() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let first_binding = binding(7);
        let first = registry.mint(first_binding.clone()).unwrap();

        let mut stale_replacement = binding(8);
        stale_replacement.resource_fencing_epoch = first_binding.resource_fencing_epoch;
        assert_eq!(
            registry.mint(stale_replacement).err(),
            Some(CapabilityLaunchError::ReplacementEpochNotAdvanced)
        );

        let replacement_binding = binding(8);
        let replacement = registry.mint(replacement_binding.clone()).unwrap();
        assert_eq!(replacement_binding.sdk_leases, first_binding.sdk_leases);
        assert_ne!(
            replacement_binding.resource_fencing_epoch,
            first_binding.resource_fencing_epoch
        );
        assert_ne!(
            replacement_binding.sdk_leases[0].lease_id,
            replacement_binding.resource_lease_id
        );
        assert_eq!(registry.pending_handles(), 2);
        drop((first, replacement));
    }

    #[test]
    fn launch_binding_requires_one_entry_per_distinct_sdk_resource() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let mut duplicate = binding(1);
        duplicate.sdk_leases[1].resource_id = duplicate.sdk_leases[0].resource_id.clone();
        assert!(matches!(
            registry.mint(duplicate),
            Err(CapabilityLaunchError::InvalidBinding)
        ));
    }

    #[test]
    fn dispatch_revocation_invalidates_handles_across_generations() {
        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let first = registry.mint(binding(7)).unwrap();
        let second = registry.mint(binding(8)).unwrap();
        let first_handle = token(&first);
        let second_handle = token(&second);
        let session = registry
            .authenticate(&first_handle, peer(), &mut CurrentUidPolicy)
            .unwrap();
        assert_eq!(registry.revoke_dispatch("dispatch-a"), Ok(2));
        assert_eq!(
            registry
                .authenticate(&first_handle, peer(), &mut CurrentUidPolicy)
                .err(),
            Some(CapabilityLaunchError::InvalidHandle)
        );
        assert_eq!(
            registry
                .authenticate(&second_handle, peer(), &mut CurrentUidPolicy)
                .err(),
            Some(CapabilityLaunchError::InvalidHandle)
        );
        assert!(!registry.session_is_active(&session, peer()));
        assert_eq!(registry.active_sessions(), 0);
        assert_eq!(
            registry.mint(binding(9)).err(),
            Some(CapabilityLaunchError::Revoked)
        );
    }

    #[test]
    fn denied_peer_does_not_consume_a_valid_handle() {
        struct Deny;
        impl CapabilityWorkerPeerPolicy for Deny {
            fn authorize_peer(&mut self, _: PeerCredentials, _: &CapabilityLaunchBinding) -> bool {
                false
            }
        }

        let mut registry =
            CapabilityLaunchRegistry::new("/run/ozmad/capability.sock".into()).unwrap();
        let secret = registry.mint(binding(7)).unwrap();
        let handle = token(&secret);
        assert_eq!(
            registry.authenticate(&handle, peer(), &mut Deny).err(),
            Some(CapabilityLaunchError::PeerDenied)
        );
        assert_eq!(registry.pending_handles(), 1);
        assert_eq!(registry.active_sessions(), 0);
    }
}
