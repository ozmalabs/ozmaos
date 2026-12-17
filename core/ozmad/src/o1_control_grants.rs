//! Root-owned O1 controller-to-Ozmad lifecycle grants.
//!
//! O1 grants are opaque, request-bound `ozc1_` bearer tokens. They are not A4
//! provider-effect grants (`pg1_`) and are not signatures in any A6 signing
//! domain. This registry stores only domain-separated token hashes and trusted
//! claims. Issuance is crate-private so app callers cannot mint lifecycle
//! authority. A separate authenticated issuance transport and production owner
//! loop still need to be composed.

use crate::broker::BrokerFault;
use crate::capability_control_authority::{
    CapabilityDispatchResolver, O1ControlGrantVerifier, ResolvedCapabilityDispatch,
};
use crate::capability_control_protocol::{
    CapabilityControlOperation, CapabilityControlRequest, O1ControlGrantIssueRequest,
};
use crate::capability_dispatch::{QualifiedRef, SdkServiceDispatchLease};
use crate::controller_peer_policy::{
    ControllerPeerContext, ControllerPeerPolicy, VerifiedControllerPeerContext,
};
use crate::o1_token_keyring::{KeyringError, O1TokenKeyring};
use aws_lc_rs::aead;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

const TOKEN_PREFIX: &str = "ozc1_";
const TOKEN_BYTES: usize = 32;
const SEALED_TOKEN_CIPHERTEXT_BYTES: usize = 64;
const MAX_GRANTS: usize = 16_384;
const MAX_REVOCATIONS: usize = 16_384;
const MAX_ISSUE_TOMBSTONES: usize = 16_384;
const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_GRANT_TTL_MS: u64 = 30_000;
const JOURNAL_VERSION: u32 = 3;
const TOKEN_HASH_DOMAIN: &[u8] = b"ozmaos.o1-control-grant.token-hash.v1\0";
const TOKEN_WRAP_AAD_DOMAIN: &[u8] = b"ozmaos.o1-control-token-wrap.v1\0";
const JOURNAL_DOMAIN: &[u8] = b"ozmaos.o1-control-grant-journal.v1\0";
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Kernel-backed time source. `CLOCK_BOOTTIME` and Linux's boot ID give the
/// registry a monotonic expiry domain that cannot silently survive reboot.
pub trait O1ControlClock {
    fn boot_epoch(&self) -> io::Result<String>;
    fn now_ms(&self) -> io::Result<u64>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct KernelO1ControlClock;

impl O1ControlClock for KernelO1ControlClock {
    fn boot_epoch(&self) -> io::Result<String> {
        let value = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let value = value.trim();
        if value.len() != 36
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel boot ID has invalid format",
            ));
        }
        Ok(value.to_ascii_lowercase())
    }

    fn now_ms(&self) -> io::Result<u64> {
        #[cfg(target_os = "linux")]
        {
            let mut value = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `value` is a valid writable timespec and CLOCK_BOOTTIME
            // returns the kernel monotonic clock including suspend time.
            if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if value.tv_sec < 0 || !(0..1_000_000_000).contains(&value.tv_nsec) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel monotonic clock returned invalid time",
                ));
            }
            let seconds = u64::try_from(value.tv_sec)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "clock range"))?;
            let nanos = u64::try_from(value.tv_nsec)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "clock range"))?;
            seconds
                .checked_mul(1000)
                .and_then(|millis| millis.checked_add(nanos / 1_000_000))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "clock overflow"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "O1 control grants require Linux CLOCK_BOOTTIME",
            ))
        }
    }
}

/// Complete immutable O1 authorization scope. The effect is exactly one
/// operation/request ID on one dispatch and manifest. Mutable lifecycle
/// revision is intentionally excluded so exact retries can reach the durable
/// endpoint receipt after a lost response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct O1ControlGrantClaims {
    pub issuer: QualifiedRef,
    pub provider: QualifiedRef,
    pub controller_id: String,
    pub peer_uid: u32,
    pub peer_gid: u32,
    pub operation: CapabilityControlOperation,
    pub request_id: String,
    pub dispatch_id: String,
    pub manifest_digest: String,
    pub template_id: String,
    pub principal: QualifiedRef,
    pub instance: QualifiedRef,
    pub session: QualifiedRef,
    pub sdk_leases: Vec<SdkServiceDispatchLease>,
    pub workload_id: String,
    pub resource_lease_id: String,
    pub resource_fencing_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRecord {
    token_hash: [u8; 32],
    claims: O1ControlGrantClaims,
    requested_ttl_ms: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    policy_revision: u64,
    revoked_at_revision: Option<u64>,
    sealed_token: SealedToken,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedToken {
    key_id: String,
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationReceipt {
    request_id: String,
    token_hash: [u8; 32],
    revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    format_version: u32,
    issuer: QualifiedRef,
    provider: QualifiedRef,
    policy_revision: u64,
    revocation_revision: u64,
    boot_epoch: String,
    grants: Vec<GrantRecord>,
    revocations: Vec<RevocationReceipt>,
    issue_tombstones: Vec<IssueTombstone>,
}

/// Minimal durable replay marker retained after an expired grant is compacted.
/// Rejecting reuse of this scoped request ID preserves issuance conflict
/// behavior without keeping the token hash and full dispatch claims forever.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueTombstone {
    controller_id: String,
    dispatch_id: String,
    operation: CapabilityControlOperation,
    request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format_version: u32,
    checksum: String,
    snapshot: Snapshot,
}

/// Opaque O1 token. It cannot be formatted or serialized accidentally.
#[allow(dead_code)] // Used by the future authenticated O1 issuance transport.
pub struct O1ControlGrantToken(Zeroizing<String>);

impl O1ControlGrantToken {
    #[allow(dead_code)] // Keep raw bearer access limited to trusted crate code.
    pub(crate) fn expose_for_delivery(&self) -> &str {
        self.0.as_str()
    }

    #[cfg(test)]
    pub(crate) fn test_token(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl std::fmt::Debug for O1ControlGrantToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("O1ControlGrantToken([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O1GrantStoreError {
    Io,
    Unsafe,
    Corrupt,
    Full,
    Conflict,
    Denied,
    Unavailable,
}

impl std::fmt::Display for O1GrantStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Io => "O1 control grant storage failure",
            Self::Unsafe => "O1 control grant store path is unsafe",
            Self::Corrupt => "O1 control grant store is corrupt",
            Self::Full => "O1 control grant store is full",
            Self::Conflict => "O1 control grant request ID conflict",
            Self::Denied => "O1 control grant denied",
            Self::Unavailable => "O1 control grant authority unavailable",
        })
    }
}

impl std::error::Error for O1GrantStoreError {}

/// Single-owner O1 issuance and revocation store. Keep it inside the existing
/// serialized runtime owner. Public app callers have no issuance API.
pub struct O1ControlGrantRegistry<C: O1ControlClock = KernelO1ControlClock> {
    issuer: QualifiedRef,
    provider: QualifiedRef,
    policy_revision: u64,
    revocation_revision: u64,
    boot_epoch: String,
    grants: BTreeMap<[u8; 32], GrantRecord>,
    revocations: BTreeMap<String, RevocationReceipt>,
    issue_tombstones: BTreeSet<IssueTombstone>,
    path: PathBuf,
    clock: C,
    keyring: O1TokenKeyring,
    #[cfg(unix)]
    _lock: File,
    poisoned: Cell<bool>,
}

impl O1ControlGrantRegistry<KernelO1ControlClock> {
    /// Open the production O1 grant journal under a root-owned private state
    /// directory. On boot-epoch change every outstanding grant is durably
    /// revoked before the verifier becomes available.
    #[cfg(unix)]
    pub fn open_root_owned(
        path: impl Into<PathBuf>,
        keyring_path: impl Into<PathBuf>,
        issuer: QualifiedRef,
        provider: QualifiedRef,
    ) -> Result<Self, O1GrantStoreError> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(O1GrantStoreError::Unsafe);
        }
        let keyring = O1TokenKeyring::open_root_owned(keyring_path).map_err(map_keyring_error)?;
        Self::open_with_owner(
            path.into(),
            issuer,
            provider,
            KernelO1ControlClock,
            0,
            keyring,
        )
    }

    #[cfg(not(unix))]
    pub fn open_root_owned(
        _path: impl Into<PathBuf>,
        _keyring_path: impl Into<PathBuf>,
        _issuer: QualifiedRef,
        _provider: QualifiedRef,
    ) -> Result<Self, O1GrantStoreError> {
        Err(O1GrantStoreError::Unavailable)
    }
}

impl<C: O1ControlClock> O1ControlGrantRegistry<C> {
    fn open_with_owner(
        path: PathBuf,
        issuer: QualifiedRef,
        provider: QualifiedRef,
        clock: C,
        owner_uid: u32,
        keyring: O1TokenKeyring,
    ) -> Result<Self, O1GrantStoreError> {
        if !valid_qualified(&issuer) || !valid_qualified(&provider) {
            return Err(O1GrantStoreError::Corrupt);
        }
        validate_parent(&path, owner_uid)?;
        #[cfg(unix)]
        let lock = open_lock(&path, owner_uid)?;
        let boot_epoch = clock
            .boot_epoch()
            .map_err(|_| O1GrantStoreError::Unavailable)?;
        if !valid_boot_epoch(&boot_epoch) {
            return Err(O1GrantStoreError::Unavailable);
        }
        let mut registry = match read_snapshot(&path, &issuer, &provider, owner_uid)? {
            Some(snapshot) => Self {
                issuer,
                provider,
                policy_revision: snapshot.policy_revision,
                revocation_revision: snapshot.revocation_revision,
                boot_epoch: snapshot.boot_epoch,
                grants: snapshot
                    .grants
                    .into_iter()
                    .map(|record| (record.token_hash, record))
                    .collect(),
                revocations: snapshot
                    .revocations
                    .into_iter()
                    .map(|receipt| (receipt.request_id.clone(), receipt))
                    .collect(),
                issue_tombstones: snapshot.issue_tombstones.into_iter().collect(),
                path,
                clock,
                keyring,
                #[cfg(unix)]
                _lock: lock,
                poisoned: Cell::new(false),
            },
            None => Self {
                issuer,
                provider,
                policy_revision: 1,
                revocation_revision: 0,
                boot_epoch: boot_epoch.clone(),
                grants: BTreeMap::new(),
                revocations: BTreeMap::new(),
                issue_tombstones: BTreeSet::new(),
                path,
                clock,
                keyring,
                #[cfg(unix)]
                _lock: lock,
                poisoned: Cell::new(false),
            },
        };
        if registry.boot_epoch != boot_epoch {
            registry
                .policy_revision
                .checked_add(1)
                .filter(|revision| *revision > 0)
                .ok_or(O1GrantStoreError::Corrupt)?;
            registry.policy_revision += 1;
            registry.revocation_revision = registry
                .revocation_revision
                .checked_add(1)
                .ok_or(O1GrantStoreError::Corrupt)?;
            for record in registry.grants.values_mut() {
                if record.revoked_at_revision.is_none() {
                    record.revoked_at_revision = Some(registry.revocation_revision);
                }
            }
            registry.boot_epoch = boot_epoch;
            registry.persist()?;
        } else if !registry.path.exists() {
            registry.persist()?;
        }
        let now_ms = registry.checked_now()?;
        for record in registry.grants.values().filter(|record| {
            record.revoked_at_revision.is_none()
                && record.policy_revision == registry.policy_revision
                && record.expires_at_ms > now_ms
        }) {
            registry
                .keyring
                .key(&record.sealed_token.key_id)
                .map_err(map_keyring_error)?;
        }
        Ok(registry)
    }

    #[allow(dead_code)] // Called only by a future root-owned issuance service.
    pub(crate) fn issue_for_control_intent(
        &mut self,
        controller: &VerifiedControllerPeerContext,
        dispatch: &ResolvedCapabilityDispatch,
        request_id: &str,
        ttl_ms: u64,
    ) -> Result<O1ControlGrantToken, O1GrantStoreError> {
        self.ensure_healthy()?;
        let now_ms = self.checked_now()?;
        if ttl_ms == 0 || ttl_ms > MAX_GRANT_TTL_MS {
            return Err(O1GrantStoreError::Denied);
        }
        let claims = claims_for_intent(
            &self.issuer,
            &self.provider,
            controller.controller(),
            dispatch,
            request_id,
        )?;
        if self.issue_tombstones.contains(&issue_tombstone(&claims)) {
            return Err(O1GrantStoreError::Conflict);
        }
        if let Some(record) = self
            .grants
            .values()
            .find(|record| same_issue_key(&record.claims, &claims))
        {
            if record.claims != claims || record.requested_ttl_ms != ttl_ms {
                return Err(O1GrantStoreError::Conflict);
            }
            if record.revoked_at_revision.is_some()
                || record.policy_revision != self.policy_revision
                || record.issued_at_ms > now_ms
                || record.expires_at_ms <= now_ms
            {
                return Err(O1GrantStoreError::Conflict);
            }
            let token = self.unseal_token(record).inspect_err(|_| {
                self.poisoned.set(true);
            })?;
            return Ok(O1ControlGrantToken(token));
        }
        // Reclaim expired claim rows before adding another grant so the
        // bounded journal does not fail on stale, non-authorizing entries.
        self.compact_expired()?;
        let mut secret = [0u8; TOKEN_BYTES];
        aws_lc_rs::rand::fill(&mut secret).map_err(|_| O1GrantStoreError::Unavailable)?;
        let encoded = Zeroizing::new(format!("{TOKEN_PREFIX}{}", base64url_encode(&secret)));
        secret.zeroize();
        let token_hash = token_hash(encoded.as_str()).ok_or(O1GrantStoreError::Unavailable)?;
        if self
            .grants
            .keys()
            .any(|hash| constant_time_eq(hash, &token_hash))
        {
            return Err(O1GrantStoreError::Unavailable);
        }
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(O1GrantStoreError::Denied)?;
        let sealed_token = self.seal_token(
            encoded.as_str(),
            &claims,
            ttl_ms,
            now_ms,
            expires_at_ms,
            self.policy_revision,
        )?;
        let record = GrantRecord {
            token_hash,
            claims,
            requested_ttl_ms: ttl_ms,
            issued_at_ms: now_ms,
            expires_at_ms,
            policy_revision: self.policy_revision,
            revoked_at_revision: None,
            sealed_token,
        };
        if self.grants.len() >= MAX_GRANTS {
            return Err(O1GrantStoreError::Full);
        }
        self.grants.insert(token_hash, record);
        if let Err(error) = self.persist() {
            self.grants.remove(&token_hash);
            return Err(error);
        }
        Ok(O1ControlGrantToken(encoded))
    }

    /// Authenticate one local controller against the current dispatch before
    /// minting an O1 token. The caller must already have revalidated mesh
    /// membership in the serialized owner. This is the issuance boundary for
    /// the future framed transport; it deliberately does not verify or consume
    /// A4 provider grants, which remain a separate effect authority.
    #[allow(dead_code)]
    pub(crate) fn issue_for_authenticated_request<R: CapabilityDispatchResolver>(
        &mut self,
        peer_policy: &mut ControllerPeerPolicy,
        dispatches: &mut R,
        peer: crate::broker::AuthenticatedPeerCredentials,
        request: &O1ControlGrantIssueRequest,
    ) -> Result<O1ControlGrantToken, BrokerFault> {
        request.validate()?;
        let dispatch = dispatches.resolve(&request.dispatch_id)?;
        if dispatch.record.dispatch_id != request.dispatch_id {
            return Err(BrokerFault::Denied);
        }
        if dispatch.recovery_required
            && !matches!(
                request.operation,
                CapabilityControlOperation::Capabilities
                    | CapabilityControlOperation::Observe
                    | CapabilityControlOperation::Reconcile
                    | CapabilityControlOperation::Stop
                    | CapabilityControlOperation::Cancel
                    | CapabilityControlOperation::Revoke
            )
        {
            return Err(BrokerFault::Unavailable);
        }
        let verified_peer = peer_policy.authorize_intent(
            peer,
            request.operation,
            &request.dispatch_id,
            &dispatch.record,
        )?;
        self.issue_for_control_intent(
            &verified_peer,
            &dispatch,
            &request.request_id,
            request.ttl_ms,
        )
        .map_err(map_store_error)
    }

    #[allow(clippy::explicit_auto_deref)] // AEAD append-tag API requires Vec's Extend impl.
    fn seal_token(
        &mut self,
        token: &str,
        claims: &O1ControlGrantClaims,
        requested_ttl_ms: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
        policy_revision: u64,
    ) -> Result<SealedToken, O1GrantStoreError> {
        let key_id = self.keyring.active_key_id().to_owned();
        let mut nonce = [0u8; 12];
        let mut unique = false;
        for _ in 0..8 {
            nonce = self.keyring.allocate_nonce().map_err(map_keyring_error)?;
            if !self.grants.values().any(|record| {
                record.sealed_token.key_id == key_id && record.sealed_token.nonce == nonce
            }) {
                unique = true;
                break;
            }
        }
        if !unique {
            return Err(O1GrantStoreError::Unavailable);
        }
        let key_bytes = self.keyring.key(&key_id).map_err(map_keyring_error)?;
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key_bytes)
            .map_err(|_| O1GrantStoreError::Unavailable)?;
        let key = aead::LessSafeKey::new(unbound);
        let aad = token_aad(
            &key_id,
            claims,
            requested_ttl_ms,
            issued_at_ms,
            expires_at_ms,
            policy_revision,
        )?;
        let mut ciphertext = Zeroizing::new(token.as_bytes().to_vec());
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad.as_slice()),
            &mut *ciphertext,
        )
        .map_err(|_| O1GrantStoreError::Unavailable)?;
        Ok(SealedToken {
            key_id,
            nonce,
            ciphertext: std::mem::take(&mut *ciphertext),
        })
    }

    fn unseal_token(&self, record: &GrantRecord) -> Result<Zeroizing<String>, O1GrantStoreError> {
        if record.sealed_token.ciphertext.len() > 128 || record.sealed_token.ciphertext.len() < 16 {
            return Err(O1GrantStoreError::Corrupt);
        }
        let key_bytes = self
            .keyring
            .key(&record.sealed_token.key_id)
            .map_err(map_keyring_error)?;
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key_bytes)
            .map_err(|_| O1GrantStoreError::Unavailable)?;
        let key = aead::LessSafeKey::new(unbound);
        let aad = token_aad(
            &record.sealed_token.key_id,
            &record.claims,
            record.requested_ttl_ms,
            record.issued_at_ms,
            record.expires_at_ms,
            record.policy_revision,
        )?;
        let mut ciphertext = Zeroizing::new(record.sealed_token.ciphertext.clone());
        let plaintext = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(record.sealed_token.nonce),
                aead::Aad::from(aad.as_slice()),
                ciphertext.as_mut(),
            )
            .map_err(|_| O1GrantStoreError::Corrupt)?;
        let token = std::str::from_utf8(plaintext).map_err(|_| O1GrantStoreError::Corrupt)?;
        let hash = token_hash(token).ok_or(O1GrantStoreError::Corrupt)?;
        if !constant_time_eq(&hash, &record.token_hash) {
            return Err(O1GrantStoreError::Corrupt);
        }
        Ok(Zeroizing::new(token.to_owned()))
    }

    /// Retire wrapping keys only when no current, unrevoked grant can require
    /// token replay under them. Expired grants are first compacted to permanent
    /// issue tombstones; explicitly revoked receipts remain, but those records
    /// cannot be replayed and do not require decryption keys.
    #[allow(dead_code)] // Used by the trusted owner when it compacts expired grants.
    pub(crate) fn retire_unused_token_keys(&mut self) -> Result<Vec<String>, O1GrantStoreError> {
        self.compact_expired()?;
        let now_ms = self.checked_now()?;
        let referenced = self
            .grants
            .values()
            .filter(|record| {
                record.revoked_at_revision.is_none()
                    && record.policy_revision == self.policy_revision
                    && record.expires_at_ms > now_ms
            })
            .map(|record| record.sealed_token.key_id.clone())
            .collect();
        self.keyring
            .retain_keys(&referenced)
            .map_err(map_keyring_error)
    }

    /// Revoke a grant durably before returning. Exact request replay returns
    /// the same revocation revision; reusing the request ID for another token
    /// is a conflict. A revision advance also invalidates all older grants.
    #[allow(dead_code)] // Called only by a future root-owned revocation service.
    pub(crate) fn revoke(
        &mut self,
        request_id: &str,
        token: &str,
    ) -> Result<u64, O1GrantStoreError> {
        self.ensure_healthy()?;
        if !valid_id(request_id) {
            return Err(O1GrantStoreError::Denied);
        }
        let token_hash = token_hash(token).ok_or(O1GrantStoreError::Denied)?;
        if let Some(prior) = self.revocations.get(request_id) {
            return if constant_time_eq(&prior.token_hash, &token_hash) {
                Ok(prior.revision)
            } else {
                Err(O1GrantStoreError::Conflict)
            };
        }
        let key = self
            .grants
            .keys()
            .copied()
            .find(|existing| constant_time_eq(existing, &token_hash))
            .ok_or(O1GrantStoreError::Denied)?;
        let existing = self
            .grants
            .get(&key)
            .cloned()
            .ok_or(O1GrantStoreError::Corrupt)?;
        if let Some(revision) = existing.revoked_at_revision {
            if self.revocations.len() >= MAX_REVOCATIONS {
                return Err(O1GrantStoreError::Full);
            }
            self.revocations.insert(
                request_id.to_owned(),
                RevocationReceipt {
                    request_id: request_id.to_owned(),
                    token_hash,
                    revision,
                },
            );
            if let Err(error) = self.persist() {
                self.revocations.remove(request_id);
                return Err(error);
            }
            return Ok(revision);
        }
        let revision = self
            .revocation_revision
            .checked_add(1)
            .ok_or(O1GrantStoreError::Corrupt)?;
        let policy_revision = self
            .policy_revision
            .checked_add(1)
            .ok_or(O1GrantStoreError::Corrupt)?;
        let old = existing;
        self.grants
            .get_mut(&key)
            .ok_or(O1GrantStoreError::Corrupt)?
            .revoked_at_revision = Some(revision);
        self.revocation_revision = revision;
        self.policy_revision = policy_revision;
        self.revocations.insert(
            request_id.to_owned(),
            RevocationReceipt {
                request_id: request_id.to_owned(),
                token_hash,
                revision,
            },
        );
        if let Err(error) = self.persist() {
            self.grants.insert(key, old);
            self.revocations.remove(request_id);
            self.revocation_revision -= 1;
            self.policy_revision -= 1;
            return Err(error);
        }
        Ok(revision)
    }

    /// Remove expired grants and boot-revoked grants without explicit receipt
    /// bindings, retaining compact request-ID tombstones. This frees journal
    /// space without making an old issuance request eligible for a fresh grant
    /// after compaction. Explicitly revoked grants stay while their receipts
    /// are retained; revocation receipts are never discarded here.
    pub(crate) fn compact_expired(&mut self) -> Result<usize, O1GrantStoreError> {
        self.ensure_healthy()?;
        let now_ms = self.checked_now()?;
        let compactable: Vec<_> = self
            .grants
            .iter()
            .filter(|(hash, record)| {
                (record.revoked_at_revision.is_none() && record.expires_at_ms <= now_ms)
                    || (record.revoked_at_revision.is_some()
                        && !self
                            .revocations
                            .values()
                            .any(|receipt| constant_time_eq(&receipt.token_hash, hash)))
            })
            .map(|(hash, record)| (*hash, issue_tombstone(&record.claims)))
            .collect();
        if compactable.is_empty() {
            return Ok(0);
        }
        if self
            .issue_tombstones
            .len()
            .checked_add(compactable.len())
            .is_none_or(|count| count > MAX_ISSUE_TOMBSTONES)
        {
            return Err(O1GrantStoreError::Full);
        }
        if compactable
            .iter()
            .any(|(_, tombstone)| self.issue_tombstones.contains(tombstone))
        {
            return Err(O1GrantStoreError::Corrupt);
        }
        let mut removed = Vec::with_capacity(compactable.len());
        for (hash, tombstone) in &compactable {
            let record = self.grants.remove(hash).ok_or(O1GrantStoreError::Corrupt)?;
            self.issue_tombstones.insert(tombstone.clone());
            removed.push((*hash, record, tombstone.clone()));
        }
        if let Err(error) = self.persist() {
            for (hash, record, tombstone) in removed {
                self.grants.insert(hash, record);
                self.issue_tombstones.remove(&tombstone);
            }
            return Err(error);
        }
        Ok(compactable.len())
    }

    fn checked_now(&self) -> Result<u64, O1GrantStoreError> {
        self.ensure_healthy()?;
        if self
            .clock
            .boot_epoch()
            .map_err(|_| O1GrantStoreError::Unavailable)?
            != self.boot_epoch
        {
            return Err(O1GrantStoreError::Unavailable);
        }
        self.clock
            .now_ms()
            .map_err(|_| O1GrantStoreError::Unavailable)
    }

    fn ensure_healthy(&self) -> Result<(), O1GrantStoreError> {
        if self.poisoned.get() {
            Err(O1GrantStoreError::Unavailable)
        } else {
            Ok(())
        }
    }

    fn persist(&self) -> Result<(), O1GrantStoreError> {
        if self.grants.len() > MAX_GRANTS
            || self.revocations.len() > MAX_REVOCATIONS
            || self.issue_tombstones.len() > MAX_ISSUE_TOMBSTONES
        {
            return Err(O1GrantStoreError::Full);
        }
        let snapshot = Snapshot {
            format_version: JOURNAL_VERSION,
            issuer: self.issuer.clone(),
            provider: self.provider.clone(),
            policy_revision: self.policy_revision,
            revocation_revision: self.revocation_revision,
            boot_epoch: self.boot_epoch.clone(),
            grants: self.grants.values().cloned().collect(),
            revocations: self.revocations.values().cloned().collect(),
            issue_tombstones: self.issue_tombstones.iter().cloned().collect(),
        };
        let envelope = Envelope {
            format_version: JOURNAL_VERSION,
            checksum: checksum(&snapshot)?,
            snapshot,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| O1GrantStoreError::Corrupt)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(O1GrantStoreError::Full);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".o1-control-grants-{}-{sequence}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
            self.poisoned.set(true);
            return Err(O1GrantStoreError::Io);
        }
        Ok(())
    }
}

impl<C: O1ControlClock> O1ControlGrantVerifier for O1ControlGrantRegistry<C> {
    fn verify(
        &mut self,
        provider: &QualifiedRef,
        token: &str,
        controller: &ControllerPeerContext,
        dispatch: &ResolvedCapabilityDispatch,
        request: &CapabilityControlRequest,
    ) -> Result<(), BrokerFault> {
        self.ensure_healthy().map_err(map_store_error)?;
        if provider != &self.provider {
            return Err(BrokerFault::Denied);
        }
        request.validate()?;
        if controller.operation != request.operation
            || controller.dispatch_id != request.payload.dispatch_id
        {
            return Err(BrokerFault::Denied);
        }
        let now_ms = self.checked_now().map_err(map_store_error)?;
        let hash = token_hash(token).ok_or(BrokerFault::Denied)?;
        let record = self
            .grants
            .iter()
            .find(|(stored, _)| constant_time_eq(stored, &hash))
            .map(|(_, record)| record)
            .ok_or(BrokerFault::Denied)?;
        let expected = claims_for_intent(
            &self.issuer,
            &self.provider,
            controller,
            dispatch,
            &request.request_id,
        )
        .map_err(|_| BrokerFault::Denied)?;
        if record.claims != expected
            || record.policy_revision != self.policy_revision
            || record.revoked_at_revision.is_some()
            || record.issued_at_ms > now_ms
            || record.expires_at_ms <= now_ms
            || record.expires_at_ms <= record.issued_at_ms
            || record.expires_at_ms - record.issued_at_ms > MAX_GRANT_TTL_MS
            || !constant_time_eq(&record.token_hash, &hash)
        {
            return Err(BrokerFault::Denied);
        }
        Ok(())
    }
}

fn claims_for_intent(
    issuer: &QualifiedRef,
    provider: &QualifiedRef,
    controller: &ControllerPeerContext,
    dispatch: &ResolvedCapabilityDispatch,
    request_id: &str,
) -> Result<O1ControlGrantClaims, O1GrantStoreError> {
    let record = &dispatch.record;
    record.validate().map_err(|_| O1GrantStoreError::Denied)?;
    if !valid_id(request_id)
        || controller.controller_id != record.controller_id
        || controller.dispatch_id != record.dispatch_id
        || (dispatch.recovery_required
            && controller.operation != CapabilityControlOperation::Reconcile)
    {
        return Err(O1GrantStoreError::Denied);
    }
    Ok(O1ControlGrantClaims {
        issuer: issuer.clone(),
        provider: provider.clone(),
        controller_id: controller.controller_id.clone(),
        peer_uid: controller.peer_uid,
        peer_gid: controller.peer_gid,
        operation: controller.operation,
        request_id: request_id.to_owned(),
        dispatch_id: record.dispatch_id.clone(),
        manifest_digest: record.manifest_digest.clone(),
        template_id: record.template_id.clone(),
        principal: record.principal.clone(),
        instance: record.instance.clone(),
        session: record.session.clone(),
        sdk_leases: record.sdk_leases.clone(),
        workload_id: record.ozma_workload_id.clone(),
        resource_lease_id: record.ozma_resource_lease_id.clone(),
        resource_fencing_epoch: record.ozma_resource_fencing_epoch,
    })
}

fn same_issue_key(left: &O1ControlGrantClaims, right: &O1ControlGrantClaims) -> bool {
    left.issuer == right.issuer
        && left.provider == right.provider
        && left.controller_id == right.controller_id
        && left.dispatch_id == right.dispatch_id
        && left.operation == right.operation
        && left.request_id == right.request_id
}

#[derive(Serialize)]
struct TokenAad<'a> {
    key_id: &'a str,
    claims: &'a O1ControlGrantClaims,
    requested_ttl_ms: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    policy_revision: u64,
}

fn token_aad(
    key_id: &str,
    claims: &O1ControlGrantClaims,
    requested_ttl_ms: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    policy_revision: u64,
) -> Result<Vec<u8>, O1GrantStoreError> {
    let encoded = serde_json::to_vec(&TokenAad {
        key_id,
        claims,
        requested_ttl_ms,
        issued_at_ms,
        expires_at_ms,
        policy_revision,
    })
    .map_err(|_| O1GrantStoreError::Corrupt)?;
    let mut aad = Vec::with_capacity(TOKEN_WRAP_AAD_DOMAIN.len() + 4 + encoded.len());
    aad.extend_from_slice(TOKEN_WRAP_AAD_DOMAIN);
    aad.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    aad.extend_from_slice(&encoded);
    Ok(aad)
}

fn map_keyring_error(error: KeyringError) -> O1GrantStoreError {
    match error {
        KeyringError::Io(_) => O1GrantStoreError::Io,
        KeyringError::Unsafe => O1GrantStoreError::Unsafe,
        KeyringError::Corrupt => O1GrantStoreError::Corrupt,
        KeyringError::AlreadyProvisioned => O1GrantStoreError::Conflict,
        KeyringError::Full => O1GrantStoreError::Full,
        KeyringError::KeyUnavailable => O1GrantStoreError::Unavailable,
    }
}

fn issue_tombstone(claims: &O1ControlGrantClaims) -> IssueTombstone {
    IssueTombstone {
        controller_id: claims.controller_id.clone(),
        dispatch_id: claims.dispatch_id.clone(),
        operation: claims.operation,
        request_id: claims.request_id.clone(),
    }
}

fn map_store_error(error: O1GrantStoreError) -> BrokerFault {
    match error {
        O1GrantStoreError::Denied | O1GrantStoreError::Conflict => BrokerFault::Denied,
        O1GrantStoreError::Unavailable | O1GrantStoreError::Io | O1GrantStoreError::Unsafe => {
            BrokerFault::Unavailable
        }
        O1GrantStoreError::Corrupt | O1GrantStoreError::Full => BrokerFault::BackendUnavailable,
    }
}

fn token_hash(token: &str) -> Option<[u8; 32]> {
    let encoded = token.strip_prefix(TOKEN_PREFIX)?;
    let mut bytes = base64url_decode(encoded)?;
    if bytes.len() != TOKEN_BYTES || base64url_encode(&bytes) != encoded {
        bytes.zeroize();
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(TOKEN_HASH_DOMAIN);
    hasher.update(&bytes);
    bytes.zeroize();
    Some(hasher.finalize().into())
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let a = chunk[0] as usize;
        let b = chunk.get(1).copied().unwrap_or(0) as usize;
        let c = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(TABLE[a >> 2] as char);
        out.push(TABLE[((a & 3) << 4) | (b >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b & 15) << 2) | (c >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[c & 63] as char);
        }
    }
    out
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() != 43 || input.contains('=') {
        return None;
    }
    let mut output = Vec::with_capacity(32);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    (bits == 2 && accumulator == 0 && output.len() == 32).then_some(output)
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::capability_control_protocol::{
        CapabilityControlContext, CapabilityDispatchTarget, OzmadControlAuthorizationContext,
        OzmadControlAuthorizationEntry, CAPABILITY_CONTROL_SCHEMA_VERSION,
    };
    use crate::capability_dispatch::{
        CapabilityDispatchRecord, DispatchLifecycle, DispatchPhase, SdkLeaseScope,
        SdkLeaseScopeKind,
    };
    use crate::controller_peer_policy::ControllerPeerPolicy;
    use std::cell::{Cell as LocalCell, RefCell};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Clone)]
    struct FakeClock {
        now_ms: std::rc::Rc<LocalCell<u64>>,
        epoch: std::rc::Rc<RefCell<String>>,
        unavailable: std::rc::Rc<LocalCell<bool>>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                now_ms: std::rc::Rc::new(LocalCell::new(1000)),
                epoch: std::rc::Rc::new(RefCell::new(
                    "12345678-1234-1234-1234-123456789012".into(),
                )),
                unavailable: std::rc::Rc::new(LocalCell::new(false)),
            }
        }
    }

    impl O1ControlClock for FakeClock {
        fn boot_epoch(&self) -> io::Result<String> {
            if self.unavailable.get() {
                Err(io::Error::other("clock unavailable"))
            } else {
                Ok(self.epoch.borrow().clone())
            }
        }

        fn now_ms(&self) -> io::Result<u64> {
            if self.unavailable.get() {
                Err(io::Error::other("clock unavailable"))
            } else {
                Ok(self.now_ms.get())
            }
        }
    }

    fn authorities() -> (QualifiedRef, QualifiedRef) {
        (
            QualifiedRef {
                mesh: "ozma-control".into(),
                id: "issuer-1".into(),
            },
            QualifiedRef {
                mesh: "ozma-node".into(),
                id: "capability-control".into(),
            },
        )
    }

    fn resolved() -> ResolvedCapabilityDispatch {
        let principal = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "principal-1".into(),
        };
        let instance = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "instance-1".into(),
        };
        let session = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        };
        ResolvedCapabilityDispatch {
            record: CapabilityDispatchRecord {
                schema_version: 6,
                controller_id: "controller-east".into(),
                dispatch_id: "dispatch-1".into(),
                manifest_digest: "a".repeat(64),
                template_id: "grid.read".into(),
                principal,
                instance,
                session: session.clone(),
                sdk_leases: vec![SdkServiceDispatchLease {
                    resource_id: "pty".into(),
                    lease_id: "sdk-lease-1".into(),
                    use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                    epoch: Some(1),
                    scope_kind: SdkLeaseScopeKind::Session,
                    scope: SdkLeaseScope::Qualified(session),
                }],
                ozma_workload_id: "mesh-workload-1".into(),
                ozma_resource_lease_id: "resource-lease-1".into(),
                ozma_resource_fencing_epoch: 17,
            },
            lifecycle: DispatchLifecycle {
                revision: 1,
                phase: DispatchPhase::Prepared,
                readiness: None,
            },
            recovery_required: false,
        }
    }

    fn request(
        operation: CapabilityControlOperation,
        request_id: &str,
        token: &str,
    ) -> CapabilityControlRequest {
        let (_, provider) = authorities();
        CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: request_id.into(),
            operation,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext {
                    version: 1,
                    grants: vec![OzmadControlAuthorizationEntry {
                        provider,
                        token: token.into(),
                    }],
                },
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        }
    }

    fn controller(operation: CapabilityControlOperation) -> VerifiedControllerPeerContext {
        let record = resolved().record;
        let request = request(
            operation,
            "request-1",
            &format!("{TOKEN_PREFIX}{}", "A".repeat(43)),
        );
        ControllerPeerPolicy::test_policy()
            .authorize_dispatch(
                crate::broker::test_authenticated_peer_credentials(
                    crate::broker::PeerCredentials {
                        pid: 44,
                        uid: 41001,
                        gid: 41001,
                    },
                ),
                &request,
                &record,
            )
            .unwrap()
    }

    struct FixedDispatchResolver(ResolvedCapabilityDispatch);

    impl CapabilityDispatchResolver for FixedDispatchResolver {
        fn resolve(
            &mut self,
            dispatch_id: &str,
        ) -> Result<ResolvedCapabilityDispatch, BrokerFault> {
            if self.0.record.dispatch_id == dispatch_id {
                Ok(self.0.clone())
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    fn directory() -> (PathBuf, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("o1-grants-{}-{nonce}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("grants.json");
        (directory, path)
    }

    fn open(
        path: PathBuf,
        issuer: QualifiedRef,
        provider: QualifiedRef,
        clock: FakeClock,
    ) -> O1ControlGrantRegistry<FakeClock> {
        let owner_uid = unsafe { libc::geteuid() };
        let keyring_path = path.with_extension("keys");
        if !keyring_path.exists() {
            O1TokenKeyring::provision_for_test(&keyring_path, owner_uid).unwrap();
        }
        let keyring = O1TokenKeyring::open_for_test(&keyring_path, owner_uid).unwrap();
        O1ControlGrantRegistry::open_with_owner(path, issuer, provider, clock, owner_uid, keyring)
            .unwrap()
    }

    fn issue(
        registry: &mut O1ControlGrantRegistry<FakeClock>,
        request_id: &str,
    ) -> O1ControlGrantToken {
        registry
            .issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                request_id,
                5000,
            )
            .unwrap()
    }

    fn verify(
        registry: &mut O1ControlGrantRegistry<FakeClock>,
        request_id: &str,
        token: &str,
        dispatch: &ResolvedCapabilityDispatch,
        peer: &ControllerPeerContext,
    ) -> Result<(), BrokerFault> {
        let (_, provider) = authorities();
        registry.verify(
            &provider,
            token,
            peer,
            dispatch,
            &request(CapabilityControlOperation::Start, request_id, token),
        )
    }

    #[test]
    fn issue_keeps_token_encrypted_and_reopens_exact_retry() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let token = issue(&mut registry, "request-1");
        let token_text = token.expose_for_delivery().to_owned();
        assert!(token_text.starts_with(TOKEN_PREFIX));
        let bytes = fs::read_to_string(&path).unwrap();
        assert!(!bytes.contains(&token_text));
        let retry = registry
            .issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            )
            .unwrap();
        assert_eq!(retry.expose_for_delivery(), token_text);
        drop(retry);
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                &token_text,
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Ok(())
        );
        drop(registry);

        let mut reopened = open(path, issuer, provider, clock);
        let retry = reopened
            .issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            )
            .unwrap();
        assert_eq!(retry.expose_for_delivery(), token_text);
        drop(retry);
        assert_eq!(
            verify(
                &mut reopened,
                "request-1",
                &token_text,
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Ok(())
        );
        drop(reopened);
        std::mem::drop(token);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn authenticated_issue_binds_peer_policy_and_current_dispatch() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let mut registry = open(path.clone(), issuer, provider, FakeClock::new());
        let mut policy = ControllerPeerPolicy::test_policy();
        let mut dispatches = FixedDispatchResolver(resolved());
        let peer =
            crate::broker::test_authenticated_peer_credentials(crate::broker::PeerCredentials {
                pid: 44,
                uid: 41001,
                gid: 41001,
            });
        let request = O1ControlGrantIssueRequest {
            schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
            request_id: "request-authenticated".into(),
            operation: CapabilityControlOperation::Start,
            dispatch_id: "dispatch-1".into(),
            ttl_ms: 5000,
        };
        let token = registry
            .issue_for_authenticated_request(&mut policy, &mut dispatches, peer, &request)
            .unwrap();

        let verified_peer = policy
            .authorize_intent(
                crate::broker::test_authenticated_peer_credentials(
                    crate::broker::PeerCredentials {
                        pid: 44,
                        uid: 41001,
                        gid: 41001,
                    },
                ),
                request.operation,
                &request.dispatch_id,
                &resolved().record,
            )
            .unwrap();
        let control_request = CapabilityControlRequest {
            schema_version: crate::capability_control_protocol::CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: request.request_id.clone(),
            operation: request.operation,
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext {
                        version: 1,
                        grants: vec![
                            crate::capability_control_protocol::OzmadControlAuthorizationEntry {
                                provider: authorities().1,
                                token: token.expose_for_delivery().to_owned(),
                            },
                        ],
                    },
            },
            payload: crate::capability_control_protocol::CapabilityDispatchTarget {
                dispatch_id: request.dispatch_id.clone(),
            },
        };
        registry
            .verify(
                &authorities().1,
                token.expose_for_delivery(),
                verified_peer.controller(),
                &resolved(),
                &control_request,
            )
            .unwrap();

        let denied_peer =
            crate::broker::test_authenticated_peer_credentials(crate::broker::PeerCredentials {
                pid: 45,
                uid: 41002,
                gid: 41001,
            });
        assert!(matches!(
            registry.issue_for_authenticated_request(
                &mut policy,
                &mut FixedDispatchResolver(resolved()),
                denied_peer,
                &request,
            ),
            Err(BrokerFault::Denied)
        ));

        let mut wrong_dispatch = request.clone();
        wrong_dispatch.dispatch_id = "dispatch-other".into();
        assert!(matches!(
            registry.issue_for_authenticated_request(
                &mut policy,
                &mut FixedDispatchResolver(resolved()),
                crate::broker::test_authenticated_peer_credentials(
                    crate::broker::PeerCredentials {
                        pid: 44,
                        uid: 41001,
                        gid: 41001,
                    },
                ),
                &wrong_dispatch,
            ),
            Err(BrokerFault::Denied)
        ));
        drop(registry);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn exact_dispatch_effect_binding_and_short_expiry_are_enforced() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(path, issuer, provider, clock.clone());
        let token = issue(&mut registry, "request-1");
        let token_text = token.expose_for_delivery().to_owned();
        let good_peer = controller(CapabilityControlOperation::Start);
        let mut wrong_peer = good_peer.controller().clone();
        wrong_peer.peer_uid += 1;
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                &token_text,
                &resolved(),
                &wrong_peer,
            ),
            Err(BrokerFault::Denied)
        );
        let mut wrong_dispatch = resolved();
        wrong_dispatch.record.manifest_digest = "b".repeat(64);
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                &token_text,
                &wrong_dispatch,
                good_peer.controller(),
            ),
            Err(BrokerFault::Denied)
        );
        clock.now_ms.set(6000);
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                &token_text,
                &resolved(),
                good_peer.controller(),
            ),
            Err(BrokerFault::Denied)
        );
        drop(registry);
        drop(token);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn revocation_receipt_is_idempotent_and_boot_change_invalidates_grants() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let token = issue(&mut registry, "request-1");
        let token_text = token.expose_for_delivery().to_owned();
        let other_token = issue(&mut registry, "request-2");
        let other_token_text = other_token.expose_for_delivery().to_owned();
        let revision = registry.revoke("revoke-1", &token_text).unwrap();
        assert_eq!(registry.revoke("revoke-1", &token_text), Ok(revision));
        assert_eq!(registry.revoke("revoke-2", &token_text), Ok(revision));
        assert_eq!(registry.compact_expired(), Ok(0));
        let mut snapshot = Snapshot {
            format_version: JOURNAL_VERSION,
            issuer: issuer.clone(),
            provider: provider.clone(),
            policy_revision: registry.policy_revision,
            revocation_revision: registry.revocation_revision,
            boot_epoch: registry.boot_epoch.clone(),
            grants: registry.grants.values().cloned().collect(),
            revocations: registry.revocations.values().cloned().collect(),
            issue_tombstones: registry.issue_tombstones.iter().cloned().collect(),
        };
        assert!(validate_snapshot_records(&snapshot).is_ok());
        snapshot.revocations[0].revision += 1;
        assert_eq!(
            validate_snapshot_records(&snapshot),
            Err(O1GrantStoreError::Corrupt)
        );
        assert_eq!(
            registry.revoke("revoke-1", &other_token_text),
            Err(O1GrantStoreError::Conflict)
        );
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                &token_text,
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Err(BrokerFault::Denied)
        );
        drop(registry);

        *clock.epoch.borrow_mut() = "22345678-1234-1234-1234-123456789012".into();
        let mut reopened = open(path, issuer, provider, clock);
        assert_eq!(reopened.revoke("revoke-1", &token_text), Ok(revision));
        assert_eq!(reopened.revoke("revoke-2", &token_text), Ok(revision));
        assert_eq!(
            verify(
                &mut reopened,
                "request-1",
                &token_text,
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Err(BrokerFault::Denied)
        );
        drop(reopened);
        drop(token);
        drop(other_token);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn changed_issue_body_conflicts_and_clock_failure_fails_closed() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(path, issuer, provider, clock.clone());
        let token = issue(&mut registry, "request-1");
        let mut changed_dispatch = resolved();
        changed_dispatch.record.manifest_digest = "b".repeat(64);
        assert!(matches!(
            registry.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &changed_dispatch,
                "request-1",
                5000,
            ),
            Err(O1GrantStoreError::Conflict)
        ));
        assert!(matches!(
            registry.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                4000,
            ),
            Err(O1GrantStoreError::Conflict)
        ));
        clock.unavailable.set(true);
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                token.expose_for_delivery(),
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Err(BrokerFault::Unavailable)
        );
        drop(registry);
        drop(token);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rotated_keyring_recovers_old_live_issue_then_retires_expired_key() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let keyring_path = path.with_extension("keys");
        let mut registry = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let first = issue(&mut registry, "request-1");
        let first_token = first.expose_for_delivery().to_owned();
        let old_key_id = registry.keyring.active_key_id().to_owned();
        assert!(matches!(
            O1TokenKeyring::rotate_for_test(&keyring_path, unsafe { libc::geteuid() }),
            Err(KeyringError::Io(_))
        ));
        drop(registry);

        let new_key_id =
            O1TokenKeyring::rotate_for_test(&keyring_path, unsafe { libc::geteuid() }).unwrap();
        assert_ne!(old_key_id, new_key_id);
        let mut reopened = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let recovered = reopened
            .issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            )
            .unwrap();
        assert_eq!(recovered.expose_for_delivery(), first_token);
        drop(recovered);
        let second = issue(&mut reopened, "request-2");
        assert_ne!(second.expose_for_delivery(), first_token);
        assert_eq!(
            reopened.grants[&token_hash(second.expose_for_delivery()).unwrap()]
                .sealed_token
                .key_id,
            new_key_id
        );
        clock.now_ms.set(6000);
        let removed = reopened.retire_unused_token_keys().unwrap();
        assert_eq!(removed, vec![old_key_id]);
        assert!(matches!(
            reopened.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            ),
            Err(O1GrantStoreError::Conflict)
        ));
        drop(reopened);
        drop(first);
        drop(second);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn authenticated_ciphertext_tampering_blocks_exact_issue_recovery() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let token = issue(&mut registry, "request-1");
        let hash = token_hash(token.expose_for_delivery()).unwrap();
        registry
            .grants
            .get_mut(&hash)
            .unwrap()
            .sealed_token
            .ciphertext[0] ^= 1;
        registry.persist().unwrap();
        drop(registry);

        let mut reopened = open(path, issuer, provider, clock);
        assert!(matches!(
            reopened.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            ),
            Err(O1GrantStoreError::Corrupt)
        ));
        assert_eq!(
            verify(
                &mut reopened,
                "request-1",
                token.expose_for_delivery(),
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Err(BrokerFault::Unavailable)
        );
        drop(reopened);
        drop(token);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn expiry_compaction_preserves_issue_replay_denial_after_reopen() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let token = issue(&mut registry, "request-1");
        let token_text = token.expose_for_delivery().to_owned();
        clock.now_ms.set(6000);

        assert_eq!(registry.compact_expired(), Ok(1));
        assert!(registry.grants.is_empty());
        assert_eq!(registry.issue_tombstones.len(), 1);
        assert_eq!(
            verify(
                &mut registry,
                "request-1",
                &token_text,
                &resolved(),
                controller(CapabilityControlOperation::Start).controller(),
            ),
            Err(BrokerFault::Denied)
        );
        assert!(matches!(
            registry.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            ),
            Err(O1GrantStoreError::Conflict)
        ));
        drop(registry);

        let mut reopened = open(path, issuer, provider, clock);
        assert_eq!(reopened.grants.len(), 0);
        assert_eq!(reopened.issue_tombstones.len(), 1);
        assert_eq!(reopened.compact_expired(), Ok(0));
        assert!(matches!(
            reopened.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            ),
            Err(O1GrantStoreError::Conflict)
        ));
        drop(reopened);
        drop(token);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn boot_revoked_grants_compact_but_explicit_receipt_bindings_remain() {
        let (directory, path) = directory();
        let (issuer, provider) = authorities();
        let clock = FakeClock::new();
        let mut registry = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        let token = issue(&mut registry, "request-1");
        let token_text = token.expose_for_delivery().to_owned();
        drop(registry);

        *clock.epoch.borrow_mut() = "22345678-1234-1234-1234-123456789012".into();
        let mut reopened = open(
            path.clone(),
            issuer.clone(),
            provider.clone(),
            clock.clone(),
        );
        assert_eq!(reopened.grants.len(), 1);
        assert_eq!(reopened.compact_expired(), Ok(1));
        assert!(reopened.grants.is_empty());
        assert_eq!(reopened.issue_tombstones.len(), 1);
        drop(reopened);

        let mut reopened = open(path, issuer, provider, clock);
        assert_eq!(reopened.issue_tombstones.len(), 1);
        assert!(matches!(
            reopened.issue_for_control_intent(
                &controller(CapabilityControlOperation::Start),
                &resolved(),
                "request-1",
                5000,
            ),
            Err(O1GrantStoreError::Conflict)
        ));
        assert_eq!(
            reopened.revoke("revoke-unknown", &token_text),
            Err(O1GrantStoreError::Denied)
        );
        drop(reopened);
        drop(token);
        fs::remove_dir_all(directory).unwrap();
    }
}

fn checksum(snapshot: &Snapshot) -> Result<String, O1GrantStoreError> {
    let bytes = serde_json::to_vec(snapshot).map_err(|_| O1GrantStoreError::Corrupt)?;
    let mut hasher = Sha256::new();
    hasher.update(JOURNAL_DOMAIN);
    hasher.update(bytes);
    let mut output = String::with_capacity(64);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    Ok(output)
}

fn read_snapshot(
    path: &Path,
    issuer: &QualifiedRef,
    provider: &QualifiedRef,
    owner_uid: u32,
) -> Result<Option<Snapshot>, O1GrantStoreError> {
    let file = match open_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(O1GrantStoreError::Io),
    };
    validate_file(&file, owner_uid)?;
    let metadata = file.metadata().map_err(|_| O1GrantStoreError::Io)?;
    if metadata.len() > MAX_JOURNAL_BYTES {
        return Err(O1GrantStoreError::Corrupt);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| O1GrantStoreError::Io)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(O1GrantStoreError::Corrupt);
    }
    let envelope: Envelope =
        serde_json::from_slice(&bytes).map_err(|_| O1GrantStoreError::Corrupt)?;
    if envelope.format_version != JOURNAL_VERSION
        || envelope.snapshot.format_version != JOURNAL_VERSION
        || &envelope.snapshot.issuer != issuer
        || &envelope.snapshot.provider != provider
        || !valid_boot_epoch(&envelope.snapshot.boot_epoch)
        || envelope.snapshot.policy_revision == 0
        || envelope.snapshot.grants.len() > MAX_GRANTS
        || envelope.snapshot.revocations.len() > MAX_REVOCATIONS
        || envelope.snapshot.issue_tombstones.len() > MAX_ISSUE_TOMBSTONES
        || !constant_time_hex_eq(&envelope.checksum, &checksum(&envelope.snapshot)?)
    {
        return Err(O1GrantStoreError::Corrupt);
    }
    validate_snapshot_records(&envelope.snapshot)?;
    Ok(Some(envelope.snapshot))
}

fn validate_snapshot_records(snapshot: &Snapshot) -> Result<(), O1GrantStoreError> {
    let mut grants = BTreeMap::new();
    let mut issue_keys = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    for record in &snapshot.grants {
        if record.policy_revision == 0
            || record.policy_revision > snapshot.policy_revision
            || record.issued_at_ms >= record.expires_at_ms
            || record.expires_at_ms - record.issued_at_ms > MAX_GRANT_TTL_MS
            || record.requested_ttl_ms == 0
            || record.requested_ttl_ms > MAX_GRANT_TTL_MS
            || record.expires_at_ms - record.issued_at_ms != record.requested_ttl_ms
            || !valid_digest(&record.sealed_token.key_id)
            || record.sealed_token.ciphertext.len() != SEALED_TOKEN_CIPHERTEXT_BYTES
            || !nonces.insert((
                record.sealed_token.key_id.clone(),
                record.sealed_token.nonce,
            ))
            || record.claims.issuer != snapshot.issuer
            || record.claims.provider != snapshot.provider
            || !valid_claims(&record.claims)
            || !issue_keys.insert(issue_tombstone(&record.claims))
            || record
                .revoked_at_revision
                .is_some_and(|revision| revision == 0 || revision > snapshot.revocation_revision)
            || grants.insert(record.token_hash, record).is_some()
        {
            return Err(O1GrantStoreError::Corrupt);
        }
    }
    let mut tombstones = BTreeSet::new();
    for tombstone in &snapshot.issue_tombstones {
        if !valid_id(&tombstone.controller_id)
            || !valid_id(&tombstone.dispatch_id)
            || !valid_id(&tombstone.request_id)
            || !issue_keys.insert(tombstone.clone())
            || !tombstones.insert(tombstone)
        {
            return Err(O1GrantStoreError::Corrupt);
        }
    }
    let mut revocations = BTreeMap::new();
    for receipt in &snapshot.revocations {
        let matching_grant = grants
            .iter()
            .find(|(hash, _)| constant_time_eq(hash, &receipt.token_hash))
            .map(|(_, record)| *record);
        if !valid_id(&receipt.request_id)
            || receipt.revision == 0
            || receipt.revision > snapshot.revocation_revision
            || !matching_grant
                .is_some_and(|record| record.revoked_at_revision == Some(receipt.revision))
            || revocations.insert(&receipt.request_id, receipt).is_some()
        {
            return Err(O1GrantStoreError::Corrupt);
        }
    }
    Ok(())
}

fn valid_claims(claims: &O1ControlGrantClaims) -> bool {
    valid_qualified(&claims.issuer)
        && valid_qualified(&claims.provider)
        && valid_id(&claims.controller_id)
        && valid_id(&claims.request_id)
        && valid_id(&claims.dispatch_id)
        && valid_id(&claims.template_id)
        && valid_digest(&claims.manifest_digest)
        && valid_qualified(&claims.principal)
        && valid_qualified(&claims.instance)
        && valid_qualified(&claims.session)
        && claims.sdk_leases.len() <= 256
        && claims
            .sdk_leases
            .iter()
            .all(|lease| lease.validate().is_ok())
        && !claims.workload_id.is_empty()
        && claims.workload_id.len() <= 128
        && valid_id(&claims.resource_lease_id)
        && claims.resource_fencing_epoch > 0
}

fn valid_qualified(value: &QualifiedRef) -> bool {
    valid_id(&value.mesh) && valid_id(&value.id)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_boot_epoch(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

fn constant_time_hex_eq(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

fn validate_parent(path: &Path, owner_uid: u32) -> Result<(), O1GrantStoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent).map_err(|_| O1GrantStoreError::Io)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(O1GrantStoreError::Unsafe);
    }
    #[cfg(unix)]
    if metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(O1GrantStoreError::Unsafe);
    }
    Ok(())
}

fn open_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(path)
}

fn validate_file(file: &File, owner_uid: u32) -> Result<(), O1GrantStoreError> {
    let metadata = file.metadata().map_err(|_| O1GrantStoreError::Io)?;
    #[cfg(unix)]
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(O1GrantStoreError::Unsafe);
    }
    #[cfg(not(unix))]
    let _ = (metadata, owner_uid);
    Ok(())
}

#[cfg(unix)]
fn open_lock(path: &Path, owner_uid: u32) -> Result<File, O1GrantStoreError> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(lock_path).map_err(|_| O1GrantStoreError::Io)?;
    let metadata = file.metadata().map_err(|_| O1GrantStoreError::Io)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(O1GrantStoreError::Unsafe);
    }
    // SAFETY: flock consumes only the live descriptor owned by `file`.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(O1GrantStoreError::Io);
    }
    Ok(file)
}
