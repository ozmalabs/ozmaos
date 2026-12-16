//! Provider-local bearer grants for the unpublished A4 capability contract.
//!
//! A grant is an opaque random token. This module never treats it as a signed
//! claim and never persists the token itself. Trusted issuance code supplies
//! the binding claims; capability supplied claims are not accepted here.
//! The durable journal persists only token hashes and provider-derived claims.
//! Its parent must be a dedicated private directory owned by the provider
//! service identity; deployment must set that identity and directory ownership.
//! Pending rows survive process restart, but this module does not implement
//! downstream reconciliation or automatically rerun them. It does not
//! implement controller-peer authentication/allowlisting, grant issuance
//! transport, the 30-second cached authority freshness policy, or production
//! O1 composition. Expected claims are trusted internal inputs; this module
//! cannot authenticate their source. The journal checksum detects accidental
//! corruption, not a malicious writer that can also rewrite the checksum.
//! Callers supply a stable boot/monotonic epoch. A changed epoch revokes all
//! outstanding grants because monotonic timestamps cannot span reboot epochs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

const TOKEN_PREFIX: &str = "pg1_";
const TOKEN_BYTES: usize = 32;
const HASH_DOMAIN: &[u8] = b"ozmaos.provider-grant.token-hash.v1\0";
const JOURNAL_DOMAIN: &[u8] = b"ozmaos.provider-grant-journal.v1\0";
const JOURNAL_VERSION: u32 = 1;
const MAX_GRANTS: usize = 16_384;
const MAX_EFFECTS: usize = 65_536;
const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EFFECT_RESULT_BYTES: usize = 64 * 1024;
static JOURNAL_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedId {
    pub mesh: String,
    pub id: String,
}

impl fmt::Debug for QualifiedId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QualifiedId")
            .field("mesh", &self.mesh)
            .field("id", &self.id)
            .finish()
    }
}

/// All fields below must be derived by the provider from an authenticated
/// issuance request and trusted dispatch/policy state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderGrantClaims {
    pub controller: String,
    pub provider: QualifiedId,
    pub route: String,
    pub protocol_method: String,
    pub effective_scope: String,
    pub principal: Option<QualifiedId>,
    pub session: Option<QualifiedId>,
    pub on_behalf_of_capability: Option<String>,
    pub on_behalf_of_generation: Option<u64>,
    pub target_capability: String,
    pub target_generation: u64,
    pub dispatch_id: String,
    pub manifest_revision: String,
    pub process_instance: String,
    pub request_or_delivery_id: String,
    pub request_deadline_ms: u64,
    pub policy_decision_id: String,
    pub policy_revision: u64,
    /// Exact canonical operation/object pairs authorized by provider policy.
    pub authorized_effects: std::collections::BTreeSet<EffectTarget>,
    /// Provider monotonic milliseconds. This reference store requires callers
    /// to pass the same provider time domain when issuing and validating.
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub max_lifetime_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectTarget {
    pub operation: String,
    pub object: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectAdmission {
    pub controller: String,
    pub target_capability: String,
    pub target_generation: u64,
    pub request_or_delivery_id: String,
    pub effect_id: String,
    pub target: EffectTarget,
    pub payload_sha256: [u8; 32],
}

/// Opaque descriptor of an effect that was durably admitted but whose
/// terminal result has not yet been reconciled. It contains no grant token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingProviderEffect {
    pub admission: EffectAdmission,
    pub target: EffectTarget,
}

#[derive(Debug, Clone)]
pub struct EffectValidationContext<'a> {
    pub authorization_revision: u64,
    pub now_ms: u64,
    /// Registry-defined object-free operations, never capability supplied.
    pub object_free_operations: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantError {
    Invalid,
    Denied,
    Expired,
    StaleRevision,
    Conflict,
    Pending,
    Unknown,
    Storage,
}

#[derive(Debug)]
pub enum ProviderGrantJournalError {
    Io(io::Error),
    Unsafe,
    Corrupt,
    Full,
}

impl fmt::Display for ProviderGrantJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "provider grant journal I/O: {error}"),
            Self::Unsafe => f.write_str("provider grant journal path is unsafe"),
            Self::Corrupt => f.write_str("provider grant journal is corrupt"),
            Self::Full => f.write_str("provider grant journal is full"),
        }
    }
}

impl std::error::Error for ProviderGrantJournalError {}

impl From<io::Error> for ProviderGrantJournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Secret bearer token. Debug output and serialization are intentionally not
/// implemented; callers should deliver it only over the authenticated SDK
/// context channel.
pub struct ProviderGrantToken(String);

impl ProviderGrantToken {
    pub fn expose_for_delivery(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ProviderGrantToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let token = String::deserialize(deserializer)?;
        token_hash(&token).map_err(|_| serde::de::Error::custom("invalid provider grant token"))?;
        Ok(Self(token))
    }
}

impl fmt::Debug for ProviderGrantToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProviderGrantToken([REDACTED])")
    }
}

impl Drop for ProviderGrantToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// ABI 1.1 A4 `context.provider_grant` input value. It deliberately has no
/// `Serialize` implementation, so a provider cannot accidentally echo bearer
/// credentials back over a response path. Provider selectors are
/// routing data only; `ProviderGrantRegistry` must verify the selected token
/// against provider-local trusted claims at the effect boundary.
///
/// ```compile_fail
/// let context: ozmad::provider_grant::ProviderGrantContext =
///     serde_json::from_str(r#"{"version":1,"grants":[{"provider":{"mesh":"m","id":"p"},"token":"pg1_AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}]}"#).unwrap();
/// serde_json::to_string(&context).unwrap();
/// ```
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderGrantContext {
    version: u8,
    grants: Vec<ProviderGrantEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderGrantEntry {
    provider: QualifiedId,
    token: ProviderGrantToken,
}

impl fmt::Debug for ProviderGrantContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderGrantContext")
            .field("version", &self.version)
            .field("grants", &self.grants)
            .finish()
    }
}

impl fmt::Debug for ProviderGrantEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderGrantEntry")
            .field("provider", &self.provider)
            .field("token", &self.token)
            .finish()
    }
}

impl ProviderGrantContext {
    /// Validate the candidate wire constraints before provider selection:
    /// supported version, a nonempty bounded list, valid selectors and no
    /// repeated provider identities.
    pub fn validate(&self) -> Result<(), GrantError> {
        if self.version != 1 || self.grants.is_empty() || self.grants.len() > 64 {
            return Err(GrantError::Invalid);
        }
        let mut providers = std::collections::BTreeSet::new();
        for grant in &self.grants {
            if !valid_qualified(&grant.provider)
                || !providers.insert((&grant.provider.mesh, &grant.provider.id))
            {
                return Err(GrantError::Invalid);
            }
            // Deserialize validates the token encoding; recompute here to
            // ensure callers cannot bypass validation through future internal
            // constructors.
            token_hash(grant.token.expose_for_delivery())?;
        }
        Ok(())
    }

    /// Select the single grant addressed to this provider. The caller must
    /// still resolve and verify the token in this provider's local registry.
    pub fn token_for_provider(&self, provider: &QualifiedId) -> Result<&str, GrantError> {
        self.validate()?;
        let mut matches = self
            .grants
            .iter()
            .filter(|grant| &grant.provider == provider);
        let token = matches.next().ok_or(GrantError::Denied)?;
        if matches.next().is_some() {
            return Err(GrantError::Denied);
        }
        Ok(token.token.expose_for_delivery())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum EffectState {
    Pending,
    Completed { response: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectKey {
    controller: String,
    target_capability: String,
    target_generation: u64,
    request_or_delivery_id: String,
    effect_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectRecord {
    digest: [u8; 32],
    target: EffectTarget,
    grant_hash: [u8; 32],
    grant_revision: u64,
    state: EffectState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRecord {
    token_hash: [u8; 32],
    claims: ProviderGrantClaims,
    revoked_at_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderGrantSnapshot {
    format_version: u32,
    provider: QualifiedId,
    authorization_revision: u64,
    monotonic_epoch: String,
    grants: Vec<GrantRecord>,
    effects: Vec<(EffectKey, EffectRecord)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderGrantEnvelope {
    format_version: u32,
    checksum: String,
    snapshot: ProviderGrantSnapshot,
}

struct LoadedSnapshot {
    grants: BTreeMap<[u8; 32], GrantRecord>,
    effects: BTreeMap<EffectKey, EffectRecord>,
    authorization_revision: u64,
    monotonic_epoch: String,
}

/// Single-owner reference registry. Mutable access serializes issuance,
/// revocation, and effect admission. Persist the same transition atomically
/// before using this design for production effects.
#[derive(Debug)]
pub struct ProviderGrantRegistry {
    provider: QualifiedId,
    grants: BTreeMap<[u8; 32], GrantRecord>,
    effects: BTreeMap<EffectKey, EffectRecord>,
    authorization_revision: u64,
    monotonic_epoch: String,
    path: Option<PathBuf>,
    #[cfg(unix)]
    _lock: Option<File>,
    poisoned: Cell<bool>,
    #[cfg(test)]
    fail_after_rename_once: Cell<bool>,
}

impl ProviderGrantRegistry {
    pub fn new(provider: QualifiedId, authorization_revision: u64) -> Self {
        Self {
            provider,
            grants: BTreeMap::new(),
            effects: BTreeMap::new(),
            authorization_revision,
            monotonic_epoch: "volatile".into(),
            path: None,
            #[cfg(unix)]
            _lock: None,
            poisoned: Cell::new(false),
            #[cfg(test)]
            fail_after_rename_once: Cell::new(false),
        }
    }

    /// Open or create a private provider-grant journal. On Unix, opening the
    /// same path twice fails while the first writer remains alive. Reopened
    /// Pending effects are retained for explicit reconciliation, never rerun.
    pub fn open(
        path: impl AsRef<Path>,
        provider: QualifiedId,
        initial_revision: u64,
        monotonic_epoch: impl Into<String>,
    ) -> Result<Self, ProviderGrantJournalError> {
        let path = path.as_ref().to_path_buf();
        let monotonic_epoch = monotonic_epoch.into();
        if !valid_id(&monotonic_epoch) {
            return Err(ProviderGrantJournalError::Corrupt);
        }
        validate_parent(&path)?;
        #[cfg(unix)]
        let lock = open_lock(&path)?;
        let loaded = match open_file(&path) {
            Ok(file) => {
                validate_file(&file)?;
                let metadata = file.metadata()?;
                if metadata.len() > MAX_JOURNAL_BYTES {
                    return Err(ProviderGrantJournalError::Corrupt);
                }
                let mut bytes = Vec::with_capacity(metadata.len() as usize);
                file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_JOURNAL_BYTES {
                    return Err(ProviderGrantJournalError::Corrupt);
                }
                let envelope: ProviderGrantEnvelope = serde_json::from_slice(&bytes)
                    .map_err(|_| ProviderGrantJournalError::Corrupt)?;
                validate_snapshot(envelope, &provider)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => LoadedSnapshot {
                grants: BTreeMap::new(),
                effects: BTreeMap::new(),
                authorization_revision: initial_revision,
                monotonic_epoch: monotonic_epoch.clone(),
            },
            Err(error) => return Err(error.into()),
        };
        let mut registry = Self {
            provider,
            grants: loaded.grants,
            effects: loaded.effects,
            authorization_revision: loaded.authorization_revision,
            monotonic_epoch: loaded.monotonic_epoch.clone(),
            path: Some(path),
            #[cfg(unix)]
            _lock: Some(lock),
            poisoned: Cell::new(false),
            #[cfg(test)]
            fail_after_rename_once: Cell::new(false),
        };
        if loaded.monotonic_epoch != monotonic_epoch {
            // Monotonic ticks cannot be compared across boot epochs. Revoke all
            // outstanding grants and persist that fence before accepting use.
            let revision = registry
                .authorization_revision
                .checked_add(1)
                .ok_or(ProviderGrantJournalError::Corrupt)?;
            let mut revoked = registry.grants.clone();
            for record in revoked.values_mut() {
                if record.revoked_at_revision.is_none() {
                    record.revoked_at_revision = Some(revision);
                }
            }
            let effects = registry.effects.clone();
            registry
                .persist(&revoked, &effects, revision, &monotonic_epoch)
                .map_err(|_| {
                    ProviderGrantJournalError::Io(io::Error::other("persist epoch revocation"))
                })?;
            registry.grants = revoked;
            registry.authorization_revision = revision;
            registry.monotonic_epoch = monotonic_epoch;
        }
        Ok(registry)
    }

    pub fn issue(
        &mut self,
        claims: ProviderGrantClaims,
        current_revision: u64,
        now_ms: u64,
    ) -> Result<ProviderGrantToken, GrantError> {
        self.ensure_healthy()?;
        validate_claims(&claims, current_revision, now_ms)?;
        if claims.provider != self.provider {
            return Err(GrantError::Denied);
        }
        if current_revision != self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        let mut raw = [0u8; TOKEN_BYTES];
        fill_os_random(&mut raw).map_err(|_| GrantError::Unknown)?;
        let token = zeroize::Zeroizing::new(format!("{TOKEN_PREFIX}{}", base64url_encode(&raw)));
        raw.fill(0);
        let token_hash = token_hash(token.as_str())?;
        if self
            .grants
            .keys()
            .any(|existing| constant_time_eq(existing, &token_hash))
        {
            return Err(GrantError::Unknown);
        }
        let mut grants = self.grants.clone();
        grants.insert(
            token_hash,
            GrantRecord {
                token_hash,
                claims,
                revoked_at_revision: None,
            },
        );
        let effects = self.effects.clone();
        self.persist(
            &grants,
            &effects,
            self.authorization_revision,
            &self.monotonic_epoch,
        )?;
        self.grants = grants;
        Ok(ProviderGrantToken(token.to_string()))
    }

    pub fn advance_policy_revision(&mut self, new_revision: u64) -> Result<(), GrantError> {
        self.ensure_healthy()?;
        if new_revision <= self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        let grants = self.grants.clone();
        let effects = self.effects.clone();
        self.persist(&grants, &effects, new_revision, &self.monotonic_epoch)?;
        self.authorization_revision = new_revision;
        Ok(())
    }

    pub fn revoke(&mut self, token: &str, new_revision: u64) -> Result<(), GrantError> {
        self.ensure_healthy()?;
        if new_revision <= self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        let hash = token_hash(token)?;
        let key = self.find_key(&hash).ok_or(GrantError::Unknown)?;
        let record = self.grants.get(&key).ok_or(GrantError::Unknown)?;
        if record.revoked_at_revision.is_some() {
            return Err(GrantError::Unknown);
        }
        let mut grants = self.grants.clone();
        let record = grants.get_mut(&key).ok_or(GrantError::Unknown)?;
        record.revoked_at_revision = Some(new_revision);
        let effects = self.effects.clone();
        self.persist(&grants, &effects, new_revision, &self.monotonic_epoch)?;
        self.grants = grants;
        self.authorization_revision = new_revision;
        Ok(())
    }

    /// Resolve a bearer token to its provider-stored claims after checking the
    /// current authorization revision, expiry, revocation state, and provider
    /// audience. The caller must supply trusted provider time and revision;
    /// returned claims are trusted journal state, never token-carried claims.
    pub fn resolve_claims(
        &self,
        token: &str,
        authorization_revision: u64,
        now_ms: u64,
    ) -> Result<ProviderGrantClaims, GrantError> {
        self.ensure_healthy()?;
        if authorization_revision != self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        let hash = token_hash(token)?;
        let key = self.find_key(&hash).ok_or(GrantError::Denied)?;
        let record = self.grants.get(&key).ok_or(GrantError::Denied)?;
        if !constant_time_eq(&record.token_hash, &hash)
            || record.claims.provider != self.provider
            || record.claims.policy_revision != authorization_revision
            || record.revoked_at_revision.is_some()
        {
            return Err(GrantError::Denied);
        }
        validate_claims(&record.claims, authorization_revision, now_ms)?;
        Ok(record.claims.clone())
    }

    /// Validate exact trusted binding and atomically persist a Pending effect
    /// admission in this serialized reference store. Repeated exact requests
    /// return Pending; they must be reconciled and never automatically execute.
    pub fn admit_effect(
        &mut self,
        token: &str,
        expected: &ProviderGrantClaims,
        validation: EffectValidationContext<'_>,
        target: EffectTarget,
        admission: EffectAdmission,
    ) -> Result<EffectAdmissionOutcome, GrantError> {
        self.ensure_healthy()?;
        let hash = token_hash(token)?;
        let key = self.find_key(&hash).ok_or(GrantError::Denied)?;
        let record = self.grants.get(&key).ok_or(GrantError::Denied)?;
        if !constant_time_eq(&record.token_hash, &hash)
            || record.claims != *expected
            || record.claims.policy_revision != validation.authorization_revision
            || self.authorization_revision != validation.authorization_revision
        {
            return Err(GrantError::Denied);
        }
        if record.revoked_at_revision.is_some() {
            return Err(GrantError::Denied);
        }
        validate_claims(
            &record.claims,
            validation.authorization_revision,
            validation.now_ms,
        )?;
        if target.operation.is_empty()
            || target.operation != admission.target.operation
            || !record.claims.authorized_effects.contains(&target)
        {
            return Err(GrantError::Denied);
        }
        match (
            &target.object,
            validation
                .object_free_operations
                .iter()
                .any(|op| op == &target.operation),
        ) {
            (Some(object), _) if object.is_empty() => return Err(GrantError::Denied),
            (None, false) => return Err(GrantError::Denied),
            (Some(_), true) => return Err(GrantError::Denied),
            _ => {}
        }
        if target != admission.target
            || admission.controller != record.claims.controller
            || admission.target_capability != record.claims.target_capability
            || admission.target_generation != record.claims.target_generation
            || admission.request_or_delivery_id != record.claims.request_or_delivery_id
            || admission.effect_id.is_empty()
        {
            return Err(GrantError::Denied);
        }
        let key = EffectKey {
            controller: admission.controller,
            target_capability: admission.target_capability,
            target_generation: admission.target_generation,
            request_or_delivery_id: admission.request_or_delivery_id,
            effect_id: admission.effect_id,
        };
        if let Some(existing) = self.effects.get(&key) {
            return if existing.digest == admission.payload_sha256 && existing.target == target {
                match &existing.state {
                    EffectState::Pending => Ok(EffectAdmissionOutcome::Pending),
                    EffectState::Completed { response } => {
                        Ok(EffectAdmissionOutcome::Replay(response.clone()))
                    }
                }
            } else {
                Err(GrantError::Conflict)
            };
        }
        let mut effects = self.effects.clone();
        effects.insert(
            key,
            EffectRecord {
                digest: admission.payload_sha256,
                target,
                grant_hash: hash,
                grant_revision: record.claims.policy_revision,
                state: EffectState::Pending,
            },
        );
        let grants = self.grants.clone();
        self.persist(
            &grants,
            &effects,
            self.authorization_revision,
            &self.monotonic_epoch,
        )?;
        self.effects = effects;
        Ok(EffectAdmissionOutcome::Admitted)
    }

    /// Persist the terminal outcome for one already-admitted effect. Repeated
    /// completion must carry identical bytes; changing a committed result is a
    /// conflict. Callers must revalidate the current grant before exposing it.
    pub fn complete_effect(
        &mut self,
        token: &str,
        expected: &ProviderGrantClaims,
        admission: &EffectAdmission,
        response: &[u8],
    ) -> Result<(), GrantError> {
        self.ensure_healthy()?;
        let hash = token_hash(token)?;
        let grant_key = self.find_key(&hash).ok_or(GrantError::Denied)?;
        let grant = self.grants.get(&grant_key).ok_or(GrantError::Denied)?;
        if grant.claims != *expected
            || expected.provider != self.provider
            || admission.controller != expected.controller
            || admission.target_capability != expected.target_capability
            || admission.target_generation != expected.target_generation
            || admission.request_or_delivery_id != expected.request_or_delivery_id
            || !expected.authorized_effects.contains(&admission.target)
        {
            return Err(GrantError::Denied);
        }
        // Completion is permitted for an already-admitted effect even if its
        // grant was revoked afterward. Replaying or disclosing the result is
        // a separate path and always rechecks current grant validity.
        if response.is_empty() || response.len() > MAX_EFFECT_RESULT_BYTES {
            return Err(GrantError::Invalid);
        }
        let key = effect_key(admission);
        let existing = self.effects.get(&key).ok_or(GrantError::Unknown)?;
        if existing.digest != admission.payload_sha256
            || existing.target != admission.target
            || !constant_time_eq(&existing.grant_hash, &hash)
            || existing.grant_revision != expected.policy_revision
        {
            return Err(GrantError::Conflict);
        }
        self.complete_effect_state(&key, response)
    }

    /// Enumerate durable Pending effects for explicit downstream reconciliation.
    /// The caller must inspect the actual external effect and must never infer
    /// that Pending means safe to execute again.
    pub fn pending_effects(&self) -> Vec<PendingProviderEffect> {
        self.effects
            .iter()
            .filter(|(_, record)| matches!(record.state, EffectState::Pending))
            .map(|(key, record)| PendingProviderEffect {
                admission: EffectAdmission {
                    controller: key.controller.clone(),
                    target_capability: key.target_capability.clone(),
                    target_generation: key.target_generation,
                    request_or_delivery_id: key.request_or_delivery_id.clone(),
                    effect_id: key.effect_id.clone(),
                    target: record.target.clone(),
                    payload_sha256: record.digest,
                },
                target: record.target.clone(),
            })
            .collect()
    }

    /// Complete a previously admitted effect after downstream reconciliation,
    /// including after token loss or later grant revocation. The trusted caller
    /// supplies claims resolved from its durable dispatch state; this method
    /// binds them to the exact grant hash and Pending receipt persisted earlier.
    pub fn complete_reconciled_effect(
        &mut self,
        expected: &ProviderGrantClaims,
        admission: &EffectAdmission,
        response: &[u8],
    ) -> Result<(), GrantError> {
        self.ensure_healthy()?;
        if expected.provider != self.provider {
            return Err(GrantError::Denied);
        }
        if admission.controller != expected.controller
            || admission.target_capability != expected.target_capability
            || admission.target_generation != expected.target_generation
            || admission.request_or_delivery_id != expected.request_or_delivery_id
            || !expected.authorized_effects.contains(&admission.target)
        {
            return Err(GrantError::Denied);
        }
        let key = effect_key(admission);
        let record = self.effects.get(&key).ok_or(GrantError::Unknown)?;
        if record.digest != admission.payload_sha256
            || record.target != admission.target
            || record.grant_revision != expected.policy_revision
        {
            return Err(GrantError::Conflict);
        }
        let grant_key = self
            .find_key(&record.grant_hash)
            .ok_or(GrantError::Denied)?;
        let grant = self.grants.get(&grant_key).ok_or(GrantError::Denied)?;
        if grant.claims != *expected || !expected.authorized_effects.contains(&admission.target) {
            return Err(GrantError::Denied);
        }
        self.complete_effect_state(&key, response)
    }

    fn complete_effect_state(
        &mut self,
        key: &EffectKey,
        response: &[u8],
    ) -> Result<(), GrantError> {
        if response.is_empty() || response.len() > MAX_EFFECT_RESULT_BYTES {
            return Err(GrantError::Invalid);
        }
        let existing = self.effects.get(key).ok_or(GrantError::Unknown)?;
        match &existing.state {
            EffectState::Completed { response: prior } if prior == response => return Ok(()),
            EffectState::Completed { .. } => return Err(GrantError::Conflict),
            EffectState::Pending => {}
        }
        let mut effects = self.effects.clone();
        effects.get_mut(key).ok_or(GrantError::Unknown)?.state = EffectState::Completed {
            response: response.to_vec(),
        };
        let grants = self.grants.clone();
        self.persist(
            &grants,
            &effects,
            self.authorization_revision,
            &self.monotonic_epoch,
        )?;
        self.effects = effects;
        Ok(())
    }

    fn find_key(&self, expected: &[u8; 32]) -> Option<[u8; 32]> {
        self.grants
            .keys()
            .copied()
            .find(|candidate| constant_time_eq(candidate, expected))
    }

    fn persist(
        &self,
        grants: &BTreeMap<[u8; 32], GrantRecord>,
        effects: &BTreeMap<EffectKey, EffectRecord>,
        authorization_revision: u64,
        monotonic_epoch: &str,
    ) -> Result<(), GrantError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if grants.len() > MAX_GRANTS || effects.len() > MAX_EFFECTS {
            return Err(GrantError::Storage);
        }
        let snapshot = ProviderGrantSnapshot {
            format_version: JOURNAL_VERSION,
            provider: self.provider.clone(),
            authorization_revision,
            monotonic_epoch: monotonic_epoch.to_owned(),
            grants: grants.values().cloned().collect(),
            effects: effects
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        };
        let snapshot_bytes = serde_json::to_vec(&snapshot).map_err(|_| GrantError::Storage)?;
        let envelope = ProviderGrantEnvelope {
            format_version: JOURNAL_VERSION,
            checksum: checksum(&snapshot_bytes),
            snapshot,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|_| GrantError::Storage)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(GrantError::Storage);
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = JOURNAL_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".provider-grants-{}-{sequence}.tmp",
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
            fs::rename(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
            return Err(GrantError::Storage);
        }
        #[cfg(test)]
        if self.fail_after_rename_once.replace(false) {
            self.poisoned.set(true);
            return Err(GrantError::Storage);
        }
        if File::open(parent)
            .and_then(|directory| directory.sync_all())
            .is_err()
        {
            // Rename may already have made the new state visible. Continuing
            // with old memory would violate revocation/admission ordering.
            self.poisoned.set(true);
            return Err(GrantError::Storage);
        }
        Ok(())
    }

    fn ensure_healthy(&self) -> Result<(), GrantError> {
        if self.poisoned.get() {
            Err(GrantError::Storage)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectAdmissionOutcome {
    Admitted,
    Pending,
    Replay(Vec<u8>),
}

fn validate_claims(
    claims: &ProviderGrantClaims,
    revision: u64,
    now_ms: u64,
) -> Result<(), GrantError> {
    if claims.expires_at_ms <= now_ms {
        return Err(GrantError::Expired);
    }
    if claims.controller.is_empty()
        || claims.route.is_empty()
        || claims.protocol_method.is_empty()
        || claims.effective_scope.is_empty()
        || claims.target_capability.is_empty()
        || claims.dispatch_id.is_empty()
        || claims.manifest_revision.is_empty()
        || claims.process_instance.is_empty()
        || claims.request_or_delivery_id.is_empty()
        || claims.policy_decision_id.is_empty()
        || claims.target_generation == 0
        || claims.policy_revision != revision
        || claims.issued_at_ms > now_ms
        || claims.max_lifetime_ms == 0
        || claims.expires_at_ms.saturating_sub(claims.issued_at_ms) > claims.max_lifetime_ms
        || claims.expires_at_ms > claims.request_deadline_ms
        || claims.authorized_effects.is_empty()
        || claims.on_behalf_of_capability.is_some() != claims.on_behalf_of_generation.is_some()
        || claims.on_behalf_of_generation == Some(0)
        || !valid_qualified(&claims.provider)
        || claims
            .principal
            .as_ref()
            .is_some_and(|id| !valid_qualified(id))
        || claims
            .session
            .as_ref()
            .is_some_and(|id| !valid_qualified(id))
    {
        return if claims.policy_revision != revision {
            Err(GrantError::StaleRevision)
        } else {
            Err(GrantError::Invalid)
        };
    }
    Ok(())
}

fn valid_qualified(id: &QualifiedId) -> bool {
    valid_id(&id.mesh) && valid_id(&id.id)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn token_hash(token: &str) -> Result<[u8; 32], GrantError> {
    if !token.starts_with(TOKEN_PREFIX) {
        return Err(GrantError::Invalid);
    }
    let mut decoded = base64url_decode(&token[TOKEN_PREFIX.len()..]).ok_or(GrantError::Invalid)?;
    if decoded.len() != TOKEN_BYTES {
        return Err(GrantError::Invalid);
    }
    let mut hasher = Sha256::new();
    hasher.update(HASH_DOMAIN);
    hasher.update(&decoded);
    decoded.zeroize();
    Ok(hasher.finalize().into())
}

fn fill_os_random(bytes: &mut [u8]) -> std::io::Result<()> {
    aws_lc_rs::rand::fill(bytes)
        .map_err(|_| std::io::Error::other("secure random generation failed"))
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn checksum(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(JOURNAL_DOMAIN);
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn validate_snapshot(
    envelope: ProviderGrantEnvelope,
    expected_provider: &QualifiedId,
) -> Result<LoadedSnapshot, ProviderGrantJournalError> {
    if envelope.format_version != JOURNAL_VERSION
        || envelope.snapshot.format_version != JOURNAL_VERSION
        || &envelope.snapshot.provider != expected_provider
        || envelope.checksum.len() != 64
        || !envelope.checksum.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(ProviderGrantJournalError::Corrupt);
    }
    let snapshot_bytes =
        serde_json::to_vec(&envelope.snapshot).map_err(|_| ProviderGrantJournalError::Corrupt)?;
    let expected_checksum = checksum(&snapshot_bytes);
    if !constant_time_hex_eq(&envelope.checksum, &expected_checksum) {
        return Err(ProviderGrantJournalError::Corrupt);
    }
    if envelope.snapshot.grants.len() > MAX_GRANTS
        || envelope.snapshot.effects.len() > MAX_EFFECTS
        || !valid_id(&envelope.snapshot.monotonic_epoch)
    {
        return Err(ProviderGrantJournalError::Corrupt);
    }
    let revision = envelope.snapshot.authorization_revision;
    let mut grants = BTreeMap::new();
    for record in envelope.snapshot.grants {
        if record.claims.provider != *expected_provider
            || record.claims.policy_revision > revision
            || record.revoked_at_revision.is_some_and(|revoked| {
                revoked <= record.claims.policy_revision || revoked > revision
            })
            || validate_claims(
                &record.claims,
                record.claims.policy_revision,
                record.claims.issued_at_ms,
            )
            .is_err()
            || grants.insert(record.token_hash, record).is_some()
        {
            return Err(ProviderGrantJournalError::Corrupt);
        }
    }
    let mut effects = BTreeMap::new();
    for (key, record) in envelope.snapshot.effects {
        let grant = grants
            .iter()
            .find(|(hash, _)| constant_time_eq(hash, &record.grant_hash))
            .map(|(_, grant)| grant)
            .ok_or(ProviderGrantJournalError::Corrupt)?;
        if record.grant_revision != grant.claims.policy_revision
            || key.controller != grant.claims.controller
            || key.target_capability != grant.claims.target_capability
            || key.target_generation != grant.claims.target_generation
            || key.request_or_delivery_id != grant.claims.request_or_delivery_id
            || !grant.claims.authorized_effects.contains(&record.target)
        {
            return Err(ProviderGrantJournalError::Corrupt);
        }
        if !valid_effect_key(&key)
            || matches!(&record.state, EffectState::Completed { response } if response.is_empty() || response.len() > MAX_EFFECT_RESULT_BYTES)
            || effects.insert(key, record).is_some()
        {
            return Err(ProviderGrantJournalError::Corrupt);
        }
    }
    Ok(LoadedSnapshot {
        grants,
        effects,
        authorization_revision: revision,
        monotonic_epoch: envelope.snapshot.monotonic_epoch,
    })
}

fn constant_time_hex_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn valid_effect_key(key: &EffectKey) -> bool {
    valid_id(&key.controller)
        && valid_id(&key.target_capability)
        && key.target_generation > 0
        && valid_id(&key.request_or_delivery_id)
        && valid_id(&key.effect_id)
}

fn effect_key(admission: &EffectAdmission) -> EffectKey {
    EffectKey {
        controller: admission.controller.clone(),
        target_capability: admission.target_capability.clone(),
        target_generation: admission.target_generation,
        request_or_delivery_id: admission.request_or_delivery_id.clone(),
        effect_id: admission.effect_id.clone(),
    }
}

fn validate_parent(path: &Path) -> Result<(), ProviderGrantJournalError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(ProviderGrantJournalError::Unsafe);
    }
    #[cfg(unix)]
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(ProviderGrantJournalError::Unsafe);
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

#[cfg(unix)]
fn validate_file(file: &File) -> Result<(), ProviderGrantJournalError> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(ProviderGrantJournalError::Unsafe);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_file(_file: &File) -> Result<(), ProviderGrantJournalError> {
    Ok(())
}

#[cfg(unix)]
fn open_lock(path: &Path) -> Result<File, ProviderGrantJournalError> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".lock");
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(ProviderGrantJournalError::Unsafe);
    }
    // SAFETY: the file owns the descriptor; flock takes no pointers.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(ProviderGrantJournalError::Io(io::Error::last_os_error()));
    }
    Ok(file)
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
    let mut bits = 0u8;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    (bits == 2 && accumulator == 0 && output.len() == TOKEN_BYTES).then_some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn journal_path() -> (PathBuf, PathBuf) {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "ozma-provider-grant-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        fs::set_permissions(
            &directory,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        (directory.clone(), directory.join("grants-v1.json"))
    }

    fn provider() -> QualifiedId {
        claims().provider
    }

    fn claims() -> ProviderGrantClaims {
        ProviderGrantClaims {
            controller: "controller-a".into(),
            provider: QualifiedId {
                mesh: "mesh-a".into(),
                id: "provider-a".into(),
            },
            route: "storage.write".into(),
            protocol_method: "rpc".into(),
            effective_scope: "write".into(),
            principal: Some(QualifiedId {
                mesh: "mesh-a".into(),
                id: "user-a".into(),
            }),
            session: Some(QualifiedId {
                mesh: "mesh-a".into(),
                id: "session-a".into(),
            }),
            on_behalf_of_capability: None,
            on_behalf_of_generation: None,
            target_capability: "cap-a".into(),
            target_generation: 3,
            dispatch_id: "dispatch-a".into(),
            manifest_revision: "manifest-a".into(),
            process_instance: "process-a".into(),
            request_or_delivery_id: "request-a".into(),
            request_deadline_ms: 200,
            policy_decision_id: "decision-a".into(),
            policy_revision: 7,
            authorized_effects: [EffectTarget {
                operation: "put".into(),
                object: Some("item-a".into()),
            }]
            .into(),
            issued_at_ms: 100,
            expires_at_ms: 200,
            max_lifetime_ms: 100,
        }
    }

    fn admission(claims: &ProviderGrantClaims) -> EffectAdmission {
        EffectAdmission {
            controller: claims.controller.clone(),
            target_capability: claims.target_capability.clone(),
            target_generation: claims.target_generation,
            request_or_delivery_id: claims.request_or_delivery_id.clone(),
            effect_id: "effect-a".into(),
            target: EffectTarget {
                operation: "put".into(),
                object: Some("item-a".into()),
            },
            payload_sha256: [9; 32],
        }
    }

    fn validation(now_ms: u64) -> EffectValidationContext<'static> {
        EffectValidationContext {
            authorization_revision: 7,
            now_ms,
            object_free_operations: &[],
        }
    }

    #[test]
    fn opaque_token_binds_claims_and_records_pending_before_effect() {
        let mut registry = ProviderGrantRegistry::new(claims().provider.clone(), 7);
        let claims = claims();
        let token = registry.issue(claims.clone(), 7, 100).unwrap();
        assert!(token.expose_for_delivery().starts_with("pg1_"));
        assert_eq!(token.expose_for_delivery().len(), 47);
        assert!(format!("{token:?}").contains("REDACTED"));
        let effect = admission(&claims);
        registry
            .admit_effect(
                token.expose_for_delivery(),
                &claims,
                validation(100),
                effect.target.clone(),
                effect.clone(),
            )
            .unwrap();
        assert_eq!(
            registry.admit_effect(
                token.expose_for_delivery(),
                &claims,
                validation(100),
                effect.target.clone(),
                effect.clone()
            ),
            Ok(EffectAdmissionOutcome::Pending)
        );
        let mut changed = effect;
        changed.payload_sha256 = [8; 32];
        assert_eq!(
            registry.admit_effect(
                token.expose_for_delivery(),
                &claims,
                validation(100),
                changed.target.clone(),
                changed
            ),
            Err(GrantError::Conflict)
        );
    }

    #[test]
    fn provider_resolves_claims_only_from_live_audience_bound_journal_state() {
        let claims = claims();
        let mut registry = ProviderGrantRegistry::new(claims.provider.clone(), 7);
        let token = registry.issue(claims.clone(), 7, 100).unwrap();
        assert_eq!(
            registry
                .resolve_claims(token.expose_for_delivery(), 7, 150)
                .unwrap(),
            claims
        );
        assert_eq!(
            registry.resolve_claims(token.expose_for_delivery(), 8, 150),
            Err(GrantError::StaleRevision)
        );
        assert_eq!(
            registry.resolve_claims(token.expose_for_delivery(), 7, 201),
            Err(GrantError::Expired)
        );
        let other_provider = QualifiedId {
            mesh: "mesh-a".into(),
            id: "other-provider".into(),
        };
        let wrong_audience = ProviderGrantRegistry::new(other_provider, 7);
        assert_eq!(
            wrong_audience.resolve_claims(token.expose_for_delivery(), 7, 150),
            Err(GrantError::Denied)
        );
        registry.revoke(token.expose_for_delivery(), 8).unwrap();
        assert_eq!(
            registry.resolve_claims(token.expose_for_delivery(), 8, 150),
            Err(GrantError::Denied)
        );
    }

    #[test]
    fn a44_provider_grant_wire_selection_matches_candidate_golden_cases() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/a4-provider-grant-context-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["source_sdk_commit"], "89695df");
        let cases = &vector["cases"];
        let context: ProviderGrantContext = serde_json::from_value(cases["valid"].clone()).unwrap();
        context.validate().unwrap();
        let provider: QualifiedId = serde_json::from_value(cases["provider"].clone()).unwrap();
        let token = context.token_for_provider(&provider).unwrap();
        assert_eq!(token, "pg1_AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE");
        assert!(!format!("{context:?}").contains(token));
        assert!(serde_json::from_value::<ProviderGrantContext>(serde_json::Value::Null).is_err());

        let mut wrong_domain_token = cases["valid"].clone();
        wrong_domain_token["grants"][1]["token"] =
            serde_json::Value::String("ozc1_AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into());
        assert!(serde_json::from_value::<ProviderGrantContext>(wrong_domain_token).is_err());

        // The candidate token and provider selector are only a transport
        // shape. Without provider-local trusted journal state they grant no
        // effect authority.
        let empty = ProviderGrantRegistry::new(provider.clone(), 7);
        assert_eq!(empty.resolve_claims(token, 7, 100), Err(GrantError::Denied));

        for case in cases["invalid"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let grant = case["grant"].clone();
            match name {
                "unsupported version" | "empty grants" | "duplicate audience" => {
                    let parsed: ProviderGrantContext = serde_json::from_value(grant).unwrap();
                    assert_eq!(parsed.validate(), Err(GrantError::Invalid), "{name}");
                }
                "short token" | "noncanonical token encoding" => {
                    assert!(
                        serde_json::from_value::<ProviderGrantContext>(grant).is_err(),
                        "{name}"
                    );
                }
                "missing audience" | "wrong audience" => {
                    let parsed: ProviderGrantContext = serde_json::from_value(grant).unwrap();
                    assert!(parsed.validate().is_ok(), "{name}");
                    assert_eq!(
                        parsed.token_for_provider(&provider),
                        Err(GrantError::Denied),
                        "{name}"
                    );
                }
                other => panic!("unreviewed A44 vector case {other}"),
            }
        }
    }

    #[test]
    fn rejects_misbinding_expiry_revocation_and_stale_policy() {
        let mut registry = ProviderGrantRegistry::new(claims().provider.clone(), 7);
        let claims = claims();
        let token = registry.issue(claims.clone(), 7, 100).unwrap();
        let mut wrong = claims.clone();
        wrong.process_instance = "other".into();
        let effect = admission(&claims);
        assert_eq!(
            registry.admit_effect(
                token.expose_for_delivery(),
                &wrong,
                validation(100),
                effect.target.clone(),
                effect.clone()
            ),
            Err(GrantError::Denied)
        );
        assert_eq!(
            registry.admit_effect(
                token.expose_for_delivery(),
                &claims,
                validation(200),
                effect.target.clone(),
                effect.clone()
            ),
            Err(GrantError::Expired)
        );
        registry.revoke(token.expose_for_delivery(), 8).unwrap();
        assert_eq!(
            registry.admit_effect(
                token.expose_for_delivery(),
                &claims,
                validation(100),
                effect.target.clone(),
                effect
            ),
            Err(GrantError::Denied)
        );
    }

    #[test]
    fn reopened_pending_effect_can_be_completed_after_revocation_without_token() {
        let (directory, path) = journal_path();
        let claims = claims();
        let effect = admission(&claims);
        {
            let mut registry =
                ProviderGrantRegistry::open(&path, claims.provider.clone(), 7, "boot-a").unwrap();
            let token = registry.issue(claims.clone(), 7, 100).unwrap();
            registry
                .admit_effect(
                    token.expose_for_delivery(),
                    &claims,
                    validation(100),
                    effect.target.clone(),
                    effect.clone(),
                )
                .unwrap();
            registry.revoke(token.expose_for_delivery(), 8).unwrap();
        }
        {
            let mut registry =
                ProviderGrantRegistry::open(&path, claims.provider.clone(), 8, "boot-a").unwrap();
            let pending = registry.pending_effects();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].admission, effect);
            let mut wrong = claims.clone();
            wrong.process_instance = "wrong-process".into();
            assert_eq!(
                registry.complete_reconciled_effect(&wrong, &pending[0].admission, b"committed"),
                Err(GrantError::Denied)
            );
            registry
                .complete_reconciled_effect(&claims, &pending[0].admission, b"committed")
                .unwrap();
            assert!(registry.pending_effects().is_empty());
        }
        let reopened = ProviderGrantRegistry::open(&path, claims.provider, 8, "boot-a").unwrap();
        assert!(reopened.pending_effects().is_empty());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn token_is_canonical_and_object_free_rules_are_explicit() {
        assert!(token_hash("pg1_short").is_err());
        let mut registry = ProviderGrantRegistry::new(claims().provider.clone(), 7);
        let claims = claims();
        let token = registry.issue(claims.clone(), 7, 100).unwrap();
        let mut effect = admission(&claims);
        effect.target.object = None;
        assert_eq!(
            registry.admit_effect(
                token.expose_for_delivery(),
                &claims,
                validation(100),
                effect.target.clone(),
                effect
            ),
            Err(GrantError::Denied)
        );
    }

    #[test]
    fn durable_reopen_pending_revocation_and_receipt_replay() {
        let (directory, path) = journal_path();
        let claims = claims();
        let effect = admission(&claims);
        let token = {
            let mut registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
            let token = registry.issue(claims.clone(), 7, 100).unwrap();
            registry
                .admit_effect(
                    token.expose_for_delivery(),
                    &claims,
                    validation(100),
                    effect.target.clone(),
                    effect.clone(),
                )
                .unwrap();
            token
        };
        let bytes = fs::read(&path).unwrap();
        assert!(!bytes
            .windows(token.expose_for_delivery().len())
            .any(|window| window == token.expose_for_delivery().as_bytes()));
        {
            let mut registry =
                ProviderGrantRegistry::open(&path, provider(), 99, "boot-a").unwrap();
            assert_eq!(
                registry
                    .admit_effect(
                        token.expose_for_delivery(),
                        &claims,
                        validation(100),
                        effect.target.clone(),
                        effect.clone(),
                    )
                    .unwrap(),
                EffectAdmissionOutcome::Pending
            );
            registry.revoke(token.expose_for_delivery(), 8).unwrap();
            // An effect admitted before revocation may finish and be recorded.
            registry
                .complete_effect(
                    token.expose_for_delivery(),
                    &claims,
                    &effect,
                    b"committed-result",
                )
                .unwrap();
        }
        {
            let mut registry = ProviderGrantRegistry::open(&path, provider(), 0, "boot-a").unwrap();
            assert_eq!(
                registry.admit_effect(
                    token.expose_for_delivery(),
                    &claims,
                    validation(100),
                    effect.target.clone(),
                    effect.clone(),
                ),
                Err(GrantError::Denied)
            );
            let mut renewed_claims = claims.clone();
            renewed_claims.policy_revision = 8;
            renewed_claims.policy_decision_id = "decision-b".into();
            let renewed = registry.issue(renewed_claims.clone(), 8, 100).unwrap();
            assert_eq!(
                registry
                    .admit_effect(
                        renewed.expose_for_delivery(),
                        &renewed_claims,
                        EffectValidationContext {
                            authorization_revision: 8,
                            now_ms: 100,
                            object_free_operations: &[],
                        },
                        effect.target.clone(),
                        effect.clone(),
                    )
                    .unwrap(),
                EffectAdmissionOutcome::Replay(b"committed-result".to_vec())
            );
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_rejects_corruption_and_excludes_second_writer() {
        let (directory, path) = journal_path();
        let registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
        #[cfg(unix)]
        assert!(ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").is_err());
        drop(registry);
        let mut registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
        let _token = registry.issue(claims(), 7, 100).unwrap();
        drop(registry);
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        envelope["checksum"] = serde_json::Value::String("0".repeat(64));
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(
            ProviderGrantRegistry::open(&path, provider(), 7, "boot-a"),
            Err(ProviderGrantJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn journal_rejects_checksum_valid_misbound_effect_receipt() {
        let (directory, path) = journal_path();
        let claims = claims();
        let effect = admission(&claims);
        let token = {
            let mut registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
            let token = registry.issue(claims.clone(), 7, 100).unwrap();
            registry
                .admit_effect(
                    token.expose_for_delivery(),
                    &claims,
                    validation(100),
                    effect.target.clone(),
                    effect,
                )
                .unwrap();
            token
        };
        drop(token);
        let mut envelope: ProviderGrantEnvelope =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        envelope.snapshot.effects[0].0.controller = "controller-other".into();
        let snapshot_bytes = serde_json::to_vec(&envelope.snapshot).unwrap();
        envelope.checksum = checksum(&snapshot_bytes);
        fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        assert!(matches!(
            ProviderGrantRegistry::open(&path, provider(), 7, "boot-a"),
            Err(ProviderGrantJournalError::Corrupt)
        ));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn changed_monotonic_epoch_revokes_all_persisted_grants() {
        let (directory, path) = journal_path();
        let claims = claims();
        let token = {
            let mut registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
            registry.issue(claims.clone(), 7, 100).unwrap()
        };
        let registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-b").unwrap();
        assert_eq!(registry.authorization_revision, 8);
        assert!(registry
            .find_key(&token_hash(token.expose_for_delivery()).unwrap())
            .is_some());
        assert!(registry
            .grants
            .values()
            .all(|record| record.revoked_at_revision == Some(8)));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn post_rename_sync_failure_poison_blocks_stale_memory() {
        let (directory, path) = journal_path();
        let mut registry = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
        registry.fail_after_rename_once.set(true);
        assert!(matches!(
            registry.issue(claims(), 7, 100),
            Err(GrantError::Storage)
        ));
        assert!(matches!(
            registry.advance_policy_revision(8),
            Err(GrantError::Storage)
        ));
        drop(registry);
        let reopened = ProviderGrantRegistry::open(&path, provider(), 7, "boot-a").unwrap();
        assert_eq!(reopened.authorization_revision, 7);
        fs::remove_dir_all(directory).unwrap();
    }
}
