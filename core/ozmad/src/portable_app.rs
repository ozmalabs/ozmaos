//! Portable-app manifest validation and host capability negotiation.
//!
//! A manifest describes what an app needs; it does not grant authority. A
//! trusted host must still bind an accepted manifest to an authenticated
//! instance/session and apply policy before exposing any operation.

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65};
#[cfg(test)]
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ozmaos_session_contracts::SessionLogLimits;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const PORTABLE_APP_MANIFEST_VERSION: u32 = 1;
pub const PRIVATE_SETTINGS_CAPABILITY: &str = "org.ozma.app.settings.private";
pub const MAX_APP_LOG_BYTES: usize = 1_048_576;
pub const MAX_APP_SETTING_BYTES: usize = 1_048_576;
pub const MAX_SIGNED_MANIFEST_BYTES: usize = 1_048_576;
#[cfg(test)]
const SIGNED_MANIFEST_DOMAIN: &[u8] = b"ozma-portable-app-manifest-v1\0";
#[cfg(test)]
const REUSABLE_MANIFEST_DOMAIN: &[u8] = b"ozma-portable-app-manifest-v2\0";
const ML_DSA_MANIFEST_DOMAIN: &[u8] = b"OZMAOS-PORTABLE-APP-MANIFEST\0v3\0";
const ML_DSA_MANIFEST_PROFILE_ID: &str = "portable-app-manifest-v3";
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
const REPLAY_JOURNAL_VERSION: u32 = 1;
const MAX_REPLAY_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;
#[cfg(test)]
const MAX_REPLAY_CAPACITY: usize = 16_384;
const MAX_ML_DSA_REPLAY_CAPACITY: usize = 1_024;
static REPLAY_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Development/model-only envelope. The verifier key must be pinned by the
/// caller; successful verification does not grant capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifestEnvelope {
    pub envelope_version: u32,
    pub app_id: String,
    pub executable_sha256: [u8; 32],
    pub signer_fingerprint: [u8; 32],
    pub nonce: [u8; 32],
    pub manifest_bytes: Vec<u8>,
    pub signature: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
}

/// Explicit publisher trust. Root-owned runtime catalogs accept ML-DSA-65 only.
#[derive(Debug, Clone)]
pub enum ManifestTrustKey {
    #[cfg(test)]
    Ed25519(VerifyingKey),
    MlDsa65(Vec<u8>),
}

impl ManifestTrustKey {
    pub fn from_algorithm_hex(
        algorithm: &str,
        public_key_hex: &str,
    ) -> Result<Self, ManifestError> {
        match algorithm {
            "ml-dsa-65-v1" => {
                let key = decode_public_key::<ML_DSA_65_PUBLIC_KEY_BYTES>(public_key_hex)?;
                Ok(Self::MlDsa65(key.to_vec()))
            }
            _ => Err(ManifestError::UnknownSigner),
        }
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            #[cfg(test)]
            Self::Ed25519(_) => "ed25519-v1",
            Self::MlDsa65(_) => "ml-dsa-65-v1",
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        match self {
            #[cfg(test)]
            Self::Ed25519(key) => Sha256::digest(key.as_bytes()).into(),
            Self::MlDsa65(key) => Sha256::digest(key).into(),
        }
    }

    pub fn key_id(&self) -> Option<String> {
        match self {
            #[cfg(test)]
            Self::Ed25519(_) => None,
            Self::MlDsa65(key) => Some(format!("portable-app-{:x}", Sha256::digest(key))),
        }
    }

    fn verify(&self, envelope: &SignedManifestEnvelope) -> Result<(), ManifestError> {
        match self {
            #[cfg(test)]
            Self::Ed25519(key)
                if envelope.envelope_version == 1 || envelope.envelope_version == 2 =>
            {
                if envelope.signature_algorithm.is_some()
                    || envelope.signer_key_id.is_some()
                    || envelope.signature.len() != 64
                {
                    return Err(ManifestError::InvalidSignature);
                }
                let signature: [u8; 64] = envelope
                    .signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| ManifestError::InvalidSignature)?;
                key.verify_strict(
                    &envelope.signed_message(),
                    &Signature::from_bytes(&signature),
                )
                .map_err(|_| ManifestError::InvalidSignature)
            }
            Self::MlDsa65(key) if envelope.envelope_version == 3 => {
                let expected_key_id = format!("portable-app-{:x}", Sha256::digest(key));
                if key.len() != ML_DSA_65_PUBLIC_KEY_BYTES
                    || envelope.signature_algorithm.as_deref() != Some("ml-dsa-65-v1")
                    || envelope.signer_key_id.as_deref() != Some(expected_key_id.as_str())
                    || envelope.signature.len() != ML_DSA_65_SIGNATURE_BYTES
                {
                    return Err(ManifestError::InvalidSignature);
                }
                UnparsedPublicKey::new(&ML_DSA_65, key)
                    .verify(&envelope.signed_message(), &envelope.signature)
                    .map_err(|_| ManifestError::InvalidSignature)
            }
            _ => Err(ManifestError::UnknownSigner),
        }
    }
}

#[cfg(test)]
impl From<VerifyingKey> for ManifestTrustKey {
    fn from(value: VerifyingKey) -> Self {
        Self::Ed25519(value)
    }
}

#[cfg(test)]
impl From<&VerifyingKey> for ManifestTrustKey {
    fn from(value: &VerifyingKey) -> Self {
        Self::Ed25519(*value)
    }
}

fn decode_public_key<const N: usize>(value: &str) -> Result<[u8; N], ManifestError> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ManifestError::UnknownSigner);
    }
    let mut key = [0u8; N];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| ManifestError::UnknownSigner)?;
    }
    Ok(key)
}

/// Presentation claim for a launch challenge. This is not a cryptographic
/// proof: the trusted host must independently provide the expected nonce and
/// compare it during verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestChallengeProof {
    pub nonce: [u8; 32],
    pub manifest_sha256: [u8; 32],
}

impl ManifestChallengeProof {
    pub fn for_host_challenge(envelope: &SignedManifestEnvelope, nonce: [u8; 32]) -> Self {
        Self {
            nonce,
            manifest_sha256: Sha256::digest(envelope.signed_manifest_identity()).into(),
        }
    }
}

/// Bounded one-shot challenge tracker. `with_capacity` is process-local;
/// `open_durable` persists verified envelopes under a single-writer lock.
/// In either mode, a verified nonce is consumed before capability negotiation,
/// including when negotiation then denies a request.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    consumed: BTreeSet<[u8; 32]>,
    capacity: usize,
    durable: Option<DurableReplayJournal>,
}

#[derive(Debug)]
struct DurableReplayJournal {
    path: PathBuf,
    owner_uid: u32,
    signer_fingerprint: [u8; 32],
    accepted: BTreeMap<[u8; 32], SignedManifestEnvelope>,
    poisoned: bool,
    _lock: File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedReplayJournal {
    version: u32,
    signer_fingerprint: [u8; 32],
    accepted: Vec<SignedManifestEnvelope>,
}

impl ReplayGuard {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            consumed: BTreeSet::new(),
            capacity,
            durable: None,
        }
    }

    /// Open a private, bounded replay journal tied to one pinned signer.
    /// Every previously accepted envelope is reverified on reopen so edits to
    /// its signer, nonce, manifest, or signature fail closed. The journal is
    /// durable across process crashes only and does not protect against a
    /// privileged owner rolling back the entire file.
    #[cfg(test)]
    pub fn open_durable(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        pinned_signer: &VerifyingKey,
        capacity: usize,
    ) -> Result<Self, ManifestError> {
        Self::open_durable_with_trust(
            path,
            owner_uid,
            &ManifestTrustKey::Ed25519(*pinned_signer),
            capacity,
        )
    }

    /// Open a replay journal with an algorithm-tagged publisher trust key.
    /// ML-DSA has a lower accepted-envelope capacity because its larger
    /// signatures consume more of the bounded JSON journal file.
    pub fn open_durable_with_trust(
        path: impl Into<PathBuf>,
        owner_uid: u32,
        pinned_signer: &ManifestTrustKey,
        capacity: usize,
    ) -> Result<Self, ManifestError> {
        let max_capacity = match pinned_signer {
            #[cfg(test)]
            ManifestTrustKey::Ed25519(_) => MAX_REPLAY_CAPACITY,
            ManifestTrustKey::MlDsa65(_) => MAX_ML_DSA_REPLAY_CAPACITY,
        };
        if capacity == 0 || capacity > max_capacity {
            return Err(ManifestError::ReplayGuardFull);
        }
        let path = path.into();
        validate_replay_parent(&path, owner_uid)?;
        let lock_path = path.with_extension("replay.lock");
        let lock = open_replay_lock(&lock_path, owner_uid)?;
        let signer_fingerprint = pinned_signer.fingerprint();
        let accepted = match read_replay_journal(&path, owner_uid)? {
            Some(state) => {
                if state.signer_fingerprint != signer_fingerprint {
                    return Err(ManifestError::ReplayGuardSignerMismatch);
                }
                if state.version != REPLAY_JOURNAL_VERSION || state.accepted.len() > capacity {
                    return Err(ManifestError::ReplayGuardUnavailable);
                }
                let mut accepted = BTreeMap::new();
                for envelope in state.accepted {
                    verify_persisted_envelope(&envelope, pinned_signer, &signer_fingerprint)?;
                    if accepted.insert(envelope.nonce, envelope).is_some() {
                        return Err(ManifestError::ReplayGuardUnavailable);
                    }
                }
                accepted
            }
            None => BTreeMap::new(),
        };
        let consumed = accepted.keys().copied().collect();
        let guard = Self {
            consumed,
            capacity,
            durable: Some(DurableReplayJournal {
                path,
                owner_uid,
                signer_fingerprint,
                accepted,
                poisoned: false,
                _lock: lock,
            }),
        };
        if guard
            .durable
            .as_ref()
            .is_some_and(|journal| !journal.path.exists())
        {
            guard.persist_replay_state(BTreeMap::new())?;
        }
        Ok(guard)
    }

    fn consume(
        &mut self,
        envelope: &SignedManifestEnvelope,
        signer_fingerprint: [u8; 32],
    ) -> Result<(), ManifestError> {
        if self.consumed.contains(&envelope.nonce) {
            return Err(ManifestError::Replay);
        }
        if self.consumed.len() >= self.capacity {
            return Err(ManifestError::ReplayGuardFull);
        }
        if let Some(journal) = &self.durable {
            if journal.poisoned {
                return Err(ManifestError::ReplayGuardUnavailable);
            }
            if journal.signer_fingerprint != signer_fingerprint {
                return Err(ManifestError::ReplayGuardSignerMismatch);
            }
            let mut next = journal.accepted.clone();
            next.insert(envelope.nonce, envelope.clone());
            if let Err(error) = self.persist_replay_state(next.clone()) {
                if let Some(journal) = &mut self.durable {
                    journal.poisoned = true;
                }
                return Err(error);
            }
            if let Some(journal) = &mut self.durable {
                journal.accepted = next;
            }
        }
        self.consumed.insert(envelope.nonce);
        Ok(())
    }

    fn persist_replay_state(
        &self,
        accepted: BTreeMap<[u8; 32], SignedManifestEnvelope>,
    ) -> Result<(), ManifestError> {
        let Some(journal) = &self.durable else {
            return Err(ManifestError::ReplayGuardUnavailable);
        };
        let state = PersistedReplayJournal {
            version: REPLAY_JOURNAL_VERSION,
            signer_fingerprint: journal.signer_fingerprint,
            accepted: accepted.into_values().collect(),
        };
        let bytes =
            serde_json::to_vec(&state).map_err(|_| ManifestError::ReplayGuardUnavailable)?;
        if bytes.len() as u64 > MAX_REPLAY_JOURNAL_BYTES {
            return Err(ManifestError::ReplayGuardFull);
        }
        validate_replay_parent(&journal.path, journal.owner_uid)?;
        let parent = journal.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = REPLAY_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut temp = journal.path.as_os_str().to_os_string();
        temp.push(format!(".tmp-{}-{sequence}", std::process::id()));
        let temp_path = PathBuf::from(temp);
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let result = (|| -> io::Result<()> {
            let mut file = options.open(&temp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temp_path, &journal.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result.map_err(|_| ManifestError::ReplayGuardUnavailable)
    }
}

impl SignedManifestEnvelope {
    /// Sign installation metadata once. Version 2 deliberately has no launch
    /// nonce in its signature; a fresh host challenge is supplied separately
    /// through `verify_reusable_and_negotiate`. V1 remains supported for
    /// callers migrating from nonce-per-signature envelopes.
    #[cfg(test)]
    pub fn sign_reusable_for_development(
        manifest: &PortableAppManifest,
        executable_sha256: [u8; 32],
        key: &SigningKey,
    ) -> Result<Self, ManifestError> {
        manifest.validate()?;
        let manifest_bytes = canonical_manifest_bytes(manifest)?;
        let verifying_key = key.verifying_key();
        let signer_fingerprint: [u8; 32] = Sha256::digest(verifying_key.as_bytes()).into();
        let mut envelope = Self {
            envelope_version: 2,
            app_id: manifest.app_id.clone(),
            executable_sha256,
            signer_fingerprint,
            nonce: [0; 32],
            manifest_bytes,
            signature: vec![0; 64],
            signature_algorithm: None,
            signer_key_id: None,
        };
        envelope.signature = key.sign(&envelope.signed_message()).to_bytes().to_vec();
        Ok(envelope)
    }

    /// Sign reusable installation metadata with ML-DSA-65. The returned
    /// public key is stored in the root-owned catalog under its explicit
    /// `ml-dsa-65-v1` algorithm selector.
    pub fn sign_reusable_ml_dsa65_for_development(
        manifest: &PortableAppManifest,
        executable_sha256: [u8; 32],
        key: &PqdsaKeyPair,
    ) -> Result<Self, ManifestError> {
        manifest.validate()?;
        let manifest_bytes = canonical_manifest_bytes(manifest)?;
        let public_key = key.public_key().as_ref();
        let mut envelope = Self {
            envelope_version: 3,
            app_id: manifest.app_id.clone(),
            executable_sha256,
            signer_fingerprint: Sha256::digest(public_key).into(),
            nonce: [0; 32],
            manifest_bytes,
            signature: vec![0; ML_DSA_65_SIGNATURE_BYTES],
            signature_algorithm: Some("ml-dsa-65-v1".into()),
            signer_key_id: Some(format!("portable-app-{:x}", Sha256::digest(public_key))),
        };
        key.sign(&envelope.signed_message(), &mut envelope.signature)
            .map_err(|_| ManifestError::InvalidSignature)?;
        Ok(envelope)
    }

    /// Verify a reusable v2 installation against a host-generated, one-shot
    /// challenge. `proof.manifest_sha256` binds the challenge to these exact
    /// signed bytes; the challenge itself is consumed durably before
    /// negotiation, including on policy denial.
    #[cfg(test)]
    pub fn verify_reusable_and_negotiate(
        &self,
        executable_sha256: [u8; 32],
        proof: ManifestChallengeProof,
        expected_host_nonce: [u8; 32],
        pinned_signer: &VerifyingKey,
        host: &HostCapabilities,
        replay_guard: &mut ReplayGuard,
    ) -> Result<NegotiatedCapabilities, ManifestError> {
        self.verify_reusable_and_negotiate_with_trust(
            executable_sha256,
            proof,
            expected_host_nonce,
            &ManifestTrustKey::Ed25519(*pinned_signer),
            host,
            replay_guard,
        )
    }

    pub fn verify_reusable_and_negotiate_with_trust(
        &self,
        executable_sha256: [u8; 32],
        proof: ManifestChallengeProof,
        expected_host_nonce: [u8; 32],
        pinned_signer: &ManifestTrustKey,
        host: &HostCapabilities,
        replay_guard: &mut ReplayGuard,
    ) -> Result<NegotiatedCapabilities, ManifestError> {
        #[cfg(test)]
        let supported_version = matches!(self.envelope_version, 2 | 3);
        #[cfg(not(test))]
        let supported_version = self.envelope_version == 3;
        if !supported_version || self.nonce != [0; 32] {
            return Err(ManifestError::UnsupportedEnvelopeVersion);
        }
        let manifest_sha256: [u8; 32] = Sha256::digest(self.signed_manifest_identity()).into();
        if proof.nonce == [0; 32]
            || proof.nonce != expected_host_nonce
            || proof.manifest_sha256 != manifest_sha256
        {
            return Err(ManifestError::BindingMismatch);
        }
        let mut challenged = self.clone();
        challenged.nonce = proof.nonce;
        challenged.verify_and_negotiate_with_trust(
            executable_sha256,
            proof.nonce,
            pinned_signer,
            host,
            replay_guard,
        )
    }

    fn signed_manifest_identity(&self) -> Vec<u8> {
        // Identity excludes mutable challenge state and covers every signed
        // installation binding.
        let mut out = Vec::with_capacity(self.manifest_bytes.len() + 128);
        out.extend_from_slice(&self.envelope_version.to_le_bytes());
        append_len_bytes(&mut out, self.app_id.as_bytes());
        out.extend_from_slice(&self.executable_sha256);
        out.extend_from_slice(&self.signer_fingerprint);
        append_len_bytes(&mut out, &self.manifest_bytes);
        out
    }

    #[cfg(test)]
    pub fn sign_for_development(
        manifest: &PortableAppManifest,
        executable_sha256: [u8; 32],
        nonce: [u8; 32],
        key: &SigningKey,
    ) -> Result<Self, ManifestError> {
        manifest.validate()?;
        let manifest_bytes = canonical_manifest_bytes(manifest)?;
        let verifying_key = key.verifying_key();
        let signer_fingerprint: [u8; 32] = Sha256::digest(verifying_key.as_bytes()).into();
        let mut envelope = Self {
            envelope_version: 1,
            app_id: manifest.app_id.clone(),
            executable_sha256,
            signer_fingerprint,
            nonce,
            manifest_bytes,
            signature: vec![0; 64],
            signature_algorithm: None,
            signer_key_id: None,
        };
        envelope.signature = key.sign(&envelope.signed_message()).to_bytes().to_vec();
        Ok(envelope)
    }

    #[cfg(test)]
    pub fn verify_and_negotiate(
        &self,
        executable_sha256: [u8; 32],
        expected_nonce: [u8; 32],
        pinned_signer: &VerifyingKey,
        host: &HostCapabilities,
        replay_guard: &mut ReplayGuard,
    ) -> Result<NegotiatedCapabilities, ManifestError> {
        self.verify_and_negotiate_with_trust(
            executable_sha256,
            expected_nonce,
            &ManifestTrustKey::Ed25519(*pinned_signer),
            host,
            replay_guard,
        )
    }

    pub fn verify_and_negotiate_with_trust(
        &self,
        executable_sha256: [u8; 32],
        expected_nonce: [u8; 32],
        pinned_signer: &ManifestTrustKey,
        host: &HostCapabilities,
        replay_guard: &mut ReplayGuard,
    ) -> Result<NegotiatedCapabilities, ManifestError> {
        #[cfg(test)]
        let supported_version = matches!(self.envelope_version, 1 | 2 | 3);
        #[cfg(not(test))]
        let supported_version = self.envelope_version == 3;
        if !supported_version {
            return Err(ManifestError::UnsupportedEnvelopeVersion);
        }
        if self.manifest_bytes.len() > MAX_SIGNED_MANIFEST_BYTES {
            return Err(ManifestError::InvalidCanonicalManifest);
        }
        if self.executable_sha256 != executable_sha256 || self.nonce != expected_nonce {
            return Err(ManifestError::BindingMismatch);
        }
        let fingerprint = pinned_signer.fingerprint();
        if self.signer_fingerprint != fingerprint {
            return Err(ManifestError::UnknownSigner);
        }
        if replay_guard.consumed.contains(&self.nonce) {
            return Err(ManifestError::Replay);
        }
        pinned_signer.verify(self)?;
        let manifest: PortableAppManifest = serde_json::from_slice(&self.manifest_bytes)
            .map_err(|_| ManifestError::InvalidCanonicalManifest)?;
        if canonical_manifest_bytes(&manifest)? != self.manifest_bytes
            || manifest.app_id != self.app_id
        {
            return Err(ManifestError::InvalidCanonicalManifest);
        }
        replay_guard.consume(self, fingerprint)?;
        manifest.negotiate(host)
    }

    fn signed_message(&self) -> Vec<u8> {
        if self.envelope_version == 3 {
            let mut out =
                Vec::with_capacity(ML_DSA_MANIFEST_DOMAIN.len() + self.manifest_bytes.len() + 200);
            out.extend_from_slice(ML_DSA_MANIFEST_DOMAIN);
            out.push(2); // Shared Ozma ML-DSA-65 suite byte.
            append_len_bytes(&mut out, b"ml-dsa-65-v1");
            append_len_bytes(
                &mut out,
                self.signer_key_id.as_deref().unwrap_or_default().as_bytes(),
            );
            append_len_bytes(&mut out, ML_DSA_MANIFEST_PROFILE_ID.as_bytes());
            out.extend_from_slice(&self.envelope_version.to_le_bytes());
            append_len_bytes(&mut out, self.app_id.as_bytes());
            out.extend_from_slice(&self.executable_sha256);
            out.extend_from_slice(&self.signer_fingerprint);
            append_len_bytes(&mut out, &self.manifest_bytes);
            return out;
        }
        #[cfg(test)]
        {
            let mut out =
                Vec::with_capacity(SIGNED_MANIFEST_DOMAIN.len() + self.manifest_bytes.len() + 160);
            out.extend_from_slice(if self.envelope_version == 2 {
                REUSABLE_MANIFEST_DOMAIN
            } else {
                SIGNED_MANIFEST_DOMAIN
            });
            out.extend_from_slice(&self.envelope_version.to_le_bytes());
            append_len_bytes(&mut out, self.app_id.as_bytes());
            out.extend_from_slice(&self.executable_sha256);
            out.extend_from_slice(&self.signer_fingerprint);
            if self.envelope_version == 1 {
                out.extend_from_slice(&self.nonce);
            }
            append_len_bytes(&mut out, &self.manifest_bytes);
            out
        }
        #[cfg(not(test))]
        {
            Vec::new()
        }
    }
}

fn append_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn verify_persisted_envelope(
    envelope: &SignedManifestEnvelope,
    pinned_signer: &ManifestTrustKey,
    signer_fingerprint: &[u8; 32],
) -> Result<(), ManifestError> {
    if (envelope.envelope_version != 1
        && envelope.envelope_version != 2
        && envelope.envelope_version != 3)
        || envelope.signer_fingerprint != *signer_fingerprint
        || envelope.manifest_bytes.len() > MAX_SIGNED_MANIFEST_BYTES
    {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    pinned_signer
        .verify(envelope)
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    let manifest: PortableAppManifest = serde_json::from_slice(&envelope.manifest_bytes)
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    manifest
        .validate()
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    if canonical_manifest_bytes(&manifest)? != envelope.manifest_bytes
        || manifest.app_id != envelope.app_id
    {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    Ok(())
}

fn validate_replay_parent(path: &Path, owner_uid: u32) -> Result<(), ManifestError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.is_absolute()
        || fs::canonicalize(parent).map_err(|_| ManifestError::ReplayGuardUnavailable)? != parent
    {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    let metadata =
        fs::symlink_metadata(parent).map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    Ok(())
}

fn open_replay_lock(path: &Path, owner_uid: u32) -> Result<File, ManifestError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    let metadata = file
        .metadata()
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    if !metadata.is_file() || metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    // SAFETY: `file` owns a valid descriptor for the duration of this call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    Ok(file)
}

fn read_replay_journal(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<PersistedReplayJournal>, ManifestError> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ManifestError::ReplayGuardUnavailable),
    };
    let metadata = file
        .metadata()
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_REPLAY_JOURNAL_BYTES
    {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_REPLAY_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ManifestError::ReplayGuardUnavailable)?;
    if bytes.len() as u64 > MAX_REPLAY_JOURNAL_BYTES {
        return Err(ManifestError::ReplayGuardUnavailable);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| ManifestError::ReplayGuardUnavailable)
}

fn canonical_manifest_bytes(manifest: &PortableAppManifest) -> Result<Vec<u8>, ManifestError> {
    serde_json::to_vec(manifest).map_err(|_| ManifestError::InvalidCanonicalManifest)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableAppManifest {
    pub manifest_version: u32,
    pub app_id: String,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    #[serde(default)]
    pub optional_capabilities: Vec<String>,
    #[serde(default)]
    pub settings: Option<SettingsManifest>,
    pub max_log_bytes: usize,
    /// Host-capped quotas for app log operations. Older manifests may omit
    /// this field, but cannot receive log grants without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_limits: Option<SessionLogLimits>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsManifest {
    pub namespace: String,
    pub max_value_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapabilities {
    pub supported: BTreeSet<String>,
    pub max_log_bytes: usize,
    pub log_limits: SessionLogLimits,
    pub max_setting_value_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedCapabilities {
    pub required: Vec<String>,
    pub optional: Vec<String>,
    pub unavailable_optional: Vec<String>,
    /// Present only when the settings capability was negotiated. This value
    /// is still a namespace request, not permission to access stored values.
    pub settings_namespace: Option<String>,
    pub max_log_bytes: usize,
    pub session_log_limits: Option<SessionLogLimits>,
    pub max_setting_value_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    UnsupportedEnvelopeVersion,
    BindingMismatch,
    UnknownSigner,
    InvalidSignature,
    InvalidCanonicalManifest,
    Replay,
    ReplayGuardFull,
    ReplayGuardUnavailable,
    ReplayGuardSignerMismatch,
    UnsupportedVersion,
    InvalidAppId,
    InvalidCapability,
    DuplicateCapability,
    InvalidSettings,
    InvalidLogLimit,
    MissingRequired(Vec<String>),
}

impl PortableAppManifest {
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.manifest_version != PORTABLE_APP_MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion);
        }
        if !valid_identifier(&self.app_id) {
            return Err(ManifestError::InvalidAppId);
        }
        if self.max_log_bytes == 0 || self.max_log_bytes > MAX_APP_LOG_BYTES {
            return Err(ManifestError::InvalidLogLimit);
        }
        let requests_logs = self
            .required_capabilities
            .iter()
            .chain(self.optional_capabilities.iter())
            .any(|capability| {
                matches!(
                    capability.as_str(),
                    "org.ozma.log.append" | "org.ozma.log.read"
                )
            });
        match (&self.log_limits, requests_logs) {
            (Some(limits), true) if limits.validate_contract().is_ok() => {}
            (None, false) => {}
            _ => return Err(ManifestError::InvalidLogLimit),
        }
        let mut declared = BTreeSet::new();
        for capability in self
            .required_capabilities
            .iter()
            .chain(self.optional_capabilities.iter())
        {
            if !valid_capability(capability) {
                return Err(ManifestError::InvalidCapability);
            }
            if !declared.insert(capability) {
                return Err(ManifestError::DuplicateCapability);
            }
        }
        if let Some(settings) = &self.settings {
            if !valid_identifier(&settings.namespace)
                || settings.max_value_bytes == 0
                || settings.max_value_bytes > MAX_APP_SETTING_BYTES
                || (!self
                    .required_capabilities
                    .contains(&PRIVATE_SETTINGS_CAPABILITY.to_owned())
                    && !self
                        .optional_capabilities
                        .contains(&PRIVATE_SETTINGS_CAPABILITY.to_owned()))
            {
                return Err(ManifestError::InvalidSettings);
            }
        }
        Ok(())
    }

    pub fn negotiate(
        &self,
        host: &HostCapabilities,
    ) -> Result<NegotiatedCapabilities, ManifestError> {
        self.validate()?;
        if host.log_limits.validate_contract().is_err() {
            return Err(ManifestError::InvalidLogLimit);
        }
        let required: Vec<_> = self
            .required_capabilities
            .iter()
            .filter(|name| host.supported.contains(*name))
            .cloned()
            .collect();
        let missing: Vec<_> = self
            .required_capabilities
            .iter()
            .filter(|name| !host.supported.contains(*name))
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(ManifestError::MissingRequired(missing));
        }
        let optional: Vec<_> = self
            .optional_capabilities
            .iter()
            .filter(|name| host.supported.contains(*name))
            .cloned()
            .collect();
        let unavailable_optional: Vec<_> = self
            .optional_capabilities
            .iter()
            .filter(|name| !host.supported.contains(*name))
            .cloned()
            .collect();
        let settings_active = required
            .iter()
            .chain(optional.iter())
            .any(|name| name == PRIVATE_SETTINGS_CAPABILITY);
        let logs_active = required
            .iter()
            .chain(optional.iter())
            .any(|name| matches!(name.as_str(), "org.ozma.log.append" | "org.ozma.log.read"));
        let settings = if settings_active {
            self.settings.as_ref()
        } else {
            None
        };
        Ok(NegotiatedCapabilities {
            required,
            optional,
            unavailable_optional,
            settings_namespace: settings.map(|settings| settings.namespace.clone()),
            max_log_bytes: self.max_log_bytes.min(host.max_log_bytes),
            session_log_limits: if logs_active {
                self.log_limits.map(|limits| {
                    let limits = SessionLogLimits {
                        max_total_bytes_per_minute: limits
                            .max_total_bytes_per_minute
                            .min(self.max_log_bytes),
                        ..limits
                    };
                    limits.intersect(host.log_limits)
                })
            } else {
                None
            },
            max_setting_value_bytes: settings
                .map(|settings| settings.max_value_bytes.min(host.max_setting_value_bytes)),
        })
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-@".contains(&byte))
}

fn valid_capability(value: &str) -> bool {
    value.len() <= 256
        && value.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::ML_DSA_65_SIGNING;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_REPLAY_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn replay_dir() -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEST_REPLAY_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ozma-manifest-replay-{}-{}-{timestamp}-{sequence}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn manifest() -> PortableAppManifest {
        PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.dashboard".into(),
            required_capabilities: vec!["org.ozma.status.read".into()],
            optional_capabilities: vec![
                PRIVATE_SETTINGS_CAPABILITY.into(),
                "org.ozma.mesh.read".into(),
            ],
            settings: Some(SettingsManifest {
                namespace: "org.ozma.dashboard.private".into(),
                max_value_bytes: 8192,
            }),
            max_log_bytes: 32768,
            log_limits: None,
        }
    }

    fn host(supported: &[&str]) -> HostCapabilities {
        HostCapabilities {
            supported: supported.iter().map(|s| (*s).to_owned()).collect(),
            max_log_bytes: 16384,
            log_limits: SessionLogLimits {
                max_record_bytes: 4096,
                max_records_per_minute: 50,
                max_total_bytes_per_minute: 8192,
            },
            max_setting_value_bytes: 4096,
        }
    }

    fn decode_hex_vector(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn negotiates_required_and_optional_capabilities_with_host_limits() {
        let result = manifest()
            .negotiate(&host(&[
                "org.ozma.status.read",
                PRIVATE_SETTINGS_CAPABILITY,
            ]))
            .unwrap();
        assert_eq!(result.required, ["org.ozma.status.read"]);
        assert_eq!(result.optional, [PRIVATE_SETTINGS_CAPABILITY]);
        assert_eq!(result.unavailable_optional, ["org.ozma.mesh.read"]);
        assert_eq!(
            result.settings_namespace.as_deref(),
            Some("org.ozma.dashboard.private")
        );
        assert_eq!(result.max_log_bytes, 16384);
        assert_eq!(result.max_setting_value_bytes, Some(4096));
    }

    #[test]
    fn app_log_limits_are_narrowed_independently_by_host_capabilities() {
        let mut app = manifest();
        app.optional_capabilities.push("org.ozma.log.append".into());
        app.log_limits = Some(SessionLogLimits {
            max_record_bytes: 7000,
            max_records_per_minute: 80,
            max_total_bytes_per_minute: 32_000,
        });
        let result = app
            .negotiate(&host(&[
                "org.ozma.status.read",
                PRIVATE_SETTINGS_CAPABILITY,
                "org.ozma.log.append",
            ]))
            .unwrap();
        assert_eq!(
            result.session_log_limits,
            Some(SessionLogLimits {
                max_record_bytes: 4096,
                max_records_per_minute: 50,
                max_total_bytes_per_minute: 8192,
            })
        );
    }

    #[test]
    fn log_capability_without_manifest_limits_is_rejected() {
        let mut app = manifest();
        app.optional_capabilities.push("org.ozma.log.append".into());
        assert_eq!(app.validate(), Err(ManifestError::InvalidLogLimit));
    }

    #[test]
    fn missing_required_capability_fails_and_optional_settings_can_be_omitted() {
        assert_eq!(
            manifest().negotiate(&host(&[PRIVATE_SETTINGS_CAPABILITY])),
            Err(ManifestError::MissingRequired(vec![
                "org.ozma.status.read".into()
            ]))
        );
        let mut optional_only = manifest();
        optional_only.required_capabilities.clear();
        optional_only.optional_capabilities = vec![PRIVATE_SETTINGS_CAPABILITY.into()];
        let result = optional_only.negotiate(&host(&[])).unwrap();
        assert_eq!(result.unavailable_optional, [PRIVATE_SETTINGS_CAPABILITY]);
        assert_eq!(result.settings_namespace, None);
        assert_eq!(result.max_setting_value_bytes, None);
    }

    #[test]
    fn rejects_duplicate_or_unbound_settings_declarations() {
        let mut duplicate = manifest();
        duplicate.required_capabilities = vec![PRIVATE_SETTINGS_CAPABILITY.into()];
        assert_eq!(
            duplicate.validate(),
            Err(ManifestError::DuplicateCapability)
        );
        let mut unbound = manifest();
        unbound.optional_capabilities.clear();
        assert_eq!(unbound.validate(), Err(ManifestError::InvalidSettings));
    }

    #[test]
    fn signed_envelope_binds_pin_binary_manifest_and_fresh_nonce() {
        let key = SigningKey::from_bytes(&[19; 32]);
        let binary = [3; 32];
        let nonce = [4; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), binary, nonce, &key).unwrap();
        let mut guard = ReplayGuard::with_capacity(4);
        assert!(envelope
            .verify_and_negotiate(
                binary,
                nonce,
                &key.verifying_key(),
                &host(&["org.ozma.status.read"]),
                &mut guard
            )
            .is_ok());
        assert_eq!(
            envelope.verify_and_negotiate(
                binary,
                nonce,
                &key.verifying_key(),
                &host(&[]),
                &mut guard
            ),
            Err(ManifestError::Replay)
        );
        assert_eq!(
            envelope.verify_and_negotiate(
                [8; 32],
                nonce,
                &key.verifying_key(),
                &host(&[]),
                &mut ReplayGuard::with_capacity(4)
            ),
            Err(ManifestError::BindingMismatch)
        );
        assert_eq!(
            envelope.verify_and_negotiate(
                binary,
                [9; 32],
                &key.verifying_key(),
                &host(&[]),
                &mut ReplayGuard::with_capacity(4)
            ),
            Err(ManifestError::BindingMismatch)
        );
        assert_eq!(
            envelope.verify_and_negotiate(
                binary,
                nonce,
                &SigningKey::from_bytes(&[20; 32]).verifying_key(),
                &host(&[]),
                &mut ReplayGuard::with_capacity(4)
            ),
            Err(ManifestError::UnknownSigner)
        );
        let mut changed = envelope.clone();
        changed.manifest_bytes[0] ^= 1;
        assert_eq!(
            changed.verify_and_negotiate(
                binary,
                nonce,
                &key.verifying_key(),
                &host(&[]),
                &mut ReplayGuard::with_capacity(4)
            ),
            Err(ManifestError::InvalidSignature)
        );
        let mut changed = envelope;
        changed.app_id.push_str(".other");
        assert_eq!(
            changed.verify_and_negotiate(
                binary,
                nonce,
                &key.verifying_key(),
                &host(&[]),
                &mut ReplayGuard::with_capacity(4)
            ),
            Err(ManifestError::InvalidSignature)
        );
    }

    #[test]
    fn ml_dsa_reusable_manifest_is_versioned_pinned_and_tamper_evident() {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[61; 32]).unwrap();
        let trust = ManifestTrustKey::MlDsa65(key.public_key().as_ref().to_vec());
        let binary = [62; 32];
        let envelope = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
            &manifest(),
            binary,
            &key,
        )
        .unwrap();
        assert_eq!(envelope.envelope_version, 3);
        let proof = ManifestChallengeProof::for_host_challenge(&envelope, [63; 32]);
        assert!(envelope
            .verify_reusable_and_negotiate_with_trust(
                binary,
                proof,
                [63; 32],
                &trust,
                &host(&["org.ozma.status.read"]),
                &mut ReplayGuard::with_capacity(2),
            )
            .is_ok());

        let wrong = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[64; 32]).unwrap();
        assert_eq!(
            envelope.verify_reusable_and_negotiate_with_trust(
                binary,
                proof,
                [63; 32],
                &ManifestTrustKey::MlDsa65(wrong.public_key().as_ref().to_vec()),
                &host(&[]),
                &mut ReplayGuard::with_capacity(2),
            ),
            Err(ManifestError::UnknownSigner)
        );
        let mut downgraded = envelope.clone();
        downgraded.envelope_version = 2;
        let downgrade_proof = ManifestChallengeProof::for_host_challenge(&downgraded, [63; 32]);
        assert_eq!(
            downgraded.verify_reusable_and_negotiate_with_trust(
                binary,
                downgrade_proof,
                [63; 32],
                &trust,
                &host(&[]),
                &mut ReplayGuard::with_capacity(2),
            ),
            Err(ManifestError::UnknownSigner)
        );
        let mut tampered = envelope;
        tampered.signature[0] ^= 1;
        assert_eq!(
            tampered.verify_reusable_and_negotiate_with_trust(
                binary,
                proof,
                [63; 32],
                &trust,
                &host(&[]),
                &mut ReplayGuard::with_capacity(2),
            ),
            Err(ManifestError::InvalidSignature)
        );
    }

    #[test]
    fn ml_dsa_publisher_matches_crypto_suite_a6_vector() {
        #[derive(Deserialize)]
        struct VectorEnvelope {
            envelope_version: u32,
            app_id: String,
            executable_sha256_hex: String,
            signer_fingerprint_hex: String,
            manifest: PortableAppManifest,
            manifest_bytes_hex: String,
            signer_key_id: String,
            signature_hex: String,
        }

        #[derive(Deserialize)]
        struct Vector {
            algorithm: String,
            registry_id: String,
            suite_byte: u8,
            signing_domain: String,
            profile: String,
            public_key_hex: String,
            envelope: VectorEnvelope,
            expected_signed_message_sha256: String,
        }

        let vector: Vector = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/portable-app-publisher-ml-dsa-65-v3.json"
        ))
        .unwrap();
        assert_eq!(vector.algorithm, "ml-dsa-65-v1");
        assert_eq!(vector.registry_id, "ml-dsa-65");
        assert_eq!(vector.suite_byte, 2);
        assert_eq!(
            vector.signing_domain,
            "OZMAOS-PORTABLE-APP-MANIFEST\\0v3\\0"
        );
        assert_eq!(vector.profile, ML_DSA_MANIFEST_PROFILE_ID);

        let executable_sha256: [u8; 32] = decode_hex_vector(&vector.envelope.executable_sha256_hex)
            .try_into()
            .unwrap();
        let signer_fingerprint: [u8; 32] =
            decode_hex_vector(&vector.envelope.signer_fingerprint_hex)
                .try_into()
                .unwrap();
        let manifest_bytes = canonical_manifest_bytes(&vector.envelope.manifest).unwrap();
        assert_eq!(
            decode_hex_vector(&vector.envelope.manifest_bytes_hex),
            manifest_bytes
        );
        let envelope = SignedManifestEnvelope {
            envelope_version: vector.envelope.envelope_version,
            app_id: vector.envelope.app_id,
            executable_sha256,
            signer_fingerprint,
            nonce: [0; 32],
            manifest_bytes,
            signature: decode_hex_vector(&vector.envelope.signature_hex),
            signature_algorithm: Some(vector.algorithm.clone()),
            signer_key_id: Some(vector.envelope.signer_key_id),
        };
        let message_digest = Sha256::digest(envelope.signed_message());
        assert_eq!(
            decode_hex_vector(&vector.expected_signed_message_sha256),
            message_digest.as_slice()
        );

        let trust = ManifestTrustKey::from_algorithm_hex(&vector.algorithm, &vector.public_key_hex)
            .unwrap();
        trust.verify(&envelope).unwrap();

        let message = envelope.signed_message();
        let publisher_domain = b"OZMAOS-PORTABLE-APP-MANIFEST\0v3\0";
        assert!(message.starts_with(publisher_domain));
        let signature = decode_hex_vector(&vector.envelope.signature_hex);
        let public_key = decode_hex_vector(&vector.public_key_hex);
        for other_domain in [
            b"OZMAOS-CORE-GENERATION\0v2\0".as_slice(),
            b"OZMAOS-TRIAL-OUTCOME\0v2\0".as_slice(),
        ] {
            let mut wrong_domain_message = other_domain.to_vec();
            wrong_domain_message.extend_from_slice(&message[publisher_domain.len()..]);
            assert!(UnparsedPublicKey::new(&ML_DSA_65, &public_key)
                .verify(&wrong_domain_message, &signature)
                .is_err());
        }

        let mut changed = envelope;
        changed.app_id.push_str(".wrong-domain");
        assert_eq!(trust.verify(&changed), Err(ManifestError::InvalidSignature));
    }

    #[test]
    fn ml_dsa_replay_journal_reverifies_and_denies_replay_after_reopen() {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[65; 32]).unwrap();
        let trust = ManifestTrustKey::MlDsa65(key.public_key().as_ref().to_vec());
        let binary = [66; 32];
        let envelope = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
            &manifest(),
            binary,
            &key,
        )
        .unwrap();
        let directory = replay_dir();
        let path = directory.join("pqc-replay.json");
        let challenge = [67; 32];
        let proof = ManifestChallengeProof::for_host_challenge(&envelope, challenge);
        {
            let mut guard =
                ReplayGuard::open_durable_with_trust(&path, unsafe { libc::geteuid() }, &trust, 4)
                    .unwrap();
            envelope
                .verify_reusable_and_negotiate_with_trust(
                    binary,
                    proof,
                    challenge,
                    &trust,
                    &host(&["org.ozma.status.read"]),
                    &mut guard,
                )
                .unwrap();
        }
        let mut guard =
            ReplayGuard::open_durable_with_trust(&path, unsafe { libc::geteuid() }, &trust, 4)
                .unwrap();
        assert_eq!(
            envelope.verify_reusable_and_negotiate_with_trust(
                binary,
                proof,
                challenge,
                &trust,
                &host(&["org.ozma.status.read"]),
                &mut guard,
            ),
            Err(ManifestError::Replay)
        );
        drop(guard);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn ml_dsa_reusable_signature_accepts_fresh_challenge_after_reopen() {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[68; 32]).unwrap();
        let trust = ManifestTrustKey::MlDsa65(key.public_key().as_ref().to_vec());
        let binary = [69; 32];
        let envelope = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
            &manifest(),
            binary,
            &key,
        )
        .unwrap();
        let signature = envelope.signature.clone();
        let directory = replay_dir();
        let path = directory.join("pqc-fresh-challenge-replay.json");
        let host = host(&["org.ozma.status.read"]);
        let initial_challenge = [70; 32];
        let initial_proof =
            ManifestChallengeProof::for_host_challenge(&envelope, initial_challenge);
        {
            let mut guard =
                ReplayGuard::open_durable_with_trust(&path, unsafe { libc::geteuid() }, &trust, 4)
                    .unwrap();
            envelope
                .verify_reusable_and_negotiate_with_trust(
                    binary,
                    initial_proof,
                    initial_challenge,
                    &trust,
                    &host,
                    &mut guard,
                )
                .unwrap();
        }

        // Reopen under the same publisher trust. The installation signature
        // stays fixed while a newly issued host challenge is accepted once.
        let mut reopened = crate::test_support::retry_fork_inherited_lock(
            || ReplayGuard::open_durable_with_trust(&path, unsafe { libc::geteuid() }, &trust, 4),
            |error| matches!(error, ManifestError::ReplayGuardUnavailable),
        )
        .unwrap();
        let fresh_challenge = [71; 32];
        let fresh_proof = ManifestChallengeProof::for_host_challenge(&envelope, fresh_challenge);
        envelope
            .verify_reusable_and_negotiate_with_trust(
                binary,
                fresh_proof,
                fresh_challenge,
                &trust,
                &host,
                &mut reopened,
            )
            .unwrap();
        assert_eq!(envelope.signature, signature);
        assert_eq!(
            envelope.verify_reusable_and_negotiate_with_trust(
                binary,
                fresh_proof,
                fresh_challenge,
                &trust,
                &host,
                &mut reopened,
            ),
            Err(ManifestError::Replay)
        );
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reusable_static_signature_accepts_fresh_challenges_across_reopens() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let signer = key.verifying_key();
        let binary = [7; 32];
        let envelope =
            SignedManifestEnvelope::sign_reusable_for_development(&manifest(), binary, &key)
                .unwrap();
        let directory = replay_dir();
        let path = directory.join("manifest-replay.json");
        let host = host(&["org.ozma.status.read", PRIVATE_SETTINGS_CAPABILITY]);
        let proof = ManifestChallengeProof::for_host_challenge(&envelope, [41; 32]);
        let mut guard =
            ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8).unwrap();
        assert_eq!(
            envelope.verify_reusable_and_negotiate(
                binary,
                proof,
                [42; 32],
                &signer,
                &host,
                &mut guard,
            ),
            Err(ManifestError::BindingMismatch),
        );
        envelope
            .verify_reusable_and_negotiate(binary, proof, [41; 32], &signer, &host, &mut guard)
            .unwrap();
        drop(guard);

        // The exact installation signature is reusable; only the host
        // challenge changes between launches and is tracked as the replay key.
        let mut reopened = crate::test_support::retry_fork_inherited_lock(
            || ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8),
            |error| matches!(error, ManifestError::ReplayGuardUnavailable),
        )
        .unwrap();
        let fresh = ManifestChallengeProof::for_host_challenge(&envelope, [43; 32]);
        envelope
            .verify_reusable_and_negotiate(binary, fresh, [43; 32], &signer, &host, &mut reopened)
            .unwrap();
        assert_eq!(
            envelope.verify_reusable_and_negotiate(
                binary,
                fresh,
                [43; 32],
                &signer,
                &host,
                &mut reopened,
            ),
            Err(ManifestError::Replay),
        );
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn signed_manifest_parser_rejects_unknown_fields() {
        let bytes = br#"{"manifest_version":1,"app_id":"org.ozma.demo","required_capabilities":[],"optional_capabilities":[],"settings":null,"max_log_bytes":10,"extra":true}"#;
        assert!(serde_json::from_slice::<PortableAppManifest>(bytes).is_err());
    }

    #[test]
    fn durable_replay_guard_persists_nonce_and_binds_journal_to_signer() {
        let key = SigningKey::from_bytes(&[51; 32]);
        let signer = key.verifying_key();
        let binary = [7; 32];
        let nonce = [8; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), binary, nonce, &key).unwrap();
        let directory = replay_dir();
        let path = directory.join("manifest-replay.json");
        let mut guard =
            ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8).unwrap();
        assert!(envelope
            .verify_and_negotiate(
                binary,
                nonce,
                &signer,
                &host(&["org.ozma.status.read"]),
                &mut guard,
            )
            .is_ok());
        assert_eq!(
            ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8).err(),
            Some(ManifestError::ReplayGuardUnavailable)
        );
        drop(guard);
        let mut reopened = crate::test_support::retry_fork_inherited_lock(
            || ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8),
            |error| matches!(error, ManifestError::ReplayGuardUnavailable),
        )
        .unwrap();
        assert_eq!(
            envelope.verify_and_negotiate(
                binary,
                nonce,
                &signer,
                &host(&["org.ozma.status.read"]),
                &mut reopened,
            ),
            Err(ManifestError::Replay)
        );
        drop(reopened);
        let other = SigningKey::from_bytes(&[52; 32]).verifying_key();
        assert_eq!(
            ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &other, 8).err(),
            Some(ManifestError::ReplayGuardSignerMismatch)
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn durable_replay_guard_fails_closed_on_modified_record_and_consumes_denial() {
        let key = SigningKey::from_bytes(&[53; 32]);
        let signer = key.verifying_key();
        let binary = [9; 32];
        let nonce = [10; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), binary, nonce, &key).unwrap();
        let directory = replay_dir();
        let path = directory.join("manifest-replay.json");
        let mut guard =
            ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8).unwrap();
        assert_eq!(
            envelope.verify_and_negotiate(binary, nonce, &signer, &host(&[]), &mut guard),
            Err(ManifestError::MissingRequired(vec![
                "org.ozma.status.read".into()
            ]))
        );
        drop(guard);
        let mut persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        persisted["accepted"][0]["nonce"][0] = serde_json::Value::from(11);
        fs::write(&path, serde_json::to_vec(&persisted).unwrap()).unwrap();
        assert_eq!(
            ReplayGuard::open_durable(&path, unsafe { libc::geteuid() }, &signer, 8).err(),
            Some(ManifestError::ReplayGuardUnavailable)
        );
        fs::remove_dir_all(directory).unwrap();
    }
}
