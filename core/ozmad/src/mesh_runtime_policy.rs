//! Opt-in root-pinned development composition for the local mesh workload
//! broker. The config pins authority keys locally; it does not establish their
//! provenance or provide an authority/revocation feed.

use crate::app_session::AppSessionContext;
use crate::broker::BrokerFault;
use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
use crate::enrollment_revocation::{
    PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
};
use crate::enrollment_revocation_anchor::{
    accept_revocation_with_anchor, anchor_current_revocation_head, AnchoredRevocationError,
    FileRevocationAnchor, RevocationAnchorError,
};
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use crate::membership_credential::{PinnedMembershipVerifier, SignedMembershipCredential};
use crate::mesh_local_admission::{LocalAdmissionTime, TrustedMeshLeaseContext};
use crate::mesh_workload_broker::{
    AuthorizedMeshWorkload, MeshSubmitRequest, MeshWorkloadBrokerPolicy,
};
use crate::node_identity::NodeIdentityStore;
use crate::placement_model::ResourceVector;
use crate::workload::{BackendKind, WorkloadId, WorkloadOwnerId};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::collections::{BTreeSet, HashSet};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
pub const ROOT_PINNED_MESH_CONFIG_PATH: &str = "/etc/ozma/mesh-runtime.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshRuntimeConfig {
    format: u32,
    membership_authority_key_hex: String,
    revocation_authority_key_hex: String,
    credential: CredentialConfig,
    #[serde(default)]
    revocations: Option<SignedRevocationConfig>,
    selected_node_id: String,
    allowed_owners: Vec<String>,
    policy_digest: String,
    claim: ClaimConfig,
    backend: BackendKind,
    lease_ttl_ms: u64,
    max_observation_age_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialConfig {
    credential_id: String,
    node_id: String,
    public_key_fingerprint: String,
    issued_at_unix: u64,
    expires_at_unix: u64,
    scopes: BTreeSet<String>,
    signature_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRevocationConfig {
    sequence: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    revoked: Vec<RevokedIdentityConfig>,
    signature_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokedIdentityConfig {
    node_id: String,
    public_key_fingerprint: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimConfig {
    cpu_millis: u64,
    memory_bytes: u64,
    process_count: u64,
}

/// Loaded local trust material. Move `revocations` into `MeshLocalAdmission`
/// so every workload operation rechecks the same durable revocation head.
pub struct RootPinnedMeshRuntime {
    membership_verifier: PinnedMembershipVerifier,
    revocation_verifier: PinnedRevocationVerifier,
    revocations: RevocationJournal,
    revocation_anchor: FileRevocationAnchor,
    policy: RootPinnedMeshWorkloadPolicy,
}

/// Root policy binds the signed credential and workload limits to the exact
/// local node key. The app's authenticated owner and launch artifact are the
/// only app-derived authority inputs.
pub struct RootPinnedMeshWorkloadPolicy {
    identity: EnrollmentIdentity,
    credential: SignedMembershipCredential,
    allowed_owners: HashSet<WorkloadOwnerId>,
    selected_node_id: String,
    policy_digest: String,
    claim: ResourceVector,
    backend: BackendKind,
    lease_ttl_ms: u64,
    max_observation_age_ms: u64,
    clock: crate::broker_runtime::RuntimeMonotonicClock,
}

impl RootPinnedMeshRuntime {
    /// Load only a pre-provisioned node identity and an explicit root-pinned
    /// trust file. This creates no node key and enables no lifecycle effects.
    /// The configured keys are local trust pins; this loader does not establish
    /// their provenance or provide a live membership/revocation feed.
    #[cfg(unix)]
    pub fn load_root_owned(state_dir: &Path, node_id: &str, now: SystemTime) -> io::Result<Self> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "root-pinned mesh authority requires root",
            ));
        }
        Self::load_from_preprovisioned_identity(
            Path::new(ROOT_PINNED_MESH_CONFIG_PATH),
            &state_dir.join("mesh-revocations-v1.json"),
            &state_dir.join("node-identity-v1.key"),
            node_id,
            0,
            now,
        )
    }

    #[cfg(not(unix))]
    pub fn load_root_owned(
        _state_dir: &Path,
        _node_id: &str,
        _now: SystemTime,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "root-pinned mesh authority requires Unix",
        ))
    }

    /// Load an opt-in development config. The root-owned file pins the
    /// membership and revocation verifier keys. On first boot, the bundled
    /// signed snapshot seeds the private durable journal; later boots trust
    /// only the journal head and check it for freshness.
    pub fn load(
        config_path: &Path,
        journal_path: &Path,
        expected_owner_uid: u32,
        node: &NodeIdentityStore,
        now: SystemTime,
    ) -> io::Result<Self> {
        let bytes = read_root_config(config_path, expected_owner_uid)?;
        let config: MeshRuntimeConfig = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid mesh runtime config: {error}"),
            )
        })?;
        validate_config(&config)?;

        let identity = node.identity().clone();
        let credential = decode_credential(config.credential)?;
        if credential.identity != identity || config.selected_node_id != identity.node_id.0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "mesh credential identity does not match local node identity",
            ));
        }
        let membership_key = decode_key(&config.membership_authority_key_hex)?;
        let revocation_key = decode_key(&config.revocation_authority_key_hex)?;
        VerifyingKey::from_bytes(&membership_key)
            .map_err(|_| invalid_data("invalid membership authority key"))?;
        VerifyingKey::from_bytes(&revocation_key)
            .map_err(|_| invalid_data("invalid revocation authority key"))?;
        let membership_verifier = PinnedMembershipVerifier::new(membership_key)
            .map_err(|_| invalid_data("invalid membership authority key"))?;
        let revocation_verifier = PinnedRevocationVerifier::new(revocation_key)
            .map_err(|_| invalid_data("invalid revocation authority key"))?;
        let mut revocations =
            RevocationJournal::open(journal_path, expected_owner_uid, &revocation_verifier)
                .map_err(map_journal_error)?;
        let mut revocation_anchor =
            FileRevocationAnchor::open(journal_path.with_extension("anchor"), expected_owner_uid)
                .map_err(map_anchor_error)?;
        if revocations.snapshot().map_err(map_journal_error)?.is_none() {
            let snapshot = decode_revocation_snapshot(config.revocations.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no accepted mesh revocation snapshot",
                )
            })?)?;
            accept_revocation_with_anchor(
                &mut revocations,
                &revocation_verifier,
                &mut revocation_anchor,
                &snapshot,
                now,
            )
            .map_err(map_anchored_revocation_error)?;
        }
        revocations.snapshot_at(now).map_err(map_journal_error)?;
        anchor_current_revocation_head(&revocations, &mut revocation_anchor)
            .map_err(map_anchored_revocation_error)?;
        membership_verifier
            .verify_for_use(&credential, &identity, &revocations, now)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("mesh membership credential unavailable: {error}"),
                )
            })?;

        let allowed_owners = config
            .allowed_owners
            .into_iter()
            .map(WorkloadOwnerId::parse)
            .collect::<Result<HashSet<_>, _>>()
            .map_err(|_| invalid_data("invalid mesh workload owner"))?;
        let policy = RootPinnedMeshWorkloadPolicy {
            identity,
            credential: credential.clone(),
            allowed_owners,
            selected_node_id: config.selected_node_id,
            policy_digest: config.policy_digest,
            claim: ResourceVector {
                cpu_millis: config.claim.cpu_millis,
                memory_bytes: config.claim.memory_bytes,
                process_count: config.claim.process_count,
            },
            backend: config.backend,
            lease_ttl_ms: config.lease_ttl_ms,
            max_observation_age_ms: config.max_observation_age_ms,
            clock: crate::broker_runtime::RuntimeMonotonicClock::new(),
        };
        Ok(Self {
            membership_verifier,
            revocation_verifier,
            revocations,
            revocation_anchor,
            policy,
        })
    }

    fn load_from_preprovisioned_identity(
        config_path: &Path,
        journal_path: &Path,
        identity_path: &Path,
        node_id: &str,
        expected_owner_uid: u32,
        now: SystemTime,
    ) -> io::Result<Self> {
        let node = NodeIdentityStore::open_existing(identity_path, node_id, expected_owner_uid)?;
        Self::load(config_path, journal_path, expected_owner_uid, &node, now)
    }

    /// Recheck the preprovisioned node membership and current durable
    /// revocation head before using this authority for a broker operation.
    /// This performs no workload or lease effect.
    pub fn verify_current_membership(&mut self, now: SystemTime) -> io::Result<()> {
        self.revocations
            .snapshot_at(now)
            .map_err(map_journal_error)?;
        anchor_current_revocation_head(&self.revocations, &mut self.revocation_anchor)
            .map_err(map_anchored_revocation_error)?;
        self.membership_verifier
            .verify_for_use(
                &self.policy.credential,
                &self.policy.identity,
                &self.revocations,
                now,
            )
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("mesh membership credential unavailable: {error}"),
                )
            })?;
        Ok(())
    }

    /// Accept a newer signed revocation snapshot in this authority owner.
    /// The verifier is pinned at load time; the external monotonic anchor is
    /// advanced before the durable journal, using the shared crash-safe helper.
    pub fn accept_signed_revocation_snapshot(
        &mut self,
        snapshot: &SignedRevocationSnapshot,
        now: SystemTime,
    ) -> io::Result<()> {
        accept_revocation_with_anchor(
            &mut self.revocations,
            &self.revocation_verifier,
            &mut self.revocation_anchor,
            snapshot,
            now,
        )
        .map(|_| ())
        .map_err(map_anchored_revocation_error)
    }

    /// Construct the workload service with the exact verifier and durable
    /// revocation journal checked during load. Subsequent submit/stop calls
    /// reverify membership through this service before backend effects.
    pub fn into_mesh_service(
        self,
        coordinator: crate::local_lease_coordinator::LocalLeaseCoordinator,
        workloads: crate::workload::LocalWorkloadStore,
    ) -> (
        crate::mesh_local_admission::MeshWorkloadService<'static>,
        RootPinnedMeshWorkloadPolicy,
    ) {
        let admission = crate::mesh_local_admission::MeshLocalAdmission::new_with_anchor(
            self.membership_verifier,
            self.revocations,
            coordinator,
            self.revocation_anchor,
        );
        (
            crate::mesh_local_admission::MeshWorkloadService::new(admission, workloads),
            self.policy,
        )
    }
}

impl MeshWorkloadBrokerPolicy<AppSessionContext> for RootPinnedMeshWorkloadPolicy {
    fn authorize_submit(
        &mut self,
        context: &AppSessionContext,
        request_id: &str,
        body: &MeshSubmitRequest,
    ) -> Result<AuthorizedMeshWorkload, BrokerFault> {
        let owner = self.owner(context)?;
        if body.backend != self.backend
            || context.artifact_sha256.as_deref() != Some(&body.artifact_digest)
        {
            return Err(BrokerFault::Denied);
        }
        let trusted = self.trusted(request_id, owner.clone(), body.artifact_digest.clone());
        Ok(AuthorizedMeshWorkload {
            identity: self.identity.clone(),
            owner,
            credential: self.credential.clone(),
            trusted,
            selected_node_id: self.selected_node_id.clone(),
            time: self.time()?,
            backend: self.backend,
        })
    }

    fn authorize_get(
        &mut self,
        context: &AppSessionContext,
        _workload_id: &WorkloadId,
    ) -> Result<WorkloadOwnerId, BrokerFault> {
        self.owner(context)
    }

    fn authorize_stop(
        &mut self,
        context: &AppSessionContext,
        request_id: &str,
        workload_id: &WorkloadId,
    ) -> Result<AuthorizedMeshWorkload, BrokerFault> {
        let owner = self.owner(context)?;
        let artifact = context.artifact_sha256.clone().ok_or(BrokerFault::Denied)?;
        if artifact.len() != 64 || !artifact.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BrokerFault::Denied);
        }
        let trusted = self.trusted(request_id, owner.clone(), artifact);
        let _ = workload_id;
        Ok(AuthorizedMeshWorkload {
            identity: self.identity.clone(),
            owner,
            credential: self.credential.clone(),
            trusted,
            selected_node_id: self.selected_node_id.clone(),
            time: self.time()?,
            backend: self.backend,
        })
    }
}

impl RootPinnedMeshWorkloadPolicy {
    fn owner(&self, context: &AppSessionContext) -> Result<WorkloadOwnerId, BrokerFault> {
        let owner =
            WorkloadOwnerId::parse(context.owner.clone()).map_err(|_| BrokerFault::Denied)?;
        self.allowed_owners
            .contains(&owner)
            .then_some(owner)
            .ok_or(BrokerFault::Denied)
    }

    fn trusted(
        &self,
        request_id: &str,
        owner: WorkloadOwnerId,
        digest: String,
    ) -> TrustedMeshLeaseContext {
        TrustedMeshLeaseContext {
            request_id: request_id.into(),
            identity: self.identity.clone(),
            owner,
            workload_digest: digest,
            policy_digest: self.policy_digest.clone(),
            claim: self.claim,
            permitted_operations: ["start".to_owned(), "stop".to_owned()]
                .into_iter()
                .collect(),
            ttl_ms: self.lease_ttl_ms,
        }
    }

    fn time(&self) -> Result<LocalAdmissionTime, BrokerFault> {
        let now_ms = self
            .clock
            .try_now_ms()
            .map_err(|_| BrokerFault::Unavailable)?;
        Ok(LocalAdmissionTime {
            now: SystemTime::now(),
            now_ms,
            max_observation_age_ms: self.max_observation_age_ms,
        })
    }
}

fn validate_config(config: &MeshRuntimeConfig) -> io::Result<()> {
    if config.format != 1
        || config.backend != BackendKind::NativeProcess
        || config.allowed_owners.is_empty()
        || config.allowed_owners.len() > 256
        || config.selected_node_id.is_empty()
        || config.selected_node_id.len() > 256
        || !hex_string(&config.policy_digest, 64)
        || config.claim.cpu_millis == 0
        || config.claim.memory_bytes == 0
        || config.claim.process_count == 0
        || config.lease_ttl_ms == 0
        || config.lease_ttl_ms > 300_000
        || config.max_observation_age_ms == 0
        || config.max_observation_age_ms > 3_600_000
        || !hex_string(&config.membership_authority_key_hex, 64)
        || !hex_string(&config.revocation_authority_key_hex, 64)
        || config.allowed_owners.iter().collect::<HashSet<_>>().len() != config.allowed_owners.len()
    {
        return Err(invalid_data("invalid mesh runtime config values"));
    }
    Ok(())
}

fn read_root_config(path: &Path, owner_uid: u32) -> io::Result<Vec<u8>> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("mesh config has no parent"))?;
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir()
        || parent_meta.file_type().is_symlink()
        || parent_meta.uid() != owner_uid
        || parent_meta.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mesh config parent is not trusted",
        ));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != owner_uid
        || meta.mode() & 0o022 != 0
        || meta.nlink() != 1
        || meta.len() > MAX_CONFIG_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mesh config must be a bounded trusted regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(invalid_data("mesh config too large"));
    }
    Ok(bytes)
}

fn decode_credential(config: CredentialConfig) -> io::Result<SignedMembershipCredential> {
    let signature = decode_array::<64>(&config.signature_hex)?;
    Ok(SignedMembershipCredential {
        credential_id: config.credential_id,
        identity: EnrollmentIdentity {
            node_id: NodeId(config.node_id),
            public_key_fingerprint: PublicKeyFingerprint(config.public_key_fingerprint),
        },
        issued_at_unix: config.issued_at_unix,
        expires_at_unix: config.expires_at_unix,
        scopes: config.scopes,
        signature,
    })
}

fn decode_revocation_snapshot(
    config: SignedRevocationConfig,
) -> io::Result<SignedRevocationSnapshot> {
    Ok(SignedRevocationSnapshot {
        sequence: config.sequence,
        issued_at_unix: config.issued_at_unix,
        expires_at_unix: config.expires_at_unix,
        revoked: config
            .revoked
            .into_iter()
            .map(|r| RevokedIdentity {
                node_id: NodeId(r.node_id),
                public_key_fingerprint: PublicKeyFingerprint(r.public_key_fingerprint),
            })
            .collect(),
        signature: decode_array::<64>(&config.signature_hex)?,
    })
}

fn decode_key(value: &str) -> io::Result<[u8; 32]> {
    decode_array::<32>(value)
}
fn decode_array<const N: usize>(value: &str) -> io::Result<[u8; N]> {
    if !hex_string(value, N * 2) {
        return Err(invalid_data("invalid mesh config hex value"));
    }
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)
            .map_err(|_| invalid_data("invalid mesh config hex value"))?;
    }
    Ok(out)
}
fn hex_string(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn map_journal_error(error: RevocationJournalError) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("mesh revocation state unavailable: {error}"),
    )
}

fn map_anchor_error(error: RevocationAnchorError) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("mesh revocation anchor unavailable: {error:?}"),
    )
}

fn map_anchored_revocation_error(error: AnchoredRevocationError) -> io::Error {
    match error {
        AnchoredRevocationError::Journal(error) => map_journal_error(error),
        AnchoredRevocationError::Anchor(error) => map_anchor_error(error),
        AnchoredRevocationError::Verify(error) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("mesh revocation snapshot rejected: {error:?}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::NodeId;
    use crate::enrollment_revocation::{
        PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
    };
    use crate::enrollment_revocation_anchor::{
        canonical_signed_snapshot_digest, FileRevocationAnchor, RevocationSequenceAnchor,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    static SEQUENCE: AtomicU64 = AtomicU64::new(1);

    struct Fixture {
        root: std::path::PathBuf,
        node: NodeIdentityStore,
        now: SystemTime,
        membership_key: SigningKey,
        revocation_key: SigningKey,
    }

    impl Fixture {
        fn new(label: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "ozma-mesh-runtime-{label}-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let uid = unsafe { libc::geteuid() };
            let node =
                NodeIdentityStore::open_or_create(root.join("node.key"), "node-a", uid).unwrap();
            Self {
                root,
                node,
                now: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
                membership_key: SigningKey::from_bytes(&[121; 32]),
                revocation_key: SigningKey::from_bytes(&[122; 32]),
            }
        }

        // Keep each independent signed-input mutation explicit at the test
        // call sites; bundling them would make the negative cases harder to
        // audit.
        #[allow(clippy::too_many_arguments)]
        fn write_config(
            &self,
            label: &str,
            identity_override: bool,
            credential_expiry: u64,
            bad_credential: bool,
            revoked: bool,
            revocation_expiry: u64,
            bad_revocation: bool,
        ) -> std::path::PathBuf {
            let now = self.now.duration_since(UNIX_EPOCH).unwrap().as_secs();
            let identity = if identity_override {
                EnrollmentIdentity {
                    node_id: NodeId("other-node".into()),
                    public_key_fingerprint: PublicKeyFingerprint("sha256:other".into()),
                }
            } else {
                self.node.identity().clone()
            };
            let mut credential = SignedMembershipCredential {
                credential_id: "development-membership".into(),
                identity: identity.clone(),
                issued_at_unix: now - 10,
                expires_at_unix: credential_expiry,
                scopes: ["mesh.lease.start".into(), "mesh.lease.stop".into()].into(),
                signature: [0; 64],
            };
            credential.signature = self
                .membership_key
                .sign(&credential.canonical_signing_bytes().unwrap())
                .to_bytes();
            if bad_credential {
                credential.signature[0] ^= 1;
            }
            let mut snapshot = SignedRevocationSnapshot {
                sequence: 1,
                issued_at_unix: now - 10,
                expires_at_unix: revocation_expiry,
                revoked: if revoked {
                    vec![RevokedIdentity {
                        node_id: identity.node_id.clone(),
                        public_key_fingerprint: identity.public_key_fingerprint.clone(),
                    }]
                } else {
                    vec![]
                },
                signature: [0; 64],
            };
            snapshot.signature = self
                .revocation_key
                .sign(&snapshot.canonical_signing_bytes().unwrap())
                .to_bytes();
            if bad_revocation {
                snapshot.signature[0] ^= 1;
            }
            let value = json!({
                "format": 1,
                "membership_authority_key_hex": hex(&self.membership_key.verifying_key().to_bytes()),
                "revocation_authority_key_hex": hex(&self.revocation_key.verifying_key().to_bytes()),
                "credential": {"credential_id": credential.credential_id, "node_id": credential.identity.node_id.0, "public_key_fingerprint": credential.identity.public_key_fingerprint.0, "issued_at_unix": credential.issued_at_unix, "expires_at_unix": credential.expires_at_unix, "scopes": credential.scopes, "signature_hex": hex(&credential.signature)},
                "revocations": {"sequence": snapshot.sequence, "issued_at_unix": snapshot.issued_at_unix, "expires_at_unix": snapshot.expires_at_unix, "revoked": snapshot.revoked.iter().map(|v| json!({"node_id": v.node_id.0, "public_key_fingerprint": v.public_key_fingerprint.0})).collect::<Vec<_>>(), "signature_hex": hex(&snapshot.signature)},
                "selected_node_id": self.node.identity().node_id.0,
                "allowed_owners": ["tenant.app"], "policy_digest": "ab".repeat(32),
                "claim": {"cpu_millis": 250, "memory_bytes": 4096, "process_count": 1}, "backend": "native_process", "lease_ttl_ms": 30000, "max_observation_age_ms": 5000
            });
            let path = self.root.join(format!("{label}.json"));
            fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }

        fn load(&self, path: &Path) -> io::Result<RootPinnedMeshRuntime> {
            RootPinnedMeshRuntime::load(
                path,
                &self.root.join("revocations.journal"),
                unsafe { libc::geteuid() },
                &self.node,
                self.now,
            )
        }

        fn load_as(&self, path: &Path, uid: u32) -> io::Result<RootPinnedMeshRuntime> {
            RootPinnedMeshRuntime::load(
                path,
                &self.root.join("revocations.journal"),
                uid,
                &self.node,
                self.now,
            )
        }

        fn signed_revocations(
            &self,
            sequence: u64,
            revoked: Vec<RevokedIdentity>,
        ) -> SignedRevocationSnapshot {
            let now = self.now.duration_since(UNIX_EPOCH).unwrap().as_secs();
            let mut snapshot = SignedRevocationSnapshot {
                sequence,
                issued_at_unix: now.saturating_sub(1),
                expires_at_unix: now + 3600,
                revoked,
                signature: [0; 64],
            };
            snapshot.signature = self
                .revocation_key
                .sign(&snapshot.canonical_signing_bytes().unwrap())
                .to_bytes();
            snapshot
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn revocation_wire(snapshot: &SignedRevocationSnapshot) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "format": 1,
            "sequence": snapshot.sequence,
            "issued_at_unix": snapshot.issued_at_unix,
            "expires_at_unix": snapshot.expires_at_unix,
            "revoked": snapshot.revoked.iter().map(|entry| serde_json::json!({
                "node_id": entry.node_id.0,
                "public_key_fingerprint": entry.public_key_fingerprint.0,
            })).collect::<Vec<_>>(),
            "signature_hex": hex(&snapshot.signature),
        }))
        .unwrap()
    }

    #[test]
    fn root_pinned_policy_binds_node_artifact_and_app_owner() {
        let fixture = Fixture::new("valid");
        let path = fixture.write_config(
            "mesh",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let mut loaded = fixture.load(&path).unwrap();
        let context = AppSessionContext {
            app_instance: "app@one".into(),
            session: "session-one".into(),
            owner: "tenant.app".into(),
            artifact_sha256: Some("cd".repeat(32)),
            session_log_limits: None,
            settings: None,
        };
        let body = MeshSubmitRequest {
            expected_store_revision: 0,
            workload_id: "demo".into(),
            backend: BackendKind::NativeProcess,
            artifact_digest: "cd".repeat(32),
        };
        let authorized = loaded
            .policy
            .authorize_submit(&context, "request-1", &body)
            .unwrap();
        assert_eq!(authorized.identity, *fixture.node.identity());
        assert_eq!(authorized.owner.as_str(), "tenant.app");
        assert_eq!(authorized.selected_node_id, "node-a");
        let mut forged = context;
        forged.owner = "tenant.attacker".into();
        assert!(matches!(
            loaded.policy.authorize_submit(&forged, "request-2", &body),
            Err(BrokerFault::Denied)
        ));
    }

    #[test]
    fn membership_use_rechecks_credential_and_revocation_freshness() {
        let fixture = Fixture::new("membership-use-recheck");
        let path = fixture.write_config(
            "mesh",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let mut loaded = fixture.load(&path).unwrap();
        assert!(loaded.verify_current_membership(fixture.now).is_ok());

        let expired = UNIX_EPOCH + Duration::from_secs(1_800_000_101);
        assert!(matches!(
            loaded.verify_current_membership(expired),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[cfg(unix)]
    #[test]
    fn serialized_o1_owner_accepts_new_signed_revocation_then_denies_before_grant_receipt_or_effect(
    ) {
        use crate::broker::{AuthenticatedPeerCredentials, BrokerFault};
        use crate::capability_control_protocol::{
            CapabilityControlAuthorizer, CapabilityControlContext, CapabilityControlOperation,
            CapabilityControlRequest, CapabilityDispatchTarget, OzmadControlAuthorizationContext,
            CAPABILITY_CONTROL_SCHEMA_VERSION,
        };
        use crate::o1_runtime_authority::MembershipGatedO1Authorizer;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingControllerAndGrant {
            preflight: Arc<AtomicUsize>,
            grant: Arc<AtomicUsize>,
        }

        impl CapabilityControlAuthorizer for CountingControllerAndGrant {
            type Context = ();

            fn preflight(
                &mut self,
                _peer: AuthenticatedPeerCredentials,
            ) -> Result<(), BrokerFault> {
                self.preflight.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            fn authorize(
                &mut self,
                _peer: AuthenticatedPeerCredentials,
                _request: &CapabilityControlRequest,
            ) -> Result<Self::Context, BrokerFault> {
                self.grant.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        let mut fixture = Fixture::new("o1-owner-live-revocation");
        fixture.now = SystemTime::now();
        let now_unix = fixture.now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let path = fixture.write_config(
            "mesh",
            false,
            now_unix + 3600,
            false,
            false,
            now_unix + 3600,
            false,
        );
        let membership = fixture.load(&path).unwrap();
        let preflight_calls = Arc::new(AtomicUsize::new(0));
        let grant_calls = Arc::new(AtomicUsize::new(0));
        let (update_sender, update_owner) =
            crate::o1_revocation_update::bounded_o1_revocation_update_queue(4).unwrap();
        let mut owner = MembershipGatedO1Authorizer::with_revocation_updates(
            CountingControllerAndGrant {
                preflight: Arc::clone(&preflight_calls),
                grant: Arc::clone(&grant_calls),
            },
            Some(membership),
            update_owner,
        );
        let receipt_count = Arc::new(AtomicUsize::new(0));
        let effect_count = Arc::new(AtomicUsize::new(0));
        let peer =
            crate::broker::test_authenticated_peer_credentials(crate::broker::PeerCredentials {
                pid: 77,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            });
        let request = CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "o1-before-revocation".into(),
            operation: CapabilityControlOperation::Start,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        };

        // Model the serialized owner order: membership, peer preflight,
        // authorization/grant, then durable receipt and effect handling.
        owner.preflight(peer).unwrap();
        owner.authorize(peer, &request).unwrap();
        receipt_count.fetch_add(1, Ordering::Relaxed);
        effect_count.fetch_add(1, Ordering::Relaxed);
        assert_eq!(preflight_calls.load(Ordering::Relaxed), 1);
        assert_eq!(grant_calls.load(Ordering::Relaxed), 1);
        assert_eq!(receipt_count.load(Ordering::Relaxed), 1);
        assert_eq!(effect_count.load(Ordering::Relaxed), 1);

        let mut invalid_signer = fixture.signed_revocations(2, Vec::new());
        invalid_signer.signature[0] ^= 1;
        let invalid_reply = update_sender
            .try_submit_signed_snapshot(revocation_wire(&invalid_signer))
            .unwrap();
        owner.preflight(peer).unwrap();
        assert_eq!(
            invalid_reply.recv_timeout(Duration::from_secs(1)).unwrap(),
            crate::o1_revocation_update::O1RevocationUpdateResult::Denied
        );

        let replay = fixture.signed_revocations(1, Vec::new());
        let replay_reply = update_sender
            .try_submit_signed_snapshot(revocation_wire(&replay))
            .unwrap();
        owner.preflight(peer).unwrap();
        assert_eq!(
            replay_reply.recv_timeout(Duration::from_secs(1)).unwrap(),
            crate::o1_revocation_update::O1RevocationUpdateResult::Denied
        );

        let identity = fixture.node.identity();
        let next_snapshot = fixture.signed_revocations(
            2,
            vec![RevokedIdentity {
                node_id: identity.node_id.clone(),
                public_key_fingerprint: identity.public_key_fingerprint.clone(),
            }],
        );
        let update_reply = update_sender
            .try_submit_signed_snapshot(revocation_wire(&next_snapshot))
            .unwrap();
        owner.process_pending_owner_updates().unwrap();
        assert_eq!(
            update_reply.recv_timeout(Duration::from_secs(1)).unwrap(),
            crate::o1_revocation_update::O1RevocationUpdateResult::Accepted
        );
        assert_eq!(owner.preflight(peer), Err(BrokerFault::Denied));

        let journal: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.root.join("revocations.journal")).unwrap())
                .unwrap();
        assert_eq!(journal["sequence"], 2);
        let anchor: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.root.join("revocations.anchor")).unwrap())
                .unwrap();
        assert!(anchor["heads"]
            .as_object()
            .unwrap()
            .values()
            .any(|head| head["sequence"] == 2));

        assert_eq!(owner.authorize(peer, &request), Err(BrokerFault::Denied));
        assert_eq!(preflight_calls.load(Ordering::Relaxed), 3);
        assert_eq!(grant_calls.load(Ordering::Relaxed), 1);
        assert_eq!(receipt_count.load(Ordering::Relaxed), 1);
        assert_eq!(effect_count.load(Ordering::Relaxed), 1);

        drop(owner);
        assert!(matches!(
            fixture.load(&path),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn policy_clock_remains_in_boot_domain_across_runtime_reopen() {
        let fixture = Fixture::new("boot-clock-reopen");
        let path = fixture.write_config(
            "mesh",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );

        let first = fixture.load(&path).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let first_sample = first.policy.time().unwrap().now_ms;
        drop(first);

        std::thread::sleep(Duration::from_millis(5));
        let reopened = fixture.load(&path).unwrap();
        let reopened_sample = reopened.policy.time().unwrap().now_ms;
        assert!(reopened_sample > first_sample);
    }

    #[test]
    fn preprovisioned_loader_reuses_identity_and_fails_without_creating_one() {
        let fixture = Fixture::new("preprovisioned-loader");
        let config = fixture.write_config(
            "mesh",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let owner_uid = unsafe { libc::geteuid() };
        let journal = fixture.root.join("root-revocations.json");
        let missing_identity = fixture.root.join("not-provisioned.key");
        let missing = RootPinnedMeshRuntime::load_from_preprovisioned_identity(
            &config,
            &journal,
            &missing_identity,
            &fixture.node.identity().node_id.0,
            owner_uid,
            fixture.now,
        );
        assert!(matches!(missing, Err(error) if error.kind() == io::ErrorKind::NotFound));
        assert!(!missing_identity.exists());
        assert!(!journal.exists());

        let loaded = RootPinnedMeshRuntime::load_from_preprovisioned_identity(
            &config,
            &journal,
            &fixture.root.join("node.key"),
            &fixture.node.identity().node_id.0,
            owner_uid,
            fixture.now,
        )
        .unwrap();
        assert!(journal.is_file());
        assert!(journal.with_extension("anchor").is_file());
        drop(loaded);
    }

    #[test]
    fn config_fails_closed_for_bad_signature_identity_revocation_and_expiry() {
        let now = 1_800_000_000;
        let cases = [
            (
                "credential-signature",
                false,
                now + 100,
                true,
                false,
                now + 100,
                false,
            ),
            (
                "identity-mismatch",
                true,
                now + 100,
                false,
                false,
                now + 100,
                false,
            ),
            ("revoked", false, now + 100, false, true, now + 100, false),
            (
                "credential-expired",
                false,
                now - 1,
                false,
                false,
                now + 100,
                false,
            ),
            (
                "revocation-expired",
                false,
                now + 100,
                false,
                false,
                now - 1,
                false,
            ),
            (
                "revocation-signature",
                false,
                now + 100,
                false,
                false,
                now + 100,
                true,
            ),
        ];
        for (
            label,
            mismatch,
            credential_expiry,
            bad_credential,
            revoked,
            revocation_expiry,
            bad_revocation,
        ) in cases
        {
            let fixture = Fixture::new(label);
            let path = fixture.write_config(
                label,
                mismatch,
                credential_expiry,
                bad_credential,
                revoked,
                revocation_expiry,
                bad_revocation,
            );
            assert!(
                fixture.load(&path).is_err(),
                "case {label} must fail closed"
            );
        }
    }

    #[test]
    fn root_runtime_anchors_initial_snapshot_and_rejects_a_stale_journal_head() {
        let fixture = Fixture::new("anchor-runtime");
        let config = fixture.write_config(
            "mesh",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let journal_path = fixture.root.join("revocations.journal");
        let anchor_path = journal_path.with_extension("anchor");
        drop(fixture.load(&config).unwrap());
        assert!(anchor_path.is_file());

        let verifier =
            PinnedRevocationVerifier::new(fixture.revocation_key.verifying_key().to_bytes())
                .unwrap();
        let mut ahead = SignedRevocationSnapshot {
            sequence: 2,
            issued_at_unix: 1_799_999_990,
            expires_at_unix: 1_800_000_100,
            revoked: vec![],
            signature: [0; 64],
        };
        ahead.signature = fixture
            .revocation_key
            .sign(&ahead.canonical_signing_bytes().unwrap())
            .to_bytes();
        let mut anchor =
            FileRevocationAnchor::open(&anchor_path, unsafe { libc::geteuid() }).unwrap();
        anchor
            .check_and_advance(
                verifier.key_fingerprint(),
                ahead.sequence,
                canonical_signed_snapshot_digest(&ahead).unwrap(),
            )
            .unwrap();
        drop(anchor);

        assert_eq!(
            load_error(&fixture, &config),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn config_rejects_symlink_unsafe_mode_and_unknown_fields() {
        let fixture = Fixture::new("unsafe");
        let valid = fixture.write_config(
            "valid",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let link = fixture.root.join("link.json");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(fixture.load(&link).is_err());
        assert_eq!(
            load_error_as(&fixture, &valid, unsafe { libc::geteuid() }.wrapping_add(1)),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            load_error(&fixture, &valid),
            io::ErrorKind::PermissionDenied
        );
        fs::write(&valid, br#"{"format":1,"unknown":true}"#).unwrap();
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_error(&fixture, &valid), io::ErrorKind::InvalidData);

        fs::write(&valid, vec![b'x'; MAX_CONFIG_BYTES as usize + 1]).unwrap();
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_error(&fixture, &valid),
            io::ErrorKind::PermissionDenied
        );

        let malformed = fixture.write_config(
            "malformed",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&malformed).unwrap()).unwrap();
        value["membership_authority_key_hex"] = json!("nope");
        fs::write(&malformed, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(load_error(&fixture, &malformed), io::ErrorKind::InvalidData);

        let no_snapshot = fixture.write_config(
            "no-snapshot",
            false,
            1_800_000_100,
            false,
            false,
            1_800_000_100,
            false,
        );
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&no_snapshot).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("revocations");
        fs::write(&no_snapshot, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::set_permissions(&no_snapshot, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_error(&fixture, &no_snapshot),
            io::ErrorKind::PermissionDenied
        );
    }

    fn load_error(fixture: &Fixture, path: &Path) -> io::ErrorKind {
        match fixture.load(path) {
            Ok(_) => panic!("config unexpectedly loaded"),
            Err(error) => error.kind(),
        }
    }

    fn load_error_as(fixture: &Fixture, path: &Path, uid: u32) -> io::ErrorKind {
        match fixture.load_as(path, uid) {
            Ok(_) => panic!("config unexpectedly loaded"),
            Err(error) => error.kind(),
        }
    }
}
