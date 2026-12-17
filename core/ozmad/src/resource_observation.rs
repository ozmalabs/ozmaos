//! Signed resource observation ingestion for the local mesh reference.
//!
//! Observations are signed by the node key named by their public-key
//! fingerprint and accepted only with a current membership credential scoped
//! for publication. The ingestor persists each node's monotonic sequence with
//! its capacity observation. Signed Unix time is verified against wall time,
//! then its accepted age is projected into the paired process-monotonic epoch
//! used by resource graph leases. It has no remote transport or mesh-wide
//! authority.

use crate::enrollment::EnrollmentIdentity;
use crate::enrollment_revocation_journal::{RevocationJournal, RevocationJournalError};
use crate::membership_credential::{
    MembershipUseError, PinnedMembershipVerifier, SignedMembershipCredential,
};
use crate::placement_model::ResourceVector;
use crate::resource_graph_lease::{
    DurableResourceGraphLeaseModel, ResourceBudgetObservation, ResourceGraphJournalError,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const DOMAIN: &[u8] = b"ozmaos/resource-observation/v1\0";
const MAX_FIELD_BYTES: usize = 256;
const PUBLISH_SCOPE: &str = "mesh.resource.publish";
const MAX_FRESHNESS_WINDOW_MS: u64 = 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResourceObservation {
    pub identity: EnrollmentIdentity,
    pub node_public_key: [u8; 32],
    pub sequence: u64,
    pub observed_at_unix_ms: u64,
    pub budget: ResourceVector,
    pub signature: [u8; 64],
}

impl SignedResourceObservation {
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ResourceObservationError> {
        if !valid_field(&self.identity.node_id.0)
            || !valid_field(&self.identity.public_key_fingerprint.0)
            || self.sequence == 0
            || !valid_vector(self.budget)
        {
            return Err(ResourceObservationError::Malformed);
        }
        let mut out = DOMAIN.to_vec();
        append_field(&mut out, &self.identity.node_id.0)?;
        append_field(&mut out, &self.identity.public_key_fingerprint.0)?;
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.observed_at_unix_ms.to_be_bytes());
        out.extend_from_slice(&self.budget.cpu_millis.to_be_bytes());
        out.extend_from_slice(&self.budget.memory_bytes.to_be_bytes());
        out.extend_from_slice(&self.budget.process_count.to_be_bytes());
        Ok(out)
    }

    pub fn identity(&self) -> EnrollmentIdentity {
        self.identity.clone()
    }

    fn verify_node_signature(&self) -> Result<(), ResourceObservationError> {
        let fingerprint = format!("sha256:{:x}", Sha256::digest(self.node_public_key));
        if fingerprint != self.identity.public_key_fingerprint.0 {
            return Err(ResourceObservationError::KeyFingerprintMismatch);
        }
        let key = VerifyingKey::from_bytes(&self.node_public_key)
            .map_err(|_| ResourceObservationError::Malformed)?;
        let bytes = self.canonical_signing_bytes()?;
        key.verify_strict(&bytes, &Signature::from_bytes(&self.signature))
            .map_err(|_| ResourceObservationError::InvalidSignature)
    }
}

#[derive(Debug)]
pub enum ResourceObservationError {
    Membership(MembershipUseError),
    RevocationJournal(RevocationJournalError),
    Graph(ResourceGraphJournalError),
    Malformed,
    InvalidSignature,
    KeyFingerprintMismatch,
    ScopeDenied,
    FutureObservation,
    StaleObservation,
    MonotonicUnderflow,
    TimeOutOfRange,
}

impl std::fmt::Display for ResourceObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "resource observation rejected: {self:?}")
    }
}

impl std::error::Error for ResourceObservationError {}

pub struct ResourceObservationIngestor {
    membership: PinnedMembershipVerifier,
    revocations: RevocationJournal,
    graph: DurableResourceGraphLeaseModel,
}

/// Verified observation data ready to commit into the same durable resource
/// graph that performs placement and lease admission.
pub(crate) struct VerifiedResourceBudgetObservation {
    pub observation: ResourceBudgetObservation,
    pub sequence: u64,
}

/// Verify signed node capacity without selecting a separate journal. Runtime
/// admission can use this result to commit through its existing lease
/// coordinator, keeping observations and reservations under one graph owner.
/// `now` and `monotonic_now_ms` must be a paired sample from the same instant.
pub(crate) fn verify_signed_observation(
    membership_verifier: &PinnedMembershipVerifier,
    revocations: &RevocationJournal,
    membership: &SignedMembershipCredential,
    observation: &SignedResourceObservation,
    now: SystemTime,
    monotonic_now_ms: u64,
    max_age_ms: u64,
) -> Result<VerifiedResourceBudgetObservation, ResourceObservationError> {
    if max_age_ms == 0 || max_age_ms > MAX_FRESHNESS_WINDOW_MS {
        return Err(ResourceObservationError::Malformed);
    }
    observation.verify_node_signature()?;
    let verified = membership_verifier
        .verify_for_use(membership, &observation.identity, revocations, now)
        .map_err(ResourceObservationError::Membership)?;
    if !verified.scopes().contains(PUBLISH_SCOPE) {
        return Err(ResourceObservationError::ScopeDenied);
    }
    let now_ms = unix_millis(now)?;
    if observation.observed_at_unix_ms > now_ms {
        return Err(ResourceObservationError::FutureObservation);
    }
    if now_ms - observation.observed_at_unix_ms > max_age_ms {
        return Err(ResourceObservationError::StaleObservation);
    }
    let observation_age_ms = now_ms - observation.observed_at_unix_ms;
    let monotonic_observed_at_ms = monotonic_now_ms
        .checked_sub(observation_age_ms)
        .ok_or(ResourceObservationError::MonotonicUnderflow)?;
    Ok(VerifiedResourceBudgetObservation {
        observation: ResourceBudgetObservation {
            node_id: observation.identity.node_id.0.clone(),
            budget: observation.budget,
            // Signatures and freshness use Unix time, while graph leases use
            // the current process monotonic epoch. Preserve the verified age
            // without persisting a wall-clock timestamp into that graph.
            observed_at_ms: monotonic_observed_at_ms,
        },
        sequence: observation.sequence,
    })
}

impl ResourceObservationIngestor {
    pub fn new(
        membership: PinnedMembershipVerifier,
        revocations: RevocationJournal,
        graph: DurableResourceGraphLeaseModel,
    ) -> Self {
        Self {
            membership,
            revocations,
            graph,
        }
    }

    /// Verify node signature, membership scope/revocation and wall-clock
    /// freshness, project the accepted age into `monotonic_now_ms`, then
    /// atomically commit per-node sequence and capacity state.
    pub fn ingest(
        &mut self,
        membership: &SignedMembershipCredential,
        observation: &SignedResourceObservation,
        now: SystemTime,
        monotonic_now_ms: u64,
        max_age_ms: u64,
    ) -> Result<(), ResourceObservationError> {
        let verified = verify_signed_observation(
            &self.membership,
            &self.revocations,
            membership,
            observation,
            now,
            monotonic_now_ms,
            max_age_ms,
        )?;
        self.graph
            .observe_node_sequence(verified.observation, verified.sequence)
            .map_err(ResourceObservationError::Graph)
    }

    pub fn observation_sequence(&self, node_id: &str) -> Option<u64> {
        self.graph.observation_sequence(node_id)
    }

    pub fn held_capacity(&self, node_id: &str) -> Option<ResourceVector> {
        self.graph.held_capacity(node_id)
    }
}

/// Sign one observation using the node's local private identity key.
pub(crate) fn sign_observation(
    key: &SigningKey,
    identity: EnrollmentIdentity,
    sequence: u64,
    observed_at_unix_ms: u64,
    budget: ResourceVector,
) -> Result<SignedResourceObservation, ResourceObservationError> {
    let mut observation = SignedResourceObservation {
        identity,
        node_public_key: key.verifying_key().to_bytes(),
        sequence,
        observed_at_unix_ms,
        budget,
        signature: [0; 64],
    };
    observation.signature = key.sign(&observation.canonical_signing_bytes()?).to_bytes();
    Ok(observation)
}

fn unix_millis(now: SystemTime) -> Result<u64, ResourceObservationError> {
    let duration = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ResourceObservationError::TimeOutOfRange)?;
    u64::try_from(duration.as_millis()).map_err(|_| ResourceObservationError::TimeOutOfRange)
}

fn append_field(out: &mut Vec<u8>, value: &str) -> Result<(), ResourceObservationError> {
    if !valid_field(value) {
        return Err(ResourceObservationError::Malformed);
    }
    let length = u32::try_from(value.len()).map_err(|_| ResourceObservationError::Malformed)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn valid_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && !value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
}

fn valid_vector(vector: ResourceVector) -> bool {
    vector.cpu_millis > 0 && vector.memory_bytes > 0 && vector.process_count > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment_revocation::PinnedRevocationVerifier;
    use crate::enrollment_revocation::SignedRevocationSnapshot;
    use crate::placement_model::ResourceVector;
    use crate::resource_graph_lease::ResourceGraphJournalError;
    use ed25519_dalek::Signer;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        directory: std::path::PathBuf,
        now: SystemTime,
        authority: SigningKey,
        revocation: SigningKey,
        node: crate::node_identity::NodeIdentityStore,
        credential: SignedMembershipCredential,
    }

    fn build_fixture(scopes: &[&str]) -> Fixture {
        let directory = std::env::temp_dir().join(format!(
            "ozma-resource-observation-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let node = crate::node_identity::NodeIdentityStore::open_or_create(
            directory.join("node.key"),
            "node-a",
            unsafe { libc::geteuid() },
        )
        .unwrap();
        let authority = SigningKey::from_bytes(&[111; 32]);
        let revocation = SigningKey::from_bytes(&[112; 32]);
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_100);
        let mut credential = SignedMembershipCredential {
            credential_id: "membership-resource-test".into(),
            identity: node.identity().clone(),
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_500,
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            signature: [0; 64],
        };
        credential.signature = authority
            .sign(&credential.canonical_signing_bytes().unwrap())
            .to_bytes();
        Fixture {
            directory,
            now,
            authority,
            revocation,
            node,
            credential,
        }
    }

    fn revocation_snapshot(key: &SigningKey, sequence: u64) -> SignedRevocationSnapshot {
        let mut snapshot = SignedRevocationSnapshot {
            sequence,
            issued_at_unix: 1_800_000_000,
            expires_at_unix: 1_800_000_500,
            revoked: vec![],
            signature: [0; 64],
        };
        snapshot.signature = key
            .sign(&snapshot.canonical_signing_bytes().unwrap())
            .to_bytes();
        snapshot
    }

    fn ingestor(fixture: &Fixture) -> ResourceObservationIngestor {
        let revocation_verifier =
            PinnedRevocationVerifier::new(fixture.revocation.verifying_key().to_bytes()).unwrap();
        let revocation_path = fixture.directory.join("revocations.json");
        let mut revocations = crate::test_support::retry_fork_inherited_lock(
            || {
                RevocationJournal::open(
                    &revocation_path,
                    unsafe { libc::geteuid() },
                    &revocation_verifier,
                )
            },
            |error| matches!(error, crate::enrollment_revocation_journal::RevocationJournalError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse),
        )
        .unwrap();
        if revocations.sequence() == 0 {
            revocations
                .accept(
                    &revocation_verifier,
                    &revocation_snapshot(&fixture.revocation, 1),
                    fixture.now,
                )
                .unwrap();
        }
        let membership =
            PinnedMembershipVerifier::new(fixture.authority.verifying_key().to_bytes()).unwrap();
        let graph_path = fixture.directory.join("graph.json");
        let graph = crate::test_support::retry_fork_inherited_lock(
            || DurableResourceGraphLeaseModel::open(&graph_path, unsafe { libc::geteuid() }, 16),
            |error| matches!(error, ResourceGraphJournalError::Io(io) if io.kind() == std::io::ErrorKind::AddrInUse),
        )
        .unwrap();
        ResourceObservationIngestor::new(membership, revocations, graph)
    }

    fn signed_observation(
        node: &crate::node_identity::NodeIdentityStore,
        sequence: u64,
        timestamp_ms: u64,
        cpu: u64,
    ) -> SignedResourceObservation {
        node.sign_resource_observation(
            sequence,
            timestamp_ms,
            ResourceVector {
                cpu_millis: cpu,
                memory_bytes: 1024,
                process_count: 8,
            },
        )
        .unwrap()
    }

    #[test]
    fn sequence_and_capacity_survive_restart_and_reject_replay() {
        let fixture = build_fixture(&[PUBLISH_SCOPE]);
        let now_ms = unix_millis(fixture.now).unwrap();
        let first = signed_observation(&fixture.node, 1, now_ms, 2000);
        {
            let mut service = ingestor(&fixture);
            service
                .ingest(&fixture.credential, &first, fixture.now, 100, 5000)
                .unwrap();
            assert_eq!(service.observation_sequence("node-a"), Some(1));
            assert_eq!(
                service.held_capacity("node-a"),
                Some(ResourceVector {
                    cpu_millis: 2000,
                    memory_bytes: 1024,
                    process_count: 8,
                })
            );
        }
        let mut service = ingestor(&fixture);
        assert_eq!(service.observation_sequence("node-a"), Some(1));
        assert!(matches!(
            service.ingest(&fixture.credential, &first, fixture.now, 200, 5000),
            Err(ResourceObservationError::Graph(
                ResourceGraphJournalError::Model(
                    crate::resource_graph_lease::ResourceLeaseError::ObservationSequenceRollback
                )
            ))
        ));
        let second = signed_observation(&fixture.node, 2, now_ms, 3000);
        service
            .ingest(&fixture.credential, &second, fixture.now, 200, 5000)
            .unwrap();
        assert_eq!(service.observation_sequence("node-a"), Some(2));
        assert_eq!(service.held_capacity("node-a").unwrap().cpu_millis, 3000);
        drop(service);
        drop(fixture.node);
        fs::remove_dir_all(fixture.directory).unwrap();
    }

    #[test]
    fn verified_wall_clock_age_maps_into_the_monotonic_graph_epoch() {
        let fixture = build_fixture(&[PUBLISH_SCOPE]);
        let now_unix_ms = unix_millis(fixture.now).unwrap();
        let observation = signed_observation(&fixture.node, 1, now_unix_ms - 250, 2000);
        let service = ingestor(&fixture);
        let verified = verify_signed_observation(
            &service.membership,
            &service.revocations,
            &fixture.credential,
            &observation,
            fixture.now,
            1000,
            5000,
        )
        .unwrap();
        assert_eq!(verified.observation.observed_at_ms, 750);
        drop(service);
        drop(fixture.node);
        fs::remove_dir_all(fixture.directory).unwrap();
    }

    #[test]
    fn stale_foreign_key_and_missing_scope_are_denied_without_capacity_mutation() {
        let fixture = build_fixture(&[PUBLISH_SCOPE]);
        let now_ms = unix_millis(fixture.now).unwrap();
        let mut service = ingestor(&fixture);
        let stale = signed_observation(&fixture.node, 1, now_ms - 5001, 2000);
        assert!(matches!(
            service.ingest(&fixture.credential, &stale, fixture.now, 100, 5000),
            Err(ResourceObservationError::StaleObservation)
        ));
        assert_eq!(service.observation_sequence("node-a"), None);

        let future = signed_observation(&fixture.node, 1, now_ms + 1, 2000);
        assert!(matches!(
            service.ingest(&fixture.credential, &future, fixture.now, 100, 5000),
            Err(ResourceObservationError::FutureObservation)
        ));
        let too_old_for_epoch = signed_observation(&fixture.node, 1, now_ms - 500, 2000);
        assert!(matches!(
            service.ingest(
                &fixture.credential,
                &too_old_for_epoch,
                fixture.now,
                100,
                5000
            ),
            Err(ResourceObservationError::MonotonicUnderflow)
        ));
        assert_eq!(service.observation_sequence("node-a"), None);

        let mut tampered = signed_observation(&fixture.node, 1, now_ms, 2000);
        tampered.budget.cpu_millis = 9000;
        assert!(matches!(
            service.ingest(&fixture.credential, &tampered, fixture.now, 100, 5000),
            Err(ResourceObservationError::InvalidSignature)
        ));
        assert_eq!(service.observation_sequence("node-a"), None);

        let limited = build_fixture(&["mesh.resource.read"]);
        let mut limited_service = ingestor(&limited);
        let no_scope = signed_observation(&limited.node, 1, now_ms, 2000);
        assert!(matches!(
            limited_service.ingest(&limited.credential, &no_scope, limited.now, 100, 5000),
            Err(ResourceObservationError::ScopeDenied)
        ));
        assert_eq!(limited_service.observation_sequence("node-a"), None);
        drop(limited_service);
        drop(service);
        drop(limited.node);
        drop(fixture.node);
        fs::remove_dir_all(limited.directory).unwrap();
        fs::remove_dir_all(fixture.directory).unwrap();
    }
}
