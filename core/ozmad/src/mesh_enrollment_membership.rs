//! Development-only bridge from offline enrollment artifacts to membership credentials.
//!
//! The enrollment and membership credential formats are separate contracts.
//! This module verifies the enrollment artifact, applies an explicit local
//! capability-to-scope policy, and issues a new membership credential under a
//! separate development signer. It does not establish protocol
//! interoperability, authority equivalence, production enrollment, or trust.

#[cfg(test)]
use crate::enrollment::EnrollmentIdentity;
use crate::enrollment_revocation_journal::RevocationJournal;
use crate::membership_credential::{
    MembershipCredentialError, MembershipUseError, PinnedMembershipVerifier,
    SignedMembershipCredential,
};
use crate::mesh_enrollment_protocol::{
    DevelopmentEnrollmentCredential, EnrollmentCompatibilityOffer, EnrollmentProtocolError,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_MEMBERSHIP_TTL_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug)]
pub enum EnrollmentMembershipBridgeError {
    InvalidConfiguration,
    NoMappedScopes,
    IdentityRevoked,
    Enrollment(EnrollmentProtocolError),
    Membership(MembershipCredentialError),
    MembershipUse(MembershipUseError),
}

impl std::fmt::Display for EnrollmentMembershipBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("invalid development bridge configuration"),
            Self::NoMappedScopes => {
                f.write_str("enrollment capabilities map to no membership scopes")
            }
            Self::IdentityRevoked => f.write_str("enrollment identity is revoked"),
            Self::Enrollment(error) => write!(f, "enrollment credential rejected: {error:?}"),
            Self::Membership(error) => write!(f, "membership credential rejected: {error:?}"),
            Self::MembershipUse(error) => write!(f, "membership use rejected: {error}"),
        }
    }
}

impl std::error::Error for EnrollmentMembershipBridgeError {}

/// Explicit local development policy. A capability has no membership meaning
/// unless it appears here with one or more explicitly assigned scopes.
pub struct DevelopmentCapabilityScopePolicy {
    scopes_by_capability: BTreeMap<String, BTreeSet<String>>,
    max_credential_ttl_secs: u64,
}

impl DevelopmentCapabilityScopePolicy {
    pub fn new(
        scopes_by_capability: BTreeMap<String, BTreeSet<String>>,
        max_credential_ttl_secs: u64,
    ) -> Result<Self, EnrollmentMembershipBridgeError> {
        if scopes_by_capability.is_empty()
            || max_credential_ttl_secs == 0
            || max_credential_ttl_secs > MAX_MEMBERSHIP_TTL_SECS
            || scopes_by_capability
                .iter()
                .any(|(capability, scopes)| capability.is_empty() || scopes.is_empty())
        {
            return Err(EnrollmentMembershipBridgeError::InvalidConfiguration);
        }
        Ok(Self {
            scopes_by_capability,
            max_credential_ttl_secs,
        })
    }
}

/// Local development issuer. Its signing key must be separate from the
/// enrollment authority key. Keep both keys out of production images.
pub struct DevelopmentEnrollmentMembershipBridge {
    enrollment_authority_key: [u8; 32],
    membership_signing_key: SigningKey,
    policy: DevelopmentCapabilityScopePolicy,
}

impl DevelopmentEnrollmentMembershipBridge {
    pub fn new(
        enrollment_authority_key: [u8; 32],
        membership_signing_seed: [u8; 32],
        policy: DevelopmentCapabilityScopePolicy,
    ) -> Result<Self, EnrollmentMembershipBridgeError> {
        let membership_signing_key = SigningKey::from_bytes(&membership_signing_seed);
        if membership_signing_key.verifying_key().to_bytes() == enrollment_authority_key {
            return Err(EnrollmentMembershipBridgeError::InvalidConfiguration);
        }
        Ok(Self {
            enrollment_authority_key,
            membership_signing_key,
            policy,
        })
    }

    pub fn membership_verifying_key(&self) -> [u8; 32] {
        self.membership_signing_key.verifying_key().to_bytes()
    }

    /// Verify the offline enrollment artifact, map only explicitly configured
    /// capabilities, then sign and use-check a distinct membership credential.
    /// The current durable revocation snapshot is required both at issuance and
    /// at membership use.
    pub fn issue_for_local_use(
        &self,
        offer: &EnrollmentCompatibilityOffer,
        enrollment: &DevelopmentEnrollmentCredential,
        revocations: &RevocationJournal,
        now: SystemTime,
    ) -> Result<SignedMembershipCredential, EnrollmentMembershipBridgeError> {
        enrollment
            .verify(self.enrollment_authority_key, offer, now)
            .map_err(EnrollmentMembershipBridgeError::Enrollment)?;
        if self.membership_signing_key.verifying_key().to_bytes() == enrollment.node_public_key {
            return Err(EnrollmentMembershipBridgeError::InvalidConfiguration);
        }

        let snapshot = revocations.snapshot_at(now).map_err(|error| {
            EnrollmentMembershipBridgeError::MembershipUse(MembershipUseError::RevocationJournal(
                error,
            ))
        })?;
        if snapshot.contains(&enrollment.identity) {
            return Err(EnrollmentMembershipBridgeError::IdentityRevoked);
        }

        let mut scopes = BTreeSet::new();
        for capability in &enrollment.capabilities {
            if let Some(mapped_scopes) = self.policy.scopes_by_capability.get(capability) {
                scopes.extend(mapped_scopes.iter().cloned());
            }
        }
        if scopes.is_empty() {
            return Err(EnrollmentMembershipBridgeError::NoMappedScopes);
        }

        let now_unix = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EnrollmentMembershipBridgeError::InvalidConfiguration)?
            .as_secs();
        let max_expiry = now_unix
            .checked_add(self.policy.max_credential_ttl_secs)
            .ok_or(EnrollmentMembershipBridgeError::InvalidConfiguration)?;
        let expires_at_unix = enrollment.not_after_unix.min(max_expiry);
        if expires_at_unix <= now_unix {
            return Err(EnrollmentMembershipBridgeError::InvalidConfiguration);
        }

        let mut credential = SignedMembershipCredential {
            credential_id: membership_credential_id(enrollment),
            identity: enrollment.identity.clone(),
            issued_at_unix: now_unix,
            expires_at_unix,
            scopes,
            signature: [0; 64],
        };
        let signing_bytes = credential
            .canonical_signing_bytes()
            .map_err(EnrollmentMembershipBridgeError::Membership)?;
        credential.signature = self.membership_signing_key.sign(&signing_bytes).to_bytes();

        let verifier = PinnedMembershipVerifier::new(self.membership_verifying_key())
            .map_err(EnrollmentMembershipBridgeError::Membership)?;
        verifier
            .verify_for_use(&credential, &enrollment.identity, revocations, now)
            .map_err(EnrollmentMembershipBridgeError::MembershipUse)?;
        Ok(credential)
    }
}

fn membership_credential_id(enrollment: &DevelopmentEnrollmentCredential) -> String {
    let mut digest = Sha256::new();
    digest.update(b"ozmaos/dev-enrollment-membership-id/v1\0");
    append_id_field(&mut digest, &enrollment.request_id);
    append_id_field(&mut digest, &enrollment.identity.node_id.0);
    append_id_field(&mut digest, &enrollment.identity.public_key_fingerprint.0);
    append_id_field(&mut digest, &enrollment.serial);
    digest.update(enrollment.authority_signature);
    let hash = digest.finalize();
    let mut out = String::from("dev-membership-");
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn append_id_field(digest: &mut Sha256, value: &str) {
    digest.update((value.len() as u64).to_be_bytes());
    digest.update(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{NodeId, PublicKeyFingerprint};
    use crate::enrollment_revocation::{
        PinnedRevocationVerifier, RevokedIdentity, SignedRevocationSnapshot,
    };
    use crate::mesh_enrollment_protocol::{
        sign_offer, DevelopmentEnrollmentAuthority, DevelopmentEnrollmentPolicy,
        EnrollmentOfferRequest,
    };
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    const NOW: u64 = 1_800_000_100;

    fn identity(node_key: &SigningKey) -> EnrollmentIdentity {
        EnrollmentIdentity {
            node_id: NodeId("node-bridge-test".into()),
            public_key_fingerprint: PublicKeyFingerprint(format!(
                "sha256:{:x}",
                Sha256::digest(node_key.verifying_key().to_bytes())
            )),
        }
    }

    fn enrollment(
        expires_at_unix: u64,
    ) -> (
        EnrollmentCompatibilityOffer,
        DevelopmentEnrollmentCredential,
        SigningKey,
    ) {
        let node_key = SigningKey::from_bytes(&[71; 32]);
        let identity = identity(&node_key);
        let offer = sign_offer(
            &node_key,
            EnrollmentOfferRequest {
                request_id: "request-bridge-test".into(),
                identity,
                supported_versions: vec![1, 2],
                capabilities: vec!["metrics".into(), "workload.submit".into()],
                nonce: [72; 32],
                issued_at_unix: NOW - 10,
                expires_at_unix: NOW + 300,
            },
        )
        .unwrap();
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let issued = authority
            .negotiate_and_issue(
                &offer,
                &DevelopmentEnrollmentPolicy {
                    supported_versions: vec![1, 2],
                    allowed_capabilities: vec!["metrics".into(), "workload.submit".into()],
                    serial: "enrollment-serial-bridge-test".into(),
                    not_before_unix: NOW - 10,
                    not_after_unix: expires_at_unix,
                },
                NOW,
            )
            .unwrap();
        (offer, issued, node_key)
    }

    fn revocation_journal(
        path: &std::path::Path,
        revoked: Vec<EnrollmentIdentity>,
        now: SystemTime,
    ) -> (RevocationJournal, PinnedRevocationVerifier) {
        revocation_journal_with_expiry(path, revoked, NOW + 500, now)
    }

    fn revocation_journal_with_expiry(
        path: &std::path::Path,
        revoked: Vec<EnrollmentIdentity>,
        expires_at_unix: u64,
        now: SystemTime,
    ) -> (RevocationJournal, PinnedRevocationVerifier) {
        let signer = SigningKey::from_bytes(&[74; 32]);
        let verifier = PinnedRevocationVerifier::new(signer.verifying_key().to_bytes()).unwrap();
        let mut journal =
            RevocationJournal::open(path, unsafe { libc::geteuid() }, &verifier).unwrap();
        let mut snapshot = SignedRevocationSnapshot {
            sequence: 1,
            issued_at_unix: NOW - 10,
            expires_at_unix,
            revoked: revoked
                .into_iter()
                .map(|identity| RevokedIdentity {
                    node_id: identity.node_id,
                    public_key_fingerprint: identity.public_key_fingerprint,
                })
                .collect(),
            signature: [0; 64],
        };
        snapshot.signature = signer
            .sign(&snapshot.canonical_signing_bytes().unwrap())
            .to_bytes();
        journal.accept(&verifier, &snapshot, now).unwrap();
        (journal, verifier)
    }

    fn bridge(enrollment_authority_key: [u8; 32]) -> DevelopmentEnrollmentMembershipBridge {
        DevelopmentEnrollmentMembershipBridge::new(
            enrollment_authority_key,
            [75; 32],
            DevelopmentCapabilityScopePolicy::new(
                BTreeMap::from([
                    (
                        "workload.submit".into(),
                        BTreeSet::from(["mesh.workload.submit".into()]),
                    ),
                    (
                        "metrics".into(),
                        BTreeSet::from(["mesh.observation.publish".into()]),
                    ),
                ]),
                120,
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn temp_dir() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-enrollment-membership-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn at(unix: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(unix)
    }

    #[test]
    fn issues_only_explicitly_mapped_scopes_and_survives_revocation_journal_reopen() {
        let path = temp_dir();
        let (offer, enrollment, _) = enrollment(NOW + 600);
        let identity = enrollment.identity.clone();
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let bridge = bridge(authority.verifying_key());
        let (journal, _) = revocation_journal(&path.join("revocations.json"), vec![], at(NOW));
        let membership = bridge
            .issue_for_local_use(&offer, &enrollment, &journal, at(NOW))
            .unwrap();
        assert_eq!(membership.identity, identity);
        assert_eq!(
            membership.scopes,
            BTreeSet::from([
                "mesh.observation.publish".into(),
                "mesh.workload.submit".into(),
            ])
        );
        assert_eq!(membership.expires_at_unix, NOW + 120);
        drop(journal);

        let revocation_signer = SigningKey::from_bytes(&[74; 32]);
        let revocation_verifier =
            PinnedRevocationVerifier::new(revocation_signer.verifying_key().to_bytes()).unwrap();
        let reopened = RevocationJournal::open(
            path.join("revocations.json"),
            unsafe { libc::geteuid() },
            &revocation_verifier,
        )
        .unwrap();
        let verifier = PinnedMembershipVerifier::new(bridge.membership_verifying_key()).unwrap();
        let verified = verifier
            .verify_for_use(&membership, &identity, &reopened, at(NOW))
            .unwrap();
        assert_eq!(verified.scopes(), &membership.scopes);
        drop(reopened);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn capability_without_mapping_is_never_copied_as_a_scope() {
        let path = temp_dir();
        let (offer, enrollment, _) = enrollment(NOW + 600);
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let bridge = DevelopmentEnrollmentMembershipBridge::new(
            authority.verifying_key(),
            [75; 32],
            DevelopmentCapabilityScopePolicy::new(
                BTreeMap::from([(
                    "metrics".into(),
                    BTreeSet::from(["mesh.observation.publish".into()]),
                )]),
                120,
            )
            .unwrap(),
        )
        .unwrap();
        let (journal, _) = revocation_journal(&path.join("revocations.json"), vec![], at(NOW));
        let membership = bridge
            .issue_for_local_use(&offer, &enrollment, &journal, at(NOW))
            .unwrap();
        assert_eq!(
            membership.scopes,
            BTreeSet::from(["mesh.observation.publish".into()])
        );
        assert!(!membership.scopes.contains("workload.submit"));
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn revoked_enrollment_identity_cannot_receive_membership_credential() {
        let path = temp_dir();
        let (offer, enrollment, node_key) = enrollment(NOW + 600);
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let bridge = bridge(authority.verifying_key());
        let (journal, _) = revocation_journal(
            &path.join("revocations.json"),
            vec![identity(&node_key)],
            at(NOW),
        );
        assert!(matches!(
            bridge.issue_for_local_use(&offer, &enrollment, &journal, at(NOW)),
            Err(EnrollmentMembershipBridgeError::IdentityRevoked)
        ));
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn expired_enrollment_and_reused_authority_signer_are_rejected() {
        let path = temp_dir();
        let (offer, expired, _) = enrollment(NOW - 1);
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let bridge = bridge(authority.verifying_key());
        let (journal, _) = revocation_journal(&path.join("revocations.json"), vec![], at(NOW));
        assert!(matches!(
            bridge.issue_for_local_use(&offer, &expired, &journal, at(NOW)),
            Err(EnrollmentMembershipBridgeError::Enrollment(
                EnrollmentProtocolError::Expired
            ))
        ));

        let policy = DevelopmentCapabilityScopePolicy::new(
            BTreeMap::from([("metrics".into(), BTreeSet::from(["mesh.read".into()]))]),
            60,
        )
        .unwrap();
        assert!(matches!(
            DevelopmentEnrollmentMembershipBridge::new(authority.verifying_key(), [73; 32], policy,),
            Err(EnrollmentMembershipBridgeError::InvalidConfiguration)
        ));
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn missing_or_stale_revocation_snapshot_denies_membership_issuance() {
        let path = temp_dir();
        let (offer, enrollment, _) = enrollment(NOW + 600);
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let bridge = bridge(authority.verifying_key());
        let missing_revocation_signer = SigningKey::from_bytes(&[74; 32]);
        let missing_revocation_verifier =
            PinnedRevocationVerifier::new(missing_revocation_signer.verifying_key().to_bytes())
                .unwrap();
        let missing = RevocationJournal::open(
            path.join("missing-revocations.json"),
            unsafe { libc::geteuid() },
            &missing_revocation_verifier,
        )
        .unwrap();
        assert!(matches!(
            bridge.issue_for_local_use(&offer, &enrollment, &missing, at(NOW)),
            Err(EnrollmentMembershipBridgeError::MembershipUse(
                MembershipUseError::RevocationJournal(
                    crate::enrollment_revocation_journal::RevocationJournalError::MissingSnapshot
                )
            ))
        ));
        drop(missing);

        let (stale, _) = revocation_journal_with_expiry(
            &path.join("stale-revocations.json"),
            vec![],
            NOW + 1,
            at(NOW),
        );
        assert!(matches!(
            bridge.issue_for_local_use(&offer, &enrollment, &stale, at(NOW + 2)),
            Err(EnrollmentMembershipBridgeError::MembershipUse(
                MembershipUseError::RevocationJournal(_)
            ))
        ));
        drop(stale);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn membership_signer_cannot_reuse_the_enrolled_node_key() {
        let path = temp_dir();
        let (offer, enrollment, node_key) = enrollment(NOW + 600);
        let authority = DevelopmentEnrollmentAuthority::from_development_seed([73; 32]);
        let bridge = DevelopmentEnrollmentMembershipBridge::new(
            authority.verifying_key(),
            [71; 32],
            DevelopmentCapabilityScopePolicy::new(
                BTreeMap::from([(
                    "metrics".into(),
                    BTreeSet::from(["mesh.observation.publish".into()]),
                )]),
                120,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            node_key.verifying_key().to_bytes(),
            enrollment.node_public_key
        );
        let (journal, _) = revocation_journal(&path.join("revocations.json"), vec![], at(NOW));
        assert!(matches!(
            bridge.issue_for_local_use(&offer, &enrollment, &journal, at(NOW)),
            Err(EnrollmentMembershipBridgeError::InvalidConfiguration)
        ));
        drop(journal);
        fs::remove_dir_all(path).unwrap();
    }
}
