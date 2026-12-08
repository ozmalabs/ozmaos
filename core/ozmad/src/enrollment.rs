//! Pure enrollment state model for the Ozma runtime integration.
//!
//! This module records state and metadata only. It performs no HTTP, token
//! validation, cryptography, persistence, or key generation. A caller supplies
//! the public-key fingerprint; private key material is never accepted here.
//! This is not live enrollment qualification or a production authorization
//! implementation.

use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodeId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKeyFingerprint(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentIdentity {
    pub node_id: NodeId,
    pub public_key_fingerprint: PublicKeyFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMetadata {
    pub token_id: String,
    pub expires_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateMetadata {
    pub certificate_id: String,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledMetadata {
    pub identity: EnrollmentIdentity,
    pub certificate: CertificateMetadata,
    // Replay marker only: adapters should supply a non-secret, stable token ID.
    consumed_token: TokenMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum EnrollmentState {
    #[default]
    Unconfigured,
    AwaitingAuthorization {
        identity: EnrollmentIdentity,
        consumed_token: Option<TokenMetadata>,
    },
    Authorized {
        identity: EnrollmentIdentity,
        token: TokenMetadata,
    },
    Enrolled(EnrolledMetadata),
    Revoked {
        enrolled: EnrolledMetadata,
        reason: Option<String>,
    },
    NeedsReenrollment {
        previous: Option<EnrolledMetadata>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentError {
    IdentityMismatch,
    InvalidTransition,
    TokenExpired,
    TokenReplay,
    InvalidCertificateValidity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginEnrollment {
    pub identity: EnrollmentIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationGrant {
    pub identity: EnrollmentIdentity,
    pub token: TokenMetadata,
}

pub trait EnrollmentAuthority {
    type Error;
    fn authorize(&mut self, request: &BeginEnrollment) -> Result<AuthorizationGrant, Self::Error>;
}

impl EnrollmentState {
    pub fn begin(&mut self, request: BeginEnrollment) -> Result<(), EnrollmentError> {
        match self {
            Self::Unconfigured => {
                *self = Self::AwaitingAuthorization {
                    identity: request.identity,
                    consumed_token: None,
                };
                Ok(())
            }
            Self::AwaitingAuthorization { identity, .. } if identity == &request.identity => Ok(()),
            Self::Authorized { identity, .. } if identity == &request.identity => Ok(()),
            Self::Enrolled(metadata) if metadata.identity == request.identity => Ok(()),
            Self::NeedsReenrollment { .. } | Self::Revoked { .. } => {
                Err(EnrollmentError::InvalidTransition)
            }
            _ => Err(EnrollmentError::IdentityMismatch),
        }
    }

    pub fn accept_authorization(
        &mut self,
        grant: AuthorizationGrant,
        now: SystemTime,
    ) -> Result<(), EnrollmentError> {
        if let Self::AwaitingAuthorization {
            identity,
            consumed_token,
        } = self
        {
            if identity != &grant.identity {
                return Err(EnrollmentError::IdentityMismatch);
            }
            if consumed_token.as_ref() == Some(&grant.token) {
                return Err(EnrollmentError::TokenReplay);
            }
        }
        if grant.token.expires_at <= now {
            return Err(EnrollmentError::TokenExpired);
        }
        match self {
            Self::AwaitingAuthorization { identity, .. } if identity == &grant.identity => {
                *self = Self::Authorized {
                    identity: grant.identity,
                    token: grant.token,
                };
                Ok(())
            }
            Self::Authorized { identity, token }
                if identity == &grant.identity && token == &grant.token =>
            {
                Err(EnrollmentError::TokenReplay)
            }
            Self::AwaitingAuthorization { .. } | Self::Authorized { .. } => {
                Err(EnrollmentError::IdentityMismatch)
            }
            Self::Enrolled(metadata)
                if metadata.identity == grant.identity
                    && metadata.consumed_token == grant.token =>
            {
                Err(EnrollmentError::TokenReplay)
            }
            Self::Revoked { enrolled, .. }
                if enrolled.identity == grant.identity
                    && enrolled.consumed_token == grant.token =>
            {
                Err(EnrollmentError::TokenReplay)
            }
            Self::NeedsReenrollment {
                previous: Some(metadata),
            } if metadata.identity == grant.identity && metadata.consumed_token == grant.token => {
                Err(EnrollmentError::TokenReplay)
            }
            _ => Err(EnrollmentError::InvalidTransition),
        }
    }

    pub fn complete(
        &mut self,
        certificate: CertificateMetadata,
        now: SystemTime,
    ) -> Result<(), EnrollmentError> {
        let (identity, token) = match self {
            Self::Authorized { identity, token } => (identity.clone(), token.clone()),
            _ => return Err(EnrollmentError::InvalidTransition),
        };
        if token.expires_at <= now {
            return Err(EnrollmentError::TokenExpired);
        }
        if certificate.not_before > now
            || certificate.not_after <= now
            || certificate.not_after <= certificate.not_before
        {
            return Err(EnrollmentError::InvalidCertificateValidity);
        }
        *self = Self::Enrolled(EnrolledMetadata {
            identity,
            certificate,
            consumed_token: token,
        });
        Ok(())
    }

    pub fn revoke(&mut self, reason: Option<String>) -> Result<(), EnrollmentError> {
        match self {
            Self::Enrolled(enrolled) => {
                *self = Self::Revoked {
                    enrolled: enrolled.clone(),
                    reason,
                };
                Ok(())
            }
            _ => Err(EnrollmentError::InvalidTransition),
        }
    }

    pub fn require_reenrollment(&mut self) {
        let previous = match self {
            Self::Enrolled(metadata) => Some(metadata.clone()),
            Self::Revoked { enrolled, .. } => Some(enrolled.clone()),
            Self::NeedsReenrollment { previous } => previous.clone(),
            _ => None,
        };
        *self = Self::NeedsReenrollment { previous };
    }

    pub fn acknowledge_reenrollment_policy(&mut self) -> Result<(), EnrollmentError> {
        match self {
            Self::NeedsReenrollment {
                previous: Some(previous),
            } => {
                *self = Self::AwaitingAuthorization {
                    identity: previous.identity.clone(),
                    consumed_token: Some(previous.consumed_token.clone()),
                };
                Ok(())
            }
            Self::NeedsReenrollment { previous: None } => Err(EnrollmentError::IdentityMismatch),
            _ => Err(EnrollmentError::InvalidTransition),
        }
    }
}

#[allow(dead_code)]
pub fn expiry_after(now: SystemTime, lifetime: Duration) -> SystemTime {
    now + lifetime
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(node: &str, key: &str) -> EnrollmentIdentity {
        EnrollmentIdentity {
            node_id: NodeId(node.into()),
            public_key_fingerprint: PublicKeyFingerprint(key.into()),
        }
    }
    fn token(id: &str, expiry: SystemTime) -> TokenMetadata {
        TokenMetadata {
            token_id: id.into(),
            expires_at: expiry,
        }
    }
    fn cert(now: SystemTime) -> CertificateMetadata {
        CertificateMetadata {
            certificate_id: "cert-1".into(),
            not_before: now - Duration::from_secs(1),
            not_after: now + Duration::from_secs(300),
        }
    }

    #[test]
    fn identical_begin_retry_is_idempotent_but_changed_identity_is_rejected() {
        let id = identity("node-1", "fp-a");
        let mut state = EnrollmentState::default();
        let request = BeginEnrollment {
            identity: id.clone(),
        };
        state.begin(request.clone()).unwrap();
        state.begin(request).unwrap();
        assert_eq!(
            state,
            EnrollmentState::AwaitingAuthorization {
                identity: id,
                consumed_token: None,
            }
        );
        assert_eq!(
            state.begin(BeginEnrollment {
                identity: identity("node-2", "fp-a")
            }),
            Err(EnrollmentError::IdentityMismatch)
        );
        assert_eq!(
            state.begin(BeginEnrollment {
                identity: identity("node-1", "fp-b")
            }),
            Err(EnrollmentError::IdentityMismatch)
        );
    }

    #[test]
    fn grant_is_bound_to_node_and_key_and_expiry_is_enforced() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let id = identity("node-1", "fp-a");
        let mut state = EnrollmentState::Unconfigured;
        state
            .begin(BeginEnrollment {
                identity: id.clone(),
            })
            .unwrap();
        let expires = expiry_after(now, Duration::from_secs(60));
        assert_eq!(
            state.accept_authorization(
                AuthorizationGrant {
                    identity: identity("node-2", "fp-a"),
                    token: token("t1", expires)
                },
                now
            ),
            Err(EnrollmentError::IdentityMismatch)
        );
        assert_eq!(
            state.accept_authorization(
                AuthorizationGrant {
                    identity: id.clone(),
                    token: token("expired", now)
                },
                now
            ),
            Err(EnrollmentError::TokenExpired)
        );
        let grant = AuthorizationGrant {
            identity: id.clone(),
            token: token("t1", expires),
        };
        state.accept_authorization(grant.clone(), now).unwrap();
        assert_eq!(
            state.accept_authorization(grant, now),
            Err(EnrollmentError::TokenReplay)
        );
    }

    #[test]
    fn completes_to_metadata_only_enrolled_state_and_rejects_expired_token() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(20_000);
        let id = identity("node-1", "fp-a");
        let mut state = EnrollmentState::Unconfigured;
        state
            .begin(BeginEnrollment {
                identity: id.clone(),
            })
            .unwrap();
        state
            .accept_authorization(
                AuthorizationGrant {
                    identity: id.clone(),
                    token: token("t1", now + Duration::from_secs(30)),
                },
                now,
            )
            .unwrap();
        assert_eq!(
            state.complete(cert(now), now + Duration::from_secs(30)),
            Err(EnrollmentError::TokenExpired)
        );
        state.complete(cert(now), now).unwrap();
        assert!(
            matches!(state, EnrollmentState::Enrolled(EnrolledMetadata { identity, .. }) if identity == id)
        );
    }

    #[test]
    fn revocation_requires_fresh_authorization_and_same_identity_can_retry() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(30_000);
        let id = identity("node-1", "fp-a");
        let mut state = EnrollmentState::Unconfigured;
        state
            .begin(BeginEnrollment {
                identity: id.clone(),
            })
            .unwrap();
        state
            .accept_authorization(
                AuthorizationGrant {
                    identity: id.clone(),
                    token: token("t1", now + Duration::from_secs(60)),
                },
                now,
            )
            .unwrap();
        state.complete(cert(now), now).unwrap();
        state.revoke(Some("operator action".into())).unwrap();
        let revoked = state.clone();
        assert_eq!(
            state.begin(BeginEnrollment {
                identity: id.clone()
            }),
            Err(EnrollmentError::InvalidTransition)
        );
        assert_eq!(state, revoked);
        state.require_reenrollment();
        let needs_ack = state.clone();
        assert_eq!(
            state.begin(BeginEnrollment {
                identity: id.clone(),
            }),
            Err(EnrollmentError::InvalidTransition)
        );
        assert_eq!(state, needs_ack);
        state.acknowledge_reenrollment_policy().unwrap();
        assert!(
            matches!(state, EnrollmentState::AwaitingAuthorization { identity, .. } if identity == id)
        );
    }

    #[test]
    fn consumed_grant_cannot_replay_after_revocation_or_reenrollment() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(35_000);
        let id = identity("node-1", "fp-a");
        let grant = AuthorizationGrant {
            identity: id.clone(),
            token: token("t1", now + Duration::from_secs(60)),
        };
        let mut state = EnrollmentState::Unconfigured;
        state.begin(BeginEnrollment { identity: id }).unwrap();
        state.accept_authorization(grant.clone(), now).unwrap();
        state.complete(cert(now), now).unwrap();
        state.revoke(None).unwrap();
        let revoked = state.clone();
        assert_eq!(
            state.begin(BeginEnrollment {
                identity: identity("node-1", "fp-a")
            }),
            Err(EnrollmentError::InvalidTransition)
        );
        assert_eq!(state, revoked);
        assert_eq!(
            state.accept_authorization(grant.clone(), now),
            Err(EnrollmentError::TokenReplay)
        );
        state.require_reenrollment();
        let needs_ack = state.clone();
        assert_eq!(
            state.begin(BeginEnrollment {
                identity: identity("node-1", "fp-a")
            }),
            Err(EnrollmentError::InvalidTransition)
        );
        assert_eq!(state, needs_ack);
        state.acknowledge_reenrollment_policy().unwrap();
        assert_eq!(
            state.accept_authorization(grant, now),
            Err(EnrollmentError::TokenReplay)
        );
    }

    #[test]
    fn private_key_material_is_not_part_of_inputs_or_states() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(40_000);
        let mut state = EnrollmentState::Unconfigured;
        let id = identity("node-1", "public-fingerprint");
        state
            .begin(BeginEnrollment {
                identity: id.clone(),
            })
            .unwrap();
        state
            .accept_authorization(
                AuthorizationGrant {
                    identity: id,
                    token: token("opaque-id-only", now + Duration::from_secs(10)),
                },
                now,
            )
            .unwrap();
        assert!(!format!("{state:?}").contains("private-key"));
    }
}
