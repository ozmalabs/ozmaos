//! Provider-local bearer grants for the unpublished A4 capability contract.
//!
//! A grant is an opaque random token. This module never treats it as a signed
//! claim and never persists the token itself. Trusted issuance code supplies
//! the binding claims; capability supplied claims are not accepted here.
//! `ProviderGrantRegistry` is a serialized in-memory reference implementation
//! only. Production use requires a durable store whose admission/revocation
//! transaction has the same ordering guarantees.
//! It also does not implement controller-peer authentication/allowlisting,
//! grant issuance transport, durable crash recovery, the 30-second cached
//! authority freshness policy, or production O1 composition. Expected claims
//! are a trusted internal input; this module cannot authenticate their source.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroize;

const TOKEN_PREFIX: &str = "pg1_";
const TOKEN_BYTES: usize = 32;
const HASH_DOMAIN: &[u8] = b"ozmaos.provider-grant.token-hash.v1\0";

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum EffectState {
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EffectKey {
    controller: String,
    target_capability: String,
    target_generation: u64,
    request_or_delivery_id: String,
    effect_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EffectRecord {
    digest: [u8; 32],
    target: EffectTarget,
    state: EffectState,
}

#[derive(Debug, Clone)]
struct GrantRecord {
    token_hash: [u8; 32],
    claims: ProviderGrantClaims,
    revoked_at_revision: Option<u64>,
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
}

impl ProviderGrantRegistry {
    pub fn new(provider: QualifiedId, authorization_revision: u64) -> Self {
        Self {
            provider,
            grants: BTreeMap::new(),
            effects: BTreeMap::new(),
            authorization_revision,
        }
    }

    pub fn issue(
        &mut self,
        claims: ProviderGrantClaims,
        current_revision: u64,
        now_ms: u64,
    ) -> Result<ProviderGrantToken, GrantError> {
        validate_claims(&claims, current_revision, now_ms)?;
        if claims.provider != self.provider {
            return Err(GrantError::Denied);
        }
        if current_revision != self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        let mut raw = [0u8; TOKEN_BYTES];
        fill_os_random(&mut raw).map_err(|_| GrantError::Unknown)?;
        let token = format!("{TOKEN_PREFIX}{}", base64url_encode(&raw));
        raw.fill(0);
        let token_hash = token_hash(&token)?;
        if self
            .grants
            .keys()
            .any(|existing| constant_time_eq(existing, &token_hash))
        {
            return Err(GrantError::Unknown);
        }
        self.grants.insert(
            token_hash,
            GrantRecord {
                token_hash,
                claims,
                revoked_at_revision: None,
            },
        );
        Ok(ProviderGrantToken(token))
    }

    pub fn advance_policy_revision(&mut self, new_revision: u64) -> Result<(), GrantError> {
        if new_revision <= self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        self.authorization_revision = new_revision;
        Ok(())
    }

    pub fn revoke(&mut self, token: &str, new_revision: u64) -> Result<(), GrantError> {
        if new_revision <= self.authorization_revision {
            return Err(GrantError::StaleRevision);
        }
        let hash = token_hash(token)?;
        let key = self.find_key(&hash).ok_or(GrantError::Unknown)?;
        let record = self.grants.get_mut(&key).ok_or(GrantError::Unknown)?;
        record.revoked_at_revision = Some(new_revision);
        self.authorization_revision = new_revision;
        Ok(())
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
    ) -> Result<(), GrantError> {
        let hash = token_hash(token)?;
        let key = self.find_key(&hash).ok_or(GrantError::Denied)?;
        let record = self.grants.get(&key).ok_or(GrantError::Denied)?;
        if record.token_hash != hash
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
                Err(GrantError::Pending)
            } else {
                Err(GrantError::Conflict)
            };
        }
        self.effects.insert(
            key,
            EffectRecord {
                digest: admission.payload_sha256,
                target,
                state: EffectState::Pending,
            },
        );
        Ok(())
    }

    fn find_key(&self, expected: &[u8; 32]) -> Option<[u8; 32]> {
        self.grants
            .keys()
            .copied()
            .find(|candidate| constant_time_eq(candidate, expected))
    }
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
            Err(GrantError::Pending)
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
}
