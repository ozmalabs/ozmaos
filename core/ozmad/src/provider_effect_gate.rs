//! Development composition of controller route authorization with the A4
//! provider-local bearer grant check. This is an in-process reference gate;
//! it is not installed in a production effect adapter.

use crate::capability_dispatch::CapabilityDispatchRecord;
use crate::provider_grant::{
    EffectAdmission, EffectAdmissionOutcome, EffectTarget, EffectValidationContext, GrantError,
    ProviderGrantClaims, ProviderGrantContext, ProviderGrantRegistry, QualifiedId,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Trusted manifest projection supplied by the manifest resolver.
#[derive(Debug, Clone)]
pub struct A4EffectManifest {
    pub capability_id: String,
    pub template_id: String,
    pub digest: String,
    pub revision: String,
    pub effects: BTreeSet<EffectTarget>,
}

/// Trusted provider policy/time values. Callers must source these from the
/// provider's current policy state and monotonic clock, never request fields.
#[derive(Debug, Clone, Copy)]
pub struct ProviderPolicyTime {
    pub revision: u64,
    pub now_ms: u64,
}

/// Route authorization belongs to the controller scope. It runs before the
/// independent A4 grant check and never accepts an `ozc1_` token here.
pub trait ControllerRouteAuthorizer {
    fn authorize_route(
        &mut self,
        dispatch: &CapabilityDispatchRecord,
        route: &str,
        protocol_method: &str,
        effective_scope: &str,
    ) -> Result<(), GrantError>;
}

#[derive(Debug, Clone)]
pub struct ProviderEffectRequest<'a> {
    pub provider: &'a QualifiedId,
    pub route: &'a str,
    pub protocol_method: &'a str,
    pub effective_scope: &'a str,
    /// Resolved from the active dispatch lifecycle owner, not the request.
    pub generation: u64,
    pub request_or_delivery_id: &'a str,
    pub request_deadline_ms: u64,
    pub effect_id: &'a str,
    pub target: EffectTarget,
    pub payload: &'a [u8],
    pub object_free_operations: &'a [String],
}

/// The only executable A4 effect path in this module. It validates the durable
/// dispatch and trusted manifest projection, checks controller route authority,
/// resolves the provider token to provider-held claims, binds those claims to
/// the dispatch and exact effect, durably admits once, then records the result.
/// An already pending receipt is returned as `GrantError::Pending` for explicit
/// reconciliation; it is never re-executed automatically.
#[allow(clippy::too_many_arguments)]
pub fn execute_provider_effect<A, F>(
    routes: &mut A,
    registry: &mut ProviderGrantRegistry,
    grant_context: &ProviderGrantContext,
    dispatch: &CapabilityDispatchRecord,
    manifest: &A4EffectManifest,
    policy_time: ProviderPolicyTime,
    request: ProviderEffectRequest<'_>,
    effect: F,
) -> Result<Vec<u8>, GrantError>
where
    A: ControllerRouteAuthorizer,
    F: FnOnce() -> Result<Vec<u8>, GrantError>,
{
    dispatch.validate().map_err(|_| GrantError::Denied)?;
    if request.generation == 0
        || manifest.digest != dispatch.manifest_digest
        || manifest.template_id != dispatch.template_id
        || manifest.capability_id.is_empty()
        || manifest.revision.is_empty()
        || !manifest.effects.contains(&request.target)
    {
        return Err(GrantError::Denied);
    }

    // Controller route/scope authority and the provider grant are independent
    // gates. Route denial short-circuits before resolving or admitting a token.
    routes.authorize_route(
        dispatch,
        request.route,
        request.protocol_method,
        request.effective_scope,
    )?;

    let token = grant_context.token_for_provider(request.provider)?;
    let claims = registry.resolve_claims(token, policy_time.revision, policy_time.now_ms)?;
    check_dispatch_claims(
        &claims,
        dispatch,
        manifest,
        request.provider,
        request.route,
        request.protocol_method,
        request.effective_scope,
        request.generation,
        request.request_or_delivery_id,
        request.request_deadline_ms,
        &request.target,
        policy_time.revision,
    )?;

    let digest: [u8; 32] = Sha256::digest(request.payload).into();
    let admission = EffectAdmission {
        controller: dispatch.controller_id.clone(),
        target_capability: manifest.capability_id.clone(),
        target_generation: request.generation,
        request_or_delivery_id: request.request_or_delivery_id.to_owned(),
        effect_id: request.effect_id.to_owned(),
        target: request.target.clone(),
        payload_sha256: digest,
    };
    let validation = EffectValidationContext {
        authorization_revision: policy_time.revision,
        now_ms: policy_time.now_ms,
        object_free_operations: request.object_free_operations,
    };
    match registry.admit_effect(
        token,
        &claims,
        validation,
        request.target.clone(),
        admission.clone(),
    )? {
        EffectAdmissionOutcome::Replay(response) => Ok(response),
        EffectAdmissionOutcome::Pending => Err(GrantError::Pending),
        EffectAdmissionOutcome::Admitted => {
            let response = effect()?;
            registry.complete_effect(token, &claims, &admission, &response)?;
            Ok(response)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_dispatch_claims(
    claims: &ProviderGrantClaims,
    dispatch: &CapabilityDispatchRecord,
    manifest: &A4EffectManifest,
    provider: &QualifiedId,
    route: &str,
    protocol_method: &str,
    effective_scope: &str,
    generation: u64,
    request_or_delivery_id: &str,
    request_deadline_ms: u64,
    target: &EffectTarget,
    policy_revision: u64,
) -> Result<(), GrantError> {
    let principal = QualifiedId {
        mesh: dispatch.principal.mesh.clone(),
        id: dispatch.principal.id.clone(),
    };
    let session = QualifiedId {
        mesh: dispatch.session.mesh.clone(),
        id: dispatch.session.id.clone(),
    };
    if claims.controller != dispatch.controller_id
        || claims.provider != *provider
        || claims.route != route
        || claims.protocol_method != protocol_method
        || claims.effective_scope != effective_scope
        || claims.principal.as_ref() != Some(&principal)
        || claims.session.as_ref() != Some(&session)
        || claims.target_capability != manifest.capability_id
        || claims.target_generation != generation
        || claims.on_behalf_of_capability.as_deref() != Some(manifest.capability_id.as_str())
        || claims.on_behalf_of_generation != Some(generation)
        || claims.dispatch_id != dispatch.dispatch_id
        || claims.manifest_revision != manifest.revision
        || claims.process_instance != dispatch.instance.id
        || claims.request_or_delivery_id != request_or_delivery_id
        || claims.request_deadline_ms != request_deadline_ms
        || claims.policy_revision != policy_revision
        || !claims.authorized_effects.contains(target)
    {
        return Err(GrantError::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_dispatch::{
        QualifiedRef as DispatchRef, SdkLeaseScope, SdkLeaseScopeKind, SdkServiceDispatchLease,
    };
    use serde_json::json;

    struct Routes {
        allow: bool,
        calls: usize,
    }

    impl ControllerRouteAuthorizer for Routes {
        fn authorize_route(
            &mut self,
            dispatch: &CapabilityDispatchRecord,
            route: &str,
            protocol_method: &str,
            effective_scope: &str,
        ) -> Result<(), GrantError> {
            self.calls += 1;
            if self.allow
                && dispatch.template_id == route
                && protocol_method == "write"
                && effective_scope == "instance"
            {
                Ok(())
            } else {
                Err(GrantError::Denied)
            }
        }
    }

    fn provider() -> QualifiedId {
        QualifiedId {
            mesh: "mesh-a".into(),
            id: "audio-provider".into(),
        }
    }

    fn dispatch() -> CapabilityDispatchRecord {
        let session = DispatchRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        };
        CapabilityDispatchRecord {
            schema_version: 5,
            controller_id: "controller-east".into(),
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "audio.write".into(),
            principal: DispatchRef {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            },
            instance: DispatchRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: session.clone(),
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "audio-output".into(),
                lease_id: "lease-1".into(),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(session),
            }],
            ozma_workload_id: "mesh-workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 3,
        }
    }

    fn manifest() -> A4EffectManifest {
        A4EffectManifest {
            capability_id: "audio".into(),
            template_id: "audio.write".into(),
            digest: "a".repeat(64),
            revision: "manifest-r1".into(),
            effects: BTreeSet::from([target()]),
        }
    }

    fn target() -> EffectTarget {
        EffectTarget {
            operation: "volume.set".into(),
            object: Some("zone/living-room".into()),
        }
    }

    fn claims() -> ProviderGrantClaims {
        ProviderGrantClaims {
            controller: "controller-east".into(),
            provider: provider(),
            route: "audio.write".into(),
            protocol_method: "write".into(),
            effective_scope: "instance".into(),
            principal: Some(QualifiedId {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            }),
            session: Some(QualifiedId {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            }),
            on_behalf_of_capability: Some("audio".into()),
            on_behalf_of_generation: Some(12),
            target_capability: "audio".into(),
            target_generation: 12,
            dispatch_id: "dispatch-1".into(),
            manifest_revision: "manifest-r1".into(),
            process_instance: "instance-1".into(),
            request_or_delivery_id: "request-1".into(),
            request_deadline_ms: 500,
            policy_decision_id: "decision-1".into(),
            policy_revision: 7,
            authorized_effects: BTreeSet::from([target()]),
            issued_at_ms: 10,
            expires_at_ms: 200,
            max_lifetime_ms: 1_000,
        }
    }

    struct Fixture {
        registry: ProviderGrantRegistry,
        context: ProviderGrantContext,
        token: String,
    }

    fn fixture(grant: ProviderGrantClaims) -> Fixture {
        let mut registry = ProviderGrantRegistry::new(provider(), 7);
        let issued = registry.issue(grant, 7, 100).unwrap();
        let token = issued.expose_for_delivery().to_owned();
        let context = serde_json::from_value(json!({
            "version": 1,
            "grants": [{"provider": provider(), "token": token}],
        }))
        .unwrap();
        Fixture {
            registry,
            context,
            token,
        }
    }

    fn request<'a>(provider: &'a QualifiedId, request_id: &'a str) -> ProviderEffectRequest<'a> {
        ProviderEffectRequest {
            provider,
            route: "audio.write",
            protocol_method: "write",
            effective_scope: "instance",
            generation: 12,
            request_or_delivery_id: request_id,
            request_deadline_ms: 500,
            effect_id: "effect-1",
            target: target(),
            payload: br#"{"level":42}"#,
            object_free_operations: &[],
        }
    }

    #[test]
    fn controller_and_provider_gates_commit_once_and_exact_retry_replays() {
        let mut fixture = fixture(claims());
        let dispatch = dispatch();
        let manifest = manifest();
        let provider = provider();
        let mut routes = Routes {
            allow: true,
            calls: 0,
        };
        let mut effects = 0;
        let mut execute = || {
            effects += 1;
            Ok(b"accepted".to_vec())
        };

        assert_eq!(
            execute_provider_effect(
                &mut routes,
                &mut fixture.registry,
                &fixture.context,
                &dispatch,
                &manifest,
                ProviderPolicyTime {
                    revision: 7,
                    now_ms: 100
                },
                request(&provider, "request-1"),
                &mut execute,
            )
            .unwrap(),
            b"accepted"
        );
        assert_eq!(
            execute_provider_effect(
                &mut routes,
                &mut fixture.registry,
                &fixture.context,
                &dispatch,
                &manifest,
                ProviderPolicyTime {
                    revision: 7,
                    now_ms: 100
                },
                request(&provider, "request-1"),
                &mut execute,
            )
            .unwrap(),
            b"accepted"
        );
        assert_eq!(effects, 1);
        assert_eq!(routes.calls, 2);
    }

    #[test]
    fn route_denial_short_circuits_before_provider_effect() {
        let mut fixture = fixture(claims());
        let provider = provider();
        let mut routes = Routes {
            allow: false,
            calls: 0,
        };
        let mut effects = 0;
        let result = execute_provider_effect(
            &mut routes,
            &mut fixture.registry,
            &fixture.context,
            &dispatch(),
            &manifest(),
            ProviderPolicyTime {
                revision: 7,
                now_ms: 100,
            },
            request(&provider, "request-1"),
            || {
                effects += 1;
                Ok(b"bad".to_vec())
            },
        );
        assert_eq!(result, Err(GrantError::Denied));
        assert_eq!(effects, 0);
        assert_eq!(routes.calls, 1);
        assert!(fixture.registry.pending_effects().is_empty());
    }

    #[test]
    fn missing_wrong_provider_or_misbound_claim_denies_before_effect() {
        let original = fixture(claims());
        let mut registry = original.registry;
        let token = original.token;
        let wrong_provider = QualifiedId {
            mesh: "mesh-b".into(),
            id: "audio-provider".into(),
        };
        let context_without_target_provider: ProviderGrantContext = serde_json::from_value(json!({
            "version": 1,
            "grants": [{"provider": wrong_provider, "token": token}],
        }))
        .unwrap();
        let selected_wrong_provider = QualifiedId {
            mesh: "mesh-a".into(),
            id: "other-provider".into(),
        };
        let mut routes = Routes {
            allow: true,
            calls: 0,
        };
        let mut effects = 0;
        let result = execute_provider_effect(
            &mut routes,
            &mut registry,
            &context_without_target_provider,
            &dispatch(),
            &manifest(),
            ProviderPolicyTime {
                revision: 7,
                now_ms: 100,
            },
            request(&selected_wrong_provider, "request-1"),
            || {
                effects += 1;
                Ok(b"bad".to_vec())
            },
        );
        assert_eq!(result, Err(GrantError::Denied));
        assert_eq!(effects, 0);

        let mut missing_fixture = fixture(claims());
        let empty_context: ProviderGrantContext = serde_json::from_value(json!({
            "version": 1,
            "grants": [],
        }))
        .unwrap();
        let mut routes = Routes {
            allow: true,
            calls: 0,
        };
        let result = execute_provider_effect(
            &mut routes,
            &mut missing_fixture.registry,
            &empty_context,
            &dispatch(),
            &manifest(),
            ProviderPolicyTime {
                revision: 7,
                now_ms: 100,
            },
            request(&provider(), "request-1"),
            || {
                effects += 1;
                Ok(b"bad".to_vec())
            },
        );
        assert!(result.is_err());
        assert_eq!(effects, 0);

        let mut wrong_claims = claims();
        wrong_claims.session.as_mut().unwrap().id = "session-other".into();
        let mut fixture = fixture(wrong_claims);
        let mut routes = Routes {
            allow: true,
            calls: 0,
        };
        let result = execute_provider_effect(
            &mut routes,
            &mut fixture.registry,
            &fixture.context,
            &dispatch(),
            &manifest(),
            ProviderPolicyTime {
                revision: 7,
                now_ms: 100,
            },
            request(&provider(), "request-1"),
            || {
                effects += 1;
                Ok(b"bad".to_vec())
            },
        );
        assert_eq!(result, Err(GrantError::Denied));
        assert_eq!(effects, 0);
    }

    #[test]
    fn stale_expired_and_revoked_grants_deny_before_effect() {
        for case in ["stale", "expired", "revoked"] {
            let mut fixture = fixture(claims());
            let provider = provider();
            let policy_time = match case {
                "stale" => {
                    fixture.registry.advance_policy_revision(8).unwrap();
                    ProviderPolicyTime {
                        revision: 7,
                        now_ms: 100,
                    }
                }
                "expired" => ProviderPolicyTime {
                    revision: 7,
                    now_ms: 201,
                },
                "revoked" => {
                    fixture.registry.revoke(&fixture.token, 8).unwrap();
                    ProviderPolicyTime {
                        revision: 8,
                        now_ms: 100,
                    }
                }
                _ => unreachable!(),
            };
            let mut routes = Routes {
                allow: true,
                calls: 0,
            };
            let mut effects = 0;
            let result = execute_provider_effect(
                &mut routes,
                &mut fixture.registry,
                &fixture.context,
                &dispatch(),
                &manifest(),
                policy_time,
                request(&provider, "request-1"),
                || {
                    effects += 1;
                    Ok(b"bad".to_vec())
                },
            );
            assert!(
                result.is_err(),
                "{case} grant unexpectedly authorized effect"
            );
            assert_eq!(effects, 0, "{case} grant ran effect");
        }
    }
}
