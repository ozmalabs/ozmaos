//! Development composition of controller route authorization with the A4
//! provider-local bearer grant check. This is an in-process reference gate;
//! it is not installed in a production effect adapter.

use crate::capability_dispatch::CapabilityDispatchRecord;
use crate::provider_grant::{EffectTarget, GrantError, ProviderGrantContext, QualifiedId};
use std::collections::BTreeSet;

#[cfg(any(test, feature = "qemu-smoke"))]
use crate::provider_grant::{
    EffectAdmission, EffectAdmissionOutcome, EffectValidationContext, ProviderGrantClaims,
    ProviderGrantRegistry,
};
#[cfg(any(test, feature = "qemu-smoke"))]
use sha2::{Digest, Sha256};

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
use crate::capability_control_authority::CapabilityDispatchResolver;
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
use crate::capability_dispatch::{CapabilityDispatchStore, DispatchPhase, ReadinessOutcome};
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
use crate::capability_launch::{
    CapabilityLaunchBinding, CapabilityLaunchRegistry, CapabilityWorkerSession,
};
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
use std::io;
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
use std::os::unix::net::UnixStream;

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

/// Resolve a controller capability manifest from a trusted catalog by the
/// durable dispatch digest. Implementations must not construct a manifest from
/// invocation fields or use the portable-app publisher catalog as trust.
pub trait A4EffectManifestResolver {
    fn resolve_manifest(
        &mut self,
        dispatch: &CapabilityDispatchRecord,
    ) -> Result<A4EffectManifest, GrantError>;
}

/// Supply current provider policy revision and monotonic time. This must be a
/// provider-owned source with a stable epoch; wall-clock/request timestamps do
/// not satisfy the contract.
pub trait ProviderPolicyTimeSource {
    fn current_provider_time(
        &mut self,
        provider: &QualifiedId,
    ) -> Result<ProviderPolicyTime, GrantError>;
}

/// Deny-all route authority for incomplete production compositions.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllControllerRouteAuthorizer;

impl ControllerRouteAuthorizer for DenyAllControllerRouteAuthorizer {
    fn authorize_route(
        &mut self,
        _dispatch: &CapabilityDispatchRecord,
        _route: &str,
        _protocol_method: &str,
        _effective_scope: &str,
    ) -> Result<(), GrantError> {
        Err(GrantError::Denied)
    }
}

/// Deny-all manifest source. It makes an owner loop safe to install while the
/// controller-manifest authority and trust profile are not configured.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllA4EffectManifestResolver;

impl A4EffectManifestResolver for DenyAllA4EffectManifestResolver {
    fn resolve_manifest(
        &mut self,
        _dispatch: &CapabilityDispatchRecord,
    ) -> Result<A4EffectManifest, GrantError> {
        Err(GrantError::Denied)
    }
}

/// Deny-all current policy/time source. The grant registry's stored revision
/// is not proof that it is current relative to controller/provider policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllProviderPolicyTimeSource;

impl ProviderPolicyTimeSource for DenyAllProviderPolicyTimeSource {
    fn current_provider_time(
        &mut self,
        _provider: &QualifiedId,
    ) -> Result<ProviderPolicyTime, GrantError> {
        Err(GrantError::Denied)
    }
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

/// Request fields that select one provider effect. Dispatch identity,
/// generation, manifest and peer identity are deliberately absent and are
/// re-resolved from the authenticated worker session plus durable store.
pub struct AuthenticatedProviderEffectRequest<'a> {
    pub grant_context: &'a ProviderGrantContext,
    pub route: &'a str,
    pub protocol_method: &'a str,
    pub effective_scope: &'a str,
    pub request_or_delivery_id: &'a str,
    pub request_deadline_ms: u64,
    pub effect_id: &'a str,
    pub target: EffectTarget,
    pub payload: &'a [u8],
    pub object_free_operations: &'a [String],
}

/// Inputs for the controller capability's actual OzmaFS put provider route.
/// The owner, dispatch and generation are never accepted from this value.
pub struct OzmaFsPutInvocation<'a> {
    pub grant_context: &'a ProviderGrantContext,
    pub request_or_delivery_id: &'a str,
    pub request_deadline_ms: u64,
    pub effect_id: &'a str,
    pub item: &'a str,
    pub expected_revision: u64,
    pub bytes: &'a [u8],
}

/// Execute the OzmaFS put provider effect through the worker/session, durable
/// dispatch, manifest, route, time and A4 grant owner gate. The provider ID is
/// supplied by owner configuration. This is a candidate owner API and is not
/// wired into `BrokerServices`' separate app-session mutations.
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
#[allow(clippy::too_many_arguments)]
pub fn execute_authenticated_ozmafs_put<A, M, T>(
    stream: &UnixStream,
    launch_registry: &mut CapabilityLaunchRegistry,
    worker_session: &CapabilityWorkerSession,
    dispatch_store: &mut CapabilityDispatchStore,
    manifest_resolver: &mut M,
    route_authorizer: &mut A,
    time_source: &mut T,
    grant_registry: &mut ProviderGrantRegistry,
    provider: &QualifiedId,
    invocation: OzmaFsPutInvocation<'_>,
    store: &mut crate::ozmafs::LocalItemStore,
) -> io::Result<Result<crate::ozmafs::PutReceipt, GrantError>>
where
    A: ControllerRouteAuthorizer,
    M: A4EffectManifestResolver,
    T: ProviderPolicyTimeSource,
{
    let mut canonical_payload = Vec::with_capacity(8 + invocation.bytes.len());
    canonical_payload.extend_from_slice(&invocation.expected_revision.to_be_bytes());
    canonical_payload.extend_from_slice(invocation.bytes);
    let object_free_operations: [String; 0] = [];
    let response = execute_authenticated_provider_effect(
        stream,
        launch_registry,
        worker_session,
        dispatch_store,
        manifest_resolver,
        route_authorizer,
        time_source,
        grant_registry,
        provider,
        AuthenticatedProviderEffectRequest {
            grant_context: invocation.grant_context,
            route: "ozmafs.put",
            protocol_method: "put",
            effective_scope: "instance",
            request_or_delivery_id: invocation.request_or_delivery_id,
            request_deadline_ms: invocation.request_deadline_ms,
            effect_id: invocation.effect_id,
            target: EffectTarget {
                operation: "ozmafs.put".into(),
                object: Some(invocation.item.to_owned()),
            },
            payload: &canonical_payload,
            object_free_operations: &object_free_operations,
        },
        |dispatch, _manifest, _generation| {
            let owner = capability_item_owner(dispatch);
            let receipt = store
                .put(
                    &owner,
                    invocation.item,
                    invocation.request_or_delivery_id,
                    invocation.expected_revision,
                    invocation.bytes,
                )
                .map_err(map_store_error)?;
            serde_json::to_vec(&receipt).map_err(|_| GrantError::Storage)
        },
    )?;
    Ok(response.and_then(|bytes| serde_json::from_slice(&bytes).map_err(|_| GrantError::Storage)))
}

#[cfg(any(test, feature = "qemu-smoke"))]
fn capability_item_owner(dispatch: &CapabilityDispatchRecord) -> String {
    let mut digest = Sha256::new();
    for value in [
        dispatch.controller_id.as_bytes(),
        dispatch.dispatch_id.as_bytes(),
        dispatch.instance.mesh.as_bytes(),
        dispatch.instance.id.as_bytes(),
    ] {
        digest.update((value.len() as u32).to_be_bytes());
        digest.update(value);
    }
    format!("cap-{:x}", digest.finalize())
}

#[cfg(any(test, feature = "qemu-smoke"))]
fn map_store_error(error: crate::ozmafs::StoreError) -> GrantError {
    match error {
        crate::ozmafs::StoreError::Invalid(_) => GrantError::Invalid,
        crate::ozmafs::StoreError::Conflict { .. }
        | crate::ozmafs::StoreError::RequestIdConflict => GrantError::Conflict,
        crate::ozmafs::StoreError::Io(_)
        | crate::ozmafs::StoreError::CorruptState
        | crate::ozmafs::StoreError::QuotaExceeded
        | crate::ozmafs::StoreError::NotFound
        | crate::ozmafs::StoreError::HandleClosed
        | crate::ozmafs::StoreError::IncarnationMismatch
        | crate::ozmafs::StoreError::InvalidPosition
        | crate::ozmafs::StoreError::LeaseDenied
        | crate::ozmafs::StoreError::LeaseExpired
        | crate::ozmafs::StoreError::LeaseTableFull
        | crate::ozmafs::StoreError::ClockRegression
        | crate::ozmafs::StoreError::EntryPathExists
        | crate::ozmafs::StoreError::EntryNotFound => GrantError::Storage,
    }
}

/// Owner-side production-shaped entry point. It holds the authenticated
/// worker-session fence while resolving the current durable dispatch and
/// invoking the effect. A4 `pg1_` authority remains independent of the O1
/// `ozc1_` lifecycle verifier. Production currently has no manifest catalog,
/// provider current-time/policy source, or route grant resolver, so callers
/// must compose those explicitly (the deny-all defaults remain safe).
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
#[allow(clippy::too_many_arguments)]
pub fn execute_authenticated_provider_effect<A, M, T, F>(
    stream: &UnixStream,
    launch_registry: &mut CapabilityLaunchRegistry,
    worker_session: &CapabilityWorkerSession,
    dispatch_store: &mut CapabilityDispatchStore,
    manifest_resolver: &mut M,
    route_authorizer: &mut A,
    time_source: &mut T,
    grant_registry: &mut ProviderGrantRegistry,
    provider: &QualifiedId,
    request: AuthenticatedProviderEffectRequest<'_>,
    effect: F,
) -> io::Result<Result<Vec<u8>, GrantError>>
where
    A: ControllerRouteAuthorizer,
    M: A4EffectManifestResolver,
    T: ProviderPolicyTimeSource,
    F: FnOnce(&CapabilityDispatchRecord, &A4EffectManifest, u64) -> Result<Vec<u8>, GrantError>,
{
    crate::capability_worker_channel::with_authenticated_worker_effect(
        stream,
        launch_registry,
        worker_session,
        |binding| {
            execute_from_trusted_owner_state(
                binding,
                dispatch_store,
                manifest_resolver,
                route_authorizer,
                time_source,
                grant_registry,
                provider,
                request,
                effect,
            )
        },
    )
}

#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "qemu-smoke")
))]
#[allow(clippy::too_many_arguments)]
fn execute_from_trusted_owner_state<A, M, T, F>(
    binding: &CapabilityLaunchBinding,
    dispatch_store: &mut CapabilityDispatchStore,
    manifest_resolver: &mut M,
    route_authorizer: &mut A,
    time_source: &mut T,
    grant_registry: &mut ProviderGrantRegistry,
    provider: &QualifiedId,
    request: AuthenticatedProviderEffectRequest<'_>,
    effect: F,
) -> Result<Vec<u8>, GrantError>
where
    A: ControllerRouteAuthorizer,
    M: A4EffectManifestResolver,
    T: ProviderPolicyTimeSource,
    F: FnOnce(&CapabilityDispatchRecord, &A4EffectManifest, u64) -> Result<Vec<u8>, GrantError>,
{
    let resolved = dispatch_store
        .resolve(&binding.dispatch_id)
        .map_err(|_| GrantError::Denied)?;
    let record = &resolved.record;
    let generation = match resolved.lifecycle.phase {
        DispatchPhase::ProcessObserved { generation, .. }
            if resolved.lifecycle.readiness.as_ref().is_some_and(|ready| {
                ready.outcome == ReadinessOutcome::Ready
                    && ready.generation == generation
                    && ready.dispatch_id == record.dispatch_id
                    && ready.workload_id == record.ozma_workload_id
                    && ready.sdk_leases == record.sdk_leases
                    && ready.ozma_resource_lease_id == record.ozma_resource_lease_id
                    && ready.ozma_resource_fencing_epoch == record.ozma_resource_fencing_epoch
            }) =>
        {
            generation
        }
        _ => return Err(GrantError::Denied),
    };
    if resolved.recovery_required
        || binding.dispatch_id != record.dispatch_id
        || binding.generation != generation
        || binding.workload_id != record.ozma_workload_id
        || binding.manifest_digest != record.manifest_digest
        || binding.sdk_leases != record.sdk_leases
        || binding.resource_lease_id != record.ozma_resource_lease_id
        || binding.resource_fencing_epoch != record.ozma_resource_fencing_epoch
    {
        return Err(GrantError::Denied);
    }
    let manifest = manifest_resolver.resolve_manifest(record)?;
    let policy_time = time_source.current_provider_time(provider)?;
    let mut effect = Some(effect);
    execute_provider_effect(
        route_authorizer,
        grant_registry,
        request.grant_context,
        record,
        &manifest,
        policy_time,
        ProviderEffectRequest {
            provider,
            route: request.route,
            protocol_method: request.protocol_method,
            effective_scope: request.effective_scope,
            generation,
            request_or_delivery_id: request.request_or_delivery_id,
            request_deadline_ms: request.request_deadline_ms,
            effect_id: request.effect_id,
            target: request.target,
            payload: request.payload,
            object_free_operations: request.object_free_operations,
        },
        || effect.take().ok_or(GrantError::Unknown)?(record, &manifest, generation),
    )
}

/// The only executable A4 effect path in this module. It validates the durable
/// dispatch and trusted manifest projection, checks controller route authority,
/// resolves the provider token to provider-held claims, binds those claims to
/// the dispatch and exact effect, durably admits once, then records the result.
/// An already pending receipt is returned as `GrantError::Pending` for explicit
/// reconciliation; it is never re-executed automatically.
#[cfg(any(test, feature = "qemu-smoke"))]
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
#[cfg(any(test, feature = "qemu-smoke"))]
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use crate::broker::PeerCredentials;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use crate::capability_dispatch::{DispatchStoreError, ReadinessEvidence};
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use crate::capability_launch::{CapabilityWorkerPeerPolicy, CapabilityWorkerSession};
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::os::unix::net::UnixStream;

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
            schema_version: 6,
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
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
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

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct AllowWorker;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl CapabilityWorkerPeerPolicy for AllowWorker {
        fn authorize_peer(
            &mut self,
            _peer: PeerCredentials,
            _binding: &CapabilityLaunchBinding,
        ) -> bool {
            true
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct OwnerRoutes(bool);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl ControllerRouteAuthorizer for OwnerRoutes {
        fn authorize_route(
            &mut self,
            _dispatch: &CapabilityDispatchRecord,
            route: &str,
            method: &str,
            scope: &str,
        ) -> Result<(), GrantError> {
            if self.0 && route == "ozmafs.put" && method == "put" && scope == "instance" {
                Ok(())
            } else {
                Err(GrantError::Denied)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct ManifestResolver(A4EffectManifest);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl A4EffectManifestResolver for ManifestResolver {
        fn resolve_manifest(
            &mut self,
            dispatch: &CapabilityDispatchRecord,
        ) -> Result<A4EffectManifest, GrantError> {
            if self.0.digest == dispatch.manifest_digest
                && self.0.template_id == dispatch.template_id
            {
                Ok(self.0.clone())
            } else {
                Err(GrantError::Denied)
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct CurrentPolicyTime {
        revision: u64,
        now_ms: u64,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl ProviderPolicyTimeSource for CurrentPolicyTime {
        fn current_provider_time(
            &mut self,
            _provider: &QualifiedId,
        ) -> Result<ProviderPolicyTime, GrantError> {
            Ok(ProviderPolicyTime {
                revision: self.revision,
                now_ms: self.now_ms,
            })
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn owner_directory(label: &str) -> std::path::PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ozma-a4-effect-owner-{label}-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn prepared_dispatch(
        store: &mut CapabilityDispatchStore,
        generation: u64,
        ready: bool,
    ) -> Result<(), DispatchStoreError> {
        let record = dispatch();
        store.prepare("prepare-a4", record.clone())?;
        store.record_launch_issued("launch-a4", &record.dispatch_id, generation)?;
        store.record_start_intent(
            "start-a4",
            &record.dispatch_id,
            generation,
            &record.ozma_resource_lease_id,
            record.ozma_resource_fencing_epoch,
        )?;
        if ready {
            store.record_process_observed("observe-a4", &record.dispatch_id, 4, generation)?;
            store.record_readiness(
                "ready-a4",
                ReadinessEvidence {
                    dispatch_id: record.dispatch_id.clone(),
                    workload_id: record.ozma_workload_id.clone(),
                    desired_revision: 4,
                    generation,
                    sdk_leases: record.sdk_leases.clone(),
                    ozma_resource_lease_id: record.ozma_resource_lease_id.clone(),
                    ozma_resource_fencing_epoch: record.ozma_resource_fencing_epoch,
                    outcome: ReadinessOutcome::Ready,
                },
            )?;
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn authenticated_worker(
        record: &CapabilityDispatchRecord,
        generation: u64,
        registry: &mut CapabilityLaunchRegistry,
        stream: &UnixStream,
    ) -> CapabilityWorkerSession {
        let binding = CapabilityLaunchBinding {
            dispatch_id: record.dispatch_id.clone(),
            generation,
            workload_id: record.ozma_workload_id.clone(),
            manifest_digest: record.manifest_digest.clone(),
            sdk_leases: record.sdk_leases.clone(),
            resource_lease_id: record.ozma_resource_lease_id.clone(),
            resource_fencing_epoch: record.ozma_resource_fencing_epoch,
        };
        let secret = registry.mint(binding).unwrap();
        let handle = secret
            .environment()
            .into_iter()
            .find(|(key, _)| *key == crate::workload::LaunchSecret::HANDLE_ENV)
            .unwrap()
            .1;
        let peer = crate::broker::peer_credentials(stream.as_raw_fd()).unwrap();
        registry
            .authenticate(handle, peer, &mut AllowWorker)
            .unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn owner_manifest() -> A4EffectManifest {
        A4EffectManifest {
            capability_id: "audio".into(),
            template_id: "audio.write".into(),
            digest: "a".repeat(64),
            revision: "manifest-r1".into(),
            effects: BTreeSet::from([EffectTarget {
                operation: "ozmafs.put".into(),
                object: Some("item-a4".into()),
            }]),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn owner_claims() -> ProviderGrantClaims {
        let mut value = claims();
        value.route = "ozmafs.put".into();
        value.protocol_method = "put".into();
        value.effective_scope = "instance".into();
        value.on_behalf_of_capability = Some("audio".into());
        value.on_behalf_of_generation = Some(12);
        value.target_capability = "audio".into();
        value.target_generation = 12;
        value.manifest_revision = "manifest-r1".into();
        value.process_instance = "instance-1".into();
        value.request_deadline_ms = 500;
        value.authorized_effects = BTreeSet::from([EffectTarget {
            operation: "ozmafs.put".into(),
            object: Some("item-a4".into()),
        }]);
        value
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn put_invocation<'a>(context: &'a ProviderGrantContext) -> OzmaFsPutInvocation<'a> {
        OzmaFsPutInvocation {
            grant_context: context,
            request_or_delivery_id: "request-1",
            request_deadline_ms: 500,
            effect_id: "effect-1",
            item: "item-a4",
            expected_revision: 0,
            bytes: b"provider effect payload",
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn owner_context(token: Option<&str>) -> ProviderGrantContext {
        let grants = token.map_or_else(Vec::new, |token| {
            vec![json!({"provider": provider(), "token": token})]
        });
        serde_json::from_value(json!({"version": 1, "grants": grants})).unwrap()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn authenticated_owner_requires_controller_scope_and_provider_grant_for_real_ozmafs_put() {
        let directory = owner_directory("put");
        let mut dispatch_store =
            CapabilityDispatchStore::open(directory.join("dispatch.json")).unwrap();
        prepared_dispatch(&mut dispatch_store, 12, true).unwrap();
        let record = dispatch();
        let (owner_stream, _worker_stream) = UnixStream::pair().unwrap();
        let mut launch_registry =
            CapabilityLaunchRegistry::new("/run/ozmad/a4-test.sock".into()).unwrap();
        let worker = authenticated_worker(&record, 12, &mut launch_registry, &owner_stream);
        let provider = provider();
        let mut grant_registry = ProviderGrantRegistry::open(
            directory.join("provider-grants.json"),
            provider.clone(),
            7,
            "boot-a4-test",
        )
        .unwrap();
        let empty = owner_context(None);
        let mut manifests = ManifestResolver(owner_manifest());
        let mut time = CurrentPolicyTime {
            revision: 7,
            now_ms: 100,
        };
        let item_root = directory.join("items");
        std::fs::create_dir(&item_root).unwrap();
        std::fs::set_permissions(&item_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut item_store = crate::ozmafs::LocalItemStore::open(&item_root).unwrap();
        let owner = capability_item_owner(&record);

        // No grant is minted here: the provider registry is empty, so valid
        // controller route scope alone cannot reach the real storage effect.
        let no_grant = execute_authenticated_ozmafs_put(
            &owner_stream,
            &mut launch_registry,
            &worker,
            &mut dispatch_store,
            &mut manifests,
            &mut OwnerRoutes(true),
            &mut time,
            &mut grant_registry,
            &provider,
            put_invocation(&empty),
            &mut item_store,
        )
        .unwrap();
        assert_eq!(no_grant, Err(GrantError::Invalid));
        assert!(matches!(
            item_store.get(&owner, "item-a4", None),
            Err(crate::ozmafs::StoreError::NotFound)
        ));

        // A provider grant alone cannot bypass the separate controller route
        // authorizer. This uses a test-issued grant, not production issuance.
        let issued = grant_registry.issue(owner_claims(), 7, 100).unwrap();
        let grant_context = owner_context(Some(issued.expose_for_delivery()));
        let scope_denied = execute_authenticated_ozmafs_put(
            &owner_stream,
            &mut launch_registry,
            &worker,
            &mut dispatch_store,
            &mut manifests,
            &mut OwnerRoutes(false),
            &mut time,
            &mut grant_registry,
            &provider,
            put_invocation(&grant_context),
            &mut item_store,
        )
        .unwrap();
        assert_eq!(scope_denied, Err(GrantError::Denied));
        assert!(matches!(
            item_store.get(&owner, "item-a4", None),
            Err(crate::ozmafs::StoreError::NotFound)
        ));

        let committed = execute_authenticated_ozmafs_put(
            &owner_stream,
            &mut launch_registry,
            &worker,
            &mut dispatch_store,
            &mut manifests,
            &mut OwnerRoutes(true),
            &mut time,
            &mut grant_registry,
            &provider,
            put_invocation(&grant_context),
            &mut item_store,
        )
        .unwrap()
        .unwrap();
        let replay = execute_authenticated_ozmafs_put(
            &owner_stream,
            &mut launch_registry,
            &worker,
            &mut dispatch_store,
            &mut manifests,
            &mut OwnerRoutes(true),
            &mut time,
            &mut grant_registry,
            &provider,
            put_invocation(&grant_context),
            &mut item_store,
        )
        .unwrap()
        .unwrap();
        assert_eq!(committed, replay);
        assert_eq!(committed.revision, Some(1));
        assert_eq!(
            item_store.get(&owner, "item-a4", None).unwrap().bytes,
            b"provider effect payload"
        );

        let token = issued.expose_for_delivery().to_owned();
        grant_registry.revoke(&token, 8).unwrap();
        time.revision = 8;
        let revoked = execute_authenticated_ozmafs_put(
            &owner_stream,
            &mut launch_registry,
            &worker,
            &mut dispatch_store,
            &mut manifests,
            &mut OwnerRoutes(true),
            &mut time,
            &mut grant_registry,
            &provider,
            put_invocation(&grant_context),
            &mut item_store,
        )
        .unwrap();
        assert_eq!(revoked, Err(GrantError::Denied));
        assert_eq!(item_store.get(&owner, "item-a4", None).unwrap().revision, 1);

        launch_registry
            .revoke_dispatch(&record.dispatch_id)
            .unwrap();
        let revoked_worker = execute_authenticated_ozmafs_put(
            &owner_stream,
            &mut launch_registry,
            &worker,
            &mut dispatch_store,
            &mut manifests,
            &mut OwnerRoutes(true),
            &mut time,
            &mut grant_registry,
            &provider,
            put_invocation(&grant_context),
            &mut item_store,
        )
        .unwrap_err();
        assert_eq!(revoked_worker.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(item_store.get(&owner, "item-a4", None).unwrap().revision, 1);
        drop(item_store);
        drop(grant_registry);
        drop(dispatch_store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn authenticated_owner_denies_pre_ready_recovery_and_stale_worker_generation() {
        for (label, lifecycle_generation, worker_generation, ready, reopen) in [
            ("pre-ready", 12, 12, false, false),
            ("recovery", 12, 12, true, true),
            ("stale-generation", 13, 12, true, false),
        ] {
            let directory = owner_directory(label);
            let dispatch_path = directory.join("dispatch.json");
            let mut dispatch_store = CapabilityDispatchStore::open(&dispatch_path).unwrap();
            prepared_dispatch(&mut dispatch_store, lifecycle_generation, ready).unwrap();
            let record = dispatch();
            let (owner_stream, _worker_stream) = UnixStream::pair().unwrap();
            let mut launch_registry =
                CapabilityLaunchRegistry::new("/run/ozmad/a4-test.sock".into()).unwrap();
            let worker = authenticated_worker(
                &record,
                worker_generation,
                &mut launch_registry,
                &owner_stream,
            );
            if reopen {
                drop(dispatch_store);
                dispatch_store = CapabilityDispatchStore::open(&dispatch_path).unwrap();
            }
            let provider = provider();
            let empty = owner_context(None);
            let mut grant_registry = ProviderGrantRegistry::new(provider.clone(), 7);
            let mut manifests = ManifestResolver(owner_manifest());
            let mut time = CurrentPolicyTime {
                revision: 7,
                now_ms: 100,
            };
            let item_root = directory.join("items");
            std::fs::create_dir(&item_root).unwrap();
            std::fs::set_permissions(&item_root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut item_store = crate::ozmafs::LocalItemStore::open(&item_root).unwrap();
            let result = execute_authenticated_ozmafs_put(
                &owner_stream,
                &mut launch_registry,
                &worker,
                &mut dispatch_store,
                &mut manifests,
                &mut OwnerRoutes(true),
                &mut time,
                &mut grant_registry,
                &provider,
                put_invocation(&empty),
                &mut item_store,
            )
            .unwrap();
            assert!(result.is_err(), "{label} unexpectedly admitted");
            assert!(matches!(
                item_store.get(&capability_item_owner(&record), "item-a4", None),
                Err(crate::ozmafs::StoreError::NotFound)
            ));
            drop(item_store);
            drop(grant_registry);
            drop(dispatch_store);
            std::fs::remove_dir_all(directory).unwrap();
        }
    }
}
