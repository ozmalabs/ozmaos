//! Fail-closed composition of local controller identity, persisted dispatch
//! resolution, and Ozmad lifecycle authorization.
//!
//! This module defines the production O1 authorization seam. It does not
//! implement a token issuer or verifier: callers must provide an
//! `O1ControlGrantVerifier` backed by Ozmad-owned trusted authority state.
//! A4 provider grants are intentionally not accepted here.

use crate::broker::{BrokerFault, PeerCredentials};
use crate::capability_control_protocol::{
    CapabilityControlAuthorizer, CapabilityControlOperation, CapabilityControlRequest,
};
use crate::capability_dispatch::{
    CapabilityDispatchRecord, CapabilityDispatchStore, DispatchLifecycle, QualifiedRef,
};
use crate::controller_peer_policy::{ControllerPeerContext, ControllerPeerPolicy};

/// Exact dispatch state resolved from trusted, durable Ozmad state. The
/// recovery bit is authoritative only for reconciliation decisions; it never
/// authorizes restart or adoption by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCapabilityDispatch {
    pub record: CapabilityDispatchRecord,
    pub lifecycle: DispatchLifecycle,
    pub recovery_required: bool,
}

/// Read-only dispatch view supplied by the runtime owner. Implementations
/// must resolve only from the durable dispatch store and return no request
/// supplied identity fields.
pub trait CapabilityDispatchResolver {
    fn resolve(&mut self, dispatch_id: &str) -> Result<ResolvedCapabilityDispatch, BrokerFault>;
}

/// Concrete resolver over the owner-held durable dispatch store. Construct
/// this only inside the serialized runtime owner; the store's single-writer
/// lock and immutable read snapshot then cover authorization and effect
/// handling without a second dispatch owner.
impl CapabilityDispatchResolver for CapabilityDispatchStore {
    fn resolve(&mut self, dispatch_id: &str) -> Result<ResolvedCapabilityDispatch, BrokerFault> {
        let record = self.get(dispatch_id).cloned().ok_or(BrokerFault::Denied)?;
        let lifecycle = self
            .lifecycle(dispatch_id)
            .cloned()
            .ok_or(BrokerFault::Unavailable)?;
        Ok(ResolvedCapabilityDispatch {
            record,
            lifecycle,
            recovery_required: self.recovery_required(dispatch_id),
        })
    }
}

/// Verifies an Ozmad controller-to-workload authorization token against
/// trusted issuer state, current time/revision, the authenticated controller,
/// the exact dispatch, and the operation. The implementation must reject
/// stale, revoked, wrong-audience, and wrong-dispatch credentials.
pub trait O1ControlGrantVerifier {
    fn verify(
        &mut self,
        provider: &QualifiedRef,
        token: &str,
        controller: &ControllerPeerContext,
        dispatch: &ResolvedCapabilityDispatch,
        request: &CapabilityControlRequest,
    ) -> Result<(), BrokerFault>;
}

/// Fully resolved authority passed to the O1 handler. It carries an immutable
/// snapshot so the handler can compare lifecycle revision before performing
/// effects and can scope receipts without trusting request JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedCapabilityControl {
    pub controller: ControllerPeerContext,
    pub dispatch: ResolvedCapabilityDispatch,
    pub authorization_provider: QualifiedRef,
}

impl AuthorizedCapabilityControl {
    /// Stable receipt namespace derived from authenticated, resolved context.
    /// Bearer tokens are deliberately excluded.
    pub fn receipt_scope(&self) -> Result<Vec<u8>, BrokerFault> {
        let peer_uid = self.controller.peer_uid.to_be_bytes();
        let peer_gid = self.controller.peer_gid.to_be_bytes();
        let fields: [&[u8]; 7] = [
            self.controller.controller_id.as_bytes(),
            &peer_uid,
            &peer_gid,
            self.dispatch.record.dispatch_id.as_bytes(),
            self.dispatch.record.manifest_digest.as_bytes(),
            self.authorization_provider.mesh.as_bytes(),
            self.authorization_provider.id.as_bytes(),
        ];
        let mut scope = b"ozmaos.o1-authorized-context.v1\0".to_vec();
        for field in fields {
            let len = u32::try_from(field.len()).map_err(|_| BrokerFault::InvalidRequest)?;
            scope.extend_from_slice(&len.to_be_bytes());
            scope.extend_from_slice(field);
        }
        Ok(scope)
    }
}

/// Production authorization composition for the O1 owner loop. Peer policy,
/// dispatch records and the Ozmad authorization verifier are independent
/// inputs. No single credential substitutes for the other two.
pub struct TrustedCapabilityControlAuthorizer<R, V> {
    pub peer_policy: ControllerPeerPolicy,
    pub dispatches: R,
    pub grant_verifier: V,
    /// Selected from trusted local configuration, never from the request.
    pub authorization_provider: QualifiedRef,
}

impl<R, V> CapabilityControlAuthorizer for TrustedCapabilityControlAuthorizer<R, V>
where
    R: CapabilityDispatchResolver,
    V: O1ControlGrantVerifier,
{
    type Context = AuthorizedCapabilityControl;

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        self.peer_policy.preflight(peer)
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        request.validate()?;
        let resolved = self.dispatches.resolve(&request.payload.dispatch_id)?;
        resolved
            .record
            .validate()
            .map_err(|_| BrokerFault::Denied)?;
        if resolved.record.dispatch_id != request.payload.dispatch_id {
            return Err(BrokerFault::Denied);
        }
        let controller = self
            .peer_policy
            .authorize_dispatch(peer, request, &resolved.record)?;

        // Recovery is a held state. Only reconciliation may inspect or advance
        // it; it cannot be used to start/adopt a replacement owner.
        if resolved.recovery_required
            && !matches!(request.operation, CapabilityControlOperation::Reconcile)
        {
            return Err(BrokerFault::Unavailable);
        }

        let token = request
            .context
            .ozmad_control_authorization
            .token_for_provider(&self.authorization_provider)?;
        self.grant_verifier.verify(
            &self.authorization_provider,
            token,
            &controller,
            &resolved,
            request,
        )?;

        Ok(AuthorizedCapabilityControl {
            controller,
            dispatch: resolved,
            authorization_provider: self.authorization_provider.clone(),
        })
    }
}

/// Explicit deny-all verifier for compositions that are being assembled or
/// have not yet installed an authority backend. This allows the transport and
/// resolver to be exercised without accidentally enabling lifecycle effects.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllO1ControlGrantVerifier;

impl O1ControlGrantVerifier for DenyAllO1ControlGrantVerifier {
    fn verify(
        &mut self,
        _provider: &QualifiedRef,
        _token: &str,
        _controller: &ControllerPeerContext,
        _dispatch: &ResolvedCapabilityDispatch,
        _request: &CapabilityControlRequest,
    ) -> Result<(), BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_control_protocol::{
        CapabilityControlContext, OzmadControlAuthorizationContext,
    };
    use crate::capability_dispatch::{DispatchPhase, SdkLeaseScopeKind, SdkServiceDispatchLease};

    struct Resolver(ResolvedCapabilityDispatch);

    impl CapabilityDispatchResolver for Resolver {
        fn resolve(
            &mut self,
            dispatch_id: &str,
        ) -> Result<ResolvedCapabilityDispatch, BrokerFault> {
            if self.0.record.dispatch_id != dispatch_id {
                return Err(BrokerFault::Denied);
            }
            Ok(self.0.clone())
        }
    }

    #[derive(Default)]
    struct AcceptExactGrant {
        calls: usize,
    }

    impl O1ControlGrantVerifier for AcceptExactGrant {
        fn verify(
            &mut self,
            provider: &QualifiedRef,
            token: &str,
            controller: &ControllerPeerContext,
            dispatch: &ResolvedCapabilityDispatch,
            request: &CapabilityControlRequest,
        ) -> Result<(), BrokerFault> {
            self.calls += 1;
            if provider.mesh == "ozma"
                && provider.id == "control-authority"
                && token == format!("ozc1_{}", "A".repeat(43))
                && controller.controller_id == dispatch.record.controller_id
                && request.payload.dispatch_id == dispatch.record.dispatch_id
            {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    fn resolved(recovery_required: bool) -> ResolvedCapabilityDispatch {
        let session = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        };
        let record = CapabilityDispatchRecord {
            schema_version: 5,
            controller_id: "controller-east".into(),
            dispatch_id: "dispatch-1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: session.clone(),
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "pty".into(),
                lease_id: "sdk-lease-1".into(),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(session),
            }],
            ozma_workload_id: "mesh-workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
        };
        ResolvedCapabilityDispatch {
            record,
            lifecycle: DispatchLifecycle {
                revision: 7,
                phase: DispatchPhase::Prepared,
                readiness: None,
            },
            recovery_required,
        }
    }

    #[test]
    fn durable_store_resolver_returns_exact_record_lifecycle_and_recovery_state() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "ozma-control-resolver-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = directory.join("dispatch.json");
        let record = resolved(false).record;
        let mut store = CapabilityDispatchStore::open(&path).unwrap();
        store.prepare("prepare-1", record.clone()).unwrap();

        let resolved = store.resolve(&record.dispatch_id).unwrap();
        assert_eq!(resolved.record, record);
        assert_eq!(resolved.lifecycle.phase, DispatchPhase::Prepared);
        assert!(!resolved.recovery_required);
        assert_eq!(store.resolve("unknown"), Err(BrokerFault::Denied));

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn request(operation: CapabilityControlOperation) -> CapabilityControlRequest {
        let mut authorization = OzmadControlAuthorizationContext::test_context();
        authorization.grants[0].provider = QualifiedRef {
            mesh: "ozma".into(),
            id: "control-authority".into(),
        };
        CapabilityControlRequest {
            schema_version: crate::capability_control_protocol::CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "request-1".into(),
            operation,
            context: CapabilityControlContext {
                ozmad_control_authorization: authorization,
            },
            payload: crate::capability_control_protocol::CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        }
    }

    fn authorizer(
        recovery_required: bool,
    ) -> TrustedCapabilityControlAuthorizer<Resolver, AcceptExactGrant> {
        TrustedCapabilityControlAuthorizer {
            peer_policy: ControllerPeerPolicy::test_policy(),
            dispatches: Resolver(resolved(recovery_required)),
            grant_verifier: AcceptExactGrant::default(),
            authorization_provider: QualifiedRef {
                mesh: "ozma".into(),
                id: "control-authority".into(),
            },
        }
    }

    fn peer() -> PeerCredentials {
        PeerCredentials {
            pid: 77,
            uid: 41001,
            gid: 41001,
        }
    }

    #[test]
    fn composition_requires_peer_dispatch_and_ozmad_control_grant() {
        let mut authorizer = authorizer(false);
        let context = authorizer
            .authorize(peer(), &request(CapabilityControlOperation::Start))
            .unwrap();
        assert_eq!(context.controller.controller_id, "controller-east");
        assert_eq!(context.dispatch.record.dispatch_id, "dispatch-1");
        assert!(!context.dispatch.recovery_required);
        assert_eq!(authorizer.grant_verifier.calls, 1);
        let scope = context.receipt_scope().unwrap();
        assert!(scope.starts_with(b"ozmaos.o1-authorized-context.v1\0"));
        assert!(!scope.windows(4).any(|window| window == b"ozc1"));
        let mut later_lifecycle = context.clone();
        later_lifecycle.dispatch.lifecycle.revision += 1;
        assert_eq!(scope, later_lifecycle.receipt_scope().unwrap());
    }

    #[test]
    fn recovery_state_denies_start_before_control_grant_verification() {
        let mut authorizer = authorizer(true);
        assert_eq!(
            authorizer.authorize(peer(), &request(CapabilityControlOperation::Start)),
            Err(BrokerFault::Unavailable)
        );
        assert_eq!(authorizer.grant_verifier.calls, 0);

        assert!(authorizer
            .authorize(peer(), &request(CapabilityControlOperation::Reconcile))
            .is_ok());
        assert_eq!(authorizer.grant_verifier.calls, 1);
    }

    #[test]
    fn unavailable_dispatch_and_unbound_peer_fail_before_grant_check() {
        let mut authorizer = authorizer(false);
        let mut wrong_target = request(CapabilityControlOperation::Start);
        wrong_target.payload.dispatch_id = "dispatch-other".into();
        assert_eq!(
            authorizer.authorize(peer(), &wrong_target),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            authorizer.authorize(
                PeerCredentials { uid: 4, ..peer() },
                &request(CapabilityControlOperation::Start)
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(authorizer.grant_verifier.calls, 0);
    }
}
