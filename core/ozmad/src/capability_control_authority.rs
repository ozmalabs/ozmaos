//! Fail-closed composition of local controller identity, persisted dispatch
//! resolution, and Ozmad lifecycle authorization.
//!
//! This module defines the production O1 authorization seam. It does not
//! implement a token issuer or verifier: callers must provide an
//! `O1ControlGrantVerifier` backed by Ozmad-owned trusted authority state.
//! A4 provider grants are intentionally not accepted here.

#[cfg(test)]
use crate::broker::PeerCredentials;
use crate::broker::{AuthenticatedPeerCredentials, BrokerFault, StrictJson};
use crate::capability_control_protocol::{
    CapabilityControlAuthorizer, CapabilityControlHandler, CapabilityControlOperation,
    CapabilityControlRequest,
};
use crate::capability_dispatch::{
    CapabilityDispatchRecord, CapabilityDispatchStore, DispatchLifecycle, DispatchPhase,
    QualifiedRef, SdkServiceDispatchLease,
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

/// Explicit fail-closed authorizer for transports that are installed before
/// trusted controller policy and grant state are configured. Kernel peer
/// credentials have been captured by the transport, but no peer receives
/// lifecycle authority from that fact alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllCapabilityControlAuthorizer;

impl CapabilityControlAuthorizer for DenyAllCapabilityControlAuthorizer {
    type Context = ();

    fn preflight(&mut self, _peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        Err(BrokerFault::Denied)
    }

    fn authorize(
        &mut self,
        _peer: AuthenticatedPeerCredentials,
        _request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

impl crate::o1_grant_issue_protocol::O1ControlGrantIssuer for DenyAllCapabilityControlAuthorizer {
    fn issue(
        &mut self,
        _peer: AuthenticatedPeerCredentials,
        _request: &crate::capability_control_protocol::O1ControlGrantIssueRequest,
    ) -> Result<crate::o1_control_grants::O1ControlGrantToken, BrokerFault> {
        Err(BrokerFault::Denied)
    }
}

/// No-effect companion for [`DenyAllCapabilityControlAuthorizer`]. It is
/// unreachable while the deny-all policy is installed.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllCapabilityControlHandler;

impl CapabilityControlHandler<()> for DenyAllCapabilityControlHandler {
    fn handle(
        &mut self,
        _context: &(),
        _request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        Err(BrokerFault::Denied)
    }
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

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        self.peer_policy.preflight(peer)
    }

    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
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

        // Recovery is a held state. Read-only inspection, reconciliation, and
        // cleanup/fencing remain available; admission and new starts stay
        // blocked, so recovery cannot create a replacement owner.
        if resolved.recovery_required
            && !matches!(
                request.operation,
                CapabilityControlOperation::Capabilities
                    | CapabilityControlOperation::Observe
                    | CapabilityControlOperation::Reconcile
                    | CapabilityControlOperation::Stop
                    | CapabilityControlOperation::Cancel
                    | CapabilityControlOperation::Revoke
            )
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
            controller.controller(),
            &resolved,
            request,
        )?;

        Ok(AuthorizedCapabilityControl {
            controller: controller.controller().clone(),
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

/// Identity and operation fields that a trusted lifecycle resolver must bind
/// into its effect context. This prevents a resolver from silently changing
/// the already-authorized controller, dispatch, or qualified service identity
/// before handing the request to a lifecycle effect handler.
pub struct O1LifecycleContextBinding<'a> {
    pub controller_id: &'a str,
    pub operation: CapabilityControlOperation,
    pub dispatch_id: &'a str,
    pub request_id: &'a str,
    pub manifest_digest: &'a str,
    pub template_id: &'a str,
    pub principal: &'a QualifiedRef,
    pub instance: &'a QualifiedRef,
    pub session: &'a QualifiedRef,
    pub sdk_leases: &'a [SdkServiceDispatchLease],
    pub workload_id: &'a str,
    pub resource_lease_id: &'a str,
    pub resource_fencing_epoch: u64,
    /// Some transitions (notably first Start) bind a new generation supplied
    /// by trusted admission/launch state rather than by the dispatch record.
    /// The resolver must source that value from trusted state.
    pub generation: Option<u64>,
}

/// A resolver-produced context must expose the authority fields it will use
/// for effects. Implementations should include all additional trusted
/// membership, lease and generation evidence required by their backend.
pub trait O1ResolvedLifecycleContext {
    fn o1_binding(&self) -> O1LifecycleContextBinding<'_>;
}

/// Resolves the lifecycle-specific authority inputs that are not present in
/// the controller-control grant itself, such as a verified membership
/// credential, admission time, lease context, and trusted Prepare intent.
/// Implementations must resolve these from trusted local state, never request
/// JSON. There is intentionally no permissive default implementation.
pub trait O1LifecycleContextResolver {
    type Context: O1ResolvedLifecycleContext;

    fn resolve(
        &mut self,
        authorized: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault>;
}

/// Bridges O1 controller authorization to a lifecycle effect handler while
/// enforcing that the independently resolved lifecycle context names the
/// exact same controller, operation, dispatch, manifest, principal, instance,
/// session, SDK lease vector and OS resource lease tuple. When durable
/// lifecycle state already fixes a generation, it must match too. Construct
/// and invoke this on the serialized runtime owner. It does not supply the
/// resolver or install lifecycle effects into production.
pub struct AuthorizedO1LifecycleHandler<R, H> {
    pub context_resolver: R,
    pub effects: H,
}

impl<R, H> CapabilityControlHandler<AuthorizedCapabilityControl>
    for AuthorizedO1LifecycleHandler<R, H>
where
    R: O1LifecycleContextResolver,
    H: CapabilityControlHandler<R::Context>,
{
    fn handle(
        &mut self,
        authorized: &AuthorizedCapabilityControl,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        request.validate()?;
        if authorized.controller.controller_id != authorized.dispatch.record.controller_id
            || authorized.controller.operation != request.operation
            || authorized.controller.dispatch_id != request.payload.dispatch_id
            || authorized.dispatch.record.dispatch_id != request.payload.dispatch_id
        {
            return Err(BrokerFault::Denied);
        }

        let context = self.context_resolver.resolve(authorized, request)?;
        let binding = context.o1_binding();
        let record = &authorized.dispatch.record;
        let persisted_generation = match &authorized.dispatch.lifecycle.phase {
            DispatchPhase::LaunchIssued { generation, .. }
            | DispatchPhase::StartIntent { generation, .. }
            | DispatchPhase::ProcessObserved { generation, .. } => Some(*generation),
            _ => None,
        };
        if binding.controller_id != authorized.controller.controller_id
            || binding.operation != request.operation
            || binding.dispatch_id != record.dispatch_id
            || binding.request_id != request.request_id
            || binding.manifest_digest != record.manifest_digest
            || binding.template_id != record.template_id
            || binding.principal != &record.principal
            || binding.instance != &record.instance
            || binding.session != &record.session
            || binding.sdk_leases != record.sdk_leases
            || binding.workload_id != record.ozma_workload_id
            || binding.resource_lease_id != record.ozma_resource_lease_id
            || binding.resource_fencing_epoch != record.ozma_resource_fencing_epoch
            || persisted_generation.is_some_and(|expected| binding.generation != Some(expected))
            || (request.operation == CapabilityControlOperation::Start
                && binding.generation.is_none_or(|generation| generation == 0))
        {
            return Err(BrokerFault::Denied);
        }

        self.effects.handle(&context, request)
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
            schema_version: 6,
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
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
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

    fn authenticated_peer() -> AuthenticatedPeerCredentials {
        crate::broker::test_authenticated_peer_credentials(peer())
    }

    fn authenticated_uid(uid: u32) -> AuthenticatedPeerCredentials {
        crate::broker::test_authenticated_peer_credentials(PeerCredentials { uid, ..peer() })
    }

    struct CountingEffect(usize);

    impl CapabilityControlHandler<AuthorizedCapabilityControl> for CountingEffect {
        fn handle(
            &mut self,
            _context: &AuthorizedCapabilityControl,
            _request: &CapabilityControlRequest,
        ) -> Result<crate::broker::StrictJson, BrokerFault> {
            self.0 += 1;
            Ok(crate::broker::StrictJson(
                serde_json::json!({ "accepted": true }),
            ))
        }
    }

    /// Models the serialized development owner order: authorize the
    /// authenticated request, then enter the receipt wrapper and effect
    /// handler. Production keeps this path deny-all until an issuer/bootstrap
    /// backed by trusted state is installed.
    #[test]
    fn development_owner_composition_denies_before_receipt_for_negative_matrix() {
        use crate::capability_control_receipts::{
            O1EndpointReceiptHandler, O1EndpointReceiptJournal,
        };
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "ozma-o1-deny-before-receipt-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut journal = O1EndpointReceiptJournal::open(directory.join("receipts.json")).unwrap();
        let mut effects = CountingEffect(0);
        let cases = [
            "unbound-peer",
            "unknown-dispatch",
            "wrong-provider",
            "forged-token",
            "recovery-held",
        ];

        for case in cases {
            let mut authorizer = authorizer(case == "recovery-held");
            let mut request = request(CapabilityControlOperation::Start);
            let peer = match case {
                "unbound-peer" => authenticated_uid(4),
                _ => authenticated_peer(),
            };
            match case {
                "unknown-dispatch" => request.payload.dispatch_id = "dispatch-other".into(),
                "wrong-provider" => {
                    request.context.ozmad_control_authorization.grants[0]
                        .provider
                        .id = "untrusted-provider".into();
                }
                "forged-token" => {
                    request.context.ozmad_control_authorization.grants[0].token =
                        format!("ozc1_{}", "B".repeat(43));
                }
                _ => {}
            }

            let result = match authorizer.authorize(peer, &request) {
                Ok(context) => {
                    let mut receipt = O1EndpointReceiptHandler::new(&mut effects, &mut journal);
                    receipt.handle(&context, &request)
                }
                Err(error) => Err(error),
            };
            assert!(result.is_err(), "negative case unexpectedly passed: {case}");
            assert_eq!(journal.record_count(), 0, "receipt written for {case}");
            assert_eq!(effects.0, 0, "effect called for {case}");
        }

        let mut authorizer = authorizer(false);
        let request = request(CapabilityControlOperation::Start);
        let context = authorizer
            .authorize(authenticated_peer(), &request)
            .unwrap();
        let mut receipt = O1EndpointReceiptHandler::new(&mut effects, &mut journal);
        receipt.handle(&context, &request).unwrap();
        assert_eq!(journal.record_count(), 1);
        assert_eq!(effects.0, 1);

        drop(journal);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn composition_requires_peer_dispatch_and_ozmad_control_grant() {
        let mut authorizer = authorizer(false);
        let context = authorizer
            .authorize(
                authenticated_peer(),
                &request(CapabilityControlOperation::Start),
            )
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
        assert!(authorizer
            .authorize(
                authenticated_peer(),
                &request(CapabilityControlOperation::Observe)
            )
            .is_ok());
        assert_eq!(authorizer.grant_verifier.calls, 1);
        assert!(authorizer
            .authorize(
                authenticated_peer(),
                &request(CapabilityControlOperation::Revoke)
            )
            .is_ok());
        assert_eq!(authorizer.grant_verifier.calls, 2);
        assert_eq!(
            authorizer.authorize(
                authenticated_peer(),
                &request(CapabilityControlOperation::Start)
            ),
            Err(BrokerFault::Unavailable)
        );
        assert_eq!(authorizer.grant_verifier.calls, 2);

        assert!(authorizer
            .authorize(
                authenticated_peer(),
                &request(CapabilityControlOperation::Reconcile)
            )
            .is_ok());
        assert_eq!(authorizer.grant_verifier.calls, 3);
    }

    #[test]
    fn unavailable_dispatch_and_unbound_peer_fail_before_grant_check() {
        let mut authorizer = authorizer(false);
        let mut wrong_target = request(CapabilityControlOperation::Start);
        wrong_target.payload.dispatch_id = "dispatch-other".into();
        assert_eq!(
            authorizer.authorize(authenticated_peer(), &wrong_target),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            authorizer.authorize(
                authenticated_uid(4),
                &request(CapabilityControlOperation::Start)
            ),
            Err(BrokerFault::Denied)
        );
        assert_eq!(authorizer.grant_verifier.calls, 0);
    }

    #[derive(Clone)]
    struct LifecycleContext {
        controller_id: String,
        operation: CapabilityControlOperation,
        dispatch_id: String,
        request_id: String,
        manifest_digest: String,
        template_id: String,
        principal: QualifiedRef,
        instance: QualifiedRef,
        session: QualifiedRef,
        sdk_leases: Vec<SdkServiceDispatchLease>,
        workload_id: String,
        resource_lease_id: String,
        resource_fencing_epoch: u64,
        generation: Option<u64>,
    }

    impl O1ResolvedLifecycleContext for LifecycleContext {
        fn o1_binding(&self) -> O1LifecycleContextBinding<'_> {
            O1LifecycleContextBinding {
                controller_id: &self.controller_id,
                operation: self.operation,
                dispatch_id: &self.dispatch_id,
                request_id: &self.request_id,
                manifest_digest: &self.manifest_digest,
                template_id: &self.template_id,
                principal: &self.principal,
                instance: &self.instance,
                session: &self.session,
                sdk_leases: &self.sdk_leases,
                workload_id: &self.workload_id,
                resource_lease_id: &self.resource_lease_id,
                resource_fencing_epoch: self.resource_fencing_epoch,
                generation: self.generation,
            }
        }
    }

    struct LifecycleResolver {
        alter_session: bool,
        alter_manifest: bool,
        alter_generation: bool,
    }

    impl O1LifecycleContextResolver for LifecycleResolver {
        type Context = LifecycleContext;

        fn resolve(
            &mut self,
            authorized: &AuthorizedCapabilityControl,
            request: &CapabilityControlRequest,
        ) -> Result<Self::Context, BrokerFault> {
            let mut session = authorized.dispatch.record.session.clone();
            if self.alter_session {
                session.id.push_str("-wrong");
            }
            Ok(LifecycleContext {
                controller_id: authorized.controller.controller_id.clone(),
                operation: request.operation,
                dispatch_id: authorized.dispatch.record.dispatch_id.clone(),
                request_id: request.request_id.clone(),
                manifest_digest: if self.alter_manifest {
                    "b".repeat(64)
                } else {
                    authorized.dispatch.record.manifest_digest.clone()
                },
                template_id: authorized.dispatch.record.template_id.clone(),
                principal: authorized.dispatch.record.principal.clone(),
                instance: authorized.dispatch.record.instance.clone(),
                session,
                sdk_leases: authorized.dispatch.record.sdk_leases.clone(),
                workload_id: authorized.dispatch.record.ozma_workload_id.clone(),
                resource_lease_id: authorized.dispatch.record.ozma_resource_lease_id.clone(),
                resource_fencing_epoch: authorized.dispatch.record.ozma_resource_fencing_epoch,
                generation: (request.operation == CapabilityControlOperation::Start)
                    .then_some(if self.alter_generation { 0 } else { 1 }),
            })
        }
    }

    #[derive(Default)]
    struct LifecycleEffects {
        calls: usize,
    }

    impl CapabilityControlHandler<LifecycleContext> for LifecycleEffects {
        fn handle(
            &mut self,
            _: &LifecycleContext,
            _: &CapabilityControlRequest,
        ) -> Result<StrictJson, BrokerFault> {
            self.calls += 1;
            Ok(StrictJson(serde_json::json!({"accepted": true})))
        }
    }

    fn authorized_control(request: &CapabilityControlRequest) -> AuthorizedCapabilityControl {
        let mut authorizer = authorizer(false);
        authorizer.authorize(authenticated_peer(), request).unwrap()
    }

    #[test]
    fn lifecycle_bridge_executes_only_matching_trusted_context() {
        let request = request(CapabilityControlOperation::Start);
        let authorized = authorized_control(&request);
        let mut bridge = AuthorizedO1LifecycleHandler {
            context_resolver: LifecycleResolver {
                alter_session: false,
                alter_manifest: false,
                alter_generation: false,
            },
            effects: LifecycleEffects::default(),
        };
        assert_eq!(
            bridge.handle(&authorized, &request).unwrap(),
            StrictJson(serde_json::json!({"accepted": true}))
        );
        assert_eq!(bridge.effects.calls, 1);
    }

    #[test]
    fn lifecycle_bridge_rejects_misbound_session_before_effect() {
        let request = request(CapabilityControlOperation::Start);
        let authorized = authorized_control(&request);
        let mut bridge = AuthorizedO1LifecycleHandler {
            context_resolver: LifecycleResolver {
                alter_session: true,
                alter_manifest: false,
                alter_generation: false,
            },
            effects: LifecycleEffects::default(),
        };
        assert_eq!(
            bridge.handle(&authorized, &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(bridge.effects.calls, 0);
    }

    #[test]
    fn lifecycle_bridge_rejects_wrong_manifest_and_empty_start_generation() {
        let request = request(CapabilityControlOperation::Start);
        let authorized = authorized_control(&request);
        for (alter_manifest, alter_generation) in [(true, false), (false, true)] {
            let mut bridge = AuthorizedO1LifecycleHandler {
                context_resolver: LifecycleResolver {
                    alter_session: false,
                    alter_manifest,
                    alter_generation,
                },
                effects: LifecycleEffects::default(),
            };
            assert_eq!(
                bridge.handle(&authorized, &request),
                Err(BrokerFault::Denied)
            );
            assert_eq!(bridge.effects.calls, 0);
        }
    }

    #[test]
    fn lifecycle_bridge_matches_generation_when_durable_phase_fixes_it() {
        let request = request(CapabilityControlOperation::Start);
        let mut authorized = authorized_control(&request);
        authorized.dispatch.lifecycle.phase = DispatchPhase::StartIntent {
            generation: 2,
            resource_lease_id: authorized.dispatch.record.ozma_resource_lease_id.clone(),
            resource_fencing_epoch: authorized.dispatch.record.ozma_resource_fencing_epoch,
        };
        let mut bridge = AuthorizedO1LifecycleHandler {
            context_resolver: LifecycleResolver {
                alter_session: false,
                alter_manifest: false,
                alter_generation: false,
            },
            effects: LifecycleEffects::default(),
        };
        assert_eq!(
            bridge.handle(&authorized, &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(bridge.effects.calls, 0);
    }
}
