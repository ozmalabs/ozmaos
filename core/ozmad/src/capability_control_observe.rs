//! Development O1 observe handler for the versioned capability-control API.
//!
//! The transport authorizer must construct `AuthorizedCapabilityObserve` only
//! after binding the accepted peer to this exact dispatch. This adapter does
//! not establish that binding, perform mutations, or add durable endpoint
//! receipts; it makes the existing read-only coordinator observation callable
//! through the O1 handler boundary without collapsing process state,
//! application readiness, and recovery state.

use crate::broker::{BrokerFault, StrictJson};
use crate::capability_control_protocol::{
    CapabilityControlHandler, CapabilityControlOperation, CapabilityControlRequest,
};
use crate::capability_worker_control::{CapabilityWorkerControl, CapabilityWorkloadObservation};
use crate::mesh_local_admission::MeshWorkloadService;

/// Authorization result for one observe request.
///
/// The O1 authorizer should create this value only after resolving the
/// requested dispatch through trusted policy. The handler independently
/// checks that it matches the bounded request target before inspecting state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedCapabilityObserve {
    dispatch_id: String,
}

impl AuthorizedCapabilityObserve {
    #[allow(dead_code)] // Used by the trusted O1 authorizer when its policy is composed.
    pub(crate) fn for_dispatch(dispatch_id: impl Into<String>) -> Result<Self, BrokerFault> {
        let dispatch_id = dispatch_id.into();
        if dispatch_id.is_empty()
            || dispatch_id.len() > 128
            || !dispatch_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self { dispatch_id })
    }
}

/// Trusted observation source used by the O1 handler.
pub trait CapabilityObservationSource {
    fn observe(&self, dispatch_id: &str) -> Option<CapabilityWorkloadObservation>;
}

/// Adapter from the O1 observation source to the internal coordinator.
pub struct CoordinatorObservationSource<'a> {
    control: &'a CapabilityWorkerControl,
    service: &'a MeshWorkloadService<'a>,
}

impl<'a> CoordinatorObservationSource<'a> {
    pub fn new(control: &'a CapabilityWorkerControl, service: &'a MeshWorkloadService) -> Self {
        Self { control, service }
    }
}

impl CapabilityObservationSource for CoordinatorObservationSource<'_> {
    fn observe(&self, dispatch_id: &str) -> Option<CapabilityWorkloadObservation> {
        self.control.observe(self.service, dispatch_id)
    }
}

/// Adapter for the non-mutating O1 observation operation.
pub struct CapabilityObserveHandler<'a, S> {
    source: &'a S,
}

impl<'a, S> CapabilityObserveHandler<'a, S> {
    pub fn new(source: &'a S) -> Self {
        Self { source }
    }
}

impl<S: CapabilityObservationSource> CapabilityControlHandler<AuthorizedCapabilityObserve>
    for CapabilityObserveHandler<'_, S>
{
    fn handle(
        &mut self,
        authorized: &AuthorizedCapabilityObserve,
        request: &CapabilityControlRequest,
    ) -> Result<StrictJson, BrokerFault> {
        if request.operation != CapabilityControlOperation::Observe {
            return Err(BrokerFault::Unsupported);
        }
        if request.payload.dispatch_id != authorized.dispatch_id {
            return Err(BrokerFault::Denied);
        }
        let observation = self
            .source
            .observe(&authorized.dispatch_id)
            .ok_or(BrokerFault::NotFound)?;
        encode_observation(observation)
    }
}

fn encode_observation(
    observation: CapabilityWorkloadObservation,
) -> Result<StrictJson, BrokerFault> {
    serde_json::to_value(observation)
        .map(StrictJson)
        .map_err(|_| BrokerFault::BackendUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_control_protocol::{CapabilityControlRequest, CapabilityDispatchTarget};
    use crate::capability_dispatch::{DispatchLifecycle, DispatchPhase};
    use crate::workload::{ObservedPhase, WorkloadObserved};
    use serde_json::json;

    fn request(
        operation: CapabilityControlOperation,
        dispatch_id: &str,
    ) -> CapabilityControlRequest {
        CapabilityControlRequest {
            context: crate::capability_control_protocol::CapabilityControlContext {
                ozmad_control_authorization:
                    crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
            },
            schema_version: crate::capability_control_protocol::CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "observe-1".into(),
            operation,
            payload: CapabilityDispatchTarget {
                dispatch_id: dispatch_id.into(),
            },
        }
    }

    #[test]
    fn mismatched_authorized_dispatch_never_reaches_observer() {
        use std::cell::Cell;

        struct Observer(Cell<usize>);
        impl CapabilityObservationSource for Observer {
            fn observe(&self, _: &str) -> Option<CapabilityWorkloadObservation> {
                self.0.set(self.0.get() + 1);
                None
            }
        }

        let authorized = AuthorizedCapabilityObserve::for_dispatch("dispatch-authorized").unwrap();
        let request = request(CapabilityControlOperation::Observe, "dispatch-other");
        let source = Observer(Cell::new(0));
        let mut handler = CapabilityObserveHandler::new(&source);
        assert_eq!(
            handler.handle(&authorized, &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(source.0.get(), 0);
    }

    #[test]
    fn observation_encoding_keeps_process_readiness_and_recovery_distinct() {
        let observation = CapabilityWorkloadObservation {
            dispatch_id: "dispatch-1".into(),
            ozma_workload_id: "mesh-workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 3,
            desired_revision: Some(7),
            process: Some(WorkloadObserved {
                phase: ObservedPhase::Running,
                applied_revision: Some(7),
                failure: None,
            }),
            lifecycle: DispatchLifecycle {
                revision: 2,
                phase: DispatchPhase::ProcessObserved {
                    resource_fencing_epoch: 3,
                    desired_revision: 7,
                    generation: 4,
                },
                readiness: None,
            },
            recovery_required: true,
        };
        let source = FixedObservation(observation);
        let authorized = AuthorizedCapabilityObserve::for_dispatch("dispatch-1").unwrap();
        let request = request(CapabilityControlOperation::Observe, "dispatch-1");
        let mut handler = CapabilityObserveHandler::new(&source);
        let encoded = handler.handle(&authorized, &request).unwrap();
        assert_eq!(encoded.0["process"]["phase"], json!("running"));
        assert_eq!(encoded.0["lifecycle"]["readiness"], serde_json::Value::Null);
        assert_eq!(encoded.0["recovery_required"], json!(true));
        assert_eq!(encoded.0["desired_revision"], json!(7));
    }

    struct FixedObservation(CapabilityWorkloadObservation);
    impl CapabilityObservationSource for FixedObservation {
        fn observe(&self, dispatch_id: &str) -> Option<CapabilityWorkloadObservation> {
            (dispatch_id == self.0.dispatch_id).then(|| self.0.clone())
        }
    }

    #[test]
    fn authorization_binding_rejects_invalid_dispatch_ids() {
        assert_eq!(
            AuthorizedCapabilityObserve::for_dispatch("bad/dispatch").unwrap_err(),
            BrokerFault::InvalidRequest
        );
    }
}
