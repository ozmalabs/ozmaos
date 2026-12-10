//! Read-only observations for configured network storage and workload access.
//!
//! The module is intentionally transport- and namespace-adapter agnostic. Its
//! probe traits expose only read-only checks; they have no mount or mutation
//! operation. A target reference resolves local configuration inside the
//! adapter and is never expanded into an endpoint in the returned report.

use std::fmt;
use std::time::Instant;

pub const MAX_REFERENCE_BYTES: usize = 128;
pub const MAX_FRESHNESS_MS: u64 = 5 * 60 * 1000;
pub const MAX_REPORTED_LATENCY_MS: u64 = 60 * 1000;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ConfiguredTargetRef(String);

impl ConfiguredTargetRef {
    pub fn new(value: impl Into<String>) -> Result<Self, InputError> {
        validate_reference(&value.into()).map(Self)
    }

    pub fn as_opaque_id(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ConfiguredTargetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfiguredTargetRef([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct WorkloadNamespaceRef(String);

impl WorkloadNamespaceRef {
    pub fn new(value: impl Into<String>) -> Result<Self, InputError> {
        validate_reference(&value.into()).map(Self)
    }

    pub fn as_opaque_id(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WorkloadNamespaceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkloadNamespaceRef([REDACTED])")
    }
}

/// Opaque local authority handle. It is an identifier for an adapter-owned
/// credential, never the credential bytes or an endpoint URL.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueCredentialHandle(String);

impl OpaqueCredentialHandle {
    pub fn new(value: impl Into<String>) -> Result<Self, InputError> {
        validate_reference(&value.into()).map(Self)
    }

    pub fn as_opaque_id(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OpaqueCredentialHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueCredentialHandle([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    InvalidReference,
    InvalidFreshness,
    InvalidObservationTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeReason {
    Succeeded,
    Unreachable,
    AuthorizationDenied,
    DeadlineExpired,
    BackendUnavailable,
    Unsupported,
    InvalidBackendResult,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceReachability {
    Reachable,
    Unreachable,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadAccess {
    Readable,
    Denied,
    Unavailable,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceObservation {
    pub reachability: ServiceReachability,
    pub reason: ProbeReason,
    pub latency_ms: Option<u32>,
    pub observed_at_unix_ms: u64,
    pub fresh_until_unix_ms: u64,
}

impl ServiceObservation {
    pub fn is_fresh_at(&self, unix_ms: u64) -> bool {
        unix_ms <= self.fresh_until_unix_ms
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkloadAccessObservation {
    pub access: WorkloadAccess,
    pub reason: ProbeReason,
    pub observed_at_unix_ms: u64,
    pub fresh_until_unix_ms: u64,
}

impl WorkloadAccessObservation {
    pub fn is_fresh_at(&self, unix_ms: u64) -> bool {
        unix_ms <= self.fresh_until_unix_ms
    }
}

/// Two distinct observations: service reachability does not imply workload
/// namespace access, and namespace access does not establish service health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageReachabilityReport {
    pub service: ServiceObservation,
    pub workload: WorkloadAccessObservation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceProbeOutcome {
    ReadOnlyRequestSucceeded { latency_ms: u64 },
    Unreachable,
    AuthorizationDenied,
    DeadlineExpired,
    BackendUnavailable,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadProbeOutcome {
    ReadOnlyAccessSucceeded,
    AccessDenied,
    VolumeUnavailable,
    DeadlineExpired,
    BackendUnavailable,
    Unsupported,
}

pub struct ServiceProbeRequest<'a> {
    pub target: &'a ConfiguredTargetRef,
    pub credential: Option<&'a OpaqueCredentialHandle>,
    pub deadline: Instant,
}

impl fmt::Debug for ServiceProbeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceProbeRequest")
            .field("target", self.target)
            .field("credential", &self.credential.map(|_| "[REDACTED]"))
            .field("deadline", &self.deadline)
            .finish()
    }
}

pub struct WorkloadProbeRequest<'a> {
    pub target: &'a ConfiguredTargetRef,
    pub namespace: &'a WorkloadNamespaceRef,
    pub deadline: Instant,
}

impl fmt::Debug for WorkloadProbeRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadProbeRequest")
            .field("target", self.target)
            .field("namespace", self.namespace)
            .field("deadline", &self.deadline)
            .finish()
    }
}

/// Adapter contract is one bounded, read-only request against the configured
/// service. Implementations resolve the target and credential handle locally,
/// must honor the deadline, and must not return endpoint or credential data.
pub trait ReadOnlyStorageServiceProbe {
    fn probe_read_only(&mut self, request: ServiceProbeRequest<'_>) -> ServiceProbeOutcome;
}

/// Checks metadata/read access through an already configured namespace view.
/// Implementations must not mount, create, write, repair, or alter namespace
/// configuration as part of this check.
pub trait ReadOnlyWorkloadNamespaceProbe {
    fn check_read_only_access(&mut self, request: WorkloadProbeRequest<'_>)
        -> WorkloadProbeOutcome;
}

pub struct ReachabilityRequest<'a> {
    pub target: &'a ConfiguredTargetRef,
    pub namespace: &'a WorkloadNamespaceRef,
    pub credential: Option<&'a OpaqueCredentialHandle>,
    pub deadline: Instant,
    pub observed_at_unix_ms: u64,
    pub freshness_ms: u64,
}

impl fmt::Debug for ReachabilityRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachabilityRequest")
            .field("target", self.target)
            .field("namespace", self.namespace)
            .field("credential", &self.credential.map(|_| "[REDACTED]"))
            .field("deadline", &self.deadline)
            .field("observed_at_unix_ms", &self.observed_at_unix_ms)
            .field("freshness_ms", &self.freshness_ms)
            .finish()
    }
}

/// Run both probes independently with the same deadline. The namespace check
/// still runs after an unreachable service result because an existing mounted
/// view can have independent availability semantics.
pub fn check_storage_reachability(
    request: ReachabilityRequest<'_>,
    service_probe: &mut impl ReadOnlyStorageServiceProbe,
    workload_probe: &mut impl ReadOnlyWorkloadNamespaceProbe,
) -> Result<StorageReachabilityReport, InputError> {
    if request.observed_at_unix_ms == 0 {
        return Err(InputError::InvalidObservationTime);
    }
    if request.freshness_ms == 0 || request.freshness_ms > MAX_FRESHNESS_MS {
        return Err(InputError::InvalidFreshness);
    }
    let fresh_until = request
        .observed_at_unix_ms
        .saturating_add(request.freshness_ms);

    let service = if Instant::now() >= request.deadline {
        service_observation(
            ServiceProbeOutcome::DeadlineExpired,
            request.observed_at_unix_ms,
            fresh_until,
        )
    } else {
        let outcome = service_probe.probe_read_only(ServiceProbeRequest {
            target: request.target,
            credential: request.credential,
            deadline: request.deadline,
        });
        service_observation(outcome, request.observed_at_unix_ms, fresh_until)
    };

    let workload = if Instant::now() >= request.deadline {
        workload_observation(
            WorkloadProbeOutcome::DeadlineExpired,
            request.observed_at_unix_ms,
            fresh_until,
        )
    } else {
        let outcome = workload_probe.check_read_only_access(WorkloadProbeRequest {
            target: request.target,
            namespace: request.namespace,
            deadline: request.deadline,
        });
        workload_observation(outcome, request.observed_at_unix_ms, fresh_until)
    };

    Ok(StorageReachabilityReport { service, workload })
}

fn service_observation(
    outcome: ServiceProbeOutcome,
    observed_at_unix_ms: u64,
    fresh_until_unix_ms: u64,
) -> ServiceObservation {
    let (reachability, reason, latency_ms) = match outcome {
        ServiceProbeOutcome::ReadOnlyRequestSucceeded { latency_ms }
            if latency_ms <= MAX_REPORTED_LATENCY_MS =>
        {
            (
                ServiceReachability::Reachable,
                ProbeReason::Succeeded,
                Some(latency_ms as u32),
            )
        }
        ServiceProbeOutcome::ReadOnlyRequestSucceeded { .. } => (
            ServiceReachability::Unknown,
            ProbeReason::InvalidBackendResult,
            None,
        ),
        ServiceProbeOutcome::Unreachable => (
            ServiceReachability::Unreachable,
            ProbeReason::Unreachable,
            None,
        ),
        ServiceProbeOutcome::AuthorizationDenied => (
            ServiceReachability::Reachable,
            ProbeReason::AuthorizationDenied,
            None,
        ),
        ServiceProbeOutcome::DeadlineExpired => (
            ServiceReachability::Unknown,
            ProbeReason::DeadlineExpired,
            None,
        ),
        ServiceProbeOutcome::BackendUnavailable => (
            ServiceReachability::Unknown,
            ProbeReason::BackendUnavailable,
            None,
        ),
        ServiceProbeOutcome::Unsupported => {
            (ServiceReachability::Unknown, ProbeReason::Unsupported, None)
        }
    };
    ServiceObservation {
        reachability,
        reason,
        latency_ms,
        observed_at_unix_ms,
        fresh_until_unix_ms,
    }
}

fn workload_observation(
    outcome: WorkloadProbeOutcome,
    observed_at_unix_ms: u64,
    fresh_until_unix_ms: u64,
) -> WorkloadAccessObservation {
    let (access, reason) = match outcome {
        WorkloadProbeOutcome::ReadOnlyAccessSucceeded => {
            (WorkloadAccess::Readable, ProbeReason::Succeeded)
        }
        WorkloadProbeOutcome::AccessDenied => {
            (WorkloadAccess::Denied, ProbeReason::AuthorizationDenied)
        }
        WorkloadProbeOutcome::VolumeUnavailable => {
            (WorkloadAccess::Unavailable, ProbeReason::Unreachable)
        }
        WorkloadProbeOutcome::DeadlineExpired => {
            (WorkloadAccess::Unknown, ProbeReason::DeadlineExpired)
        }
        WorkloadProbeOutcome::BackendUnavailable => {
            (WorkloadAccess::Unknown, ProbeReason::BackendUnavailable)
        }
        WorkloadProbeOutcome::Unsupported => (WorkloadAccess::Unknown, ProbeReason::Unsupported),
    };
    WorkloadAccessObservation {
        access,
        reason,
        observed_at_unix_ms,
        fresh_until_unix_ms,
    }
}

fn validate_reference(value: &str) -> Result<String, InputError> {
    if value.is_empty()
        || value.len() > MAX_REFERENCE_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
    {
        return Err(InputError::InvalidReference);
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeServiceProbe {
        outcome: Option<ServiceProbeOutcome>,
        calls: usize,
        saw_credential_handle: bool,
    }

    impl ReadOnlyStorageServiceProbe for FakeServiceProbe {
        fn probe_read_only(&mut self, request: ServiceProbeRequest<'_>) -> ServiceProbeOutcome {
            self.calls += 1;
            self.saw_credential_handle = request.credential.is_some();
            self.outcome
                .unwrap_or(ServiceProbeOutcome::BackendUnavailable)
        }
    }

    #[derive(Default)]
    struct FakeWorkloadProbe {
        outcome: Option<WorkloadProbeOutcome>,
        calls: usize,
    }

    impl ReadOnlyWorkloadNamespaceProbe for FakeWorkloadProbe {
        fn check_read_only_access(
            &mut self,
            _request: WorkloadProbeRequest<'_>,
        ) -> WorkloadProbeOutcome {
            self.calls += 1;
            self.outcome
                .unwrap_or(WorkloadProbeOutcome::BackendUnavailable)
        }
    }

    fn refs() -> (
        ConfiguredTargetRef,
        WorkloadNamespaceRef,
        OpaqueCredentialHandle,
    ) {
        (
            ConfiguredTargetRef::new("backup-primary").unwrap(),
            WorkloadNamespaceRef::new("workload-42").unwrap(),
            OpaqueCredentialHandle::new("credential-handle-7").unwrap(),
        )
    }

    fn request<'a>(
        target: &'a ConfiguredTargetRef,
        namespace: &'a WorkloadNamespaceRef,
        credential: Option<&'a OpaqueCredentialHandle>,
        deadline: Instant,
    ) -> ReachabilityRequest<'a> {
        ReachabilityRequest {
            target,
            namespace,
            credential,
            deadline,
            observed_at_unix_ms: 10_000,
            freshness_ms: 5_000,
        }
    }

    #[test]
    fn service_reachability_and_workload_access_are_independent() {
        let (target, namespace, credential) = refs();
        let mut service = FakeServiceProbe {
            outcome: Some(ServiceProbeOutcome::ReadOnlyRequestSucceeded { latency_ms: 23 }),
            ..FakeServiceProbe::default()
        };
        let mut workload = FakeWorkloadProbe {
            outcome: Some(WorkloadProbeOutcome::AccessDenied),
            ..FakeWorkloadProbe::default()
        };
        let report = check_storage_reachability(
            request(
                &target,
                &namespace,
                Some(&credential),
                Instant::now() + std::time::Duration::from_secs(1),
            ),
            &mut service,
            &mut workload,
        )
        .unwrap();

        assert_eq!(report.service.reachability, ServiceReachability::Reachable);
        assert_eq!(report.service.latency_ms, Some(23));
        assert_eq!(report.workload.access, WorkloadAccess::Denied);
        assert_eq!(report.workload.reason, ProbeReason::AuthorizationDenied);
        assert_eq!(report.service.fresh_until_unix_ms, 15_000);
        assert!(report.service.is_fresh_at(15_000));
        assert!(!report.workload.is_fresh_at(15_001));
        assert_eq!(service.calls, 1);
        assert!(service.saw_credential_handle);
        assert_eq!(workload.calls, 1);
    }

    #[test]
    fn service_auth_denial_still_reports_reachability_and_access_separately() {
        let (target, namespace, _) = refs();
        let mut service = FakeServiceProbe {
            outcome: Some(ServiceProbeOutcome::AuthorizationDenied),
            ..FakeServiceProbe::default()
        };
        let mut workload = FakeWorkloadProbe {
            outcome: Some(WorkloadProbeOutcome::ReadOnlyAccessSucceeded),
            ..FakeWorkloadProbe::default()
        };
        let report = check_storage_reachability(
            request(
                &target,
                &namespace,
                None,
                Instant::now() + std::time::Duration::from_secs(1),
            ),
            &mut service,
            &mut workload,
        )
        .unwrap();
        assert_eq!(report.service.reachability, ServiceReachability::Reachable);
        assert_eq!(report.service.reason, ProbeReason::AuthorizationDenied);
        assert_eq!(report.workload.access, WorkloadAccess::Readable);
    }

    #[test]
    fn unreachable_service_does_not_suppress_namespace_check() {
        let (target, namespace, _) = refs();
        let mut service = FakeServiceProbe {
            outcome: Some(ServiceProbeOutcome::Unreachable),
            ..FakeServiceProbe::default()
        };
        let mut workload = FakeWorkloadProbe {
            outcome: Some(WorkloadProbeOutcome::ReadOnlyAccessSucceeded),
            ..FakeWorkloadProbe::default()
        };
        let report = check_storage_reachability(
            request(
                &target,
                &namespace,
                None,
                Instant::now() + std::time::Duration::from_secs(1),
            ),
            &mut service,
            &mut workload,
        )
        .unwrap();
        assert_eq!(
            report.service.reachability,
            ServiceReachability::Unreachable
        );
        assert_eq!(report.workload.access, WorkloadAccess::Readable);
        assert_eq!(workload.calls, 1);
    }

    #[test]
    fn expired_deadline_blocks_both_adapters_and_returns_bounded_unknowns() {
        let (target, namespace, _) = refs();
        let mut service = FakeServiceProbe::default();
        let mut workload = FakeWorkloadProbe::default();
        let report = check_storage_reachability(
            request(
                &target,
                &namespace,
                None,
                Instant::now() - std::time::Duration::from_millis(1),
            ),
            &mut service,
            &mut workload,
        )
        .unwrap();
        assert_eq!(report.service.reason, ProbeReason::DeadlineExpired);
        assert_eq!(report.workload.reason, ProbeReason::DeadlineExpired);
        assert_eq!(report.service.reachability, ServiceReachability::Unknown);
        assert_eq!(report.workload.access, WorkloadAccess::Unknown);
        assert_eq!(service.calls, 0);
        assert_eq!(workload.calls, 0);
    }

    #[test]
    fn invalid_freshness_and_references_are_rejected_before_probe() {
        let (target, namespace, _) = refs();
        assert_eq!(
            ConfiguredTargetRef::new("https://private.example"),
            Err(InputError::InvalidReference)
        );
        assert_eq!(
            WorkloadNamespaceRef::new("../host"),
            Err(InputError::InvalidReference)
        );
        assert_eq!(
            OpaqueCredentialHandle::new("secret\nvalue"),
            Err(InputError::InvalidReference)
        );
        let mut service = FakeServiceProbe::default();
        let mut workload = FakeWorkloadProbe::default();
        let mut bad = request(
            &target,
            &namespace,
            None,
            Instant::now() + std::time::Duration::from_secs(1),
        );
        bad.freshness_ms = MAX_FRESHNESS_MS + 1;
        assert_eq!(
            check_storage_reachability(bad, &mut service, &mut workload),
            Err(InputError::InvalidFreshness)
        );
        let mut bad_clock = request(
            &target,
            &namespace,
            None,
            Instant::now() + std::time::Duration::from_secs(1),
        );
        bad_clock.observed_at_unix_ms = 0;
        assert_eq!(
            check_storage_reachability(bad_clock, &mut service, &mut workload),
            Err(InputError::InvalidObservationTime)
        );
        assert_eq!(service.calls, 0);
        assert_eq!(workload.calls, 0);
    }

    #[test]
    fn debug_output_redacts_credential_and_backend_values_are_bounded() {
        let (target, namespace, credential) = refs();
        let probe_request = ServiceProbeRequest {
            target: &target,
            credential: Some(&credential),
            deadline: Instant::now() + std::time::Duration::from_secs(1),
        };
        let debug = format!("{probe_request:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("backup-primary"));
        assert!(!debug.contains("workload-42"));
        assert!(!debug.contains("credential-handle-7"));

        let workload_request = WorkloadProbeRequest {
            target: &target,
            namespace: &namespace,
            deadline: Instant::now() + std::time::Duration::from_secs(1),
        };
        let workload_debug = format!("{workload_request:?}");
        assert!(!workload_debug.contains("backup-primary"));
        assert!(!workload_debug.contains("workload-42"));

        let diagnostic_request = request(
            &target,
            &namespace,
            Some(&credential),
            Instant::now() + std::time::Duration::from_secs(1),
        );
        let request_debug = format!("{diagnostic_request:?}");
        assert!(!request_debug.contains("backup-primary"));
        assert!(!request_debug.contains("workload-42"));
        assert!(!request_debug.contains("credential-handle-7"));

        let mut service = FakeServiceProbe {
            outcome: Some(ServiceProbeOutcome::ReadOnlyRequestSucceeded {
                latency_ms: MAX_REPORTED_LATENCY_MS + 1,
            }),
            ..FakeServiceProbe::default()
        };
        let mut workload = FakeWorkloadProbe::default();
        let report = check_storage_reachability(
            request(
                &target,
                &namespace,
                Some(&credential),
                Instant::now() + std::time::Duration::from_secs(1),
            ),
            &mut service,
            &mut workload,
        )
        .unwrap();
        assert_eq!(report.service.reachability, ServiceReachability::Unknown);
        assert_eq!(report.service.reason, ProbeReason::InvalidBackendResult);
        assert_eq!(report.service.latency_ms, None);
        let report_debug = format!("{report:?}");
        assert!(!report_debug.contains("credential-handle-7"));
        assert!(!report_debug.contains("private.example"));
    }
}
