//! Join portable-app manifest negotiation to an explicit host operation policy.
//!
//! The signed manifest narrows the operations a local policy may grant. It
//! cannot grant operations itself. Callers supply the pinned signer, trusted
//! executable digest, challenge, host capability set, local grant set, and
//! host-issued app/session context. This module does not provide production key
//! provisioning or runtime activation.

use crate::app_session::{AppSessionContext, SessionSettingsScope};
use crate::broker::Operation;
use crate::portable_app::{
    HostCapabilities, ManifestChallengeProof, ManifestError, ManifestTrustKey, ReplayGuard,
    SignedManifestEnvelope, PRIVATE_SETTINGS_CAPABILITY,
};
use crate::private_settings::ManifestSettingsLimits;
use crate::trusted_launcher::{AppLaunchPolicy, LaunchAuthorization};

pub const STATUS_READ_CAPABILITY: &str = "org.ozma.status.read";
pub const MAPPING_BOOTSTRAP_CAPABILITY: &str = "org.ozma.mapping.bootstrap";
pub const WORKLOAD_SUBMIT_CAPABILITY: &str = "org.ozma.workload.submit";
pub const WORKLOAD_GET_CAPABILITY: &str = "org.ozma.workload.get";
pub const WORKLOAD_STOP_CAPABILITY: &str = "org.ozma.workload.stop";
pub const MESH_WORKLOAD_SUBMIT_CAPABILITY: &str = "org.ozma.mesh.workload.submit";
pub const MESH_WORKLOAD_GET_CAPABILITY: &str = "org.ozma.mesh.workload.get";
pub const MESH_WORKLOAD_STOP_CAPABILITY: &str = "org.ozma.mesh.workload.stop";
pub const OZMAFS_READ_CAPABILITY: &str = "org.ozma.fs.read";
pub const OZMAFS_HTTP_READ_CAPABILITY: &str = "org.ozma.fs.http.read";
pub const OZMAFS_WRITE_CAPABILITY: &str = "org.ozma.fs.write";
pub const OZMAFS_SESSION_READ_CAPABILITY: &str = "org.ozma.fs.collaboration.read";
pub const OZMAFS_SESSION_PAYLOAD_READ_CAPABILITY: &str = "org.ozma.fs.collaboration.payload.read";
pub const OZMAFS_SESSION_WRITE_CAPABILITY: &str = "org.ozma.fs.collaboration.write";
pub const OZMA_LOG_READ_CAPABILITY: &str = "org.ozma.log.read";
pub const OZMA_LOG_APPEND_CAPABILITY: &str = "org.ozma.log.append";
pub const GENERATION_MANAGEMENT_CAPABILITY: &str = "org.ozma.generation.manage";

const OPERATIONS: [Operation; 48] = [
    Operation::Health,
    Operation::StatusRead,
    Operation::WorkloadSubmit,
    Operation::WorkloadGet,
    Operation::WorkloadStop,
    Operation::MeshWorkloadSubmit,
    Operation::MeshWorkloadGet,
    Operation::MeshWorkloadStop,
    Operation::SettingsGet,
    Operation::SettingsPut,
    Operation::GenerationManagementReconcile,
    Operation::GenerationManagementInspect,
    Operation::GenerationManagementCancel,
    Operation::GenerationManagementRelease,
    Operation::OzmaFsGet,
    Operation::OzmaFsPut,
    Operation::OzmaFsOpen,
    Operation::OzmaFsRead,
    Operation::OzmaFsRenew,
    Operation::OzmaFsRelease,
    Operation::OzmaFsSnapshot,
    Operation::OzmaFsCommittedFeed,
    Operation::OzmaFsIndexQuery,
    Operation::OzmaFsObserve,
    Operation::OzmaFsWarm,
    Operation::OzmaFsResidencyRead,
    Operation::OzmaFsResidencyRelease,
    Operation::OzmaFsResidencyRenew,
    Operation::OzmaFsHttpOpen,
    Operation::OzmaFsHttpSearch,
    Operation::OzmaFsEntryLookup,
    Operation::OzmaFsEntryFeed,
    Operation::OzmaFsEntrySnapshot,
    Operation::OzmaFsEntryCreate,
    Operation::OzmaFsEntryMove,
    Operation::OzmaLogAppend,
    Operation::OzmaLogAppendSequenced,
    Operation::OzmaLogHead,
    Operation::OzmaLogTail,
    Operation::OzmaLogExport,
    Operation::OzmaFsSessionOpen,
    Operation::OzmaFsSessionJoin,
    Operation::OzmaFsSessionPropose,
    Operation::OzmaFsSessionObserve,
    Operation::OzmaFsSessionObservePayloads,
    Operation::OzmaFsSessionRevoke,
    Operation::OzmaFsSessionClose,
    Operation::MappingBootstrap,
];

/// Explicit local policy for a single registered app. Manifest fields never
/// populate `allowed_operations`; a trusted host constructs this value from
/// local configuration or authenticated user policy.
#[derive(Debug, Clone)]
pub struct LocalAppGrantPolicy {
    pub app_id: String,
    pub allowed_operations: Vec<Operation>,
    /// Settings authority granted by local policy. The manifest must also
    /// request this exact namespace and negotiate the capability.
    pub settings: Option<LocalSettingsGrant>,
}

#[derive(Debug, Clone)]
pub struct LocalSettingsGrant {
    pub namespace: String,
    pub limits: ManifestSettingsLimits,
    pub instance_continuity_authorized: bool,
}

/// Inputs collected by the trusted host for one launch attempt.
pub struct ManifestLaunchRequest<'a> {
    pub envelope: &'a SignedManifestEnvelope,
    pub expected_executable_sha256: [u8; 32],
    pub expected_nonce: [u8; 32],
    pub pinned_signer: &'a ManifestTrustKey,
    pub host_capabilities: &'a HostCapabilities,
    pub local_policy: &'a LocalAppGrantPolicy,
    pub context: AppSessionContext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestLaunchError {
    Manifest(ManifestError),
    AppIdMismatch,
    InvalidHostContext,
    InvalidLocalSettings,
    NoPermittedOperations,
}

impl std::fmt::Display for ManifestLaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Manifest(error) => write!(f, "manifest verification failed: {error:?}"),
            Self::AppIdMismatch => write!(f, "manifest app ID does not match local policy"),
            Self::InvalidHostContext => write!(f, "host-issued app context is invalid"),
            Self::InvalidLocalSettings => write!(f, "local settings grant is invalid"),
            Self::NoPermittedOperations => {
                write!(f, "manifest and local policy have no operation in common")
            }
        }
    }
}

impl std::error::Error for ManifestLaunchError {}

impl From<ManifestError> for ManifestLaunchError {
    fn from(value: ManifestError) -> Self {
        Self::Manifest(value)
    }
}

/// Verify the app envelope and intersect its negotiated capabilities with
/// locally granted operations. `context` must be minted by trusted host code;
/// it is copied through unchanged and is never derived from manifest strings.
pub fn authorize_manifest_launch(
    request: ManifestLaunchRequest<'_>,
    replay_guard: &mut ReplayGuard,
) -> Result<LaunchAuthorization, ManifestLaunchError> {
    if request.envelope.app_id != request.local_policy.app_id {
        return Err(ManifestLaunchError::AppIdMismatch);
    }
    if !valid_context_field(&request.context.app_instance)
        || !valid_context_field(&request.context.session)
        || !valid_context_field(&request.context.owner)
        || request
            .context
            .session_log_limits
            .is_some_and(|limits| limits.validate_contract().is_err())
    {
        return Err(ManifestLaunchError::InvalidHostContext);
    }
    if request
        .local_policy
        .settings
        .as_ref()
        .is_some_and(|settings| {
            !valid_namespace(&settings.namespace) || settings.limits.validate().is_err()
        })
    {
        return Err(ManifestLaunchError::InvalidLocalSettings);
    }

    let negotiated = if request.envelope.envelope_version == 2
        || request.envelope.envelope_version == 3
    {
        // `expected_nonce` is supplied independently by the trusted host.
        // The presentation claim is built from that host challenge here.
        let proof =
            ManifestChallengeProof::for_host_challenge(request.envelope, request.expected_nonce);
        request.envelope.verify_reusable_and_negotiate_with_trust(
            request.expected_executable_sha256,
            proof,
            request.expected_nonce,
            request.pinned_signer,
            request.host_capabilities,
            replay_guard,
        )?
    } else {
        request.envelope.verify_and_negotiate_with_trust(
            request.expected_executable_sha256,
            request.expected_nonce,
            request.pinned_signer,
            request.host_capabilities,
            replay_guard,
        )?
    };
    // A required manifest capability is part of the app's declared runtime
    // contract. If the host understands it but local policy withholds the
    // mapped operation, do not start an app that cannot satisfy that contract.
    for capability in &negotiated.required {
        let operation = OPERATIONS
            .into_iter()
            .find(|operation| {
                *operation != Operation::Health
                    && required_capability(*operation) == capability
                    && locally_grants_operation(
                        &request.local_policy.allowed_operations,
                        *operation,
                    )
            })
            .ok_or(ManifestLaunchError::NoPermittedOperations)?;
        if matches!(operation, Operation::SettingsGet | Operation::SettingsPut) {
            let local_settings = request.local_policy.settings.as_ref();
            if !negotiated
                .settings_namespace
                .as_deref()
                .zip(local_settings)
                .is_some_and(|(namespace, local)| namespace == local.namespace)
            {
                return Err(ManifestLaunchError::NoPermittedOperations);
            }
        }
    }
    let mut operations = Vec::new();
    for operation in OPERATIONS {
        if !locally_grants_operation(&request.local_policy.allowed_operations, operation) {
            continue;
        }
        // Health is a built-in liveness route. It does not imply that a
        // status-profile provider is available and is not negotiated through
        // the status.read capability.
        if operation == Operation::Health {
            operations.push(operation);
            continue;
        }
        let capability = required_capability(operation);
        let negotiated_capability = negotiated
            .required
            .iter()
            .chain(negotiated.optional.iter())
            .any(|value| value == capability);
        if !negotiated_capability {
            continue;
        }
        if matches!(operation, Operation::SettingsGet | Operation::SettingsPut) {
            let (Some(manifest_namespace), Some(local_settings)) = (
                negotiated.settings_namespace.as_deref(),
                request.local_policy.settings.as_ref(),
            ) else {
                continue;
            };
            if manifest_namespace != local_settings.namespace {
                continue;
            }
        }
        operations.push(operation);
    }
    if operations.is_empty() {
        return Err(ManifestLaunchError::NoPermittedOperations);
    }
    let mut context = request.context;
    context.artifact_sha256 = Some(hex_digest(&request.expected_executable_sha256));
    context.settings = if operations
        .iter()
        .any(|operation| matches!(operation, Operation::SettingsGet | Operation::SettingsPut))
    {
        let manifest_settings = negotiated.settings_namespace.as_deref();
        let local_settings = request.local_policy.settings.as_ref();
        match (manifest_settings, local_settings) {
            (Some(namespace), Some(local)) if namespace == local.namespace => {
                let negotiated_limit = negotiated
                    .max_setting_value_bytes
                    .ok_or(ManifestLaunchError::NoPermittedOperations)?;
                Some(SessionSettingsScope {
                    app_id: request.local_policy.app_id.clone(),
                    namespace: local.namespace.clone(),
                    limits: ManifestSettingsLimits {
                        max_value_bytes: local.limits.max_value_bytes.min(negotiated_limit),
                        max_total_bytes: local.limits.max_total_bytes,
                    },
                    instance_continuity_authorized: local.instance_continuity_authorized,
                })
            }
            _ => None,
        }
    } else {
        None
    };
    context.session_log_limits = if operations.iter().any(|operation| {
        matches!(
            operation,
            Operation::OzmaLogAppend
                | Operation::OzmaLogAppendSequenced
                | Operation::OzmaLogHead
                | Operation::OzmaLogTail
                | Operation::OzmaLogExport
        )
    }) {
        Some(
            negotiated
                .session_log_limits
                .ok_or(ManifestLaunchError::NoPermittedOperations)?,
        )
    } else {
        None
    };
    Ok(LaunchAuthorization {
        app_id: request.local_policy.app_id.clone(),
        context,
        operations,
    })
}

fn hex_digest(digest: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// A reusable `AppLaunchPolicy` backed by previously verified authorization
/// results. The host refreshes each result with a fresh nonce and context
/// before launching. This object does not invent contexts or grants.
#[derive(Debug, Default)]
pub struct VerifiedLaunchPolicy {
    authorizations: std::collections::BTreeMap<String, LaunchAuthorization>,
}

impl VerifiedLaunchPolicy {
    pub fn insert(&mut self, authorization: LaunchAuthorization) -> Option<LaunchAuthorization> {
        self.authorizations
            .insert(authorization.app_id.clone(), authorization)
    }
}

impl AppLaunchPolicy for VerifiedLaunchPolicy {
    fn authorize_launch(
        &mut self,
        app_id: &str,
    ) -> Result<LaunchAuthorization, crate::broker::BrokerFault> {
        self.authorizations
            .remove(app_id)
            .ok_or(crate::broker::BrokerFault::Denied)
    }
}

fn required_capability(operation: Operation) -> &'static str {
    match operation {
        Operation::GenerationManagementReconcile
        | Operation::GenerationManagementInspect
        | Operation::GenerationManagementCancel
        | Operation::GenerationManagementRelease => GENERATION_MANAGEMENT_CAPABILITY,
        Operation::Health => "",
        Operation::StatusRead => STATUS_READ_CAPABILITY,
        Operation::MappingBootstrap => MAPPING_BOOTSTRAP_CAPABILITY,
        Operation::WorkloadSubmit => WORKLOAD_SUBMIT_CAPABILITY,
        Operation::WorkloadGet => WORKLOAD_GET_CAPABILITY,
        Operation::WorkloadStop => WORKLOAD_STOP_CAPABILITY,
        Operation::MeshWorkloadSubmit => MESH_WORKLOAD_SUBMIT_CAPABILITY,
        Operation::MeshWorkloadGet => MESH_WORKLOAD_GET_CAPABILITY,
        Operation::MeshWorkloadStop => MESH_WORKLOAD_STOP_CAPABILITY,
        Operation::SettingsGet | Operation::SettingsPut => PRIVATE_SETTINGS_CAPABILITY,
        Operation::OzmaFsGet
        | Operation::OzmaFsOpen
        | Operation::OzmaFsRead
        | Operation::OzmaFsRelease => OZMAFS_READ_CAPABILITY,
        Operation::OzmaFsRenew
        | Operation::OzmaFsSnapshot
        | Operation::OzmaFsCommittedFeed
        | Operation::OzmaFsIndexQuery
        | Operation::OzmaFsObserve => OZMAFS_READ_CAPABILITY,
        Operation::OzmaFsWarm
        | Operation::OzmaFsResidencyRead
        | Operation::OzmaFsResidencyRelease
        | Operation::OzmaFsResidencyRenew => OZMAFS_READ_CAPABILITY,
        Operation::OzmaFsEntryLookup
        | Operation::OzmaFsEntryFeed
        | Operation::OzmaFsEntrySnapshot => OZMAFS_READ_CAPABILITY,
        Operation::OzmaFsEntryCreate | Operation::OzmaFsEntryMove => OZMAFS_WRITE_CAPABILITY,
        Operation::OzmaFsHttpOpen | Operation::OzmaFsHttpSearch => OZMAFS_HTTP_READ_CAPABILITY,
        Operation::OzmaFsPut => OZMAFS_WRITE_CAPABILITY,
        Operation::OzmaLogAppend | Operation::OzmaLogAppendSequenced | Operation::OzmaLogHead => {
            OZMA_LOG_APPEND_CAPABILITY
        }
        Operation::OzmaLogTail | Operation::OzmaLogExport => OZMA_LOG_READ_CAPABILITY,
        Operation::OzmaFsSessionObserve => OZMAFS_SESSION_READ_CAPABILITY,
        Operation::OzmaFsSessionObservePayloads => OZMAFS_SESSION_PAYLOAD_READ_CAPABILITY,
        Operation::OzmaFsSessionOpen
        | Operation::OzmaFsSessionJoin
        | Operation::OzmaFsSessionPropose
        | Operation::OzmaFsSessionRevoke
        | Operation::OzmaFsSessionClose => OZMAFS_SESSION_WRITE_CAPABILITY,
    }
}

fn locally_grants_operation(allowed: &[Operation], operation: Operation) -> bool {
    allowed.contains(&operation)
        || (matches!(
            operation,
            Operation::OzmaLogAppendSequenced | Operation::OzmaLogHead
        ) && allowed.contains(&Operation::OzmaLogAppend))
}

fn valid_context_field(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn valid_namespace(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 256
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portable_app::{
        ManifestTrustKey, PortableAppManifest, SettingsManifest, PRIVATE_SETTINGS_CAPABILITY,
    };
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeSet;

    fn context() -> AppSessionContext {
        AppSessionContext {
            app_instance: "org.ozma.dashboard.host-instance-7".into(),
            session: "host-session-7".into(),
            owner: "user:local-7".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        }
    }

    fn settings_grant(namespace: &str) -> LocalSettingsGrant {
        LocalSettingsGrant {
            namespace: namespace.into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 3000,
                max_total_bytes: Some(6000),
            },
            instance_continuity_authorized: true,
        }
    }

    fn manifest() -> PortableAppManifest {
        PortableAppManifest {
            manifest_version: 1,
            app_id: "org.ozma.dashboard".into(),
            // Common policy fixtures cover baseline and optional capabilities;
            // status reads are tested independently from health liveness.
            required_capabilities: vec![],
            optional_capabilities: vec![PRIVATE_SETTINGS_CAPABILITY.into()],
            settings: Some(SettingsManifest {
                namespace: "org.ozma.dashboard.private".into(),
                max_value_bytes: 4096,
            }),
            max_log_bytes: 8192,
            log_limits: None,
        }
    }

    fn host(supports_settings: bool) -> HostCapabilities {
        let mut supported = BTreeSet::from([STATUS_READ_CAPABILITY.to_owned()]);
        if supports_settings {
            supported.insert(PRIVATE_SETTINGS_CAPABILITY.to_owned());
        }
        HostCapabilities {
            supported,
            max_log_bytes: 4096,
            log_limits: ozmaos_session_contracts::SessionLogLimits {
                max_record_bytes: 2048,
                max_records_per_minute: 40,
                max_total_bytes_per_minute: 4096,
            },
            max_setting_value_bytes: 2048,
        }
    }

    #[test]
    fn manifest_narrows_local_grants_and_host_context_is_preserved() {
        let key = SigningKey::from_bytes(&[73; 32]);
        let digest = [19; 32];
        let nonce = [20; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), digest, nonce, &key).unwrap();
        let local = LocalAppGrantPolicy {
            app_id: "org.ozma.dashboard".into(),
            allowed_operations: vec![
                Operation::Health,
                Operation::WorkloadSubmit,
                Operation::SettingsGet,
                Operation::SettingsPut,
            ],
            settings: Some(settings_grant("org.ozma.dashboard.private")),
        };
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host(true),
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(authorization.app_id, "org.ozma.dashboard");
        assert_eq!(authorization.context.app_instance, context().app_instance);
        assert_eq!(authorization.context.session, context().session);
        assert_eq!(authorization.context.owner, context().owner);
        assert_eq!(
            authorization.context.artifact_sha256.as_deref(),
            Some(hex_digest(&digest).as_str())
        );
        let settings = authorization.context.settings.as_ref().unwrap();
        assert_eq!(settings.namespace, "org.ozma.dashboard.private");
        assert_eq!(settings.limits.max_value_bytes, 2048);
        assert_eq!(settings.limits.max_total_bytes, Some(6000));
        assert_eq!(
            authorization.operations,
            vec![
                Operation::Health,
                Operation::SettingsGet,
                Operation::SettingsPut
            ]
        );
        assert!(!authorization
            .operations
            .contains(&Operation::WorkloadSubmit));
    }

    #[test]
    fn mapping_bootstrap_requires_explicit_host_and_local_capability() {
        let key = SigningKey::from_bytes(&[74; 32]);
        let digest = [21; 32];
        let nonce = [22; 32];
        let mut value = manifest();
        value.required_capabilities = vec![MAPPING_BOOTSTRAP_CAPABILITY.into()];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&value, digest, nonce, &key).unwrap();
        let mut host = host(false);
        host.supported.insert(MAPPING_BOOTSTRAP_CAPABILITY.into());
        let local = LocalAppGrantPolicy {
            app_id: value.app_id.clone(),
            allowed_operations: vec![Operation::MappingBootstrap],
            settings: None,
        };
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(authorization.operations, vec![Operation::MappingBootstrap]);

        let denied_local = LocalAppGrantPolicy {
            app_id: value.app_id.clone(),
            allowed_operations: vec![],
            settings: None,
        };
        assert!(matches!(
            authorize_manifest_launch(
                ManifestLaunchRequest {
                    envelope: &envelope,
                    expected_executable_sha256: digest,
                    expected_nonce: nonce,
                    pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                    host_capabilities: &host,
                    local_policy: &denied_local,
                    context: context(),
                },
                &mut ReplayGuard::with_capacity(2),
            ),
            Err(ManifestLaunchError::NoPermittedOperations)
        ));
    }

    #[test]
    fn public_http_operations_require_manifest_host_and_local_grants() {
        let key = SigningKey::from_bytes(&[76; 32]);
        let digest = [41; 32];
        let nonce = [42; 32];
        let mut declaration = manifest();
        declaration.settings = None;
        declaration.optional_capabilities = vec![OZMAFS_HTTP_READ_CAPABILITY.into()];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&declaration, digest, nonce, &key)
                .unwrap();
        let local = LocalAppGrantPolicy {
            app_id: declaration.app_id.clone(),
            allowed_operations: vec![Operation::OzmaFsHttpOpen, Operation::OzmaFsHttpSearch],
            settings: None,
        };
        let mut host = host(false);
        host.supported.insert(OZMAFS_HTTP_READ_CAPABILITY.into());
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(
            authorization.operations,
            vec![Operation::OzmaFsHttpOpen, Operation::OzmaFsHttpSearch]
        );

        let local_open_only = LocalAppGrantPolicy {
            app_id: declaration.app_id.clone(),
            allowed_operations: vec![Operation::OzmaFsHttpOpen],
            settings: None,
        };
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local_open_only,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(authorization.operations, vec![Operation::OzmaFsHttpOpen]);
    }

    #[test]
    fn settings_need_both_manifest_negotiation_and_local_grants() {
        let key = SigningKey::from_bytes(&[74; 32]);
        let digest = [21; 32];
        let nonce = [22; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), digest, nonce, &key).unwrap();
        let no_local_settings = LocalAppGrantPolicy {
            app_id: "org.ozma.dashboard".into(),
            allowed_operations: vec![Operation::Health],
            settings: None,
        };
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host(true),
                local_policy: &no_local_settings,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(authorization.operations, vec![Operation::Health]);

        let no_host_settings = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host(false),
                local_policy: &LocalAppGrantPolicy {
                    app_id: "org.ozma.dashboard".into(),
                    allowed_operations: vec![Operation::Health, Operation::SettingsGet],
                    settings: Some(settings_grant("org.ozma.dashboard.private")),
                },
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(no_host_settings.operations, vec![Operation::Health]);
    }

    #[test]
    fn generation_management_operations_require_manifest_and_local_grants() {
        let key = SigningKey::from_bytes(&[75; 32]);
        let digest = [23; 32];
        let nonce = [24; 32];
        let mut app = manifest();
        app.optional_capabilities
            .push(GENERATION_MANAGEMENT_CAPABILITY.into());
        let envelope =
            SignedManifestEnvelope::sign_for_development(&app, digest, nonce, &key).unwrap();
        let mut supported = host(false);
        supported
            .supported
            .insert(GENERATION_MANAGEMENT_CAPABILITY.into());
        let local = LocalAppGrantPolicy {
            app_id: app.app_id.clone(),
            allowed_operations: vec![Operation::Health, Operation::GenerationManagementReconcile],
            settings: None,
        };
        let launch = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &supported,
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(
            launch.operations,
            vec![Operation::Health, Operation::GenerationManagementReconcile]
        );

        let missing_host = host(false);
        let restricted = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &missing_host,
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        );
        assert_eq!(restricted.unwrap().operations, vec![Operation::Health]);
    }

    #[test]
    fn item_store_operations_need_manifest_host_and_local_grants() {
        let key = SigningKey::from_bytes(&[85; 32]);
        let digest = [31; 32];
        let nonce = [32; 32];
        let mut declaration = manifest();
        declaration.settings = None;
        declaration.optional_capabilities = vec![
            OZMAFS_READ_CAPABILITY.into(),
            OZMAFS_WRITE_CAPABILITY.into(),
            OZMA_LOG_APPEND_CAPABILITY.into(),
            OZMA_LOG_READ_CAPABILITY.into(),
            OZMAFS_SESSION_READ_CAPABILITY.into(),
            OZMAFS_SESSION_PAYLOAD_READ_CAPABILITY.into(),
            OZMAFS_SESSION_WRITE_CAPABILITY.into(),
        ];
        declaration.log_limits = Some(ozmaos_session_contracts::SessionLogLimits {
            max_record_bytes: 2048,
            max_records_per_minute: 40,
            max_total_bytes_per_minute: 4096,
        });
        let envelope =
            SignedManifestEnvelope::sign_for_development(&declaration, digest, nonce, &key)
                .unwrap();
        let local = LocalAppGrantPolicy {
            app_id: declaration.app_id.clone(),
            allowed_operations: vec![
                Operation::Health,
                Operation::OzmaFsGet,
                Operation::OzmaFsPut,
                Operation::OzmaFsEntryLookup,
                Operation::OzmaFsEntryFeed,
                Operation::OzmaFsEntrySnapshot,
                Operation::OzmaFsEntryCreate,
                Operation::OzmaFsEntryMove,
                Operation::OzmaLogAppend,
                Operation::OzmaLogTail,
                Operation::OzmaLogExport,
                Operation::OzmaFsSessionOpen,
                Operation::OzmaFsSessionJoin,
                Operation::OzmaFsSessionPropose,
                Operation::OzmaFsSessionObserve,
                Operation::OzmaFsSessionObservePayloads,
                Operation::OzmaFsSessionRevoke,
                Operation::OzmaFsSessionClose,
            ],
            settings: None,
        };
        let mut host = host(false);
        host.supported.insert(OZMAFS_READ_CAPABILITY.into());
        host.supported.insert(OZMAFS_WRITE_CAPABILITY.into());
        host.supported.insert(OZMA_LOG_APPEND_CAPABILITY.into());
        host.supported.insert(OZMA_LOG_READ_CAPABILITY.into());
        host.supported.insert(OZMAFS_SESSION_READ_CAPABILITY.into());
        host.supported
            .insert(OZMAFS_SESSION_PAYLOAD_READ_CAPABILITY.into());
        host.supported
            .insert(OZMAFS_SESSION_WRITE_CAPABILITY.into());
        let authorized = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(
            authorized.operations,
            vec![
                Operation::Health,
                Operation::OzmaFsGet,
                Operation::OzmaFsPut,
                Operation::OzmaFsEntryLookup,
                Operation::OzmaFsEntryFeed,
                Operation::OzmaFsEntrySnapshot,
                Operation::OzmaFsEntryCreate,
                Operation::OzmaFsEntryMove,
                Operation::OzmaLogAppend,
                Operation::OzmaLogAppendSequenced,
                Operation::OzmaLogHead,
                Operation::OzmaLogTail,
                Operation::OzmaLogExport,
                Operation::OzmaFsSessionOpen,
                Operation::OzmaFsSessionJoin,
                Operation::OzmaFsSessionPropose,
                Operation::OzmaFsSessionObserve,
                Operation::OzmaFsSessionObservePayloads,
                Operation::OzmaFsSessionRevoke,
                Operation::OzmaFsSessionClose,
            ]
        );

        let mut local_without_payload = local.clone();
        local_without_payload
            .allowed_operations
            .retain(|operation| *operation != Operation::OzmaFsSessionObservePayloads);
        let without_payload_grant = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local_without_payload,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert!(!without_payload_grant
            .operations
            .contains(&Operation::OzmaFsSessionObservePayloads));

        let denied_local = LocalAppGrantPolicy {
            allowed_operations: vec![Operation::Health],
            ..local
        };
        let without_local_fs = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &denied_local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(without_local_fs.operations, vec![Operation::Health]);
        assert!(!without_local_fs
            .operations
            .contains(&Operation::OzmaFsEntrySnapshot));
    }

    #[test]
    fn legacy_append_capability_implies_sequenced_append_and_head_without_read() {
        let key = SigningKey::from_bytes(&[86; 32]);
        let digest = [33; 32];
        let nonce = [34; 32];
        let mut declaration = manifest();
        declaration.settings = None;
        declaration.optional_capabilities = vec![OZMA_LOG_APPEND_CAPABILITY.into()];
        declaration.log_limits = Some(ozmaos_session_contracts::SessionLogLimits {
            max_record_bytes: 2048,
            max_records_per_minute: 40,
            max_total_bytes_per_minute: 4096,
        });
        let envelope =
            SignedManifestEnvelope::sign_for_development(&declaration, digest, nonce, &key)
                .unwrap();
        let local = LocalAppGrantPolicy {
            app_id: declaration.app_id.clone(),
            allowed_operations: vec![Operation::Health, Operation::OzmaLogAppend],
            settings: None,
        };
        let mut host = host(false);
        host.supported.insert(OZMA_LOG_APPEND_CAPABILITY.into());
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        )
        .unwrap();
        assert_eq!(
            authorization.operations,
            vec![
                Operation::Health,
                Operation::OzmaLogAppend,
                Operation::OzmaLogAppendSequenced,
                Operation::OzmaLogHead,
            ]
        );
        assert!(authorization.context.session_log_limits.is_some());
        assert!(!authorization.operations.contains(&Operation::OzmaLogTail));
        assert!(!authorization.operations.contains(&Operation::OzmaLogExport));
    }

    #[test]
    fn local_policy_identity_and_context_are_not_manifest_controlled() {
        let key = SigningKey::from_bytes(&[75; 32]);
        let digest = [23; 32];
        let nonce = [24; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), digest, nonce, &key).unwrap();
        let local = LocalAppGrantPolicy {
            app_id: "org.ozma.other".into(),
            allowed_operations: vec![Operation::Health],
            settings: None,
        };
        let result = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host(true),
                local_policy: &local,
                context: context(),
            },
            &mut ReplayGuard::with_capacity(2),
        );
        assert!(matches!(result, Err(ManifestLaunchError::AppIdMismatch)));
    }

    #[test]
    fn unmapped_manifest_capability_cannot_create_an_operation_grant() {
        let key = SigningKey::from_bytes(&[76; 32]);
        let digest = [25; 32];
        let nonce = [26; 32];
        let mut declared = manifest();
        declared.required_capabilities = vec!["org.ozma.unknown.future".into()];
        declared.optional_capabilities.clear();
        declared.settings = None;
        let envelope =
            SignedManifestEnvelope::sign_for_development(&declared, digest, nonce, &key).unwrap();
        let local = LocalAppGrantPolicy {
            app_id: "org.ozma.dashboard".into(),
            allowed_operations: vec![Operation::Health],
            settings: None,
        };
        assert!(matches!(
            authorize_manifest_launch(
                ManifestLaunchRequest {
                    envelope: &envelope,
                    expected_executable_sha256: digest,
                    expected_nonce: nonce,
                    pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                    host_capabilities: &HostCapabilities {
                        supported: BTreeSet::from(["org.ozma.unknown.future".into()]),
                        max_log_bytes: 4096,
                        log_limits: ozmaos_session_contracts::SessionLogLimits {
                            max_record_bytes: 2048,
                            max_records_per_minute: 40,
                            max_total_bytes_per_minute: 4096,
                        },
                        max_setting_value_bytes: 2048,
                    },
                    local_policy: &local,
                    context: context(),
                },
                &mut ReplayGuard::with_capacity(2),
            ),
            Err(ManifestLaunchError::NoPermittedOperations)
        ));
    }

    #[test]
    fn unsupported_optional_operation_is_denied_and_challenge_is_consumed() {
        let key = SigningKey::from_bytes(&[77; 32]);
        let digest = [27; 32];
        let nonce = [28; 32];
        let mut declared = manifest();
        declared
            .optional_capabilities
            .push(WORKLOAD_SUBMIT_CAPABILITY.into());
        let envelope =
            SignedManifestEnvelope::sign_for_development(&declared, digest, nonce, &key).unwrap();
        let host = host(false);
        let pinned_signer = ManifestTrustKey::Ed25519(key.verifying_key());
        let local = LocalAppGrantPolicy {
            app_id: "org.ozma.dashboard".into(),
            allowed_operations: vec![Operation::WorkloadSubmit],
            settings: None,
        };
        let mut guard = ReplayGuard::with_capacity(2);
        let request = || ManifestLaunchRequest {
            envelope: &envelope,
            expected_executable_sha256: digest,
            expected_nonce: nonce,
            pinned_signer: &pinned_signer,
            host_capabilities: &host,
            local_policy: &local,
            context: context(),
        };
        assert!(matches!(
            authorize_manifest_launch(request(), &mut guard),
            Err(ManifestLaunchError::NoPermittedOperations)
        ));
        assert!(matches!(
            authorize_manifest_launch(request(), &mut guard),
            Err(ManifestLaunchError::Manifest(ManifestError::Replay))
        ));
    }

    #[test]
    fn invalid_host_context_is_denied_before_consuming_nonce() {
        let key = SigningKey::from_bytes(&[78; 32]);
        let digest = [29; 32];
        let nonce = [30; 32];
        let envelope =
            SignedManifestEnvelope::sign_for_development(&manifest(), digest, nonce, &key).unwrap();
        let host = host(false);
        let local = LocalAppGrantPolicy {
            app_id: "org.ozma.dashboard".into(),
            allowed_operations: vec![Operation::Health],
            settings: None,
        };
        let mut guard = ReplayGuard::with_capacity(2);
        let mut invalid_context = context();
        invalid_context.owner = "owner\nforged".into();
        assert!(matches!(
            authorize_manifest_launch(
                ManifestLaunchRequest {
                    envelope: &envelope,
                    expected_executable_sha256: digest,
                    expected_nonce: nonce,
                    pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                    host_capabilities: &host,
                    local_policy: &local,
                    context: invalid_context,
                },
                &mut guard,
            ),
            Err(ManifestLaunchError::InvalidHostContext)
        ));
        let authorization = authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &ManifestTrustKey::Ed25519(key.verifying_key()),
                host_capabilities: &host,
                local_policy: &local,
                context: context(),
            },
            &mut guard,
        )
        .unwrap();
        let mut expected_context = context();
        expected_context.artifact_sha256 = Some(hex_digest(&digest));
        assert_eq!(authorization.context, expected_context);
    }

    #[test]
    fn verified_policy_returns_only_host_prepared_authorizations() {
        let mut policy = VerifiedLaunchPolicy::default();
        assert!(matches!(
            policy.authorize_launch("org.ozma.dashboard"),
            Err(crate::broker::BrokerFault::Denied)
        ));
        let authorization = LaunchAuthorization {
            app_id: "org.ozma.dashboard".into(),
            context: context(),
            operations: vec![Operation::Health],
        };
        policy.insert(authorization.clone());
        assert_eq!(
            policy
                .authorize_launch("org.ozma.dashboard")
                .unwrap()
                .context,
            authorization.context
        );
        assert!(matches!(
            policy.authorize_launch("org.ozma.dashboard"),
            Err(crate::broker::BrokerFault::Denied)
        ));
    }
}
