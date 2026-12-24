use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ozmad::app_session::{AppSessionContext, SessionAuthority, SessionLogLimits, SessionRegistry};
use ozmad::broker::{
    BrokerFault, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, StrictJson,
    PROTOCOL_VERSION,
};
use ozmad::manifest_policy::*;
use ozmad::portable_app::*;
use ozmad::trusted_launcher::LaunchAuthorization;
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;

const APP: &str = "org.ozma.browser";
const SESSION: &str = "browser-test-session";

fn artifact() -> [u8; 32] {
    let bytes = std::env::var_os("B6_BROWSER")
        .map(|path| std::fs::read(path).unwrap())
        .unwrap_or_else(|| b"synthetic ozma-browser executable".to_vec());
    assert!(!bytes.is_empty());
    Sha256::digest(bytes).into()
}

struct Fixture {
    envelope: SignedManifestEnvelope,
    signer: ManifestTrustKey,
    host: HostCapabilities,
    policy: LocalAppGrantPolicy,
    context: AppSessionContext,
    guard: ReplayGuard,
}

impl Fixture {
    fn new(required: &[&str]) -> Self {
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let manifest = PortableAppManifest {
            manifest_version: 1,
            app_id: APP.into(),
            required_capabilities: required.iter().map(|s| s.to_string()).collect(),
            optional_capabilities: vec![WORKLOAD_SUBMIT_CAPABILITY.into()],
            settings: None,
            max_log_bytes: 4096,
            log_limits: None,
        };
        Self {
            envelope: SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
                &manifest,
                artifact(),
                &key,
            )
            .unwrap(),
            signer: ManifestTrustKey::MlDsa65(key.public_key().as_ref().to_vec()),
            host: HostCapabilities {
                supported: [
                    STATUS_READ_CAPABILITY.into(),
                    WORKLOAD_SUBMIT_CAPABILITY.into(),
                ]
                .into(),
                max_log_bytes: 4096,
                max_setting_value_bytes: 2048,
                log_limits: SessionLogLimits {
                    max_record_bytes: 2048,
                    max_records_per_minute: 40,
                    max_total_bytes_per_minute: 4096,
                },
            },
            policy: LocalAppGrantPolicy {
                app_id: APP.into(),
                allowed_operations: vec![Operation::Health],
                settings: None,
            },
            context: AppSessionContext {
                app_instance: "browser-test-instance".into(),
                session: SESSION.into(),
                owner: "app.browser".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: None,
            },
            guard: ReplayGuard::with_capacity(4),
        }
    }

    fn check(&mut self) -> Result<LaunchAuthorization, ManifestLaunchError> {
        authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &self.envelope,
                expected_executable_sha256: artifact(),
                expected_nonce: [1; 32],
                pinned_signer: &self.signer,
                host_capabilities: &self.host,
                local_policy: &self.policy,
                context: self.context.clone(),
            },
            &mut self.guard,
        )
    }
}

#[test]
fn signed_browser_binding_and_replay() {
    let mut f = Fixture::new(&[]);
    assert_eq!(f.envelope.envelope_version, 3);
    f.envelope.signature[0] ^= 1;
    assert_eq!(
        f.check().unwrap_err(),
        ManifestError::InvalidSignature.into()
    );
    f.envelope.signature[0] ^= 1;
    f.envelope.executable_sha256[0] ^= 1;
    assert_eq!(
        f.check().unwrap_err(),
        ManifestError::BindingMismatch.into()
    );
    f.envelope.executable_sha256[0] ^= 1;
    let other = Fixture::new(&[]);
    let pinned = std::mem::replace(&mut f.signer, other.signer);
    assert_eq!(f.check().unwrap_err(), ManifestError::UnknownSigner.into());
    f.signer = pinned;
    f.policy.app_id = "org.ozma.other".into();
    assert_eq!(f.check().unwrap_err(), ManifestLaunchError::AppIdMismatch);
    f.policy.app_id = APP.into();
    let auth = f.check().unwrap();
    assert_eq!(auth.app_id, APP);
    let digest: String = artifact().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(auth.context.artifact_sha256, Some(digest));
    assert_eq!(f.check().unwrap_err(), ManifestError::Replay.into());
}

#[test]
fn missing_session_and_display_fail_closed() {
    let mut f = Fixture::new(&[]);
    f.context.session.clear();
    assert_eq!(
        f.check().unwrap_err(),
        ManifestLaunchError::InvalidHostContext
    );
    // Probe identifiers only. Even synthetic advertisement cannot supply a broker mapping.
    for capability in ["org.ozma.desktop.session", "org.ozma.display.connect"] {
        let mut absent = Fixture::new(&[capability]);
        assert_eq!(
            absent.check().unwrap_err(),
            ManifestError::MissingRequired(vec![capability.into()]).into()
        );
        assert_eq!(absent.check().unwrap_err(), ManifestError::Replay.into());
        let mut advertised = Fixture::new(&[capability]);
        advertised.host.supported.insert(capability.into());
        assert_eq!(
            advertised.check().unwrap_err(),
            ManifestLaunchError::NoPermittedOperations
        );
    }
}

#[test]
fn local_policy_intersection() {
    let mut required = Fixture::new(&[STATUS_READ_CAPABILITY]);
    assert_eq!(
        required.check().unwrap_err(),
        ManifestLaunchError::NoPermittedOperations
    );
    let mut empty = Fixture::new(&[]);
    empty.policy.allowed_operations.clear();
    assert_eq!(
        empty.check().unwrap_err(),
        ManifestLaunchError::NoPermittedOperations
    );
    let mut extra = Fixture::new(&[]);
    extra.policy.allowed_operations.push(Operation::StatusRead);
    assert_eq!(extra.check().unwrap().operations, vec![Operation::Health]);
}

#[test]
fn health_only_revocation_and_logout() {
    let meta = std::fs::metadata("/proc/self").unwrap();
    let peer = PeerCredentials {
        pid: std::process::id(),
        uid: meta.uid(),
        gid: meta.gid(),
    };
    let authority = SessionAuthority::new(SessionRegistry::default());
    let mut broker = authority.clone();
    let request = |operation| BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: "browser-check".into(),
        operation,
        payload: StrictJson(serde_json::json!({})),
    };
    for logout in [false, true] {
        assert_eq!(broker.preflight(peer), Err(BrokerFault::Denied));
        let auth = Fixture::new(&[]).check().unwrap();
        assert_eq!(auth.operations, vec![Operation::Health]);
        assert!(auth.context.settings.is_none());
        assert_eq!(auth.context.session, SESSION);
        authority
            .bind_verified(peer, auth.context.clone(), auth.operations)
            .unwrap();
        assert!(authority
            .revoke_session("other-session")
            .unwrap()
            .is_empty());
        assert_eq!(
            broker.authorize(peer, &request(Operation::Health)),
            Ok(auth.context)
        );
        for op in [
            Operation::StatusRead,
            Operation::SettingsGet,
            Operation::WorkloadSubmit,
            Operation::WorkloadStop,
            Operation::OzmaFsRead,
            Operation::OzmaFsHttpOpen,
            Operation::MappingBootstrap,
        ] {
            assert_eq!(
                broker.authorize(peer, &request(op)),
                Err(BrokerFault::Denied)
            );
        }
        if logout {
            assert_eq!(authority.revoke_session(SESSION).unwrap(), vec![peer.pid]);
            assert!(authority.revoke_session(SESSION).unwrap().is_empty());
        } else {
            authority.revoke_pid(peer.pid).unwrap();
        }
        assert_eq!(
            broker.authorize(peer, &request(Operation::Health)),
            Err(BrokerFault::Denied)
        );
    }
}
