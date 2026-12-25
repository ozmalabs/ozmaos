use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ozmad::{
    app_session::{AppSessionContext, SessionLogLimits},
    broker::Operation,
    manifest_policy::{
        authorize_manifest_launch, LocalAppGrantPolicy, ManifestLaunchError, ManifestLaunchRequest,
    },
    portable_app::{
        HostCapabilities, ManifestTrustKey, PortableAppManifest, ReplayGuard,
        SignedManifestEnvelope,
    },
    trusted_launcher::LaunchAuthorization,
};

pub(super) const APP: &str = "org.ozma.vault-trial";
pub(super) const WORKLOAD: &str = "org.ozma.vault-workload";
pub(super) const AI: &str = "org.ozma.vault-ai";

pub(super) struct Trial {
    app_id: &'static str,
    envelope: SignedManifestEnvelope,
    signer: ManifestTrustKey,
    guard: ReplayGuard,
}

impl Trial {
    pub(super) fn new(
        app_id: &'static str,
        digest: [u8; 32],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Only the public pin and signed development envelope survive setup.
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| "trial key generation failed")?;
        let manifest = PortableAppManifest {
            manifest_version: 1,
            app_id: app_id.into(),
            required_capabilities: vec![],
            optional_capabilities: vec![],
            settings: None,
            max_log_bytes: 4096,
            log_limits: None,
        };
        Ok(Self {
            app_id,
            signer: ManifestTrustKey::MlDsa65(key.public_key().as_ref().to_vec()),
            envelope: SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
                &manifest, digest, &key,
            )
            .map_err(ManifestLaunchError::from)?,
            guard: ReplayGuard::with_capacity(64),
        })
    }

    pub(super) fn authorize(
        &mut self,
        digest: [u8; 32],
        nonce: [u8; 32],
        i: usize,
    ) -> Result<LaunchAuthorization, ManifestLaunchError> {
        authorize_manifest_launch(
            ManifestLaunchRequest {
                envelope: &self.envelope,
                expected_executable_sha256: digest,
                expected_nonce: nonce,
                pinned_signer: &self.signer,
                host_capabilities: &HostCapabilities {
                    supported: Default::default(),
                    max_log_bytes: 4096,
                    max_setting_value_bytes: 2048,
                    log_limits: SessionLogLimits {
                        max_record_bytes: 2048,
                        max_records_per_minute: 40,
                        max_total_bytes_per_minute: 4096,
                    },
                },
                local_policy: &LocalAppGrantPolicy {
                    app_id: self.app_id.into(),
                    allowed_operations: vec![Operation::Health],
                    settings: None,
                },
                context: AppSessionContext {
                    app_instance: format!("client-{i}"),
                    session: format!("trial-{i}"),
                    owner: match self.app_id {
                        WORKLOAD => "demo-workload",
                        AI => "demo-ai",
                        _ => "demo-user",
                    }
                    .into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
            },
            &mut self.guard,
        )
    }
}

#[test]
fn signed_trial_admission() {
    use ozmad::portable_app::ManifestError;
    let digest = [0xab; 32];
    let nonce = [1; 32];
    let mut trial = Trial::new(APP, digest).unwrap();
    let other = Trial::new(APP, digest).unwrap();
    let pin = std::mem::replace(&mut trial.signer, other.signer);
    assert_eq!(
        trial.authorize(digest, nonce, 0).unwrap_err(),
        ManifestError::UnknownSigner.into()
    );
    trial.signer = pin;
    assert_eq!(
        trial.authorize([0xcd; 32], nonce, 0).unwrap_err(),
        ManifestError::BindingMismatch.into()
    );
    trial.envelope.signature[0] ^= 1;
    assert_eq!(
        trial.authorize(digest, nonce, 0).unwrap_err(),
        ManifestError::InvalidSignature.into()
    );
    trial.envelope.signature[0] ^= 1;
    let launch = trial.authorize(digest, nonce, 0).unwrap();
    assert_eq!(launch.app_id, APP);
    assert_eq!(launch.context.artifact_sha256, Some("ab".repeat(32)));
    assert_eq!(launch.operations, vec![Operation::Health]);
    assert!(launch.context.settings.is_none());
    assert_eq!(
        trial.authorize(digest, nonce, 1).unwrap_err(),
        ManifestError::Replay.into()
    );
    assert_eq!(
        trial.authorize(digest, [2; 32], 1).unwrap().context.session,
        "trial-1"
    );
}

#[test]
fn restricted_manifests_require_the_matching_local_identity() {
    for id in [WORKLOAD, AI] {
        let mut trial = Trial::new(id, [1; 32]).unwrap();
        trial.app_id = APP;
        assert!(trial.authorize([1; 32], [2; 32], 0).is_err());
        trial.app_id = id;
        let launch = trial.authorize([1; 32], [3; 32], 0).unwrap();
        assert_eq!(launch.app_id, id);
        assert_eq!(launch.operations, vec![Operation::Health]);
    }
}
