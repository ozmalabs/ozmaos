//! Unprivileged fake-broker coverage for the portable-app/settings contract.
//!
//! The fixture pins a development test key and binds this process directly.
//! It exercises framed broker dispatch and provider behavior, not a trusted
//! launcher, real app identity, or a production authority.

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use ozmad::app_session::{AppSessionContext, SessionLogLimits, SessionRegistry};
use ozmad::broker::{
    serve_one, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, StrictJson,
    PROTOCOL_VERSION,
};
use ozmad::broker_services::{BrokerServices, ContextPolicy};
use ozmad::manifest_policy::{
    authorize_manifest_launch, LocalAppGrantPolicy, LocalSettingsGrant, ManifestLaunchRequest,
    VerifiedLaunchPolicy,
};
use ozmad::portable_app::{
    HostCapabilities, PortableAppManifest, ReplayGuard, SettingsManifest, SignedManifestEnvelope,
    PRIVATE_SETTINGS_CAPABILITY,
};
use ozmad::private_settings::{ManifestSettingsLimits, PrivateSettingsStore};
use ozmad::trusted_launcher::AppLaunchPolicy;
use ozmad::workload::{LocalWorkloadStore, WorkloadRequirements};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ozma-portable-fake-broker-{}-{id}",
        std::process::id()
    ));
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn peer() -> PeerCredentials {
    PeerCredentials {
        pid: std::process::id(),
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
    }
}

fn manifest() -> PortableAppManifest {
    PortableAppManifest {
        manifest_version: 1,
        app_id: "org.ozma.dashboard".into(),
        // These shared fixtures cover health and private settings. Status
        // reads are declared only by status-specific launch fixtures.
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

fn request(id: &str, operation: Operation, payload: Value) -> BrokerRequest {
    BrokerRequest {
        protocol_version: PROTOCOL_VERSION,
        request_id: id.into(),
        operation,
        payload: StrictJson(payload),
    }
}

/// One in-process, length-prefixed Unix-stream round trip. The server end uses
/// the same `SO_PEERCRED` path as the Linux listener without privileged setup.
fn rpc(
    sessions: &mut SessionRegistry,
    handler: &mut impl ozmad::broker::RequestHandler<AppSessionContext>,
    request: &BrokerRequest,
    discard_reply: bool,
) -> Value {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    let body = serde_json::to_vec(request).unwrap();
    client
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    client.write_all(&body).unwrap();
    serve_one(&mut server, sessions, handler).unwrap();
    let mut prefix = [0; 4];
    client.read_exact(&mut prefix).unwrap();
    let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
    client.read_exact(&mut response).unwrap();
    if discard_reply {
        Value::Null
    } else {
        serde_json::from_slice(&response).unwrap()
    }
}

fn rpc_rejects_unbound_peer(
    sessions: &mut SessionRegistry,
    handler: &mut impl ozmad::broker::RequestHandler<AppSessionContext>,
    request: &BrokerRequest,
) -> std::io::Result<()> {
    let (mut server, mut client) = UnixStream::pair()?;
    let body = serde_json::to_vec(request).expect("request serializes");
    client.write_all(&(body.len() as u32).to_be_bytes())?;
    client.write_all(&body)?;
    serve_one(&mut server, sessions, handler)
}

fn policy(settings_granted: bool) -> ContextPolicy {
    ContextPolicy {
        workload_requirements: WorkloadRequirements {
            version: 1,
            require_hard: BTreeSet::new(),
        },
        policy_revision: 1,
        settings_limits: ManifestSettingsLimits {
            max_value_bytes: 2048,
            max_total_bytes: Some(8192),
        },
        settings_capability_granted: settings_granted,
        settings_instance_continuity: true,
    }
}

#[test]
fn manifest_negotiation_drives_fake_broker_settings_and_lost_reply_replay() {
    let dir = temp_dir();
    let settings_path = dir.join("settings.json");
    let workload_path = dir.join("workloads.json");
    let signing_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[41; 32]).unwrap();
    let executable_digest = [12; 32];
    let nonce = [18; 32];
    let signed = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
        &manifest(),
        executable_digest,
        &signing_key,
    )
    .unwrap();
    let host = HostCapabilities {
        supported: [
            "org.ozma.status.read".to_owned(),
            PRIVATE_SETTINGS_CAPABILITY.to_owned(),
        ]
        .into_iter()
        .collect(),
        max_log_bytes: 4096,
        log_limits: SessionLogLimits {
            max_record_bytes: 4096,
            max_records_per_minute: 40,
            max_total_bytes_per_minute: 4096,
        },
        max_setting_value_bytes: 1024,
    };
    let host_context = AppSessionContext {
        app_instance: "org.ozma.dashboard".into(),
        session: "fixture-session-1".into(),
        owner: "org.ozma.dashboard".into(),
        artifact_sha256: None,
        session_log_limits: None,
        settings: None,
    };
    let local_grant = LocalAppGrantPolicy {
        app_id: "org.ozma.dashboard".into(),
        allowed_operations: vec![
            Operation::Health,
            Operation::SettingsGet,
            Operation::SettingsPut,
        ],
        settings: Some(LocalSettingsGrant {
            namespace: "org.ozma.dashboard.private".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 2048,
                max_total_bytes: Some(8192),
            },
            instance_continuity_authorized: true,
        }),
    };
    let pinned_signer =
        ozmad::portable_app::ManifestTrustKey::MlDsa65(signing_key.public_key().as_ref().to_vec());
    let launch_authorization = authorize_manifest_launch(
        ManifestLaunchRequest {
            envelope: &signed,
            expected_executable_sha256: executable_digest,
            expected_nonce: nonce,
            pinned_signer: &pinned_signer,
            host_capabilities: &host,
            local_policy: &local_grant,
            context: host_context,
        },
        &mut ReplayGuard::with_capacity(2),
    )
    .unwrap();
    assert_eq!(
        launch_authorization.context.app_instance,
        "org.ozma.dashboard"
    );
    assert_eq!(
        launch_authorization
            .context
            .settings
            .as_ref()
            .unwrap()
            .limits
            .max_value_bytes,
        1024
    );
    assert_eq!(
        launch_authorization
            .context
            .settings
            .as_ref()
            .unwrap()
            .namespace,
        "org.ozma.dashboard.private"
    );
    let mut launch_policy = VerifiedLaunchPolicy::default();
    launch_policy.insert(launch_authorization);
    let launch = launch_policy
        .authorize_launch("org.ozma.dashboard")
        .unwrap();
    assert_eq!(
        launch.operations,
        vec![
            Operation::Health,
            Operation::SettingsGet,
            Operation::SettingsPut
        ]
    );
    assert!(launch_policy
        .authorize_launch("org.ozma.dashboard")
        .is_err());

    let mut workloads = LocalWorkloadStore::open(&workload_path).unwrap();
    let mut settings = PrivateSettingsStore::open(&settings_path).unwrap();
    let fake_policy = policy(true);
    let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
        &mut workloads,
        fake_policy.clone(),
        &mut settings,
        fake_policy,
    );
    let mut sessions = SessionRegistry::default();
    sessions
        .bind_verified(peer(), launch.context, launch.operations)
        .unwrap();

    let put = request(
        "settings-theme-1",
        Operation::SettingsPut,
        json!({"key":"theme","value":"dark","expected_revision":0}),
    );
    let authorized = sessions.authorize(peer(), &put).unwrap();
    assert_eq!(
        authorized.settings.as_ref().unwrap().namespace,
        "org.ozma.dashboard.private"
    );
    // Simulate the app losing a committed reply, then retry the identical
    // request ID/body. The broker returns the original receipt.
    let _ = rpc(&mut sessions, &mut handler, &put, true);
    let retried = rpc(&mut sessions, &mut handler, &put, false);
    assert_eq!(
        retried["result"]["Ok"]["request_id"], "settings-theme-1",
        "broker response: {retried}"
    );
    assert_eq!(retried["result"]["Ok"]["revision"], 1);

    let get = request(
        "settings-theme-read",
        Operation::SettingsGet,
        json!({"key":"theme"}),
    );
    let read = rpc(&mut sessions, &mut handler, &get, false);
    assert_eq!(read["result"]["Ok"]["revision"], 1);
    assert_eq!(read["result"]["Ok"]["value"], "dark");
    drop(handler);
    drop(settings);

    // The provider can be reopened under the same trusted fixture binding.
    let reopened = PrivateSettingsStore::open(&settings_path).unwrap();
    let binding = ozmad::private_settings::HostBinding::from_trusted_host(
        "org.ozma.dashboard",
        "org.ozma.dashboard.private",
        "org.ozma.dashboard",
        ManifestSettingsLimits {
            max_value_bytes: 1024,
            max_total_bytes: Some(8192),
        },
        &[PRIVATE_SETTINGS_CAPABILITY.to_owned()],
        true,
    )
    .unwrap();
    assert_eq!(
        reopened.get(&binding, "theme").unwrap().value,
        json!("dark")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn absent_optional_settings_capability_is_denied_before_store_creation() {
    let dir = temp_dir();
    let settings_path = dir.join("settings.json");
    let app = manifest();
    let signing_key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[42; 32]).unwrap();
    let executable_digest = [13; 32];
    let nonce = [19; 32];
    let signed = SignedManifestEnvelope::sign_reusable_ml_dsa65_for_development(
        &app,
        executable_digest,
        &signing_key,
    )
    .unwrap();
    let host = HostCapabilities {
        supported: BTreeSet::new(),
        max_log_bytes: 4096,
        log_limits: SessionLogLimits {
            max_record_bytes: 4096,
            max_records_per_minute: 40,
            max_total_bytes_per_minute: 4096,
        },
        max_setting_value_bytes: 1024,
    };
    let negotiated = app.negotiate(&host).unwrap();
    assert_eq!(negotiated.settings_namespace, None);
    assert_eq!(
        negotiated.unavailable_optional,
        [PRIVATE_SETTINGS_CAPABILITY]
    );
    let local_grant = LocalAppGrantPolicy {
        app_id: app.app_id.clone(),
        allowed_operations: vec![Operation::SettingsGet, Operation::SettingsPut],
        settings: Some(LocalSettingsGrant {
            namespace: "org.ozma.dashboard.private".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 2048,
                max_total_bytes: Some(8192),
            },
            instance_continuity_authorized: true,
        }),
    };
    let mut replay = ReplayGuard::with_capacity(2);
    let pinned_signer =
        ozmad::portable_app::ManifestTrustKey::MlDsa65(signing_key.public_key().as_ref().to_vec());
    let launch_request = || ManifestLaunchRequest {
        envelope: &signed,
        expected_executable_sha256: executable_digest,
        expected_nonce: nonce,
        pinned_signer: &pinned_signer,
        host_capabilities: &host,
        local_policy: &local_grant,
        context: AppSessionContext {
            app_instance: "org.ozma.dashboard@denied-instance".into(),
            session: "denied-session".into(),
            owner: app.app_id.clone(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: None,
        },
    };
    assert!(matches!(
        authorize_manifest_launch(launch_request(), &mut replay),
        Err(ozmad::manifest_policy::ManifestLaunchError::NoPermittedOperations)
    ));
    assert!(matches!(
        authorize_manifest_launch(launch_request(), &mut replay),
        Err(ozmad::manifest_policy::ManifestLaunchError::Manifest(
            ozmad::portable_app::ManifestError::Replay
        ))
    ));

    let mut workloads = LocalWorkloadStore::open(dir.join("workloads.json")).unwrap();
    let mut settings = PrivateSettingsStore::open(&settings_path).unwrap();
    let fake_policy = policy(false);
    let mut handler = BrokerServices::<AppSessionContext, _, _>::new(
        &mut workloads,
        fake_policy.clone(),
        &mut settings,
        fake_policy,
    );
    let mut sessions = SessionRegistry::default();
    // No host binding is minted after manifest/local policy denies settings;
    // peer preflight therefore closes the unbound connection before reading
    // or answering its settings request.
    let error = rpc_rejects_unbound_peer(
        &mut sessions,
        &mut handler,
        &request(
            "settings-denied",
            Operation::SettingsPut,
            json!({"key":"theme","value":"dark","expected_revision":0}),
        ),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!settings_path.exists());
    fs::remove_dir_all(dir).unwrap();
}
