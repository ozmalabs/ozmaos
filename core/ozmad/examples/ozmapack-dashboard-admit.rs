//! Development qualification only. Verify two v3 envelopes under an external host key.
use ozmad::portable_app::{
    HostCapabilities, ManifestChallengeProof, ManifestTrustKey, ReplayGuard, SignedManifestEnvelope,
};
use ozmaos_session_contracts::SessionLogLimits;
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: ozmapack-dashboard-admit STAGE PINNED_PUBLIC_KEY_HEX_FILE".into());
    }
    let root = Path::new(&args[1]);
    let trust = ManifestTrustKey::from_algorithm_hex(
        "ml-dsa-65-v1",
        std::fs::read_to_string(&args[2])?.trim(),
    )
    .map_err(|e| format!("invalid host trust: {e:?}"))?;
    let host = HostCapabilities {
        supported: [
            "org.ozma.app.settings.private",
            "org.ozma.fs.read",
            "org.ozma.status.read",
            "org.ozma.log.append",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        max_log_bytes: 1024,
        log_limits: SessionLogLimits {
            max_record_bytes: 1024,
            max_records_per_minute: 100,
            max_total_bytes_per_minute: 1024,
        },
        max_setting_value_bytes: 4096,
    };
    let mut guard = ReplayGuard::with_capacity(4);
    let mut previous = None;
    for artifact in ["release.json", "dashboard"] {
        let envelope: SignedManifestEnvelope = serde_json::from_reader(
            File::open(root.join(format!("{artifact}.sig")))?.take(1048576),
        )?;
        if envelope.app_id != "org.ozma.core-dashboard-cli"
            || previous
                .as_ref()
                .is_some_and(|p| p != &envelope.manifest_bytes)
        {
            return Err("manifest mismatch".into());
        }
        let mut sha = Sha256::new();
        std::io::copy(&mut File::open(root.join(artifact))?, &mut sha)?;
        let digest: [u8; 32] = sha.finalize().into();
        let mut nonce = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let proof = ManifestChallengeProof::for_host_challenge(&envelope, nonce);
        let grant = envelope
            .verify_reusable_and_negotiate_with_trust(
                digest, proof, nonce, &trust, &host, &mut guard,
            )
            .map_err(|e| format!("denied: {e:?}"))?;
        if envelope
            .verify_reusable_and_negotiate_with_trust(
                digest, proof, nonce, &trust, &host, &mut guard,
            )
            .is_ok()
        {
            return Err("challenge accepted twice".into());
        }
        previous = Some(envelope.manifest_bytes);
        println!("{artifact}: {grant:?}");
    }
    Ok(())
}
