//! Offline admission on a host-owned immutable slot. No selector writes.
#![forbid(unsafe_code)]
use anyhow::{ensure, Result};
use ozmad::{
    generation::{GenerationEnvelope, GenerationTrustKey},
    platform_update_authority::GenerationReference,
};
use sha2::{Digest, Sha256};
use std::path::Path;

pub fn admit(
    slot: &Path,
    entry: &str,
    target: &str,
    minimum_sequence: u64,
    mut envelope: GenerationEnvelope,
    key: &GenerationTrustKey,
) -> Result<GenerationReference> {
    let path = slot.join("core.json");
    ensure!(path.metadata()?.len() <= 8 << 20, "descriptor too large");
    envelope.artifact_path = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("invalid path"))?
        .into();
    key.verify(&envelope)
        .map_err(|_| anyhow::anyhow!("untrusted Core envelope"))?;
    let bytes = std::fs::read(path)?;
    ensure!(
        format!("{:x}", Sha256::digest(&bytes)) == envelope.artifact_sha256,
        "descriptor changed"
    );
    let release = ozmapack_update::verify(slot, &bytes)?;
    ensure!(
        release.target == target
            && release.sequence > minimum_sequence
            && release.generation == envelope.generation_id
            && release.rollback_index == envelope.rollback_index,
        "release identity denied"
    );
    Ok(GenerationReference {
        generation_id: release.generation,
        rollback_index: release.rollback_index,
        artifact_sha256: envelope.artifact_sha256,
        boot_entry_id: entry.into(),
    })
}
