//! Local fixture signer only. Does not write a boot entry or a signing key.
use anyhow::Result;
use ozmad::{
    generation::{GenerationTrustKey, PqcGenerationIntent},
    ozmapack_ab::trial,
    platform_update_authority::{BootMetadataState, GenerationReference, RollbackFloorState},
};
use ozmaos_pack_admission::admit;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn main() -> Result<()> {
    let slot = PathBuf::from(std::env::args_os().nth(1).expect("slot"));
    let path = slot.join("core.json");
    let bytes = std::fs::read(&path)?;
    let r = ozmapack_update::verify(&slot, &bytes)?;
    let mut intent = PqcGenerationIntent {
        version: 2,
        signature_algorithm: "ml-dsa-65-v1".into(),
        signer_key_id: String::new(),
        generation_id: r.generation,
        rollback_index: 2,
        artifact_path: path.to_str().unwrap().into(),
        artifact_sha256: format!("{:x}", Sha256::digest(bytes)),
        signature_hex: String::new(),
    };
    let key = GenerationTrustKey::MlDsa65(intent.sign_with_seed(&[42; 32]).unwrap());
    let envelope = ozmad::generation::GenerationEnvelope::from(intent);
    let candidate = admit(&slot, "B", "test", 1, envelope.clone(), &key)?;
    assert!(admit(&slot, "B", "other", 1, envelope.clone(), &key).is_err());
    assert!(admit(&slot, "B", "test", 2, envelope.clone(), &key).is_err());
    let mut wrong = envelope;
    wrong.rollback_index = 3;
    assert!(admit(&slot, "B", "test", 1, wrong, &key).is_err());
    let old = RollbackFloorState {
        generation_id: "prior".into(),
        artifact_sha256: "a".repeat(64),
        rollback_index: 1,
    };
    let active = GenerationReference {
        generation_id: old.generation_id.clone(),
        artifact_sha256: old.artifact_sha256.clone(),
        rollback_index: 1,
        boot_entry_id: "A".into(),
    };
    let recovery = GenerationReference {
        generation_id: "recovery".into(),
        artifact_sha256: "b".repeat(64),
        rollback_index: 3,
        boot_entry_id: "R".into(),
    };
    let plan = trial(
        &BootMetadataState {
            active,
            trial: None,
            recovery,
            trial_one_shot: false,
        },
        &old,
        candidate,
    )?;
    assert!(plan.trial_one_shot);
    println!("Core fixture admitted; trial planned only");
    Ok(())
}
