//! Development-only generation descriptor signer/verifier.
//!
//! Usage:
//!   cargo run -p ozmad --bin sign-core-generation -- sign ARTIFACT ID KEY_HEX OUT.json
//!   cargo run -p ozmad --bin sign-core-generation -- verify DESCRIPTOR PUBLIC_KEY_HEX
//!   cargo run -p ozmad --bin sign-core-generation -- sign-ml-dsa ARTIFACT ID SEED_HEX OUT.json
//!   cargo run -p ozmad --bin sign-core-generation -- verify-ml-dsa DESCRIPTOR PUBLIC_KEY_HEX
//!
//! Never use a production key with this binary. It does not define signer
//! authorization, key custody, rotation, or a boot/update transaction.

#[path = "../generation.rs"]
mod generation;

use ed25519_dalek::SigningKey;
use generation::{
    GenerationEnvelope, GenerationIntent, GenerationTrustKey, PqcGenerationIntent,
    MAX_ARTIFACT_BYTES,
};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("sign") => {
            let artifact = PathBuf::from(args.next().ok_or("missing artifact")?);
            let id = args.next().ok_or("missing generation ID")?;
            let secret = decode_hex::<32>(&args.next().ok_or("missing test secret key")?)?;
            let output = PathBuf::from(args.next().ok_or("missing output path")?);
            if args.next().is_some() { return Err("too many arguments".into()); }
            let bytes = fs::read(&artifact)?;
            let key = SigningKey::from_bytes(&secret);
            let mut intent = GenerationIntent {
                version: 1,
                generation_id: id,
                artifact_path: artifact.display().to_string(),
                artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
                signature_hex: String::new(),
            };
            intent.sign_with_key(&key)?;
            intent.write_to_path(output)?;
            println!("public_key_hex={}", encode_hex(key.verifying_key().as_bytes()));
        }
        Some("verify") => {
            let descriptor = PathBuf::from(args.next().ok_or("missing descriptor")?);
            let key = decode_hex::<32>(&args.next().ok_or("missing pinned public key")?)?;
            if args.next().is_some() { return Err("too many arguments".into()); }
            let intent = GenerationIntent::read_from_path(descriptor)?;
            let envelope: GenerationEnvelope = intent.into();
            let report = GenerationTrustKey::Ed25519(key).verify(&envelope)?;
            println!("verified bytes={} statement_digest={}", report.bytes, report.digest);
        }
        Some("sign-ml-dsa") => {
            let artifact = PathBuf::from(args.next().ok_or("missing artifact")?);
            let id = args.next().ok_or("missing generation ID")?;
            let seed = decode_hex::<32>(&args.next().ok_or("missing test ML-DSA seed")?)?;
            let output = PathBuf::from(args.next().ok_or("missing output path")?);
            if args.next().is_some() { return Err("too many arguments".into()); }
            if fs::metadata(&artifact)?.len() > MAX_ARTIFACT_BYTES {
                return Err("generation artifact exceeds size limit".into());
            }
            let bytes = fs::read(&artifact)?;
            let mut intent = PqcGenerationIntent {
                version: 2,
                signature_algorithm: "ml-dsa-65-v1".into(),
                signer_key_id: String::new(),
                generation_id: id,
                artifact_path: artifact.display().to_string(),
                artifact_sha256: format!("{:x}", Sha256::digest(&bytes)),
                signature_hex: String::new(),
            };
            let public_key = intent.sign_with_seed(&seed)?;
            intent.write_to_path(output)?;
            println!("signature_algorithm=ml-dsa-65-v1");
            println!("signer_key_id={}", intent.signer_key_id);
            println!("public_key_hex={}", encode_hex(&public_key));
        }
        Some("verify-ml-dsa") => {
            let descriptor = PathBuf::from(args.next().ok_or("missing descriptor")?);
            let public_key = decode_hex_vec(&args.next().ok_or("missing pinned ML-DSA public key")?)?;
            if args.next().is_some() { return Err("too many arguments".into()); }
            let intent = PqcGenerationIntent::read_from_path(descriptor)?;
            let envelope: GenerationEnvelope = intent.into();
            let report = GenerationTrustKey::MlDsa65(public_key).verify(&envelope)?;
            println!("verified algorithm=ml-dsa-65-v1 bytes={} statement_digest={}", report.bytes, report.digest);
        }
        _ => return Err("usage: sign ARTIFACT ID TEST_SECRET_HEX OUT.json | verify DESCRIPTOR PINNED_PUBLIC_KEY_HEX | sign-ml-dsa ARTIFACT ID TEST_SEED_HEX OUT.json | verify-ml-dsa DESCRIPTOR PINNED_PUBLIC_KEY_HEX".into()),
    }
    Ok(())
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("expected exactly {} hex bytes", N).into());
    }
    let mut result = [0u8; N];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(result)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex_vec(value: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected an even number of hexadecimal digits".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).map_err(Into::into))
        .collect()
}
