// SPDX-License-Identifier: MIT
//! Consume the SDK controller-capability vector without adding that signing
//! domain to OzmaOS trust policy. Ozma owns that domain; these assertions only
//! check the signed bytes and prove they do not verify under OS profile
//! domain strings.

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct ControllerCapabilityVector {
    vector: String,
    signing_domain: String,
    framing: String,
    algorithm: String,
    key_id: String,
    public_key_hex: String,
    manifest: serde_json::Value,
    canonical_manifest_utf8: String,
    canonical_manifest_hex: String,
    signed_message_hex: String,
    signed_message_sha256: String,
    signature_hex: String,
}

fn unhex(value: &str) -> Vec<u8> {
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn append_len_prefixed(message: &mut Vec<u8>, value: &[u8]) {
    message.extend_from_slice(&(value.len() as u32).to_be_bytes());
    message.extend_from_slice(value);
}

#[test]
fn controller_capability_a6_vector_is_rejected_by_ozmaos_signing_domains() {
    let vector: ControllerCapabilityVector = serde_json::from_str(include_str!(
        "../../../docs/test-vectors/controller-capability-ml-dsa-65-a6-v1.json"
    ))
    .unwrap();
    assert_eq!(vector.vector, "controller-capability-ml-dsa-65-a6-v1");
    assert_eq!(vector.signing_domain, "ozma-controller-capability-v1");
    assert_eq!(vector.framing, "algorithm-id-v1");
    assert_eq!(vector.algorithm, "ml-dsa-65");

    // This fixture's manifest contains only strings, integers, arrays and
    // objects, so serde_json's compact sorted-key encoding matches the
    // candidate SDK's RFC 8785 canonical bytes for this concrete vector.
    let canonical_manifest = serde_json::to_vec(&vector.manifest).unwrap();
    assert_eq!(
        canonical_manifest,
        vector.canonical_manifest_utf8.as_bytes()
    );
    let manifest = unhex(&vector.canonical_manifest_hex);
    assert_eq!(canonical_manifest, manifest);
    let mut controller_message = vector.signing_domain.as_bytes().to_vec();
    controller_message.push(0);
    append_len_prefixed(&mut controller_message, vector.algorithm.as_bytes());
    append_len_prefixed(&mut controller_message, vector.key_id.as_bytes());
    controller_message.extend_from_slice(&manifest);
    let signed_message = unhex(&vector.signed_message_hex);
    assert_eq!(controller_message, signed_message);
    assert_eq!(
        format!("{:x}", Sha256::digest(&signed_message)),
        vector.signed_message_sha256
    );

    let public_key = unhex(&vector.public_key_hex);
    let signature = unhex(&vector.signature_hex);
    let primitive = UnparsedPublicKey::new(&ML_DSA_65, &public_key);
    // Verify fixture integrity at the primitive level. This does not install
    // or consult an OzmaOS trust record for the controller-capability domain.
    primitive.verify(&controller_message, &signature).unwrap();

    let controller_prefix = [vector.signing_domain.as_bytes(), &[0]].concat();
    let suffix = &controller_message[controller_prefix.len()..];
    for os_domain in [
        b"OZMAOS-PORTABLE-APP-MANIFEST\0v3\0".as_slice(),
        b"OZMAOS-CORE-GENERATION\0v2\0".as_slice(),
        b"OZMAOS-TRIAL-OUTCOME\0v2\0".as_slice(),
    ] {
        let mut os_message = os_domain.to_vec();
        os_message.extend_from_slice(suffix);
        assert!(
            primitive.verify(&os_message, &signature).is_err(),
            "controller-capability signature verified under OS domain {os_domain:?}"
        );
    }
}
