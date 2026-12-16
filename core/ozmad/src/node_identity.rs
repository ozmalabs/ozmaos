//! Local Ed25519 node identity storage and enrollment proof of possession.
//!
//! This provides a persistent node key and request-bound proof that the node
//! controls it. It does not deliver the request, verify an authority grant,
//! issue a certificate, or establish live mesh membership.

use crate::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const SEED_BYTES: usize = 32;
const MAX_NODE_ID_BYTES: usize = 256;
const KEY_HEADER: &[u8] = b"OZID\x01";
const PROOF_DOMAIN: &[u8] = b"ozmaos/node-identity-proof/v1\0";

/// Long-lived key material. Debug output deliberately excludes the key.
pub struct NodeIdentityStore {
    path: PathBuf,
    signing_key: SigningKey,
    identity: EnrollmentIdentity,
}

impl std::fmt::Debug for NodeIdentityStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentityStore")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentProofOfPossession {
    pub request_id: String,
    pub identity: EnrollmentIdentity,
    pub public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl NodeIdentityStore {
    /// Load an existing private seed or create one with operating-system
    /// randomness. The parent must be a real directory owned by
    /// `expected_owner_uid`, private to that owner, and not a symlink.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        node_id: impl Into<String>,
        expected_owner_uid: u32,
    ) -> io::Result<Self> {
        let node_id = node_id.into();
        validate_node_id(&node_id)?;
        let path = path.as_ref().to_path_buf();
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "identity path has no parent")
        })?;
        validate_private_parent(parent, expected_owner_uid)?;

        let seed = match open_seed(&path, &node_id, expected_owner_uid) {
            Ok(seed) => seed,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match create_seed(&path, &node_id, expected_owner_uid) {
                    Ok(seed) => seed,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        open_seed(&path, &node_id, expected_owner_uid)?
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        Ok(Self::from_seed(path, node_id, seed))
    }

    /// Open an existing identity without creating key material. Use this when
    /// loading membership authority: absence of an enrolled node key must
    /// remain unavailable rather than silently creating a different identity.
    pub fn open_existing(
        path: impl AsRef<Path>,
        node_id: impl Into<String>,
        expected_owner_uid: u32,
    ) -> io::Result<Self> {
        let node_id = node_id.into();
        validate_node_id(&node_id)?;
        let path = path.as_ref().to_path_buf();
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "identity path has no parent")
        })?;
        validate_private_parent(parent, expected_owner_uid)?;
        let seed = open_seed(&path, &node_id, expected_owner_uid)?;
        Ok(Self::from_seed(path, node_id, seed))
    }

    fn from_seed(path: PathBuf, node_id: String, mut seed: [u8; SEED_BYTES]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        let public_key = signing_key.verifying_key().to_bytes();
        let fingerprint = format!("sha256:{:x}", Sha256::digest(public_key));
        Self {
            path,
            signing_key,
            identity: EnrollmentIdentity {
                node_id: NodeId(node_id),
                public_key_fingerprint: PublicKeyFingerprint(fingerprint),
            },
        }
    }

    pub fn identity(&self) -> &EnrollmentIdentity {
        &self.identity
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign a resource capacity observation with this node's persistent key.
    pub fn sign_resource_observation(
        &self,
        sequence: u64,
        observed_at_unix_ms: u64,
        budget: crate::placement_model::ResourceVector,
    ) -> Result<
        crate::resource_observation::SignedResourceObservation,
        crate::resource_observation::ResourceObservationError,
    > {
        crate::resource_observation::sign_observation(
            &self.signing_key,
            self.identity.clone(),
            sequence,
            observed_at_unix_ms,
            budget,
        )
    }

    /// Sign a request-bound proof so an authority can verify that the
    /// submitter controls the private key named by the fingerprint.
    pub fn prove_enrollment_request(
        &self,
        request_id: impl Into<String>,
    ) -> io::Result<EnrollmentProofOfPossession> {
        let request_id = request_id.into();
        validate_identifier(&request_id, "request ID")?;
        let public_key = self.public_key();
        let mut proof = EnrollmentProofOfPossession {
            request_id,
            identity: self.identity.clone(),
            public_key,
            signature: [0; 64],
        };
        proof.signature = self.signing_key.sign(&proof.signing_bytes()?).to_bytes();
        Ok(proof)
    }
}

impl EnrollmentProofOfPossession {
    pub fn verify(&self) -> io::Result<()> {
        let key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| invalid_data("invalid node public key"))?;
        let fingerprint = format!("sha256:{:x}", Sha256::digest(self.public_key));
        if self.identity.public_key_fingerprint.0 != fingerprint {
            return Err(invalid_data("public key fingerprint mismatch"));
        }
        key.verify(
            &self.signing_bytes()?,
            &ed25519_dalek::Signature::from_bytes(&self.signature),
        )
        .map_err(|_| invalid_data("invalid enrollment proof signature"))
    }

    fn signing_bytes(&self) -> io::Result<Vec<u8>> {
        validate_identifier(&self.request_id, "request ID")?;
        validate_identifier(&self.identity.node_id.0, "node ID")?;
        let mut bytes = PROOF_DOMAIN.to_vec();
        for value in [
            self.request_id.as_str(),
            self.identity.node_id.0.as_str(),
            self.identity.public_key_fingerprint.0.as_str(),
        ] {
            let length = u32::try_from(value.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "proof field too long"))?;
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
        }
        bytes.extend_from_slice(&self.public_key);
        Ok(bytes)
    }
}

fn validate_node_id(value: &str) -> io::Result<()> {
    if value.len() > MAX_NODE_ID_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "node ID too long",
        ));
    }
    validate_identifier(value, "node ID")
}

fn validate_identifier(value: &str, label: &str) -> io::Result<()> {
    if value.is_empty() || value.len() > MAX_NODE_ID_BYTES || value.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {label}"),
        ));
    }
    Ok(())
}

fn validate_private_parent(path: &Path, owner_uid: u32) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.mode() & 0o300 != 0o300
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "identity parent must be a private owned directory",
        ));
    }
    Ok(())
}

fn open_seed(path: &Path, node_id: &str, owner_uid: u32) -> io::Result<[u8; SEED_BYTES]> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    validate_seed_file(&file, owner_uid)?;
    let mut record = Vec::new();
    file.take((KEY_HEADER.len() + 2 + MAX_NODE_ID_BYTES + SEED_BYTES + 1) as u64)
        .read_to_end(&mut record)?;
    let header_end = KEY_HEADER.len() + 2;
    if record.len() < header_end + 1 + SEED_BYTES || !record.starts_with(KEY_HEADER) {
        return Err(invalid_data("invalid node identity key record"));
    }
    let node_id_len =
        u16::from_be_bytes([record[KEY_HEADER.len()], record[KEY_HEADER.len() + 1]]) as usize;
    let seed_start = header_end + node_id_len;
    if node_id_len == 0
        || node_id_len > MAX_NODE_ID_BYTES
        || record.len() != seed_start + SEED_BYTES
    {
        return Err(invalid_data("invalid node identity key record length"));
    }
    let stored_node_id = std::str::from_utf8(&record[header_end..seed_start])
        .map_err(|_| invalid_data("node ID in key record is not UTF-8"))?;
    if stored_node_id != node_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "configured node ID does not match persistent node key binding",
        ));
    }
    let mut seed = [0; SEED_BYTES];
    seed.copy_from_slice(&record[seed_start..]);
    record.fill(0);
    Ok(seed)
}

fn create_seed(path: &Path, node_id: &str, owner_uid: u32) -> io::Result<[u8; SEED_BYTES]> {
    let mut seed = [0; SEED_BYTES];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let mut record = Vec::with_capacity(KEY_HEADER.len() + 2 + node_id.len() + SEED_BYTES);
    record.extend_from_slice(KEY_HEADER);
    record.extend_from_slice(&(node_id.len() as u16).to_be_bytes());
    record.extend_from_slice(node_id.as_bytes());
    record.extend_from_slice(&seed);
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options.open(path)?;
    if let Err(error) = (|| {
        file.write_all(&record)?;
        file.sync_all()?;
        validate_seed_file(&file, owner_uid)?;
        if let Some(parent) = path.parent() {
            File::open(parent)?.sync_all()?;
        }
        Ok::<(), io::Error>(())
    })() {
        drop(file);
        let _ = fs::remove_file(path);
        record.fill(0);
        return Err(error);
    }
    record.fill(0);
    Ok(seed)
}

fn validate_seed_file(file: &File, owner_uid: u32) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() < (KEY_HEADER.len() + 2 + 1 + SEED_BYTES) as u64
        || metadata.len() > (KEY_HEADER.len() + 2 + MAX_NODE_ID_BYTES + SEED_BYTES) as u64
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "identity seed must be an owned regular 0600 file with one link",
        ));
    }
    Ok(())
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-node-identity-{label}-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn creates_persistent_identity_and_request_bound_proof() {
        let dir = private_dir("persist");
        let path = dir.join("node.key");
        let identity;
        let public_key;
        {
            let store =
                NodeIdentityStore::open_or_create(&path, "qemu-node-1", unsafe { libc::geteuid() })
                    .unwrap();
            identity = store.identity().clone();
            public_key = store.public_key();
            let proof = store.prove_enrollment_request("request-1").unwrap();
            proof.verify().unwrap();
            assert_eq!(proof.identity, identity);
            assert_eq!(proof.public_key, public_key);

            let mut altered = proof.clone();
            altered.request_id.push('x');
            assert_eq!(
                altered.verify().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            let mut mismatched_key = proof;
            mismatched_key.public_key = [8; 32];
            assert_eq!(
                mismatched_key.verify().unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }

        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        let reopened =
            NodeIdentityStore::open_or_create(&path, "qemu-node-1", unsafe { libc::geteuid() })
                .unwrap();
        assert_eq!(reopened.identity(), &identity);
        assert_eq!(reopened.public_key(), public_key);
        assert_eq!(
            NodeIdentityStore::open_or_create(&path, "different-node", unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_existing_never_creates_an_identity() {
        let dir = private_dir("existing-only");
        let path = dir.join("node.key");
        assert_eq!(
            NodeIdentityStore::open_existing(&path, "node-a", unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(!path.exists());
        let created =
            NodeIdentityStore::open_or_create(&path, "node-a", unsafe { libc::geteuid() }).unwrap();
        let expected = created.identity().clone();
        drop(created);
        let reopened =
            NodeIdentityStore::open_existing(&path, "node-a", unsafe { libc::geteuid() }).unwrap();
        assert_eq!(reopened.identity(), &expected);
        assert_eq!(
            NodeIdentityStore::open_existing(&path, "other-node", unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_unsafe_parent_seed_file_and_node_id() {
        let dir = private_dir("unsafe");
        let path = dir.join("node.key");
        fs::write(&path, [3u8; SEED_BYTES]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            NodeIdentityStore::open_or_create(&path, "node-unsafe", unsafe { libc::geteuid() })
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            NodeIdentityStore::open_or_create(dir.join("new.key"), "bad\0node", unsafe {
                libc::geteuid()
            })
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
