//! Bounded, non-executing parser for the supported first-boot NoCloud subset.
//!
//! [`parse_seed`] accepts UTF-8 `meta-data` and `user-data` byte slices (each
//! bounded independently). Metadata supports `instance-id` and optional
//! `local-hostname`. User-data must be a JSON Ozma provisioning record with
//! exactly `api_version`, `node_name`, and optional `enrollment_request_id`.
//! The version is `1`; values are identifiers, not commands or configuration
//! fragments. YAML/cloud-config, `#cloud-config`, scripts, multipart data,
//! arbitrary modules, and unknown keys are rejected. Parsing never performs
//! I/O, enrollment, or execution.
//!
//! A parsed seed is untrusted input. In particular, `enrollment_request_id`
//! does not authorize joining a mesh. A caller may proceed with enrollment
//! only after independently validating a trusted authorization bound to the
//! device's CSR and the requested enrollment. This module deliberately has no
//! API that turns seed data into authority.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub const MAX_META_DATA_BYTES: usize = 4 * 1024;
pub const MAX_USER_DATA_BYTES: usize = 16 * 1024;
const MAX_ID_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub instance_id: String,
    pub local_hostname: Option<String>,
    pub provisioning: ProvisioningRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisioningRecord {
    pub api_version: u32,
    pub node_name: String,
    pub enrollment_request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedError {
    TooLarge(&'static str),
    InvalidUtf8(&'static str),
    InvalidFormat(&'static str),
    UnknownKey(&'static str),
    MissingField(&'static str),
    UnsupportedVersion(u32),
    InvalidValue(&'static str),
}

impl std::fmt::Display for SeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid NoCloud seed: {self:?}")
    }
}

impl std::error::Error for SeedError {}

/// Read the two fixed NoCloud files from `/var/lib/ozma/seed/nocloud`.
/// The directory is intentionally not selected by environment or seed input.
pub fn read_seed() -> Result<Seed, SeedReadError> {
    read_seed_from(Path::new(SEED_DIRECTORY))
}

const SEED_DIRECTORY: &str = "/var/lib/ozma/seed/nocloud";

/// Sanitized fields suitable for status output. No enrollment request ID is
/// included; seed contents are untrusted and never grant authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisioningSummary {
    pub instance_id: String,
    pub local_hostname: Option<String>,
    pub node_name: String,
    pub api_version: u32,
}

impl From<&Seed> for ProvisioningSummary {
    fn from(seed: &Seed) -> Self {
        Self {
            instance_id: seed.instance_id.clone(),
            local_hostname: seed.local_hostname.clone(),
            node_name: seed.provisioning.node_name.clone(),
            api_version: seed.provisioning.api_version,
        }
    }
}

#[derive(Debug)]
pub enum SeedReadError {
    Io {
        file: &'static str,
        source: io::Error,
    },
    Parse(SeedError),
}

impl std::fmt::Display for SeedReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { file, source } => write!(f, "could not read NoCloud {file}: {source}"),
            Self::Parse(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SeedReadError {}

fn read_seed_from(directory: &Path) -> Result<Seed, SeedReadError> {
    let meta = read_bounded_file(directory, "meta-data", MAX_META_DATA_BYTES)?;
    let user = read_bounded_file(directory, "user-data", MAX_USER_DATA_BYTES)?;
    parse_seed(&meta, &user).map_err(SeedReadError::Parse)
}

fn read_bounded_file(
    directory: &Path,
    name: &'static str,
    limit: usize,
) -> Result<Vec<u8>, SeedReadError> {
    // File names are compile-time constants, and openat-style directory
    // traversal is avoided: callers cannot supply paths or follow seed data.
    let path: PathBuf = directory.join(name);
    let file = File::open(path).map_err(|source| SeedReadError::Io { file: name, source })?;
    let size = file
        .metadata()
        .map_err(|source| SeedReadError::Io { file: name, source })?
        .len();
    if size > limit as u64 {
        return Err(SeedReadError::Parse(SeedError::TooLarge(name)));
    }
    let mut contents = Vec::with_capacity(size as usize);
    // Read at most limit+1 to handle files that grow after metadata inspection.
    file.take(limit as u64 + 1)
        .read_to_end(&mut contents)
        .map_err(|source| SeedReadError::Io { file: name, source })?;
    if contents.len() > limit {
        return Err(SeedReadError::Parse(SeedError::TooLarge(name)));
    }
    Ok(contents)
}

/// Parse the supported NoCloud seed subset without side effects.
pub fn parse_seed(meta_data: &[u8], user_data: &[u8]) -> Result<Seed, SeedError> {
    if meta_data.len() > MAX_META_DATA_BYTES {
        return Err(SeedError::TooLarge("meta-data"));
    }
    if user_data.len() > MAX_USER_DATA_BYTES {
        return Err(SeedError::TooLarge("user-data"));
    }
    let meta = std::str::from_utf8(meta_data).map_err(|_| SeedError::InvalidUtf8("meta-data"))?;
    let user = std::str::from_utf8(user_data).map_err(|_| SeedError::InvalidUtf8("user-data"))?;
    let metadata = parse_metadata(meta)?;
    let provisioning = parse_user_data(user)?;
    Ok(Seed {
        instance_id: metadata.instance_id,
        local_hostname: metadata.local_hostname,
        provisioning,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    #[serde(rename = "instance-id")]
    instance_id: String,
    #[serde(rename = "local-hostname")]
    local_hostname: Option<String>,
}

fn parse_metadata(input: &str) -> Result<Metadata, SeedError> {
    let mut fields = BTreeMap::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or(SeedError::InvalidFormat("meta-data"))?;
        let key = key.trim();
        let value = value.trim();
        if !matches!(key, "instance-id" | "local-hostname") {
            return Err(SeedError::UnknownKey("meta-data"));
        }
        if value.is_empty() || value.starts_with(['\'', '"']) || value.contains('#') {
            return Err(SeedError::InvalidFormat("meta-data"));
        }
        if fields.insert(key, value).is_some() {
            return Err(SeedError::InvalidFormat("duplicate meta-data key"));
        }
    }
    let instance_id = fields
        .remove("instance-id")
        .ok_or(SeedError::MissingField("instance-id"))?
        .to_owned();
    let local_hostname = fields.remove("local-hostname").map(str::to_owned);
    validate_id(&instance_id, "instance-id")?;
    if let Some(hostname) = &local_hostname {
        validate_id(hostname, "local-hostname")?;
    }
    Ok(Metadata {
        instance_id,
        local_hostname,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisioningWire {
    api_version: u32,
    node_name: String,
    enrollment_request_id: Option<String>,
}

fn parse_user_data(input: &str) -> Result<ProvisioningRecord, SeedError> {
    // Reject cloud-init directives and non-JSON formats before deserialization.
    if !input.trim_start().starts_with('{')
        || input.contains("#cloud-config")
        || input.contains("#!/")
    {
        return Err(SeedError::InvalidFormat(
            "user-data must be an Ozma JSON record",
        ));
    }
    let wire: ProvisioningWire =
        serde_json::from_str(input).map_err(|_| SeedError::InvalidFormat("user-data"))?;
    if wire.api_version != 1 {
        return Err(SeedError::UnsupportedVersion(wire.api_version));
    }
    validate_id(&wire.node_name, "node_name")?;
    if let Some(id) = &wire.enrollment_request_id {
        validate_id(id, "enrollment_request_id")?;
    }
    Ok(ProvisioningRecord {
        api_version: wire.api_version,
        node_name: wire.node_name,
        enrollment_request_id: wire.enrollment_request_id,
    })
}

fn validate_id(value: &str, field: &'static str) -> Result<(), SeedError> {
    if value.is_empty()
        || value.len() > MAX_ID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(SeedError::InvalidValue(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    const META: &str = "instance-id: ozma-001\nlocal-hostname: edge-1\n";
    const USER: &str = r#"{"api_version":1,"node_name":"edge-1","enrollment_request_id":"req-01"}"#;

    fn temp_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozmad-seed-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn parses_supported_seed() {
        let seed = parse_seed(META.as_bytes(), USER.as_bytes()).unwrap();
        assert_eq!(seed.instance_id, "ozma-001");
        assert_eq!(seed.local_hostname.as_deref(), Some("edge-1"));
        assert_eq!(seed.provisioning.api_version, 1);
        assert_eq!(
            seed.provisioning.enrollment_request_id.as_deref(),
            Some("req-01")
        );
    }

    #[test]
    fn requires_metadata_and_rejects_unknown_keys() {
        assert!(matches!(
            parse_seed(b"local-hostname: box", USER.as_bytes()),
            Err(SeedError::MissingField(_))
        ));
        assert!(matches!(
            parse_seed(b"instance-id: x\nssh_authorized_keys: y", USER.as_bytes()),
            Err(SeedError::UnknownKey(_))
        ));
        assert!(matches!(
            parse_seed(
                META.as_bytes(),
                br#"{"api_version":1,"node_name":"x","runcmd":[]}"#
            ),
            Err(SeedError::InvalidFormat(_))
        ));
    }

    #[test]
    fn refuses_scripts_cloud_config_and_unsupported_versions() {
        for value in [
            "#!/bin/sh\necho nope",
            "#cloud-config\nruncmd: []",
            "#include\nhttp://example.invalid",
        ] {
            assert!(parse_seed(META.as_bytes(), value.as_bytes()).is_err());
        }
        assert!(matches!(
            parse_seed(META.as_bytes(), br#"{"api_version":2,"node_name":"x"}"#),
            Err(SeedError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn enforces_byte_bounds_and_values() {
        assert!(matches!(
            parse_seed(&vec![b'a'; MAX_META_DATA_BYTES + 1], USER.as_bytes()),
            Err(SeedError::TooLarge("meta-data"))
        ));
        assert!(matches!(
            parse_seed(META.as_bytes(), &vec![b' '; MAX_USER_DATA_BYTES + 1]),
            Err(SeedError::TooLarge("user-data"))
        ));
        assert!(matches!(
            parse_seed(b"instance-id: bad value", USER.as_bytes()),
            Err(SeedError::InvalidValue(_))
        ));
    }

    #[test]
    fn parsed_request_id_is_only_untrusted_data() {
        let seed = parse_seed(META.as_bytes(), USER.as_bytes()).unwrap();
        // The API contains data only; it intentionally has no authorization or join operation.
        assert_eq!(
            seed.provisioning.enrollment_request_id.as_deref(),
            Some("req-01")
        );
    }

    #[test]
    fn reader_handles_missing_and_oversize_files() {
        let dir = temp_dir();
        assert!(matches!(
            read_seed_from(&dir),
            Err(SeedReadError::Io {
                file: "meta-data",
                ..
            })
        ));
        fs::write(dir.join("meta-data"), META).unwrap();
        fs::write(dir.join("user-data"), vec![b' '; MAX_USER_DATA_BYTES + 1]).unwrap();
        assert!(matches!(
            read_seed_from(&dir),
            Err(SeedReadError::Parse(SeedError::TooLarge("user-data")))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reader_rejects_invalid_seed_without_returning_partial_data() {
        let dir = temp_dir();
        fs::write(dir.join("meta-data"), META).unwrap();
        fs::write(
            dir.join("user-data"),
            br#"{"api_version":1,"node_name":"edge-1","unexpected":"value"}"#,
        )
        .unwrap();
        assert!(matches!(
            read_seed_from(&dir),
            Err(SeedReadError::Parse(SeedError::InvalidFormat("user-data")))
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reader_uses_only_fixed_child_names_and_summary_redacts_request_id() {
        let dir = temp_dir();
        fs::write(dir.join("meta-data"), META).unwrap();
        fs::write(dir.join("user-data"), USER).unwrap();
        let seed = read_seed_from(&dir).unwrap();
        let summary = ProvisioningSummary::from(&seed);
        let debug = format!("{summary:?}");
        assert!(!debug.contains("req-01"));
        assert!(!debug.contains("credential"));
        assert!(debug.contains("ozma-001"));
        assert!(debug.contains("edge-1"));
        assert!(debug.contains("api_version: 1"));
        assert_eq!(summary.node_name, "edge-1");
        // A similarly named path is not consulted in place of a missing fixed file.
        fs::remove_file(dir.join("user-data")).unwrap();
        fs::write(dir.join("../user-data"), USER).unwrap();
        assert!(matches!(
            read_seed_from(&dir),
            Err(SeedReadError::Io {
                file: "user-data",
                ..
            })
        ));
        fs::remove_file(dir.join("../user-data")).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
