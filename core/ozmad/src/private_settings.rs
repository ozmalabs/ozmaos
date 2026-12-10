//! Linux local-file provider model for portable-app private settings.
//!
//! This component accepts trusted host binding data from its caller; it does
//! not authenticate apps, sessions, manifests, or capability grants. It is not
//! wired into the `ozmad` runtime. Its durability declaration is limited to
//! process-crash recovery on a local filesystem that honors file and directory
//! sync; host-restart and power-loss qualification are not claimed.

use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SETTINGS_CAPABILITY: &str = "org.ozma.app.settings.private";
const MAX_VALUE_LIMIT: usize = 1_048_576;
const MAX_TOTAL_LIMIT: usize = 16_777_216;
const MAX_RECEIPTS: usize = 4096;
const MAX_ID_BYTES: usize = 256;
const STATE_FORMAT: u32 = 1;

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum DurabilityLevel {
    ProcessCrash,
}

/// This provider advertises only process-crash durability. The sync/rename
/// sequence does not by itself establish host-restart or power-loss behavior
/// for an unqualified filesystem/device stack.
#[allow(dead_code)]
pub const DECLARED_DURABILITY: DurabilityLevel = DurabilityLevel::ProcessCrash;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSettingsLimits {
    pub max_value_bytes: usize,
    pub max_total_bytes: Option<usize>,
}

impl ManifestSettingsLimits {
    pub fn validate(&self) -> Result<(), SettingsError> {
        if self.max_value_bytes == 0 || self.max_value_bytes > MAX_VALUE_LIMIT {
            return Err(SettingsError::InvalidRequest);
        }
        if self
            .max_total_bytes
            .is_some_and(|limit| limit == 0 || limit > MAX_TOTAL_LIMIT)
        {
            return Err(SettingsError::InvalidRequest);
        }
        Ok(())
    }

    fn total_limit(&self) -> usize {
        self.max_total_bytes.unwrap_or(MAX_TOTAL_LIMIT)
    }
}

/// Values are provided by the trusted host/runtime boundary. Requests contain
/// no namespace field and therefore cannot redirect themselves to another
/// app's settings. `instance_continuity_authorized` is supplied by that same
/// host boundary, never by an app request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBinding {
    app_id: String,
    namespace: String,
    instance_id: String,
    limits: ManifestSettingsLimits,
    settings_capability_authorized: bool,
    instance_continuity_authorized: bool,
}

impl HostBinding {
    pub fn from_trusted_host(
        app_id: impl Into<String>,
        namespace: impl Into<String>,
        instance_id: impl Into<String>,
        limits: ManifestSettingsLimits,
        granted_capabilities: &[String],
        instance_continuity_authorized: bool,
    ) -> Result<Self, SettingsError> {
        let app_id = app_id.into();
        let namespace = namespace.into();
        let instance_id = instance_id.into();
        limits.validate()?;
        if !valid_id(&app_id) || !valid_id(&namespace) || !valid_id(&instance_id) {
            return Err(SettingsError::InvalidRequest);
        }
        Ok(Self {
            app_id,
            namespace,
            instance_id,
            limits,
            settings_capability_authorized: granted_capabilities
                .iter()
                .any(|capability| capability == SETTINGS_CAPABILITY),
            instance_continuity_authorized,
        })
    }
}

/// `value` is already parsed by the trusted SDK envelope boundary. That parser
/// must reject duplicate JSON object keys before constructing `Value`, because
/// a parsed `Value` cannot reveal that the original bytes had duplicates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PutRequest {
    pub request_id: String,
    pub key: String,
    pub value: Value,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingValue {
    pub revision: u64,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitReceipt {
    pub request_id: String,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    Unauthorized,
    InvalidRequest,
    Conflict,
    ResourceExhausted,
    NotFound,
    OutcomeUncertain,
    BackendUnavailable,
    CorruptState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SettingScope {
    app_id: String,
    namespace: String,
    key: String,
}

impl Ord for SettingScope {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (&self.app_id, &self.namespace, &self.key).cmp(&(
            &other.app_id,
            &other.namespace,
            &other.key,
        ))
    }
}

impl PartialOrd for SettingScope {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReceiptScope {
    app_id: String,
    namespace: String,
    request_id: String,
}

impl Ord for ReceiptScope {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (&self.app_id, &self.namespace, &self.request_id).cmp(&(
            &other.app_id,
            &other.namespace,
            &other.request_id,
        ))
    }
}

impl PartialOrd for ReceiptScope {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct StoredSetting {
    revision: u64,
    value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct StoredReceipt {
    request_id: String,
    app_id: String,
    namespace: String,
    instance_id: String,
    key: String,
    value: Value,
    expected_revision: u64,
    revision: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct PersistedState {
    format: u32,
    receipt_history_complete: bool,
    #[serde(with = "settings_map_serde")]
    settings: BTreeMap<SettingScope, StoredSetting>,
    #[serde(with = "receipts_map_serde")]
    receipts: BTreeMap<ReceiptScope, StoredReceipt>,
}

// JSON object keys must be strings. Persist ordered scope/value pairs instead
// so the structured keys remain unambiguous without custom escaping.
mod settings_map_serde {
    use super::{SettingScope, StoredSetting};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        map: &BTreeMap<SettingScope, StoredSetting>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        map.iter().collect::<Vec<_>>().serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<SettingScope, StoredSetting>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<(SettingScope, StoredSetting)>::deserialize(deserializer)?;
        let mut map = BTreeMap::new();
        for (key, value) in entries {
            if map.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate settings scope"));
            }
        }
        Ok(map)
    }
}

mod receipts_map_serde {
    use super::{ReceiptScope, StoredReceipt};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        map: &BTreeMap<ReceiptScope, StoredReceipt>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        map.iter().collect::<Vec<_>>().serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<ReceiptScope, StoredReceipt>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<(ReceiptScope, StoredReceipt)>::deserialize(deserializer)?;
        let mut map = BTreeMap::new();
        for (key, value) in entries {
            if map.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate receipt scope"));
            }
        }
        Ok(map)
    }
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            format: STATE_FORMAT,
            receipt_history_complete: true,
            settings: BTreeMap::new(),
            receipts: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
pub struct PrivateSettingsStore {
    path: PathBuf,
    state: PersistedState,
    availability_uncertain: bool,
}

impl PrivateSettingsStore {
    /// Open existing state or create an empty provider state. Invalid or
    /// unsupported state fails closed; it is never silently reset.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, SettingsError> {
        let path = path.into();
        let state = match fs::read(&path) {
            Ok(bytes) => {
                #[cfg(unix)]
                if fs::metadata(&path)
                    .map_err(|_| SettingsError::BackendUnavailable)?
                    .mode()
                    & 0o077
                    != 0
                {
                    return Err(SettingsError::CorruptState);
                }
                decode_state(&bytes)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => PersistedState::default(),
            Err(_) => return Err(SettingsError::BackendUnavailable),
        };
        Ok(Self {
            path,
            state,
            availability_uncertain: false,
        })
    }

    pub fn get(&self, binding: &HostBinding, key: &str) -> Result<SettingValue, SettingsError> {
        authorize(binding)?;
        if self.availability_uncertain {
            return Err(SettingsError::OutcomeUncertain);
        }
        if !valid_id(key) {
            return Err(SettingsError::InvalidRequest);
        }
        let scope = SettingScope {
            app_id: binding.app_id.clone(),
            namespace: binding.namespace.clone(),
            key: key.to_owned(),
        };
        self.state
            .settings
            .get(&scope)
            .map(|stored| SettingValue {
                revision: stored.revision,
                value: stored.value.clone(),
            })
            .ok_or(SettingsError::NotFound)
    }

    /// Put is synchronous. `Committed` is returned only after the complete
    /// snapshot and receipt ledger have been synced, atomically renamed, and
    /// the containing directory has been synced.
    pub fn put(
        &mut self,
        binding: &HostBinding,
        request: &PutRequest,
    ) -> Result<CommitReceipt, SettingsError> {
        if self.availability_uncertain {
            return Err(SettingsError::OutcomeUncertain);
        }
        self.put_inner(binding, request, None)
    }

    pub fn lookup(
        &self,
        binding: &HostBinding,
        request_id: &str,
    ) -> Result<CommitReceipt, SettingsError> {
        authorize(binding)?;
        if self.availability_uncertain {
            return Err(SettingsError::OutcomeUncertain);
        }
        if !valid_id(request_id) {
            return Err(SettingsError::InvalidRequest);
        }
        let scope = ReceiptScope {
            app_id: binding.app_id.clone(),
            namespace: binding.namespace.clone(),
            request_id: request_id.to_owned(),
        };
        match self.state.receipts.get(&scope) {
            Some(receipt) if receipt.instance_id != binding.instance_id => {
                Err(SettingsError::OutcomeUncertain)
            }
            Some(_) if !binding.instance_continuity_authorized => {
                Err(SettingsError::OutcomeUncertain)
            }
            Some(receipt) => Ok(CommitReceipt {
                request_id: receipt.request_id.clone(),
                revision: receipt.revision,
            }),
            None if !self.state.receipt_history_complete => Err(SettingsError::OutcomeUncertain),
            None => Err(SettingsError::NotFound),
        }
    }

    fn put_inner(
        &mut self,
        binding: &HostBinding,
        request: &PutRequest,
        #[cfg(test)] crash_at: Option<CrashPoint>,
        #[cfg(not(test))] _crash_at: Option<()>,
    ) -> Result<CommitReceipt, SettingsError> {
        authorize(binding)?;
        if !valid_id(&request.request_id) || !valid_id(&request.key) {
            return Err(SettingsError::InvalidRequest);
        }
        let value_bytes =
            serde_json::to_vec(&request.value).map_err(|_| SettingsError::InvalidRequest)?;
        let receipt_scope = ReceiptScope {
            app_id: binding.app_id.clone(),
            namespace: binding.namespace.clone(),
            request_id: request.request_id.clone(),
        };

        // Idempotency is resolved before expected_revision is compared.
        if let Some(existing) = self.state.receipts.get(&receipt_scope) {
            if existing.instance_id != binding.instance_id
                || !binding.instance_continuity_authorized
            {
                return Err(SettingsError::OutcomeUncertain);
            }
            if existing.key != request.key
                || existing.value != request.value
                || existing.expected_revision != request.expected_revision
            {
                return Err(SettingsError::Conflict);
            }
            return Ok(CommitReceipt {
                request_id: existing.request_id.clone(),
                revision: existing.revision,
            });
        }
        if !self.state.receipt_history_complete {
            return Err(SettingsError::OutcomeUncertain);
        }
        if self.state.receipts.len() >= MAX_RECEIPTS {
            return Err(SettingsError::ResourceExhausted);
        }
        if value_bytes.len() > binding.limits.max_value_bytes {
            return Err(SettingsError::ResourceExhausted);
        }

        let setting_scope = SettingScope {
            app_id: binding.app_id.clone(),
            namespace: binding.namespace.clone(),
            key: request.key.clone(),
        };
        let current = self.state.settings.get(&setting_scope);
        let current_revision = current.map_or(0, |stored| stored.revision);
        if current_revision != request.expected_revision {
            return Err(SettingsError::Conflict);
        }

        let current_total = self
            .state
            .settings
            .iter()
            .filter(|(scope, _)| {
                scope.app_id == binding.app_id && scope.namespace == binding.namespace
            })
            .map(|(scope, stored)| {
                scope.key.len() + serde_json::to_vec(&stored.value).map_or(usize::MAX, |v| v.len())
            })
            .try_fold(0usize, usize::checked_add)
            .ok_or(SettingsError::ResourceExhausted)?;
        let previous_bytes = current.map_or(0, |stored| {
            request.key.len()
                + serde_json::to_vec(&stored.value).map_or(usize::MAX, |value| value.len())
        });
        let new_bytes = request.key.len() + value_bytes.len();
        let projected_total = current_total
            .checked_sub(previous_bytes)
            .and_then(|subtotal| subtotal.checked_add(new_bytes))
            .ok_or(SettingsError::ResourceExhausted)?;
        if projected_total > binding.limits.total_limit() {
            return Err(SettingsError::ResourceExhausted);
        }

        let revision = current_revision
            .checked_add(1)
            .ok_or(SettingsError::ResourceExhausted)?;
        let receipt = CommitReceipt {
            request_id: request.request_id.clone(),
            revision,
        };
        let mut candidate = self.state.clone();
        candidate.settings.insert(
            setting_scope,
            StoredSetting {
                revision,
                value: request.value.clone(),
            },
        );
        candidate.receipts.insert(
            receipt_scope,
            StoredReceipt {
                request_id: request.request_id.clone(),
                app_id: binding.app_id.clone(),
                namespace: binding.namespace.clone(),
                instance_id: binding.instance_id.clone(),
                key: request.key.clone(),
                value: request.value.clone(),
                expected_revision: request.expected_revision,
                revision,
            },
        );

        #[cfg(test)]
        let persist_result = self.persist(&candidate, crash_at);
        #[cfg(not(test))]
        let persist_result = self.persist(&candidate, None);
        match persist_result {
            Ok(()) => {
                self.state = candidate;
                Ok(receipt)
            }
            Err(PersistFailure::SimulatedCrash) => {
                // Model process death: this instance must not be reused. The
                // tests reopen from disk and resolve via lookup.
                Err(SettingsError::OutcomeUncertain)
            }
            Err(PersistFailure::BeforeRename(_)) => Err(SettingsError::BackendUnavailable),
            Err(PersistFailure::AfterRename(_)) => {
                // Rename may already expose the new complete snapshot. Reload
                // if possible, then force receipt lookup rather than claiming
                // a committed reply.
                match fs::read(&self.path)
                    .ok()
                    .and_then(|bytes| decode_state(&bytes).ok())
                {
                    Some(state) => self.state = state,
                    None => self.availability_uncertain = true,
                }
                Err(SettingsError::OutcomeUncertain)
            }
        }
    }

    fn persist(
        &self,
        state: &PersistedState,
        #[cfg(test)] crash_at: Option<CrashPoint>,
        #[cfg(not(test))] _crash_at: Option<()>,
    ) -> Result<(), PersistFailure> {
        let bytes = serde_json::to_vec(state).map_err(|error| {
            PersistFailure::BeforeRename(io::Error::new(io::ErrorKind::InvalidData, error))
        })?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent).map_err(PersistFailure::BeforeRename)?;
        let temp_path = self.temp_path();

        #[cfg(test)]
        if crash_at == Some(CrashPoint::BeforeWrite) {
            return Err(PersistFailure::SimulatedCrash);
        }

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(&temp_path)
            .map_err(PersistFailure::BeforeRename)?;
        if let Err(error) = file.write_all(&bytes) {
            let _ = fs::remove_file(&temp_path);
            return Err(PersistFailure::BeforeRename(error));
        }

        #[cfg(test)]
        if crash_at == Some(CrashPoint::AfterTempWrite) {
            return Err(PersistFailure::SimulatedCrash);
        }

        if let Err(error) = file.sync_all() {
            let _ = fs::remove_file(&temp_path);
            return Err(PersistFailure::BeforeRename(error));
        }

        #[cfg(test)]
        if crash_at == Some(CrashPoint::AfterTempFlushBeforeRename) {
            return Err(PersistFailure::SimulatedCrash);
        }

        drop(file);
        fs::rename(&temp_path, &self.path).map_err(PersistFailure::BeforeRename)?;
        #[cfg(test)]
        if crash_at == Some(CrashPoint::AfterRenameBeforeDirectorySync) {
            return Err(PersistFailure::AfterRename(io::Error::other(
                "injected directory sync failure",
            )));
        }
        let directory = File::open(parent).map_err(PersistFailure::AfterRename)?;
        directory.sync_all().map_err(PersistFailure::AfterRename)?;

        #[cfg(test)]
        if crash_at == Some(CrashPoint::AfterDurableRenameBeforeReply) {
            return Err(PersistFailure::SimulatedCrash);
        }
        Ok(())
    }

    fn temp_path(&self) -> PathBuf {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("settings-state");
        self.path.with_file_name(format!(
            ".{file_name}.tmp-{}-{sequence}",
            std::process::id()
        ))
    }
}

fn authorize(binding: &HostBinding) -> Result<(), SettingsError> {
    if binding.settings_capability_authorized {
        Ok(())
    } else {
        Err(SettingsError::Unauthorized)
    }
}

fn valid_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ID_BYTES || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b'-')
    })
}

fn decode_state(bytes: &[u8]) -> Result<PersistedState, SettingsError> {
    let state: PersistedState =
        serde_json::from_slice(bytes).map_err(|_| SettingsError::CorruptState)?;
    if state.format != STATE_FORMAT
        || state.receipts.len() > MAX_RECEIPTS
        || state.settings.values().any(|setting| setting.revision == 0)
        || state.receipts.iter().any(|(scope, receipt)| {
            scope.app_id != receipt.app_id
                || scope.namespace != receipt.namespace
                || scope.request_id != receipt.request_id
                || receipt.revision == 0
        })
    {
        return Err(SettingsError::CorruptState);
    }
    Ok(state)
}

#[derive(Debug)]
#[allow(dead_code)]
enum PersistFailure {
    BeforeRename(io::Error),
    AfterRename(io::Error),
    SimulatedCrash,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashPoint {
    BeforeWrite,
    AfterTempWrite,
    AfterTempFlushBeforeRename,
    AfterRenameBeforeDirectorySync,
    AfterDurableRenameBeforeReply,
}

#[cfg(test)]
impl PrivateSettingsStore {
    fn put_with_crash(
        &mut self,
        binding: &HostBinding,
        request: &PutRequest,
        crash_at: CrashPoint,
    ) -> Result<CommitReceipt, SettingsError> {
        self.put_inner(binding, request, Some(crash_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "ozmad-settings-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    fn binding(
        app: &str,
        namespace: &str,
        instance: &str,
        max_value: usize,
        max_total: usize,
    ) -> HostBinding {
        HostBinding::from_trusted_host(
            app,
            namespace,
            instance,
            ManifestSettingsLimits {
                max_value_bytes: max_value,
                max_total_bytes: Some(max_total),
            },
            &[SETTINGS_CAPABILITY.to_owned()],
            true,
        )
        .unwrap()
    }

    fn request(id: &str, key: &str, value: Value, expected_revision: u64) -> PutRequest {
        PutRequest {
            request_id: id.into(),
            key: key.into(),
            value,
            expected_revision,
        }
    }

    #[test]
    fn same_namespace_isolated_by_app_and_survives_same_app_instance_update() {
        let dir = temp_dir("isolation");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let app_a = binding("app.a", "shared", "instance-a", 256, 1024);
        let app_b = binding("app.b", "shared", "instance-b", 256, 1024);
        store
            .put(&app_a, &request("write-a", "theme", json!("dark"), 0))
            .unwrap();
        store
            .put(&app_b, &request("write-b", "theme", json!("light"), 0))
            .unwrap();
        assert_eq!(store.get(&app_a, "theme").unwrap().value, json!("dark"));
        assert_eq!(store.get(&app_b, "theme").unwrap().value, json!("light"));

        let same_app_updated = binding("app.a", "shared", "instance-a2", 256, 1024);
        assert_eq!(
            store.get(&same_app_updated, "theme").unwrap().value,
            json!("dark")
        );
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn idempotent_replay_precedes_revision_comparison_and_conflicting_reuse_fails() {
        let dir = temp_dir("replay");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let app = binding("app.one", "settings", "instance-1", 256, 1024);
        let original = request("request-1", "theme", json!("dark"), 0);
        let receipt = store.put(&app, &original).unwrap();
        assert_eq!(receipt.revision, 1);
        assert_eq!(store.put(&app, &original).unwrap(), receipt);

        let conflict = request("request-1", "theme", json!("light"), 0);
        assert_eq!(store.put(&app, &conflict), Err(SettingsError::Conflict));
        assert_eq!(store.get(&app, "theme").unwrap().value, json!("dark"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn idempotent_replay_precedes_new_value_quota_checks() {
        let dir = temp_dir("replay-quota");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let app = binding("app.one", "settings", "instance-1", 256, 1024);
        let write = request("write-1", "theme", json!("dark"), 0);
        let receipt = store.put(&app, &write).unwrap();
        let current_manifest_limits = binding("app.one", "settings", "instance-1", 1, 1);
        assert_eq!(store.put(&current_manifest_limits, &write), Ok(receipt));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn json_null_is_a_committed_value() {
        let dir = temp_dir("null");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let app = binding("app.one", "settings", "instance-1", 256, 1024);
        store
            .put(&app, &request("null-write", "nullable", Value::Null, 0))
            .unwrap();
        assert_eq!(store.get(&app, "nullable").unwrap().value, Value::Null);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn value_and_aggregate_quotas_reject_without_partial_change() {
        let dir = temp_dir("quota");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let app = binding("app.one", "settings", "instance-1", 5, 9);
        assert_eq!(
            store.put(&app, &request("too-big", "a", json!("123456"), 0)),
            Err(SettingsError::ResourceExhausted)
        );
        store
            .put(&app, &request("first", "a", json!("1"), 0))
            .unwrap();
        // key+serialized value bytes: `a` + `"1"` is 4; `b` + `"123"` is 6.
        assert_eq!(
            store.put(&app, &request("aggregate", "b", json!("123"), 0)),
            Err(SettingsError::ResourceExhausted)
        );
        assert_eq!(store.get(&app, "a").unwrap().value, json!("1"));
        assert_eq!(store.get(&app, "b"), Err(SettingsError::NotFound));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn receipt_capacity_fails_closed_without_evicting_exact_replay_history() {
        let dir = temp_dir("receipt-capacity");
        let path = dir.join("settings.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        for index in 0..MAX_RECEIPTS {
            let request_id = format!("receipt-{index}");
            let scope = ReceiptScope {
                app_id: "app.a".into(),
                namespace: "private".into(),
                request_id: request_id.clone(),
            };
            store.state.receipts.insert(
                scope,
                StoredReceipt {
                    request_id,
                    app_id: "app.a".into(),
                    namespace: "private".into(),
                    instance_id: "instance-a".into(),
                    key: "theme".into(),
                    value: json!("dark"),
                    expected_revision: 0,
                    revision: 1,
                },
            );
        }
        let binding = binding("app.a", "private", "instance-a", 128, 1024);
        assert_eq!(
            store.put(&binding, &request("new-request", "theme", json!("dark"), 0)),
            Err(SettingsError::ResourceExhausted)
        );
        assert_eq!(
            store.put(&binding, &request("receipt-0", "theme", json!("dark"), 0)),
            Ok(CommitReceipt {
                request_id: "receipt-0".into(),
                revision: 1,
            })
        );
        assert_eq!(store.state.receipts.len(), MAX_RECEIPTS);
        let encoded = serde_json::to_vec(&store.state).unwrap();
        assert_eq!(decode_state(&encoded).unwrap(), store.state);

        store.state.receipts.insert(
            ReceiptScope {
                app_id: "app.a".into(),
                namespace: "private".into(),
                request_id: "overflow".into(),
            },
            StoredReceipt {
                request_id: "overflow".into(),
                app_id: "app.a".into(),
                namespace: "private".into(),
                instance_id: "instance-a".into(),
                key: "theme".into(),
                value: json!("dark"),
                expected_revision: 0,
                revision: 1,
            },
        );
        let encoded = serde_json::to_vec(&store.state).unwrap();
        assert_eq!(decode_state(&encoded), Err(SettingsError::CorruptState));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn persistence_reopen_and_lost_reply_receipt_lookup() {
        let dir = temp_dir("reopen");
        let path = dir.join("state.json");
        let app = binding("app.one", "settings", "instance-1", 256, 1024);
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let receipt = store
            .put(&app, &request("write-lost", "theme", json!("dark"), 0))
            .unwrap();
        drop(store); // stand-in for host process restart after durable reply loss
        let store = PrivateSettingsStore::open(&path).unwrap();
        assert_eq!(store.lookup(&app, "write-lost"), Ok(receipt));
        assert_eq!(store.get(&app, "theme").unwrap().value, json!("dark"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn lookup_requires_same_authorized_instance_continuity() {
        let dir = temp_dir("continuity");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let original = binding("app.one", "settings", "instance-1", 256, 1024);
        store
            .put(&original, &request("write-1", "theme", json!("dark"), 0))
            .unwrap();
        let different = binding("app.one", "settings", "instance-2", 256, 1024);
        assert_eq!(
            store.lookup(&different, "write-1"),
            Err(SettingsError::OutcomeUncertain)
        );
        let unproven_same = HostBinding::from_trusted_host(
            "app.one",
            "settings",
            "instance-1",
            ManifestSettingsLimits {
                max_value_bytes: 256,
                max_total_bytes: Some(1024),
            },
            &[SETTINGS_CAPABILITY.into()],
            false,
        )
        .unwrap();
        assert_eq!(
            store.lookup(&unproven_same, "write-1"),
            Err(SettingsError::OutcomeUncertain)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_receipt_with_incomplete_history_is_uncertain() {
        let dir = temp_dir("incomplete");
        let path = dir.join("state.json");
        let app = binding("app.one", "settings", "instance-1", 256, 1024);
        let state = PersistedState {
            receipt_history_complete: false,
            ..PersistedState::default()
        };
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        assert_eq!(
            store.lookup(&app, "unknown-write"),
            Err(SettingsError::OutcomeUncertain)
        );
        assert_eq!(
            store.put(&app, &request("new-write", "theme", json!("dark"), 0)),
            Err(SettingsError::OutcomeUncertain)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unauthorized_binding_has_no_side_effect() {
        let dir = temp_dir("unauthorized");
        let path = dir.join("state.json");
        let mut store = PrivateSettingsStore::open(&path).unwrap();
        let app = HostBinding::from_trusted_host(
            "app.one",
            "settings",
            "instance-1",
            ManifestSettingsLimits {
                max_value_bytes: 256,
                max_total_bytes: Some(1024),
            },
            &[],
            true,
        )
        .unwrap();
        assert_eq!(
            store.put(&app, &request("write-1", "theme", json!("dark"), 0)),
            Err(SettingsError::Unauthorized)
        );
        assert!(!path.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_state_fails_closed() {
        let dir = temp_dir("corrupt");
        let path = dir.join("state.json");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, b"{broken").unwrap();
        assert_eq!(
            PrivateSettingsStore::open(&path).err(),
            Some(SettingsError::CorruptState)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn injected_crashes_preserve_complete_snapshots_and_receipts() {
        let points = [
            CrashPoint::BeforeWrite,
            CrashPoint::AfterTempWrite,
            CrashPoint::AfterTempFlushBeforeRename,
            CrashPoint::AfterRenameBeforeDirectorySync,
            CrashPoint::AfterDurableRenameBeforeReply,
        ];
        for point in points {
            let dir = temp_dir(&format!("crash-{point:?}"));
            let path = dir.join("state.json");
            let app = binding("app.one", "settings", "instance-1", 256, 1024);
            let mut store = PrivateSettingsStore::open(&path).unwrap();
            let result = store.put_with_crash(
                &app,
                &request("crash-write", "theme", json!("dark"), 0),
                point,
            );
            assert_eq!(result, Err(SettingsError::OutcomeUncertain));
            drop(store); // discard process memory and reopen the atomic snapshot
            let reopened = PrivateSettingsStore::open(&path).unwrap();
            match point {
                CrashPoint::AfterRenameBeforeDirectorySync
                | CrashPoint::AfterDurableRenameBeforeReply => {
                    assert_eq!(
                        reopened.lookup(&app, "crash-write"),
                        Ok(CommitReceipt {
                            request_id: "crash-write".into(),
                            revision: 1,
                        })
                    );
                    assert_eq!(reopened.get(&app, "theme").unwrap().value, json!("dark"));
                }
                _ => {
                    assert_eq!(
                        reopened.lookup(&app, "crash-write"),
                        Err(SettingsError::NotFound)
                    );
                    assert_eq!(reopened.get(&app, "theme"), Err(SettingsError::NotFound));
                }
            }
            let _ = fs::remove_dir_all(dir);
        }
    }
}
