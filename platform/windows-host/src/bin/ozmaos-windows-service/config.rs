#[cfg(windows)]
mod config_impl {
    use std::collections::BTreeSet;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use serde::Deserialize;
    use std::time::Duration;

    const MAX_SERVICE_CONFIG_BYTES: u64 = 1024 * 1024;
    const MAX_LAUNCH_ENTRIES: usize = 4096;
    const MAX_LAUNCH_ARGUMENTS: usize = 128;
    const MAX_LAUNCH_ARGUMENT_BYTES: usize = 32 * 1024;
    const MIN_JOB_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_JOB_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    const MAX_JOB_PROCESSES: u32 = 1024;
    const MAX_ACTIVE_WORKLOADS: u32 = 4096;
    const MAX_TIMEOUT_MILLIS: u64 = 5 * 60 * 1000;
    const MAX_STATUS_SOURCE_AGE_MILLIS: u64 = 5 * 60 * 1000;

    fn validate_max_active_workloads(maximum: u32) -> Result<(), &'static str> {
        if !(1..=MAX_ACTIVE_WORKLOADS).contains(&maximum) {
            return Err("max_active_workloads must be between 1 and the workload record capacity");
        }
        Ok(())
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ServiceConfig {
        pub format_version: u32,
        pub service: ServiceSpec,
        pub pipe: PipeSpec,
        pub catalog: CatalogSpec,
        pub trusted_launch_root: PathBuf,
        pub stores: StorePaths,
        pub health: HealthSpec,
        /// Optional, explicitly selected StatusRead source. Omission keeps
        /// StatusRead unavailable in the Core bridge.
        #[serde(default)]
        pub status_source: Option<StatusSourceSpec>,
        pub timeouts: TimeoutSpec,
        /// Host-owned ceiling on concurrently admitted Running workloads.
        /// Lost/uncertain records retain their slot until an authorized Stop
        /// commits; apps cannot select or raise this value.
        pub max_active_workloads: u32,
        pub launches: Vec<LaunchSpec>,
        /// Enables the native private station/desktop experiment. Release
        /// services reject this diagnostic-only setting.
        #[serde(default)]
        pub diagnostic_private_window_objects: bool,
        /// Terminates the debug service at a window object ACE journal fault
        /// cut. This is only for the hosted SCM recovery fixture.
        #[serde(default)]
        pub diagnostic_crash_after_ace_phase: Option<String>,
        /// Terminates the SCM-test service after updating the selected
        /// owner's item head but before committing its OzmaFS receipt
        /// transaction. Accepted only with scm-test-failpoints enabled.
        #[cfg(feature = "scm-test-failpoints")]
        #[serde(default)]
        pub diagnostic_crash_after_ozmafs_item_head: Option<OzmafsCrashTarget>,
        /// Terminates after a signed file-entry mutation writes its entry and
        /// feed but before its exact-replay receipt commits.
        #[cfg(feature = "scm-test-failpoints")]
        #[serde(default)]
        pub diagnostic_crash_after_ozmafs_file_entry_mutation: Option<OzmafsCrashTarget>,
        /// Low logical byte quota for the installed SCM capacity fixture.
        /// This field is absent from normal and release service builds.
        #[cfg(feature = "scm-test-failpoints")]
        #[serde(default)]
        pub diagnostic_ozmafs_logical_payload_limit_bytes: Option<u64>,
        /// Small owner/global file-entry limits for the installed SCM quota
        /// fixture. This field is absent from normal and release service builds.
        #[cfg(feature = "scm-test-failpoints")]
        #[serde(default)]
        pub diagnostic_ozmafs_file_entry_limits: Option<OzmafsFileEntryLimits>,
        /// Enables the host-owned observed-only Dashboard self-workload
        /// fixture. This field is compiled only into SCM test services.
        #[cfg(feature = "scm-test-failpoints")]
        #[serde(default)]
        pub diagnostic_dashboard_self_workload_get: bool,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ServiceSpec {
        pub name: String,
        pub display_name: String,
        pub binary_path: PathBuf,
        pub account: ServiceAccount,
        pub start_type: ServiceStartType,
        pub recovery: RecoverySpec,
    }

    #[cfg(feature = "scm-test-failpoints")]
    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct OzmafsCrashTarget {
        pub owner: String,
        pub item: String,
    }

    #[cfg(feature = "scm-test-failpoints")]
    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct OzmafsFileEntryLimits {
        pub owner_entries: u64,
        pub global_entries: u64,
        pub owner_changes: u64,
        pub global_changes: u64,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RecoverySpec {
        pub reset_period_seconds: u32,
        pub restart_on_non_crash_failures: bool,
        pub actions: Vec<RecoveryActionSpec>,
    }

    #[derive(Clone, Copy, Debug, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum RecoveryAction {
        None,
        Restart,
    }

    #[derive(Clone, Copy, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RecoveryActionSpec {
        pub action: RecoveryAction,
        pub delay_millis: u32,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum ServiceAccount {
        VirtualService,
        ManagedService { account_name: String },
    }

    #[derive(Clone, Copy, Debug, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum ServiceStartType {
        OnDemand,
        AutoStart,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PipeSpec {
        pub name: String,
        pub dacl_sddl: String,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CatalogSpec {
        pub path: PathBuf,
        /// Ed25519 public key, exactly 32 bytes represented by 64 hex characters.
        pub public_key_hex: String,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct StorePaths {
        pub settings_database: PathBuf,
        pub ozmafs_database: PathBuf,
        pub workload_database: PathBuf,
        /// Optional private SQLite log store. Omitting this disables log
        /// routes and preserves the fail-closed default.
        #[serde(default)]
        pub logs_database: Option<PathBuf>,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct HealthSpec {
        pub supervisor_generation: u64,
        pub desired_workloads: u32,
        pub workload_backend: String,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub enum StatusSourceSpec {
        SimulatedDevelopment {
            profile: String,
            generation: u64,
            sequence: u64,
            captured_at_ms: u64,
            flags_v1: u8,
            max_age_ms: u64,
        },
    }

    #[derive(Clone, Copy, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct TimeoutSpec {
        pub startup_millis: u64,
        pub shutdown_millis: u64,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct LaunchSpec {
        pub artifact_sha256: String,
        pub image: PathBuf,
        pub arguments: Vec<String>,
        /// Required in the JSON. `null` explicitly selects the image parent.
        #[serde(deserialize_with = "required_option")]
        pub working_directory: Option<PathBuf>,
        pub resources: ResourceSpec,
    }

    #[derive(Clone, Copy, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ResourceSpec {
        pub cpu_rate_basis_points: u32,
        pub job_memory_limit_bytes: u64,
        pub active_process_limit: u32,
    }

    fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer)
    }

    impl ServiceConfig {
        pub fn load(path: &Path) -> Result<Self, String> {
            if !is_local_absolute_path(path) {
                return Err("configuration path must be an absolute local drive path".into());
            }
            ozmaos_windows_host::validate_trusted_service_file(path)
                .map_err(|error| format!("configuration trust validation failed: {error:?}"))?;
            let metadata = fs::symlink_metadata(path)
                .map_err(|error| format!("cannot inspect configuration file: {error}"))?;
            if !metadata.is_file() || metadata.len() > MAX_SERVICE_CONFIG_BYTES {
                return Err("configuration must be a bounded regular file".into());
            }
            #[cfg(windows)]
            if metadata.file_attributes() & 0x400 != 0 {
                return Err("configuration file cannot be a reparse point".into());
            }
            let file = File::open(path)
                .map_err(|error| format!("cannot open configuration file: {error}"))?;
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            file.take(MAX_SERVICE_CONFIG_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("cannot read configuration file: {error}"))?;
            if bytes.len() as u64 > MAX_SERVICE_CONFIG_BYTES {
                return Err("configuration exceeds the size limit".into());
            }
            let config: Self = serde_json::from_slice(&bytes)
                .map_err(|error| format!("invalid strict service configuration: {error}"))?;
            config.validate()?;
            Ok(config)
        }

        pub fn validate(&self) -> Result<(), String> {
            if self.format_version != 1 {
                return Err("unsupported configuration format_version".into());
            }
            if !cfg!(debug_assertions)
                && matches!(
                    &self.status_source,
                    Some(StatusSourceSpec::SimulatedDevelopment { .. })
                )
            {
                return Err(
                    "simulated StatusRead source is unavailable in release services".into(),
                );
            }
            if self.diagnostic_private_window_objects && !cfg!(debug_assertions) {
                return Err(
                    "diagnostic private window objects are unavailable in release services".into(),
                );
            }
            if let Some(phase) = &self.diagnostic_crash_after_ace_phase {
                if !cfg!(debug_assertions) {
                    return Err(
                        "diagnostic ACE crash cuts are unavailable in release services".into(),
                    );
                }
                if !matches!(phase.as_str(), "pending_persisted" | "dacl_written") {
                    return Err("diagnostic_crash_after_ace_phase must be pending_persisted or dacl_written".into());
                }
            }
            #[cfg(feature = "scm-test-failpoints")]
            if self.diagnostic_dashboard_self_workload_get && !cfg!(debug_assertions) {
                return Err(
                    "development Dashboard self-workload observation is unavailable in release services".into(),
                );
            }
            #[cfg(feature = "scm-test-failpoints")]
            if let Some(target) = &self.diagnostic_crash_after_ozmafs_item_head {
                if !cfg!(debug_assertions) {
                    return Err(
                        "diagnostic OzmaFS crash cuts are unavailable in release services".into(),
                    );
                }
                if [&target.owner, &target.item].iter().any(|value| {
                    value.is_empty()
                        || value.len() > 256
                        || value.contains('\0')
                        || value.chars().any(char::is_control)
                }) {
                    return Err(
                        "diagnostic_crash_after_ozmafs_item_head owner and item must be bounded identifiers".into(),
                    );
                }
            }
            #[cfg(feature = "scm-test-failpoints")]
            if let Some(target) = &self.diagnostic_crash_after_ozmafs_file_entry_mutation {
                if !cfg!(debug_assertions) {
                    return Err("diagnostic file-entry mutation crash cuts are unavailable in release services".into());
                }
                if [&target.owner, &target.item].iter().any(|value| {
                    value.is_empty()
                        || value.len() > 256
                        || value.contains('\0')
                        || value.chars().any(char::is_control)
                }) {
                    return Err("diagnostic file-entry mutation crash target must contain bounded owner and item identifiers".into());
                }
            }
            #[cfg(feature = "scm-test-failpoints")]
            if let Some(limit) = self.diagnostic_ozmafs_logical_payload_limit_bytes {
                if !cfg!(debug_assertions) || limit == 0 || limit > 64 * 1024 * 1024 {
                    return Err("diagnostic OzmaFS logical payload limit is invalid".into());
                }
            }
            #[cfg(feature = "scm-test-failpoints")]
            if let Some(limits) = &self.diagnostic_ozmafs_file_entry_limits {
                if !cfg!(debug_assertions)
                    || limits.owner_entries == 0
                    || limits.global_entries == 0
                    || limits.owner_entries > limits.global_entries
                    || limits.global_entries > 16_384
                    || limits.owner_changes == 0
                    || limits.global_changes == 0
                    || limits.owner_changes > limits.global_changes
                    || limits.global_changes > 65_536
                {
                    return Err("diagnostic OzmaFS file-entry limits are invalid".into());
                }
            }
            if self.service.name.is_empty()
                || self.service.display_name.is_empty()
                || self.service.name.len() > 256
                || self.service.display_name.len() > 256
                || self.service.display_name.contains('\0')
                || !self
                    .service
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return Err(
                    "service name must use bounded ASCII letters, digits, dot, underscore, or hyphen".into(),
                );
            }
            if let ServiceAccount::ManagedService { account_name } = &self.service.account {
                if account_name.is_empty()
                    || account_name.len() > 256
                    || !account_name.ends_with('$')
                    || account_name.contains('\0')
                {
                    return Err(
                        "managed service account must be a bounded account name ending in $".into(),
                    );
                }
            }
            require_local_absolute_file(&self.service.binary_path, "service binary", true)?;
            ozmaos_windows_host::validate_trusted_service_file(&self.service.binary_path)
                .map_err(|error| format!("service binary trust validation failed: {error:?}"))?;
            if self.pipe.name.is_empty()
                || self.pipe.name.len() > 240
                || !self.pipe.name.starts_with(r"\\.\pipe\")
                || self.pipe.name.contains('\0')
                || self.pipe.dacl_sddl.trim().is_empty()
                || self.pipe.dacl_sddl.len() > 16 * 1024
                || self.pipe.dacl_sddl.contains('\0')
            {
                return Err("pipe name and explicit bounded DACL SDDL are required".into());
            }
            require_local_absolute_file(&self.catalog.path, "signed catalog", true)?;
            ozmaos_windows_host::validate_trusted_service_file(&self.catalog.path)
                .map_err(|error| format!("catalog trust validation failed: {error:?}"))?;
            if !valid_hex(&self.catalog.public_key_hex, 64) {
                return Err("catalog public key must be 32 bytes of hexadecimal".into());
            }
            require_local_absolute_dir(&self.trusted_launch_root, "trusted launch root")?;
            require_local_absolute_file(
                &self.stores.settings_database,
                "settings database",
                false,
            )?;
            require_local_absolute_file(&self.stores.ozmafs_database, "OzmaFS database", false)?;
            require_local_absolute_file(
                &self.stores.workload_database,
                "workload database",
                false,
            )?;
            if let Some(path) = &self.stores.logs_database {
                require_local_absolute_file(path, "logs database", false)?;
            }
            let mut store_paths = vec![
                normalized_path_key(&self.stores.settings_database),
                normalized_path_key(&self.stores.ozmafs_database),
                normalized_path_key(&self.stores.workload_database),
            ];
            if let Some(path) = &self.stores.logs_database {
                store_paths.push(normalized_path_key(path));
            }
            if store_paths.iter().collect::<BTreeSet<_>>().len() != store_paths.len() {
                return Err(
                    "settings, OzmaFS, workload, and logs database paths must be distinct".into(),
                );
            }
            if self.health.workload_backend.trim().is_empty()
                || self.health.workload_backend.len() > 128
            {
                return Err("health workload_backend must be explicit and bounded".into());
            }
            if let Some(StatusSourceSpec::SimulatedDevelopment {
                profile,
                generation,
                sequence,
                captured_at_ms,
                flags_v1,
                max_age_ms,
            }) = &self.status_source
            {
                if profile != "org.ozma.indicators/1"
                    || *generation == 0
                    || *sequence == 0
                    || *captured_at_ms == 0
                    || *flags_v1 > 7
                    || *max_age_ms == 0
                    || *max_age_ms > MAX_STATUS_SOURCE_AGE_MILLIS
                {
                    return Err("simulated StatusRead source fields are invalid".into());
                }
            }
            if self.timeouts.startup_millis == 0
                || self.timeouts.shutdown_millis == 0
                || self.timeouts.startup_millis > MAX_TIMEOUT_MILLIS
                || self.timeouts.shutdown_millis > MAX_TIMEOUT_MILLIS
            {
                return Err(
                    "startup and shutdown timeouts must be explicit and at most five minutes"
                        .into(),
                );
            }
            if self.service.recovery.reset_period_seconds > 31 * 24 * 60 * 60
                || self.service.recovery.actions.is_empty()
                || self.service.recovery.actions.len() > 3
                || self.service.recovery.actions.iter().any(|action| {
                    action.delay_millis > Duration::from_secs(60 * 60).as_millis() as u32
                })
            {
                return Err(
                    "recovery policy must contain one to three bounded None/Restart actions".into(),
                );
            }
            if !self.service.recovery.restart_on_non_crash_failures
                || !self
                    .service
                    .recovery
                    .actions
                    .iter()
                    .any(|action| matches!(action.action, RecoveryAction::Restart))
            {
                return Err("recovery policy must restart on non-crash service failures".into());
            }
            validate_max_active_workloads(self.max_active_workloads).map_err(str::to_owned)?;
            if self.launches.is_empty() || self.launches.len() > MAX_LAUNCH_ENTRIES {
                return Err("at least one bounded artifact launch mapping is required".into());
            }
            let mut digests = BTreeSet::new();
            for launch in &self.launches {
                if !valid_hex(&launch.artifact_sha256, 64)
                    || !digests.insert(launch.artifact_sha256.to_ascii_lowercase())
                {
                    return Err("launch artifact digests must be unique SHA-256 values".into());
                }
                require_local_absolute_file(&launch.image, "launch image", true)?;
                ozmaos_windows_host::validate_trusted_service_file(&launch.image)
                    .map_err(|error| format!("launch image trust validation failed: {error:?}"))?;
                if launch.arguments.len() > MAX_LAUNCH_ARGUMENTS
                    || launch.arguments.iter().any(|argument| {
                        argument.len() > MAX_LAUNCH_ARGUMENT_BYTES || argument.contains('\0')
                    })
                {
                    return Err("launch argument list exceeds configured bounds".into());
                }
                if let Some(directory) = &launch.working_directory {
                    require_local_absolute_dir(directory, "working directory")?;
                }
                let resources = launch.resources;
                if !(1..=10_000).contains(&resources.cpu_rate_basis_points)
                    || !(MIN_JOB_MEMORY_BYTES..=MAX_JOB_MEMORY_BYTES)
                        .contains(&resources.job_memory_limit_bytes)
                    || !(1..=MAX_JOB_PROCESSES).contains(&resources.active_process_limit)
                {
                    return Err("launch resource limits are outside supported bounds".into());
                }
            }
            Ok(())
        }

        pub fn timeout_values(&self) -> Result<(std::time::Duration, std::time::Duration), String> {
            let startup = std::time::Duration::from_millis(self.timeouts.startup_millis);
            let shutdown = std::time::Duration::from_millis(self.timeouts.shutdown_millis);
            if startup.is_zero() || shutdown.is_zero() {
                return Err("startup and shutdown timeouts must be nonzero".into());
            }
            Ok((startup, shutdown))
        }
    }

    pub fn is_local_absolute_path(path: &Path) -> bool {
        let units = path.as_os_str().encode_wide().collect::<Vec<_>>();
        units.len() >= 3
            && ((b'a' as u16..=b'z' as u16).contains(&units[0])
                || (b'A' as u16..=b'Z' as u16).contains(&units[0]))
            && units[1] == b':' as u16
            && units[2] == b'\\' as u16
            && path.is_absolute()
            && !path.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
    }

    fn require_local_absolute_file(
        path: &Path,
        label: &str,
        must_exist: bool,
    ) -> Result<(), String> {
        if !is_local_absolute_path(path) {
            return Err(format!("{label} must use an absolute local drive path"));
        }
        if must_exist && !path.is_file() {
            return Err(format!("{label} must exist as a regular file"));
        }
        Ok(())
    }

    fn require_local_absolute_dir(path: &Path, label: &str) -> Result<(), String> {
        if !is_local_absolute_path(path) {
            return Err(format!("{label} must use an absolute local drive path"));
        }
        if !path.is_dir() {
            return Err(format!("{label} must exist as a directory"));
        }
        Ok(())
    }

    fn normalized_path_key(path: &Path) -> String {
        path.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    }

    fn valid_hex(value: &str, expected_len: usize) -> bool {
        value.len() == expected_len && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    #[cfg(test)]
    mod tests {
        use super::{
            validate_max_active_workloads, LaunchSpec, ServiceConfig, StorePaths,
            MAX_ACTIVE_WORKLOADS,
        };
        use std::path::Path;

        const LAUNCH_WITHOUT_WORKDIR: &str = r#"{
            "artifact_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "image":"C:\\app.exe",
            "arguments":[],
            "resources":{"cpu_rate_basis_points":100,"job_memory_limit_bytes":67108864,"active_process_limit":1}
        }"#;

        #[test]
        fn required_working_directory_distinguishes_missing_and_null() {
            let missing = serde_json::from_str::<LaunchSpec>(LAUNCH_WITHOUT_WORKDIR)
                .expect_err("omitted working_directory must be rejected");
            assert!(missing.to_string().contains("working_directory"));

            let explicit_null = LAUNCH_WITHOUT_WORKDIR.replace(
                "\"arguments\":[]",
                "\"arguments\":[],\"working_directory\":null",
            );
            let launch = serde_json::from_str::<LaunchSpec>(&explicit_null)
                .expect("explicit null selects the image parent");
            assert!(launch.working_directory.is_none());
        }

        #[test]
        fn strict_config_and_launch_reject_unknown_fields() {
            let config = serde_json::from_str::<ServiceConfig>(r#"{"unexpected":true}"#)
                .expect_err("unknown top-level fields must be rejected");
            assert!(config.to_string().contains("unexpected"));

            let launch = LAUNCH_WITHOUT_WORKDIR
                .replace("\"arguments\":[]", "\"arguments\":[],\"unexpected\":true");
            let launch = serde_json::from_str::<LaunchSpec>(&launch)
                .expect_err("unknown launch fields must be rejected");
            assert!(launch.to_string().contains("unexpected"));
        }

        #[test]
        fn host_active_workload_limit_is_required_and_bounded() {
            let missing = config("").replace("\"max_active_workloads\":64,", "");
            assert!(serde_json::from_str::<ServiceConfig>(&missing)
                .expect_err("host active workload limit must be explicit")
                .to_string()
                .contains("max_active_workloads"));

            for invalid in [0, 4097] {
                assert!(validate_max_active_workloads(invalid)
                    .expect_err("out-of-range host workload limit must fail")
                    .contains("max_active_workloads"));
            }
            assert!(validate_max_active_workloads(1).is_ok());
            assert!(validate_max_active_workloads(MAX_ACTIVE_WORKLOADS).is_ok());
        }

        #[cfg(not(feature = "scm-test-failpoints"))]
        #[test]
        fn default_service_config_rejects_scm_crash_failpoint_field() {
            let crash_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_crash_after_ozmafs_item_head\":{\"owner\":\"scm-owner\",\"item\":\"scm-entry-a\"}",
            );
            let error = serde_json::from_str::<ServiceConfig>(&crash_config)
                .expect_err("default service builds must reject test-only crash fields");
            assert!(error
                .to_string()
                .contains("diagnostic_crash_after_ozmafs_item_head"));

            let entry_crash_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_crash_after_ozmafs_file_entry_mutation\":{\"owner\":\"scm-owner\",\"item\":\"scm-entry-a\"}",
            );
            let error = serde_json::from_str::<ServiceConfig>(&entry_crash_config)
                .expect_err("default service builds must reject file-entry crash fields");
            assert!(error
                .to_string()
                .contains("diagnostic_crash_after_ozmafs_file_entry_mutation"));

            let quota_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_ozmafs_logical_payload_limit_bytes\":12",
            );
            let error = serde_json::from_str::<ServiceConfig>(&quota_config)
                .expect_err("normal service builds must reject test-only quota fields");
            assert!(error
                .to_string()
                .contains("diagnostic_ozmafs_logical_payload_limit_bytes"));

            let entry_quota_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_ozmafs_file_entry_limits\":{\"owner_entries\":2,\"global_entries\":8,\"owner_changes\":2,\"global_changes\":8}",
            );
            let error = serde_json::from_str::<ServiceConfig>(&entry_quota_config)
                .expect_err("normal service builds must reject test-only file-entry quota fields");
            assert!(error
                .to_string()
                .contains("diagnostic_ozmafs_file_entry_limits"));
        }

        #[cfg(feature = "scm-test-failpoints")]
        #[test]
        fn scm_test_crash_target_is_scoped_to_owner_and_item() {
            let base_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_crash_after_ozmafs_item_head\":{\"owner\":\"scm-owner\",\"item\":\"scm-entry-a\"}",
            );
            let parsed: ServiceConfig = serde_json::from_str(&base_config)
                .expect("feature build parses the explicit scoped SCM failpoint");
            let target = parsed
                .diagnostic_crash_after_ozmafs_item_head
                .expect("SCM target should be selected");
            assert_eq!(target.owner, "scm-owner");
            assert_eq!(target.item, "scm-entry-a");

            let entry_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_crash_after_ozmafs_file_entry_mutation\":{\"owner\":\"scm-owner\",\"item\":\"scm-entry-a\"}",
            );
            let parsed: ServiceConfig = serde_json::from_str(&entry_config)
                .expect("feature build parses scoped file-entry mutation cut");
            let target = parsed
                .diagnostic_crash_after_ozmafs_file_entry_mutation
                .expect("file-entry mutation target should be selected");
            assert_eq!(target.owner, "scm-owner");
            assert_eq!(target.item, "scm-entry-a");
        }

        #[cfg(feature = "scm-test-failpoints")]
        #[test]
        fn scm_test_logical_payload_limit_is_explicit_and_bounded() {
            let config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_ozmafs_logical_payload_limit_bytes\":12",
            );
            let parsed: ServiceConfig = serde_json::from_str(&config)
                .expect("feature build parses explicit low test quota");
            assert_eq!(
                parsed.diagnostic_ozmafs_logical_payload_limit_bytes,
                Some(12)
            );
            assert!(
                parsed.validate().is_err(),
                "empty launch table remains invalid"
            );
        }

        #[cfg(feature = "scm-test-failpoints")]
        #[test]
        fn scm_test_file_entry_limits_are_explicit_and_bounded() {
            let entry_config = config("").replace(
                "\"launches\":[]",
                "\"launches\":[],\"diagnostic_ozmafs_file_entry_limits\":{\"owner_entries\":2,\"global_entries\":8,\"owner_changes\":3,\"global_changes\":12}",
            );
            let parsed: ServiceConfig = serde_json::from_str(&entry_config)
                .expect("feature build parses explicit file-entry quota fixture");
            let limits = parsed
                .diagnostic_ozmafs_file_entry_limits
                .expect("file-entry quota fixture is selected");
            assert_eq!(limits.owner_entries, 2);
            assert_eq!(limits.global_entries, 8);
            assert_eq!(limits.owner_changes, 3);
            assert_eq!(limits.global_changes, 12);

            for invalid in [
                "{\"owner_entries\":0,\"global_entries\":8,\"owner_changes\":3,\"global_changes\":12}",
                "{\"owner_entries\":9,\"global_entries\":8,\"owner_changes\":3,\"global_changes\":12}",
                "{\"owner_entries\":2,\"global_entries\":8,\"owner_changes\":13,\"global_changes\":12}",
                "{\"owner_entries\":2,\"global_entries\":16385,\"owner_changes\":3,\"global_changes\":12}",
            ] {
                let invalid_config = config("").replace(
                    "\"launches\":[]",
                    &format!("\"launches\":[],\"diagnostic_ozmafs_file_entry_limits\":{invalid}"),
                );
                let parsed: ServiceConfig = serde_json::from_str(&invalid_config)
                    .expect("invalid values still have a valid test-only config shape");
                assert!(parsed
                    .validate()
                    .expect_err("unsafe test limits must fail validation")
                    .contains("diagnostic OzmaFS file-entry limits are invalid"));
            }
        }

        #[test]
        fn optional_log_store_preserves_fail_closed_default() {
            let stores = serde_json::from_str::<StorePaths>(
                r#"{"settings_database":"C:\\state\\settings.sqlite","ozmafs_database":"C:\\state\\ozmafs.sqlite","workload_database":"C:\\state\\workload.sqlite"}"#,
            )
            .expect("legacy strict config without a log store remains valid");
            assert!(stores.logs_database.is_none());

            let stores = serde_json::from_str::<StorePaths>(
                r#"{"settings_database":"C:\\state\\settings.sqlite","ozmafs_database":"C:\\state\\ozmafs.sqlite","workload_database":"C:\\state\\workload.sqlite","logs_database":"C:\\state\\logs.sqlite"}"#,
            )
            .expect("explicit log store can be selected");
            assert_eq!(
                stores.logs_database.as_deref(),
                Some(Path::new(r"C:\state\logs.sqlite"))
            );
        }

        fn config(status_source: &str) -> String {
            format!(
                r#"{{
                "format_version":1,
                "service":{{"name":"ozma","display_name":"Ozma","binary_path":"C:\\service.exe","account":{{"kind":"virtual_service"}},"start_type":"on_demand","recovery":{{"reset_period_seconds":60,"restart_on_non_crash_failures":true,"actions":[{{"action":"restart","delay_millis":1000}}]}}}},
                "pipe":{{"name":"\\\\.\\pipe\\ozma","dacl_sddl":"D:P"}},
                "catalog":{{"path":"C:\\catalog.json","public_key_hex":"{}"}},
                "trusted_launch_root":"C:\\launch",
                "stores":{{"settings_database":"C:\\settings.sqlite","ozmafs_database":"C:\\fs.sqlite","workload_database":"C:\\workload.sqlite"}},
                "health":{{"supervisor_generation":1,"desired_workloads":0,"workload_backend":"native_process"}},
                "max_active_workloads":64,
                {status_source}
                "timeouts":{{"startup_millis":1000,"shutdown_millis":1000}},"launches":[]
            }}"#,
                "a".repeat(64)
            )
        }

        #[test]
        fn status_source_is_unavailable_by_default_and_explicit_when_selected() {
            let default_config: ServiceConfig =
                serde_json::from_str(&config("")).expect("omitted status source remains parseable");
            assert!(default_config.status_source.is_none());

            let configured: ServiceConfig = serde_json::from_str(&config(
                "\"status_source\":{\"kind\":\"simulated_development\",\"profile\":\"org.ozma.indicators/1\",\"generation\":7,\"sequence\":11,\"captured_at_ms\":1760000000000,\"flags_v1\":5,\"max_age_ms\":300000},",
            )).expect("explicit development source parses");
            assert!(configured.status_source.is_some());
        }

        #[cfg(not(debug_assertions))]
        #[test]
        fn release_config_rejects_simulated_status_source() {
            let configured: ServiceConfig = serde_json::from_str(&config(
                "\"status_source\":{\"kind\":\"simulated_development\",\"profile\":\"org.ozma.indicators/1\",\"generation\":7,\"sequence\":11,\"captured_at_ms\":1760000000000,\"flags_v1\":5,\"max_age_ms\":300000},",
            ))
            .expect("explicit development source parses before policy validation");
            assert_eq!(
                configured.validate().unwrap_err(),
                "simulated StatusRead source is unavailable in release services"
            );
        }
    }
}

#[cfg(windows)]
pub use config_impl::*;
