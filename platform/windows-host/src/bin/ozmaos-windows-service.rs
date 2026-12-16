//! Development Windows service executable. All authority and policy inputs
//! are selected by an explicit, strict configuration file.

#[cfg(not(windows))]
fn main() {
    eprintln!("ozmaos-windows-service is only available on Windows");
}

#[cfg(windows)]
#[path = "ozmaos-windows-service/config.rs"]
mod config;

#[cfg(windows)]
mod windows_main {
    use super::config::{
        LaunchSpec, RecoveryAction, ServiceAccount, ServiceConfig, ServiceStartType,
        StatusSourceSpec,
    };
    use ed25519_dalek::VerifyingKey;
    use ozmaos_core_runtime_services::{HealthSnapshot, StatusSnapshot};
    use ozmaos_windows_host as service_control;
    use ozmaos_windows_host::{
        serve_core_runtime_listener_concurrent_until_with_exchange_timeout_and_observer,
        CoreServicesRuntimeBridge, NativeProcessLaunch, NativeProcessLaunchRegistry,
        RestrictedWorkloadLaunchToken, ServicePipeSecurity, ServiceStopReason, ServiceStopToken,
        ServiceTimeouts, SignedCatalogSessionAuthority, SqliteWindowsLogBackend, TrustedLaunchRoot,
        WindowsJobResourceLimits, WindowsServiceRuntime,
    };
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
        ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceStartType as ScmStartType, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_DESCRIPTOR;

    const CORE_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
    const CORE_REQUEST_WORKER_LIMIT: usize = 8;

    windows_service::define_windows_service!(ffi_service_main, service_main);

    struct SecurityDescriptorAllocation(*mut core::ffi::c_void);

    // The descriptor is exclusively owned by the runtime worker and is never
    // shared with the SCM control callback.
    unsafe impl Send for SecurityDescriptorAllocation {}

    impl Drop for SecurityDescriptorAllocation {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    struct RunningRuntime {
        config: ServiceConfig,
        authority: Option<SignedCatalogSessionAuthority>,
        bridge: Option<
            CoreServicesRuntimeBridge<
                ozmaos_windows_host::SqlitePrivateSettingsBackend,
                ozmaos_windows_host::SqliteFileEntryReadProvider,
            >,
        >,
        descriptor: Option<SecurityDescriptorAllocation>,
    }

    impl RunningRuntime {
        fn new(config: ServiceConfig) -> Self {
            Self {
                config,
                authority: None,
                bridge: None,
                descriptor: None,
            }
        }

        fn initialize(&mut self) -> Result<(), String> {
            #[cfg(feature = "scm-test-failpoints")]
            if let Some(target) = &self.config.diagnostic_crash_after_ozmafs_item_head {
                // This config field does not exist in default or release builds.
                // The SCM test enables the feature and targets one unique item
                // so unrelated OzmaFS requests cannot trigger the process cut.
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_AT", "item_put_after_head");
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_OWNER", &target.owner);
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_ITEM", &target.item);
                self.startup_stage("ozmafs-test-crash:item_put_after_head:armed");
            }
            #[cfg(feature = "scm-test-failpoints")]
            if let Some(target) = &self
                .config
                .diagnostic_crash_after_ozmafs_file_entry_mutation
            {
                std::env::set_var(
                    "OZMAOS_TEST_OZMAFS_CRASH_AT",
                    "entry_mutation_before_receipt",
                );
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_OWNER", &target.owner);
                std::env::set_var("OZMAOS_TEST_OZMAFS_CRASH_ITEM", &target.item);
                self.startup_stage("ozmafs-test-crash:entry_mutation_before_receipt:armed");
            }
            #[cfg(debug_assertions)]
            self.startup_stage(&format!(
                "ace-journal-crash-hook:{}",
                self.config
                    .diagnostic_crash_after_ace_phase
                    .as_deref()
                    .unwrap_or("disabled")
            ));
            self.startup_stage("catalog:start");
            let key_bytes = decode_hex_32(&self.config.catalog.public_key_hex)?;
            let key = VerifyingKey::from_bytes(&key_bytes)
                .map_err(|error| format!("invalid catalog verifying key: {error}"))?;
            let authority =
                SignedCatalogSessionAuthority::from_signed_file(&self.config.catalog.path, key)
                    .map_err(|_| "signed catalog verification failed".to_owned())?;
            self.startup_stage("catalog:ready");

            self.startup_stage("trusted-launch-root:start");
            let trusted_root_path = self.config.trusted_launch_root.clone();
            self.startup_stage("workload-token:create:start");
            let workload_token =
                RestrictedWorkloadLaunchToken::from_current_process(&self.config.service.name)
                    .map_err(|error| format!("restricted workload token rejected: {error:?}"))?;
            self.startup_stage("workload-token:create:ready");
            let root = match TrustedLaunchRoot::open_with_launch_token_and_observer(
                &trusted_root_path,
                Some(workload_token),
                |stage| self.startup_stage(&format!("trusted-launch-root:{stage}")),
            ) {
                Ok(root) => Arc::new(root),
                Err(error) => {
                    self.startup_stage(&format!("trusted-launch-root:error:{error:?}"));
                    return Err(format!("trusted launch root rejected: {error:?}"));
                }
            };
            self.startup_stage("trusted-launch-root:ready");
            let entries = self
                .config
                .launches
                .iter()
                .map(launch_entry)
                .collect::<Vec<_>>();
            let registry = NativeProcessLaunchRegistry::with_trusted_root(root, entries)
                .with_max_active_workloads(self.config.max_active_workloads as usize);
            #[cfg(debug_assertions)]
            let registry = registry.with_candidate_boundary_probe(
                self.config.pipe.dacl_sddl.clone(),
                self.config.service.name.clone(),
            );
            #[cfg(debug_assertions)]
            let registry = if let Some(phase) = &self.config.diagnostic_crash_after_ace_phase {
                registry.with_ace_journal_crash_probe(phase)
            } else {
                registry
            };
            #[cfg(debug_assertions)]
            let registry = if self.config.diagnostic_private_window_objects {
                registry.with_private_window_objects_probe()
            } else {
                registry
            };
            let health = HealthSnapshot {
                supervisor_generation: self.config.health.supervisor_generation,
                desired_workloads: self.config.health.desired_workloads as usize,
                workload_backend: self.config.health.workload_backend.clone(),
            };
            self.startup_stage("sqlite-composition:start");
            let bridge = CoreServicesRuntimeBridge::open_sqlite_with_native_workloads_and_ozmafs(
                &self.config.stores.settings_database,
                &self.config.stores.ozmafs_database,
                &self.config.stores.workload_database,
                health,
                registry,
            )
            .map_err(|error| format!("Core runtime composition failed: {error:?}"))?;
            #[cfg(feature = "scm-test-failpoints")]
            let bridge = if self.config.diagnostic_dashboard_self_workload_get {
                bridge.with_scm_test_dashboard_self_workload_get()
            } else {
                bridge
            };
            #[cfg(feature = "scm-test-failpoints")]
            let bridge = if let Some(limit_bytes) =
                self.config.diagnostic_ozmafs_logical_payload_limit_bytes
            {
                bridge
                    .with_scm_test_ozmafs_logical_payload_limit(limit_bytes)
                    .map_err(|error| format!("SCM test OzmaFS limit rejected: {error:?}"))?
            } else {
                bridge
            };
            #[cfg(feature = "scm-test-failpoints")]
            let bridge = if let Some(limits) = &self.config.diagnostic_ozmafs_file_entry_limits {
                bridge
                    .with_scm_test_ozmafs_file_entry_limits(
                        limits.owner_entries,
                        limits.global_entries,
                        limits.owner_changes,
                        limits.global_changes,
                    )
                    .map_err(|error| {
                        format!("SCM test OzmaFS file-entry limits rejected: {error:?}")
                    })?
            } else {
                bridge
            };
            let bridge = match &self.config.status_source {
                Some(StatusSourceSpec::SimulatedDevelopment {
                    profile,
                    generation,
                    sequence,
                    captured_at_ms,
                    flags_v1,
                    max_age_ms,
                }) => bridge
                    .with_simulated_status_source(
                        StatusSnapshot {
                            profile: profile.clone(),
                            generation: *generation,
                            sequence: *sequence,
                            captured_at_ms: *captured_at_ms,
                            flags_v1: vec![*flags_v1],
                        },
                        *max_age_ms,
                    )
                    .map_err(|error| format!("configured StatusRead source rejected: {error:?}"))?,
                None => bridge,
            };
            let (bridge, authority) =
                if let Some(logs_database) = self.config.stores.logs_database.as_ref() {
                    self.startup_stage("logs-provider:start");
                    let logs = SqliteWindowsLogBackend::open(logs_database)
                        .map_err(|error| format!("Windows log provider failed: {error:?}"))?;
                    self.startup_stage("logs-provider:ready");
                    (
                        bridge.with_windows_log_backend(logs),
                        authority.with_log_backend_available(true),
                    )
                } else {
                    self.startup_stage("logs-provider:disabled");
                    (bridge, authority)
                };
            self.startup_stage("sqlite-composition:ready");

            self.startup_stage("pipe-security:start");
            let sddl = self
                .config
                .pipe
                .dacl_sddl
                .encode_utf16()
                .chain(Some(0))
                .collect::<Vec<_>>();
            let mut descriptor = null_mut();
            let converted = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            };
            if converted == 0 || descriptor.is_null() {
                return Err("configured pipe DACL SDDL could not be converted".into());
            }
            self.descriptor = Some(SecurityDescriptorAllocation(descriptor));
            self.authority = Some(authority);
            self.bridge = Some(bridge);
            self.startup_stage("pipe-security:ready");
            Ok(())
        }

        fn startup_stage(&self, stage: &str) {
            let path = self
                .config
                .stores
                .workload_database
                .with_extension("startup-trace");
            write_startup_stage(&path, stage);
        }
    }

    impl WindowsServiceRuntime for RunningRuntime {
        fn start(&mut self, stop: ServiceStopToken, deadline: Instant) -> Result<(), String> {
            self.startup_stage("runtime-start:begin");
            if stop.is_stop_requested() || Instant::now() >= deadline {
                return Err("service startup deadline expired".into());
            }
            self.initialize()?;
            self.startup_stage("runtime-start:ready");
            Ok(())
        }

        fn run(&mut self, stop: ServiceStopToken) -> Result<(), String> {
            let trace_path = self
                .config
                .stores
                .workload_database
                .with_extension("startup-trace");
            write_startup_stage(&trace_path, "runtime-run:begin");
            let pipe_name = self.config.pipe.name.clone();
            let authority = self
                .authority
                .as_ref()
                .ok_or("service authority was not initialized")?;
            let bridge = self
                .bridge
                .as_mut()
                .ok_or("Core runtime was not initialized")?;
            let descriptor = self
                .descriptor
                .as_mut()
                .ok_or("pipe descriptor was not initialized")?;
            let raw_descriptor = unsafe { &mut *(descriptor.0 as *mut SECURITY_DESCRIPTOR) };
            let mut security = unsafe { ServicePipeSecurity::from_raw_descriptor(raw_descriptor) }
                .map_err(|error| {
                    write_startup_stage(&trace_path, &format!("pipe-security:error:{error:?}"));
                    format!("configured pipe descriptor rejected: {error:?}")
                })?;
            write_startup_stage(&trace_path, "pipe-security:validated");

            let mut consecutive_accept_timeouts = 0u64;
            while !stop.is_stop_requested() {
                // The listener polls the stop token while it accepts. It keeps
                // serving requests for a long window so a slow authorized
                // exchange cannot block admission of unrelated requests. On
                // stop or deadline, it joins all request workers before
                // returning; shutdown then drains the workload manager.
                let deadline = Instant::now() + Duration::from_secs(24 * 60 * 60);
                serve_core_runtime_listener_concurrent_until_with_exchange_timeout_and_observer(
                    &pipe_name,
                    &mut security,
                    authority,
                    deadline,
                    CORE_REQUEST_TIMEOUT,
                    || stop.is_stop_requested(),
                    bridge,
                    CORE_REQUEST_WORKER_LIMIT,
                    |stage| {
                        let stage = stage.strip_prefix("pipe-listener:").unwrap_or(stage);
                        if stage == "accept-timeout" {
                            consecutive_accept_timeouts =
                                consecutive_accept_timeouts.saturating_add(1);
                            if consecutive_accept_timeouts == 1
                                || consecutive_accept_timeouts % 10 == 0
                            {
                                write_startup_stage(
                                    &trace_path,
                                    &format!(
                                        "pipe-listener:accept-timeout:consecutive={consecutive_accept_timeouts}"
                                    ),
                                );
                            }
                        } else {
                            consecutive_accept_timeouts = 0;
                            write_startup_stage(
                                &trace_path,
                                &format!("pipe-listener:{stage}"),
                            );
                        }
                    },
                )
                .map_err(|error| {
                    write_startup_stage(&trace_path, &format!("core-listener:error:{error:?}"));
                    format!("Core listener failed: {error:?}")
                })?;
            }
            self.startup_stage("runtime-run:stop-observed");
            Ok(())
        }

        fn shutdown(
            &mut self,
            _reason: ServiceStopReason,
            deadline: Instant,
        ) -> Result<(), String> {
            if Instant::now() >= deadline {
                return Err("service shutdown deadline expired".into());
            }
            if let Some(bridge) = self.bridge.as_ref() {
                self.startup_stage("shutdown:workloads:start");
                if let Err(error) = bridge.shutdown_workloads(deadline) {
                    self.startup_stage("shutdown:workloads:failed");
                    return Err(format!("workload shutdown failed: {error}"));
                }
                self.startup_stage("shutdown:workloads:drained");
            }
            if Instant::now() >= deadline {
                self.startup_stage("shutdown:failed:deadline-after-drain");
                return Err("service shutdown deadline expired after workload drain".into());
            }
            self.bridge = None;
            self.startup_stage("shutdown:bridge-dropped");
            self.authority = None;
            self.descriptor = None;
            Ok(())
        }
    }

    fn write_startup_stage(path: &Path, stage: &str) {
        #[cfg(debug_assertions)]
        {
            use std::io::Write;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(file, "{stage}");
            }
        }
        #[cfg(not(debug_assertions))]
        let _ = (path, stage);
    }

    fn launch_entry(spec: &LaunchSpec) -> (String, NativeProcessLaunch) {
        (
            spec.artifact_sha256.to_ascii_lowercase(),
            NativeProcessLaunch {
                image: spec.image.clone(),
                arguments: spec.arguments.iter().map(OsString::from).collect(),
                working_directory: spec.working_directory.clone(),
                resource_limits: WindowsJobResourceLimits {
                    cpu_rate_basis_points: spec.resources.cpu_rate_basis_points,
                    job_memory_limit_bytes: spec.resources.job_memory_limit_bytes,
                    active_process_limit: spec.resources.active_process_limit,
                },
            },
        )
    }

    fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
        if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("catalog key must be exactly 32 bytes of hexadecimal".into());
        }
        let mut output = [0; 32];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| "invalid catalog key hexadecimal".to_owned())?;
        }
        Ok(output)
    }

    fn config_arg(args: &[OsString]) -> Result<PathBuf, String> {
        let mut result = None;
        let mut i = 0;
        while i < args.len() {
            if args[i] == OsStr::new("--config") {
                if result.is_some() || i + 1 >= args.len() {
                    return Err("provide exactly one --config <absolute-path>".into());
                }
                result = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            } else {
                return Err(format!(
                    "unexpected argument: {}",
                    args[i].to_string_lossy()
                ));
            }
        }
        result.ok_or_else(|| "missing --config <absolute-path>".into())
    }

    fn parse_job_keeper_args(args: &[OsString]) -> Result<Option<(usize, usize, usize)>, String> {
        if !args
            .first()
            .is_some_and(|arg| arg == OsStr::new("--job-keeper"))
        {
            return Ok(None);
        }
        if args.len() != 4 {
            return Err("private keeper mode requires exactly three handle values".into());
        }
        let parse_handle = |arg: &OsStr| -> Result<usize, String> {
            let value = arg
                .to_str()
                .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| "private keeper handle must be unsigned decimal".to_owned())?;
            let parsed = value
                .parse::<usize>()
                .map_err(|_| "private keeper handle is out of range".to_owned())?;
            if parsed == 0 {
                return Err("private keeper handle must be nonzero".into());
            }
            Ok(parsed)
        };
        let job = parse_handle(&args[1])?;
        let release = parse_handle(&args[2])?;
        let ready = parse_handle(&args[3])?;
        if job == release || job == ready || release == ready {
            return Err("private keeper handles must be pairwise distinct".into());
        }
        Ok(Some((job, release, ready)))
    }

    fn service_main(args: Vec<OsString>) {
        let result = (|| {
            // SCM service-main arguments are separate from the executable's
            // configured ImagePath arguments. Accept either source while
            // requiring the same explicit --config parameter.
            let process_args = std::env::args_os().skip(1).collect::<Vec<_>>();
            let args = if process_args
                .first()
                .is_some_and(|arg| arg == OsStr::new("--service"))
            {
                &process_args[1..]
            } else {
                args.as_slice()
            };
            let path = config_arg(args)?;
            let config = ServiceConfig::load(&path)?;
            let (startup, shutdown) = config.timeout_values()?;
            let timeouts =
                ServiceTimeouts::new(startup, shutdown).map_err(|error| error.to_string())?;
            let name = OsString::from(&config.service.name);
            let trace_path = config
                .stores
                .workload_database
                .with_extension("startup-trace");
            let result_trace_path = trace_path.clone();
            let observer = move |event: &str| write_startup_stage(&trace_path, event);
            let service_result = service_control::run_service_with_observer(
                &name,
                RunningRuntime::new(config),
                timeouts,
                observer,
            );
            let process_exit_code = if service_result.is_ok() { 0 } else { 1 };
            write_startup_stage(
                &result_trace_path,
                &format!(
                    "service-main:dispatcher-return:result={service_result:?}:process_exit_code={process_exit_code}"
                ),
            );
            service_result.map_err(|error| error.to_string())
        })();
        if let Err(error) = result {
            eprintln!("Windows service failed: {error}");
            std::process::exit(1);
        }
    }

    fn install(config: &ServiceConfig, config_path: &Path) -> Result<(), String> {
        let timeout = config.timeout_values()?.1;
        let current_exe = std::env::current_exe()
            .map_err(|error| format!("cannot resolve current service executable: {error}"))?;
        let configured_exe = std::fs::canonicalize(&config.service.binary_path)
            .map_err(|error| format!("cannot resolve configured service executable: {error}"))?;
        let actual_exe = std::fs::canonicalize(current_exe)
            .map_err(|error| format!("cannot resolve current service executable: {error}"))?;
        if !actual_exe
            .to_string_lossy()
            .eq_ignore_ascii_case(&configured_exe.to_string_lossy())
        {
            return Err("configured service binary must be the running executable".into());
        }
        let launch_arguments = vec![
            OsString::from("--service"),
            OsString::from("--config"),
            config_path.as_os_str().to_owned(),
        ];
        let service_account_name = match &config.service.account {
            ServiceAccount::VirtualService => format!(r"NT SERVICE\{}", config.service.name),
            ServiceAccount::ManagedService { account_name } => account_name.clone(),
        };
        let info = ServiceInfo {
            name: OsString::from(&config.service.name),
            display_name: OsString::from(&config.service.display_name),
            service_type: ServiceType::OWN_PROCESS,
            start_type: match config.service.start_type {
                ServiceStartType::OnDemand => ScmStartType::OnDemand,
                ServiceStartType::AutoStart => ScmStartType::AutoStart,
            },
            error_control: ServiceErrorControl::Normal,
            executable_path: config.service.binary_path.clone(),
            launch_arguments,
            dependencies: vec![],
            account_name: Some(OsString::from(&service_account_name)),
            account_password: None,
        };
        service_control::install_service(&info, None).map_err(|error| error.to_string())?;
        let post_install = (|| {
            configure_recovery(config, &info.name)
                .map_err(|error| format!("recovery policy configuration failed: {error}"))?;
            service_control::provision_trusted_launch_root(
                &config.trusted_launch_root,
                &config.service.name,
                &service_account_name,
            )
            .map_err(|error| format!("trusted launch root provisioning failed: {error:?}"))
        })();
        if let Err(install_error) = post_install {
            return match service_control::remove_service(&info.name, timeout) {
                Ok(()) => Err(format!(
                    "post-install configuration failed; newly installed service was removed: {install_error}"
                )),
                Err(cleanup_error) => Err(format!(
                    "post-install configuration failed: {install_error}; service cleanup also failed: {cleanup_error}"
                )),
            };
        }
        Ok(())
    }

    fn configure_recovery(config: &ServiceConfig, service_name: &OsStr) -> Result<(), String> {
        let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
            .map_err(|error| error.to_string())?;
        let service = manager
            .open_service(
                service_name,
                ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
            )
            .map_err(|error| error.to_string())?;
        let actions = config
            .service
            .recovery
            .actions
            .iter()
            .map(|action| ServiceAction {
                action_type: match action.action {
                    RecoveryAction::None => ServiceActionType::None,
                    RecoveryAction::Restart => ServiceActionType::Restart,
                },
                delay: Duration::from_millis(action.delay_millis as u64),
            })
            .collect();
        service
            .update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(
                    config.service.recovery.reset_period_seconds as u64,
                )),
                // Explicitly clear both potentially dangerous action types.
                reboot_msg: Some(OsString::new()),
                command: Some(OsString::new()),
                actions: Some(actions),
            })
            .map_err(|error| {
                format!(
                    "could not apply SERVICE_CONFIG_FAILURE_ACTIONS recovery policy: {error} (Win32 {:?})",
                    service_error_code(&error)
                )
            })?;
        service
            .set_failure_actions_on_non_crash_failures(
                config.service.recovery.restart_on_non_crash_failures,
            )
            .map_err(|error| {
                format!(
                    "could not apply SERVICE_CONFIG_FAILURE_ACTIONS_FLAG recovery policy: {error} (Win32 {:?})",
                    service_error_code(&error)
                )
            })
    }

    fn service_error_code(error: &windows_service::Error) -> Option<i32> {
        match error {
            windows_service::Error::Winapi(source) => source.raw_os_error(),
            _ => None,
        }
    }

    fn run_cli(args: Vec<OsString>) -> Result<(), String> {
        let mut args = args.into_iter();
        let command = args
            .next()
            .ok_or("expected install/start/restart/stop/remove")?;
        let rest = args.collect::<Vec<_>>();
        let config_path = config_arg(&rest)?;
        let config = ServiceConfig::load(&config_path)?;
        let service_name = OsString::from(&config.service.name);
        let timeout = config.timeout_values()?.1;
        match command.to_string_lossy().as_ref() {
            "install" => install(&config, &config_path),
            "start" => {
                service_control::start_service(&service_name, timeout).map_err(|e| e.to_string())
            }
            "stop" => {
                let trace_path = config
                    .stores
                    .workload_database
                    .with_extension("startup-trace");
                #[cfg(debug_assertions)]
                {
                    write_startup_stage(
                        &trace_path,
                        &format!(
                        "scm-cli-stop:recovery-policy:pid={}:reset_period_seconds={}:restart_on_non_crash_failures={}:actions={:?}",
                        std::process::id(),
                        config.service.recovery.reset_period_seconds,
                        config.service.recovery.restart_on_non_crash_failures,
                        config.service.recovery.actions
                        ),
                    );
                }
                let observer = move |event: &str| {
                    write_startup_stage(&trace_path, event);
                    #[cfg(debug_assertions)]
                    eprintln!("{event}");
                };
                service_control::stop_service_with_observer(&service_name, timeout, observer)
                    .map_err(|e| e.to_string())
            }
            "restart" => {
                service_control::stop_service(&service_name, timeout).map_err(|e| e.to_string())?;
                service_control::start_service(&service_name, timeout).map_err(|e| e.to_string())
            }
            "remove" => {
                service_control::remove_service(&service_name, timeout).map_err(|e| e.to_string())
            }
            _ => Err("expected install/start/restart/stop/remove".into()),
        }
    }

    pub fn main() {
        let args = std::env::args_os().skip(1).collect::<Vec<_>>();
        match parse_job_keeper_args(&args) {
            Ok(Some((job, release, ready))) => {
                if let Err(error) =
                    ozmaos_windows_host::wait_for_job_keeper_release(job, release, ready)
                {
                    eprintln!("private workload keeper failed: {error}");
                    std::process::exit(1);
                }
                return;
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
            Ok(None) => {}
        }
        if args
            .first()
            .is_some_and(|arg| arg == OsStr::new("--service"))
        {
            let rest = args.into_iter().skip(1).collect::<Vec<_>>();
            let config_path = match config_arg(&rest) {
                Ok(path) => path,
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            };
            let config = match ServiceConfig::load(&config_path) {
                Ok(config) => config,
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            };
            if let Err(error) = service_control::start_service_dispatcher(
                OsStr::new(&config.service.name),
                ffi_service_main,
            ) {
                eprintln!("could not enter the Service Control Manager: {error}");
                std::process::exit(1);
            }
        } else if let Err(error) = run_cli(args) {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }

    #[cfg(test)]
    mod keeper_argument_tests {
        use super::parse_job_keeper_args;
        use std::ffi::OsString;

        fn args(values: &[&str]) -> Vec<OsString> {
            values.iter().map(OsString::from).collect()
        }

        #[test]
        fn private_keeper_mode_requires_three_distinct_decimal_handles() {
            assert_eq!(
                parse_job_keeper_args(&args(&["--job-keeper", "123", "456", "789"])).unwrap(),
                Some((123, 456, 789))
            );
            for invalid in [
                vec!["--job-keeper"],
                vec!["--job-keeper", "123"],
                vec!["--job-keeper", "123", "456"],
                vec!["--job-keeper", "123", "456", "789", "extra"],
                vec!["--job-keeper", "0", "456"],
                vec!["--job-keeper", "+123", "456"],
                vec!["--job-keeper", "123", "123", "789"],
                vec!["--job-keeper", "123", "456", "123"],
                vec!["--job-keeper", "123", "456", "456"],
                vec!["--job-keeper", "184467440737095516160", "456", "789"],
            ] {
                assert!(
                    parse_job_keeper_args(&args(&invalid)).is_err(),
                    "{invalid:?}"
                );
            }
            assert_eq!(
                parse_job_keeper_args(&args(&["--service", "--config", "x"])).unwrap(),
                None
            );
        }
    }
}

#[cfg(windows)]
fn main() {
    windows_main::main();
}
