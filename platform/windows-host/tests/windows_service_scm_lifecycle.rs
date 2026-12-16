#![cfg(windows)]
#![recursion_limit = "256"]

//! Opt-in native SCM integration test. It installs only a uniquely named
//! virtual-account service under a private SYSTEM-owned fixture directory.

use ed25519_dalek::{Signer, SigningKey};
use ozmaos_session_contracts::{
    AppSessionContext, ManifestSettingsLimits, SessionLogLimits, SessionSettingsScope,
};
use ozmaos_windows_host::{
    remove_service, stop_service, RestrictedWorkloadLaunchToken, SignedCatalogEntry,
    SignedCatalogPayload,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceFailureResetPeriod, ServiceState,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    GetLengthSid, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes,
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_SUSPENDED, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, STARTUPINFOW,
};

const SERVICE_BINARY: &str = env!("CARGO_BIN_EXE_ozmaos-windows-service");
const JOB_KEEPER_BINARY: &str = env!("CARGO_BIN_EXE_ozmaos-windows-job-keeper");
const WORKLOAD_FIXTURE_SOURCE: &str = include_str!("fixtures/windows_workload_fixture.c");
const SCM_TEST_RECOVERY_DELAY: Duration = Duration::from_secs(60 * 60);
const SCM_TEST_STOP_START_WINDOW: Duration = Duration::from_secs(20 * 60);
const LEGACY_LOG_RECEIPT_CAP: i64 = 4096;
const SETTINGS_RECEIPT_CAPACITY: u64 = 4096;
const WORKLOAD_RECEIPT_CAPACITY: u64 = 4096;
const WORKLOAD_RECORD_CAPACITY: u64 = 4096;
const WORKLOAD_RECORD_CAP_SEED_PREFIX: &str = "scm-record-cap-seed-";
const SCM_OZMAFS_ITEM_CAPACITY: u64 = 2048;
const SCM_OZMAFS_ITEM_CAP_SEED_PREFIX: &str = "scm-item-cap-2c6-seed-";
const SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM: &str = "scm-item-cap-2c6-replay";
const SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM: &str = "scm-item-cap-2c6-overflow";
const SCM_OZMAFS_RECEIPT_CAPACITY: u64 = 4096;
const SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX: &str = "scm-ozmafs-receipt-cap-2c6-seed-";
const SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM: &str = "scm-ozmafs-receipt-cap-2c6-replay";
const SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM: &str = "scm-ozmafs-receipt-cap-2c6-overflow";
const SCM_OZMAFS_BYTE_CAP_ITEM: &str = "scm-byte-capacity-item";
const SCM_FILE_ENTRY_OWNER: &str = "windows-scm-integration-owner";
const SCM_DASHBOARD_FOREIGN_OWNER: &str = "windows-dashboard-foreign-owner";
const SCM_FILE_ENTRY_A_PATH: &str = "/scm/a";
const SCM_FILE_ENTRY_B_PATH: &str = "/scm/b";
const SCM_FILE_ENTRY_A_ITEM: &str = "scm-entry-a";
const SCM_FILE_ENTRY_B_ITEM: &str = "scm-entry-b";
const ACL_SCRIPT: &str = r#"
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][string]$ServiceName,
    [Parameter(Mandatory=$true)][string]$WorkloadSid,
    [switch]$AfterInstall
)
$ErrorActionPreference = 'Stop'
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$admins = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$service = $null
if ($AfterInstall) {
    $service = [System.Security.Principal.NTAccount]::new("NT SERVICE\$ServiceName").Translate([System.Security.Principal.SecurityIdentifier])
}

function Set-FixtureAcl([string]$Path, [bool]$Directory, [System.Security.AccessControl.FileSystemRights]$ServiceRights, [string]$WorkloadRights = '', [bool]$WorkloadInherit = $false) {
    [Console]::Out.WriteLine("acl:fixture:begin:$Path")
    [Console]::Out.Flush()
    if ($Directory) {
        $acl = [System.Security.AccessControl.DirectorySecurity]::new()
        $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        $acl = [System.Security.AccessControl.FileSecurity]::new()
        $inheritance = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($system)
    foreach ($identity in @($system, $admins)) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $identity,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    if ($null -ne $service) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $service,
            $ServiceRights,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    if (![string]::IsNullOrEmpty($WorkloadRights)) {
        $workloadAccess = [Enum]::Parse([System.Security.AccessControl.FileSystemRights], $WorkloadRights)
        $workloadSidValue = [System.Security.Principal.SecurityIdentifier]::new($WorkloadSid)
        $workloadInheritance = [System.Security.AccessControl.InheritanceFlags]::None
        if ($Directory -and $WorkloadInherit) {
            $workloadInheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        }
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $workloadSidValue,
            $workloadAccess,
            $workloadInheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    [Console]::Out.WriteLine("acl:fixture:done:$Path")
    [Console]::Out.Flush()
}

$read = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
$modify = [System.Security.AccessControl.FileSystemRights]::Modify
Set-FixtureAcl $Root $true $read 'Traverse, ReadAttributes'
Set-FixtureAcl (Join-Path $Root 'bin') $true $read
Set-FixtureAcl (Join-Path $Root 'control') $true $read
Set-FixtureAcl (Join-Path $Root 'state') $true $modify
foreach ($leaf in @(
    (Join-Path $Root 'bin\ozmaos-windows-service.exe'),
    (Join-Path $Root 'bin\ozmaos-windows-job-keeper.exe'),
    (Join-Path $Root 'control\service.json'),
    (Join-Path $Root 'control\catalog.json')
)) {
    Set-FixtureAcl $leaf $false $read
}
Set-FixtureAcl (Join-Path $Root 'launch\workload-fixture.exe') $false $read 'ReadAndExecute'
if ($AfterInstall) {
    $launchPath = Join-Path $Root 'launch'
    $launchAcl = Get-Acl -LiteralPath $launchPath
    $ownerSid = $launchAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $daclProtected = $launchAcl.AreAccessRulesProtected
    $rules = $launchAcl.GetAccessRules(
        $true,
        $true,
        [System.Security.Principal.SecurityIdentifier]
    )
    $serviceRequired = [int][System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    $serviceReadExecute = $false
    $workloadRequired = [int]([System.Security.AccessControl.FileSystemRights]::Traverse -bor [System.Security.AccessControl.FileSystemRights]::ReadAttributes)
    $workloadTraverseReadAttributes = $false
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $rights = [int]$rule.FileSystemRights
        if ($rule.IdentityReference.Value -eq $service.Value -and ($rights -band $serviceRequired) -eq $serviceRequired) {
            $serviceReadExecute = $true
        }
        if ($rule.IdentityReference.Value -eq $WorkloadSid -and ($rights -band $workloadRequired) -eq $workloadRequired -and $rule.InheritanceFlags -eq [System.Security.AccessControl.InheritanceFlags]::None) {
            $workloadTraverseReadAttributes = $true
        }
    }
    if ($ownerSid -ne 'S-1-5-18' -or !$daclProtected -or !$serviceReadExecute -or !$workloadTraverseReadAttributes) {
        throw "trusted launch root ACL rejected: owner=$ownerSid protected=$daclProtected service_read_execute=$serviceReadExecute workload_traverse_read_attributes=$workloadTraverseReadAttributes"
    }
    [PSCustomObject]@{
        owner_sid = $ownerSid
        dacl_protected = $daclProtected
        service_sid = $service.Value
        service_read_execute = $serviceReadExecute
        workload_sid = $WorkloadSid
        workload_traverse_read_attributes = $workloadTraverseReadAttributes
    } | ConvertTo-Json -Compress | ForEach-Object { "launch_root_acl=$($_)" }
}
"service_sid=$($service.Value)"
"workload_sid=$WorkloadSid"
"service_identity=$($service.Value)"
"acl_root=$Root"
"#;

#[derive(Default)]
struct Evidence {
    cases: serde_json::Map<String, Value>,
    deferred: Vec<String>,
    fixture_root: Option<String>,
    service_name: Option<String>,
    os_build: Option<String>,
    service_binary_sha256: Option<String>,
    job_keeper_binary_sha256: Option<String>,
    launch_artifact_sha256: Option<String>,
    catalog_sha256: Option<String>,
    config_sha256: Option<String>,
    cleanup: Option<String>,
    current_stage: Option<String>,
    failure_stage: Option<String>,
    stages: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedLaunchRootAclEvidence {
    owner_sid: String,
    dacl_protected: bool,
    service_sid: String,
    service_read_execute: bool,
    workload_sid: String,
    workload_traverse_read_attributes: bool,
}

struct ServiceAclSetupEvidence {
    service_sid: String,
    trusted_launch_root: TrustedLaunchRootAclEvidence,
}

struct FileEntryServiceRouteState {
    owner: String,
    service_pid_before: u32,
    entry_a_id: u64,
    entry_b_id: u64,
    entry_a_revision: u64,
    entry_b_revision: u64,
    lookup: Value,
    feed_first: Value,
    snapshot_first: Value,
}

struct Fixture {
    root: PathBuf,
    service_name: OsString,
    service_exe: PathBuf,
    config_path: PathBuf,
    pipe_name: String,
    client_sid: String,
    artifact_sha256: String,
    installed_or_attempted: bool,
    dashboard_service_session: Option<DashboardServiceSession>,
    status_captured_at_ms: Option<u64>,
}

struct DashboardServiceSession {
    child_process: Handle,
    child_thread: Handle,
    identity: ClientIdentity,
    app_id: String,
    package_digest: String,
    manifest_source: String,
    deployment_source: String,
    runtime_manifest_path: String,
    manifest_sha256: String,
    deployment_sha256: String,
    runtime_manifest_sha256: String,
    runtime_manifest: Value,
    executable_sha256: String,
    settings_namespace: String,
    settings_max_value_bytes: usize,
    log_limits: SessionLogLimits,
    required_capabilities: Vec<String>,
    selected_optional_capabilities: Vec<String>,
    granted_capabilities: Vec<String>,
    allowed_operations: Vec<u32>,
    catalog_entry: SignedCatalogEntry,
    original_catalog: Vec<u8>,
    file_entry_entries: Vec<(u64, u64)>,
    exit_code: Option<u32>,
}

struct DashboardChildGuard {
    process: Handle,
    thread: Handle,
    completed: bool,
}

impl Drop for DashboardChildGuard {
    fn drop(&mut self) {
        if !self.completed {
            unsafe {
                TerminateProcess(self.process.0, 0xe200071c);
                WaitForSingleObject(self.process.0, 5_000);
            }
        }
    }
}

impl DashboardServiceSession {
    fn resume_and_wait(&mut self) -> Result<u32, String> {
        if unsafe { ResumeThread(self.child_thread.0) } == u32::MAX {
            return Err(last_error("resume manifest-bound Dashboard child"));
        }
        let wait = unsafe { WaitForSingleObject(self.child_process.0, 30_000) };
        if wait != WAIT_OBJECT_0 {
            unsafe {
                TerminateProcess(self.child_process.0, 0xe2000719);
                WaitForSingleObject(self.child_process.0, 5_000);
            }
            return Err(format!(
                "manifest-bound Dashboard did not finish its service smoke within 30 seconds: {wait}"
            ));
        }
        let mut exit_code = 0;
        if unsafe { GetExitCodeProcess(self.child_process.0, &mut exit_code) } == 0 {
            return Err(last_error("query manifest-bound Dashboard exit code"));
        }
        if exit_code != 0 {
            return Err(format!(
                "manifest-bound Dashboard service smoke exited with {exit_code}"
            ));
        }
        self.exit_code = Some(exit_code);
        Ok(exit_code)
    }
}

impl Fixture {
    fn cleanup(&mut self) -> Result<(), String> {
        if let Some(dashboard) = self.dashboard_service_session.as_mut() {
            if dashboard.exit_code.is_none() {
                unsafe {
                    TerminateProcess(dashboard.child_process.0, 0xe200071a);
                    WaitForSingleObject(dashboard.child_process.0, 5_000);
                }
                dashboard.exit_code = Some(0xe200071a);
            }
        }
        if self.installed_or_attempted && service_exists(&self.service_name) {
            let timeout = Duration::from_secs(20);
            if let Err(error) = stop_service(&self.service_name, timeout) {
                if service_exists(&self.service_name) {
                    return Err(format!("SCM stop failed: {error}"));
                }
            }
            if let Err(error) = remove_service(&self.service_name, timeout) {
                if service_exists(&self.service_name) {
                    return Err(format!("SCM remove failed: {error}"));
                }
            }
        }
        if !service_exists(&self.service_name) {
            self.installed_or_attempted = false;
        } else {
            return Err("SCM service still exists after cleanup".into());
        }
        if self.root.exists() {
            match fs::remove_dir_all(&self.root) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("could not remove fixture directory: {error}")),
            }
        }
        if self.root.exists() {
            return Err("fixture directory still exists after cleanup".into());
        }
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

#[test]
fn workload_fixture_child_mode_uses_an_exact_quoted_command_line_argument() {
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("GetCommandLineW"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("next_argument_matches"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("L\"--child\""));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("\\\" --child"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("text[slashes] == L'\"'"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("slashes / 2"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("(slashes & 1) != 0"));
    assert!(!WORKLOAD_FIXTURE_SOURCE.contains("OZMAOS_WORKLOAD_FIXTURE_CHILD"));
    assert!(!WORKLOAD_FIXTURE_SOURCE.contains("GetEnvironmentVariableW"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("CREATE_UNICODE_ENVIRONMENT"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("GetEnvironmentStringsW"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("FreeEnvironmentStringsW"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("copy_environment_block"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("volatile wchar_t *destination"));
    assert!(!WORKLOAD_FIXTURE_SOURCE.contains("CREATE_NO_WINDOW"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("WaitForSingleObject(child.hProcess, 250)"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("0xe4000000"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("ExitProcess(0xe2000000"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("--probe-write="));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("--probe-rename="));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("ERROR_ACCESS_DENIED"));
    assert!(WORKLOAD_FIXTURE_SOURCE.contains("MoveFileW(state_rename_source"));
}

#[test]
fn scm_fixture_leaves_trusted_launch_root_acl_to_service_install() {
    assert!(!ACL_SCRIPT.contains("Set-FixtureAcl (Join-Path $Root 'launch')"));
    assert!(ACL_SCRIPT.contains("Set-FixtureAcl (Join-Path $Root 'launch\\workload-fixture.exe')"));
    assert!(ACL_SCRIPT.contains("Get-Acl -LiteralPath $launchPath"));
    assert!(ACL_SCRIPT.contains("$ownerSid -ne 'S-1-5-18'"));
    assert!(ACL_SCRIPT.contains("$daclProtected"));
    assert!(ACL_SCRIPT.contains("$serviceReadExecute"));
    assert!(ACL_SCRIPT.contains("$workloadTraverseReadAttributes"));
    assert!(ACL_SCRIPT.contains("launch_root_acl="));
}

#[test]
fn native_scm_lifecycle_settings_and_ozmafs_survive_restart() {
    if std::env::var_os("OZMA_RUN_WINDOWS_SCM_INTEGRATION").as_deref() != Some(OsStr::new("1")) {
        eprintln!(
            "SCM integration skipped; set OZMA_RUN_WINDOWS_SCM_INTEGRATION=1 on an elevated Windows runner"
        );
        return;
    }

    let mut evidence = Evidence::default();
    evidence.deferred.extend([
        "full provider suite and workload concurrency/retention limits".to_owned(),
        "Windows edition-specific qualification beyond the recorded runner".to_owned(),
        "power-loss durability and SQLite sidecar identity against trusted directory writers"
            .to_owned(),
    ]);
    let diagnostic_private_window_objects =
        std::env::var_os("OZMA_DIAGNOSTIC_PRIVATE_WINDOW_OBJECTS").as_deref()
            == Some(OsStr::new("1"));
    if diagnostic_private_window_objects {
        evidence.cases.insert(
            "window_object_lifecycle".into(),
            json!("deferred: private object lifecycle not reached"),
        );
    } else {
        evidence.deferred.push(
            "private WindowStation/Desktop cleanup experiment (not enabled in this run)".into(),
        );
    }
    for case in [
        "fixture_and_signed_catalog",
        "dashboard_service_session",
        "status_read_authorization",
        "status_read_unavailable_source",
        "dashboard_service_restart_replay",
        "install",
        "service_account_acl_setup",
        "start_and_running",
        "pipe_settings_and_ozmafs_put",
        "file_entry_service_restart",
        "file_entry_mutation_receipts",
        "ozmafs_item_create_interrupted_write_recovery",
        "file_entry_interrupted_write_recovery",
        "file_entry_cursor_authorization",
        "stale_peer_authorization",
        "workload_submit_running",
        "sqlite_sidecar_path_acl",
        "workload_overlap_lifecycle",
        "workload_active_admission_capacity",
        "workload_recovery_lost_stop",
        "workload_resource_limits",
        "restart_and_durable_replay",
        "crash_recovery",
        "workload_stop_receipt_capacity",
        "workload_record_capacity",
        "ozmafs_logical_byte_capacity",
        "ozmafs_revision_capacity",
        "ace_journal_crash_recovery",
        "stop",
        "remove",
        "cleanup",
    ] {
        evidence
            .cases
            .insert(case.to_owned(), json!("deferred: not reached"));
    }
    set_stage(&mut evidence, "runner_metadata");
    evidence.os_build = windows_os_build().ok();
    let mut fixture = None;
    let mut file_entry_route_state = None;
    let result = (|| -> Result<(), String> {
        set_stage(&mut evidence, "create_fixture");
        create_fixture(
            &mut evidence,
            &mut fixture,
            diagnostic_private_window_objects,
        )?;
        let fixture = fixture.as_mut().expect("fixture was just installed");
        evidence
            .cases
            .insert("fixture_and_signed_catalog".into(), json!("exercised"));

        fixture.installed_or_attempted = true;
        set_stage(&mut evidence, "install");
        run_service_cli(fixture, "install")?;
        let recovery_policy =
            verify_scm_recovery_actions_are_outside_test_window(&fixture.service_name)?;
        eprintln!("SCM installed recovery policy verified: {recovery_policy}");
        evidence.cases.insert("install".into(), json!("passed"));

        set_stage(&mut evidence, "service_account_acl_setup");
        let service_acl = apply_service_acl(fixture)?;
        evidence.config_sha256 = Some(sha256_file(&fixture.config_path)?);
        evidence.cases.insert(
            "service_account_acl_setup".into(),
            json!({
                "status":"exercised",
                "service_sid":service_acl.service_sid,
                "pipe_server_acl":"explicit",
                "trusted_launch_root":{
                    "owner_sid":service_acl.trusted_launch_root.owner_sid,
                    "dacl_protected":service_acl.trusted_launch_root.dacl_protected,
                    "service_sid":service_acl.trusted_launch_root.service_sid,
                    "service_read_execute":service_acl.trusted_launch_root.service_read_execute,
                    "workload_sid":service_acl.trusted_launch_root.workload_sid,
                    "workload_traverse_read_attributes":service_acl.trusted_launch_root.workload_traverse_read_attributes
                }
            }),
        );

        if fixture.dashboard_service_session.is_some() {
            evidence.catalog_sha256 = Some(install_dashboard_catalog_entry(fixture)?);
        }

        set_stage(&mut evidence, "start_and_running");
        run_service_cli(fixture, "start").map_err(|error| {
            let trace_path = fixture.root.join("state").join("workload.startup-trace");
            let trace = fs::read_to_string(trace_path)
                .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
            format!("{error}; service startup trace: {trace:?}; SCM status: {status}")
        })?;
        let mut first_pid = wait_running(&fixture.service_name, None, Duration::from_secs(45))?;
        evidence.cases.insert(
            "start_and_running".into(),
            json!({"status":"passed","pid":first_pid}),
        );

        if fixture.dashboard_service_session.is_some() {
            set_stage(&mut evidence, "dashboard_file_entry_seed");
            run_service_cli(fixture, "stop")?;
            wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
            let database = fixture.root.join("state/ozmafs.sqlite");
            let dashboard = fixture
                .dashboard_service_session
                .as_mut()
                .expect("Dashboard session was checked above");
            let owner = dashboard.catalog_entry.context.owner.clone();
            let (dashboard_entries, foreign_entries) =
                seed_dashboard_file_entry_items(&database, &owner, SCM_DASHBOARD_FOREIGN_OWNER)?;
            if dashboard_entries.len() != 2
                || foreign_entries.len() != 1
                || dashboard_entries
                    .iter()
                    .any(|(entry_id, revision)| *entry_id == 0 || *revision == 0)
            {
                return Err(format!(
                    "Dashboard file-entry fixture seed was incomplete: owner={dashboard_entries:?}, foreign={foreign_entries:?}"
                ));
            }
            dashboard.file_entry_entries = dashboard_entries.clone();
            run_service_cli(fixture, "start")?;
            first_pid = wait_running(
                &fixture.service_name,
                Some(first_pid),
                Duration::from_secs(45),
            )?;

            set_stage(&mut evidence, "status_read_unauthorized_catalog_denial");
            let status_profile = "org.ozma.indicators/1";
            let denial = pipe_request(
                &fixture.pipe_name,
                "status_read",
                json!({"profile":status_profile}),
            )
            .expect_err("administrative catalog entry lacks StatusRead grant and operation");
            if !denial.contains(r#"{"Err":"denied"}"#) {
                return Err(format!(
                    "ungranted administrative StatusRead must return typed Denied: {denial}"
                ));
            }
            let admin = current_peer()?;
            evidence.cases.insert(
                "status_read_authorization".into(),
                json!({
                    "status":"passed",
                    "caller_pid":admin.pid,
                    "requested_profile":status_profile,
                    "capability":"org.ozma.status.read",
                    "capability_granted":false,
                    "operation":"status_read",
                    "operation_id":30,
                    "operation_allowed":false,
                    "fault":"denied"
                }),
            );

            let ozmafs_database = fixture.root.join("state/ozmafs.sqlite");
            let dashboard_owner = fixture
                .dashboard_service_session
                .as_ref()
                .unwrap()
                .catalog_entry
                .context
                .owner
                .clone();
            let dashboard_rows_before =
                query_scm_file_entry_counts(&ozmafs_database, &dashboard_owner)?;
            let foreign_rows_before =
                query_scm_file_entry_counts(&ozmafs_database, SCM_DASHBOARD_FOREIGN_OWNER)?;
            let exit_code = fixture
                .dashboard_service_session
                .as_mut()
                .expect("Dashboard fixture exists")
                .resume_and_wait()?;
            let dashboard_rows_after =
                query_scm_file_entry_counts(&ozmafs_database, &dashboard_owner)?;
            let foreign_rows_after =
                query_scm_file_entry_counts(&ozmafs_database, SCM_DASHBOARD_FOREIGN_OWNER)?;
            if dashboard_rows_before != dashboard_rows_after
                || foreign_rows_before != foreign_rows_after
            {
                return Err(format!(
                    "manifest-bound Dashboard file-entry reads changed provider rows: dashboard={dashboard_rows_before:?}->{dashboard_rows_after:?}, foreign={foreign_rows_before:?}->{foreign_rows_after:?}"
                ));
            }
            let dashboard = fixture
                .dashboard_service_session
                .as_ref()
                .expect("Dashboard fixture exists");
            evidence.cases.insert("dashboard_service_session".into(), json!({
                "status":"passed",
                "installed_catalog_sha256":evidence.catalog_sha256,
                "manifest_source":dashboard.manifest_source,
                "deployment_source":dashboard.deployment_source,
                "runtime_manifest_path":dashboard.runtime_manifest_path,
                "manifest_sha256":dashboard.manifest_sha256,
                "deployment_sha256":dashboard.deployment_sha256,
                "runtime_manifest_sha256":dashboard.runtime_manifest_sha256,
                "runtime_manifest":dashboard.runtime_manifest,
                "package_digest":dashboard.package_digest,
                "app_id":dashboard.app_id,
                "app_instance":dashboard.catalog_entry.context.app_instance,
                "session":dashboard.catalog_entry.context.session,
                "owner":dashboard.catalog_entry.context.owner,
                "service_pid":first_pid,
                "dashboard_executable_sha256":dashboard.executable_sha256,
                "selected_optional_capabilities":dashboard.selected_optional_capabilities,
                "dashboard_identity":{
                    "pid":dashboard.identity.pid,
                    "process_created_filetime":dashboard.identity.created,
                    "token_user_sid":sid_to_sddl(&dashboard.identity.sid)?,
                    "executable_path":dashboard.identity.image,
                    "executable_sha256":dashboard.executable_sha256
                },
                "administrative_identity":{
                    "pid":unsafe { GetCurrentProcessId() },
                    "process_created_filetime":current_peer()?.created,
                    "token_user_sid":fixture.client_sid,
                    "executable_path":current_peer()?.image,
                    "app_id":"org.ozma.scm-test",
                    "app_instance":"windows-scm-integration-instance",
                    "session":"windows-scm-integration-session",
                    "owner":"windows-scm-integration-owner",
                    "granted_capabilities":[
                        "org.ozma.app.settings.private","org.ozma.fs.read","org.ozma.fs.write",
                        "org.ozma.workload.submit","org.ozma.workload.get","org.ozma.workload.stop",
                        "org.ozma.log.append","org.ozma.log.read"
                    ],
                    "allowed_operations":[2,3,4,5,6,7,8,14,20,21,22,35,36,37,46,47]
                },
                "required_capabilities":dashboard.required_capabilities,
                "granted_capabilities":dashboard.granted_capabilities,
                "allowed_operations":dashboard.allowed_operations,
                "settings":{"namespace":dashboard.settings_namespace,"max_value_bytes":dashboard.settings_max_value_bytes},
                "log_limits":{
                    "max_record_bytes":dashboard.log_limits.max_record_bytes,
                    "max_records_per_minute":dashboard.log_limits.max_records_per_minute,
                    "max_total_bytes_per_minute":dashboard.log_limits.max_total_bytes_per_minute
                },
                "status_snapshot":{
                    "source":"simulated_development",
                    "profile":"org.ozma.indicators/1",
                    "generation":7,
                    "sequence":11,
                    "captured_at_ms":fixture.status_captured_at_ms.ok_or("fixture omitted StatusRead capture timestamp")?,
                    "flags_v1":5,
                    "flags":{"online":true,"muted":false,"charging":true}
                },
                "calls":{
                    "status_read":"passed",
                    "workload_get":"passed",
                    "settings_put":"passed",
                    "settings_get":"passed",
                    "log_append":"passed",
                    "file_entry_lookup":"passed",
                    "file_entry_feed_first_page":"passed",
                    "file_entry_snapshot_first_page":"passed",
                    "file_entry_foreign_lookup":"not_found",
                    "file_entry_foreign_feed_cursor":"invalid_request",
                    "file_entry_foreign_snapshot_cursor":"invalid_request"
                },
                "workload_get_observation":{
                    "source":"scm_test_host_owned_observed_only",
                    "workload_id":"dashboard-self",
                    "desired_phase":"running",
                    "observed_phase":"running",
                    "artifact_sha256":dashboard.executable_sha256,
                    "client_selected_process_fields":false
                },
                "file_entry_reads":{
                    "owner":dashboard.catalog_entry.context.owner,
                    "foreign_owner":SCM_DASHBOARD_FOREIGN_OWNER,
                    "rows_before":{"entries":dashboard_rows_before.0,"changes":dashboard_rows_before.1},
                    "rows_after":{"entries":dashboard_rows_after.0,"changes":dashboard_rows_after.1},
                    "foreign_rows_before":{"entries":foreign_rows_before.0,"changes":foreign_rows_before.1},
                    "foreign_rows_after":{"entries":foreign_rows_after.0,"changes":foreign_rows_after.1},
                    "entries":[
                        {
                            "entry_id":dashboard.file_entry_entries[0].0,
                            "path":"/dashboard/a",
                            "item":"dashboard-file-a",
                            "item_revision":dashboard.file_entry_entries[0].1
                        },
                        {
                            "entry_id":dashboard.file_entry_entries[1].0,
                            "path":"/dashboard/b",
                            "item":"dashboard-file-b",
                            "item_revision":dashboard.file_entry_entries[1].1
                        }
                    ],
                    "lookup":{
                        "entry_id":dashboard.file_entry_entries[0].0,
                        "path":"/dashboard/a",
                        "item":"dashboard-file-a",
                        "item_revision":dashboard.file_entry_entries[0].1
                    },
                    "feed_first":{
                        "watermark":2,
                        "entries":[{
                            "sequence":1,
                            "kind":"created",
                            "entry_id":dashboard.file_entry_entries[0].0,
                            "old_path":null,
                            "path":"/dashboard/a",
                            "item":"dashboard-file-a",
                            "item_revision":dashboard.file_entry_entries[0].1,
                            "replaced_entry_id":null
                        }],
                        "next":{"owner":dashboard.catalog_entry.context.owner,"watermark":2,"after_sequence":1}
                    },
                    "snapshot_first":{
                        "entry_sequence":2,
                        "content_sequence":3,
                        "entries":[{
                            "entry_id":dashboard.file_entry_entries[0].0,
                            "path":"/dashboard/a",
                            "item":"dashboard-file-a",
                            "item_revision":dashboard.file_entry_entries[0].1
                        }],
                        "next":{
                            "owner":dashboard.catalog_entry.context.owner,
                            "entry_sequence":2,
                            "content_sequence":3,
                            "after_path":"/dashboard/a"
                        }
                    },
                    "foreign_path":"/dashboard/foreign",
                    "foreign_lookup_fault":"not_found",
                    "foreign_feed_cursor_fault":"invalid_request",
                    "foreign_snapshot_cursor_fault":"invalid_request"
                },
                "catalog_entry_binding":{
                    "process_id":dashboard.catalog_entry.process_id,
                    "process_created_filetime":dashboard.catalog_entry.process_created_filetime,
                    "token_user_sid_hex":dashboard.catalog_entry.token_user_sid_hex,
                    "executable_path":dashboard.catalog_entry.executable_path,
                    "artifact_sha256":dashboard.catalog_entry.context.artifact_sha256,
                    "app_id":dashboard.catalog_entry.context.settings.as_ref().unwrap().app_id,
                    "app_instance":dashboard.catalog_entry.context.app_instance,
                    "session":dashboard.catalog_entry.context.session,
                    "granted_capabilities":dashboard.catalog_entry.granted_capabilities,
                    "allowed_operations":dashboard.catalog_entry.allowed_operations,
                    "owner":dashboard.catalog_entry.context.owner,
                    "settings":{
                        "namespace":dashboard.catalog_entry.context.settings.as_ref().unwrap().namespace,
                        "max_value_bytes":dashboard.catalog_entry.context.settings.as_ref().unwrap().limits.max_value_bytes
                    },
                    "log_limits":dashboard.catalog_entry.context.session_log_limits.as_ref().unwrap()
                },
                "catalog_entry_bound_to_child": dashboard.catalog_entry.process_id == dashboard.identity.pid
                    && dashboard.catalog_entry.process_created_filetime == dashboard.identity.created
                    && dashboard.catalog_entry.token_user_sid_hex == hex(&dashboard.identity.sid)
                    && dashboard.catalog_entry.executable_path == dashboard.identity.image
                    && dashboard.catalog_entry.context.artifact_sha256.as_deref() == Some(dashboard.executable_sha256.as_str())
                    && dashboard.catalog_entry.context.settings.as_ref().is_some_and(|settings|
                        settings.app_id == dashboard.app_id
                            && settings.namespace == dashboard.settings_namespace
                            && settings.limits.max_value_bytes == dashboard.settings_max_value_bytes)
                    && dashboard.catalog_entry.granted_capabilities == dashboard.granted_capabilities
                    && dashboard.catalog_entry.allowed_operations == dashboard.allowed_operations,
                "child_exit_code":exit_code
            }));
            run_service_cli(fixture, "stop")?;
            wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
            set_stage(&mut evidence, "status_read_unavailable_provider_source");
            let original_config = fs::read(&fixture.config_path).map_err(|error| {
                format!("read service config before unavailable-source case: {error}")
            })?;
            let mut unavailable_config: Value =
                serde_json::from_slice(&original_config).map_err(|error| {
                    format!("parse service config before unavailable-source case: {error}")
                })?;
            if unavailable_config.as_object_mut().is_none()
                || unavailable_config
                    .as_object_mut()
                    .unwrap()
                    .remove("status_source")
                    .is_none()
            {
                return Err(
                    "expected configured optional StatusRead source before unavailable-source case"
                        .into(),
                );
            }
            fs::write(
                &fixture.config_path,
                serde_json::to_vec_pretty(&unavailable_config)
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| format!("write service config without StatusRead source: {error}"))?;
            let catalog_path = PathBuf::from(
                unavailable_config["catalog"]["path"]
                    .as_str()
                    .ok_or("service config omitted catalog path")?,
            );
            let dashboard_entry = fixture
                .dashboard_service_session
                .as_ref()
                .ok_or("Dashboard fixture is missing")?
                .catalog_entry
                .clone();
            let (unavailable_catalog_sha, unavailable_grants, unavailable_operations) =
                install_status_read_authorized_catalog(
                    &catalog_path,
                    &fixture
                        .dashboard_service_session
                        .as_ref()
                        .unwrap()
                        .original_catalog,
                    &dashboard_entry,
                )?;
            run_service_cli(fixture, "start")?;
            let unavailable_pid = wait_running(
                &fixture.service_name,
                Some(first_pid),
                Duration::from_secs(45),
            )?;
            let dashboard_service_pid_before_replay = unavailable_pid;
            let unavailable = pipe_request(
                &fixture.pipe_name,
                "status_read",
                json!({"profile":"org.ozma.indicators/1"}),
            )
            .expect_err("authorized StatusRead without a configured source must be unavailable");
            if !unavailable.contains(r#"{"Err":"unavailable"}"#) {
                return Err(format!(
                    "authorized StatusRead without a source must return typed Unavailable: {unavailable}"
                ));
            }
            let service_state = query_status(&fixture.service_name).map_err(|error| {
                format!("query service state after unavailable StatusRead: {error}")
            })?;
            if service_state.current_state != windows_service::service::ServiceState::Running {
                return Err(format!(
                    "service must remain Running after unavailable StatusRead, got {service_state:?}"
                ));
            }
            evidence.catalog_sha256 = Some(unavailable_catalog_sha.clone());
            evidence.cases.insert(
                "status_read_unavailable_source".into(),
                json!({
                    "status":"passed",
                    "installed_catalog_sha256":unavailable_catalog_sha,
                    "caller_pid":current_peer()?.pid,
                    "requested_profile":"org.ozma.indicators/1",
                    "capability":"org.ozma.status.read",
                    "capability_granted":true,
                    "operation":"status_read",
                    "operation_id":30,
                    "operation_allowed":true,
                    "catalog_entry_granted_capabilities":unavailable_grants,
                    "catalog_entry_allowed_operations":unavailable_operations,
                    "status_source_configured":false,
                    "fallback_used":false,
                    "result":{"Err":"unavailable"},
                    "fault":"unavailable",
                    "service_state":"running",
                    "service_pid":unavailable_pid
                }),
            );
            run_service_cli(fixture, "stop")?;
            wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
            fs::write(&fixture.config_path, &original_config).map_err(|error| {
                format!("restore service config after unavailable-source case: {error}")
            })?;
            evidence.config_sha256 = Some(sha256_file(&fixture.config_path)?);
            evidence.catalog_sha256 = Some(install_dashboard_catalog_variant(
                &catalog_path,
                &fixture
                    .dashboard_service_session
                    .as_ref()
                    .unwrap()
                    .original_catalog,
                &dashboard_entry,
            )?);
            let second = spawn_suspended_dashboard(
                &fixture.root.join("bin/ozma-dashboard.exe"),
                &fixture.pipe_name,
                &fixture.root.join("control/dashboard-runtime-manifest.json"),
                true,
                fixture
                    .status_captured_at_ms
                    .ok_or("fixture omitted StatusRead capture timestamp")?,
                &dashboard_entry.context.owner,
            )?;
            let replay_child = DashboardChildGuard {
                process: Handle(second.0),
                thread: Handle(second.1),
                completed: false,
            };
            let mut replay_entry = dashboard.catalog_entry.clone();
            replay_entry.process_id = second.2.pid;
            replay_entry.process_created_filetime = second.2.created;
            replay_entry.token_user_sid_hex = hex(&second.2.sid);
            replay_entry.executable_path = second.2.image.clone();
            let replay_catalog_sha = install_dashboard_replay_catalog(
                &fixture.config_path,
                &dashboard.original_catalog,
                &replay_entry,
            )?;
            run_service_cli(fixture, "start")?;
            first_pid = wait_running(
                &fixture.service_name,
                Some(first_pid),
                Duration::from_secs(45),
            )?;
            let dashboard_service_pid_after_replay = first_pid;
            if unsafe { ResumeThread(replay_child.thread.0) } == u32::MAX {
                return Err(last_error("resume replay Dashboard child"));
            }
            if unsafe { WaitForSingleObject(replay_child.process.0, 30_000) } != WAIT_OBJECT_0 {
                return Err("replay Dashboard did not finish within 30 seconds".into());
            }
            let mut replay_child = replay_child;
            replay_child.completed = true;
            let mut replay_exit = 0;
            if unsafe { GetExitCodeProcess(replay_child.process.0, &mut replay_exit) } == 0
                || replay_exit != 0
            {
                return Err(format!("replay Dashboard exited with {replay_exit}"));
            }
            let settings_db = fixture.root.join("state/settings.sqlite");
            let settings_request = json!({"key":"dashboard.scm-service","value":"manifest-session","expected_revision":0});
            let settings_request_id = request_id_for("settings_put", &settings_request)?;
            let settings =
                Connection::open_with_flags(&settings_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(|e| format!("open Dashboard settings store: {e}"))?;
            let (settings_rows, setting_value, setting_revision, settings_receipts, stored_settings_request_id): (u64,String,u64,u64,String) = settings.query_row(
                "SELECT (SELECT count(*) FROM private_settings WHERE app_id=?1 AND namespace=?2 AND key='dashboard.scm-service'), (SELECT value_json FROM private_settings WHERE app_id=?1 AND namespace=?2 AND key='dashboard.scm-service'), (SELECT revision FROM private_settings WHERE app_id=?1 AND namespace=?2 AND key='dashboard.scm-service'), (SELECT count(*) FROM private_settings_receipts WHERE app_id=?1 AND namespace=?2 AND app_instance=?3 AND key='dashboard.scm-service'), (SELECT request_id FROM private_settings_receipts WHERE app_id=?1 AND namespace=?2 AND app_instance=?3 AND key='dashboard.scm-service')",
                params![dashboard.app_id, dashboard.settings_namespace, dashboard.catalog_entry.context.app_instance], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))
                .map_err(|e| format!("query Dashboard settings replay: {e}"))?;
            if settings_rows != 1
                || setting_value != "\"manifest-session\""
                || setting_revision != 1
                || settings_receipts != 1
                || stored_settings_request_id != settings_request_id
            {
                return Err(format!(
                    "Dashboard SettingsPut replay did not preserve one original row/receipt: rows={settings_rows}, value={setting_value}, revision={setting_revision}, receipts={settings_receipts}, request_id={stored_settings_request_id}"
                ));
            }
            let service_config: Value = serde_json::from_slice(
                &fs::read(&fixture.config_path).map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
            let logs_db = PathBuf::from(
                service_config["stores"]["logs_database"]
                    .as_str()
                    .ok_or("service config omitted stores.logs_database")?,
            );
            let logs = Connection::open_with_flags(&logs_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("open Dashboard log store: {e}"))?;
            let mut scoped_stream_digest = Sha256::new();
            scoped_stream_digest.update(b"ozma-log-app-stream-v1\0");
            scoped_stream_digest.update(dashboard.catalog_entry.context.app_instance.as_bytes());
            scoped_stream_digest.update([0]);
            scoped_stream_digest.update(b"dashboard-scm");
            let scoped_log_stream = format!("app-{}", hex(&scoped_stream_digest.finalize()));
            let (log_receipts, log_rows, log_request_id, log_sequence, log_digest): (u64,u64,String,u64,String) = logs.query_row(
                "SELECT (SELECT count(*) FROM log_receipts WHERE owner=?1 AND app_instance=?2 AND stream=?3), (SELECT count(*) FROM log_records WHERE owner=?1 AND app_instance=?2 AND stream=?3), (SELECT request_id FROM log_receipts WHERE owner=?1 AND app_instance=?2 AND stream=?3), (SELECT sequence FROM log_receipts WHERE owner=?1 AND app_instance=?2 AND stream=?3), (SELECT digest FROM log_receipts WHERE owner=?1 AND app_instance=?2 AND stream=?3)",
                params![dashboard.catalog_entry.context.owner, dashboard.catalog_entry.context.app_instance, scoped_log_stream], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))
                .map_err(|e| format!("query Dashboard log replay: {e}"))?;
            if log_receipts != 1 || log_rows != 1 {
                return Err(format!(
                    "Dashboard LogAppend replay did not preserve one receipt/row: receipts={log_receipts}, rows={log_rows}"
                ));
            }
            let log_request = json!({"stream":"dashboard-scm","payload":[109,97,110,105,102,101,115,116,45,115,101,115,115,105,111,110]});
            let expected_log_request_id = request_id_for("ozma_log_append", &log_request)?;
            let expected_log_digest = hex(&Sha256::digest(b"manifest-session"));
            if log_request_id != expected_log_request_id
                || log_sequence != 1
                || log_digest != expected_log_digest
            {
                return Err("Dashboard LogAppend replay receipt did not match the original request, sequence, and digest".into());
            }
            if dashboard_service_pid_before_replay == dashboard_service_pid_after_replay
                || replay_entry.context.owner != dashboard.catalog_entry.context.owner
                || replay_entry.context.app_instance != dashboard.catalog_entry.context.app_instance
                || replay_entry.context.session != dashboard.catalog_entry.context.session
            {
                return Err("Dashboard file-entry cursor replay did not preserve its signed session across a service PID change".into());
            }
            evidence.cases.insert("dashboard_service_restart_replay".into(), json!({
                "status":"passed", "installed_catalog_sha256":replay_catalog_sha,
                "app_id":dashboard.app_id,"package_digest":dashboard.package_digest,
                "namespace":dashboard.settings_namespace,"app_instance":dashboard.catalog_entry.context.app_instance,
                "session":dashboard.catalog_entry.context.session,"owner":dashboard.catalog_entry.context.owner,
                "settings_request_id":settings_request_id,"settings_replayed":true,"settings_value":"manifest-session","settings_revision":setting_revision,"settings_receipts":settings_receipts,
                "log_request_id":log_request_id,"log_replayed":true,"log_sequence":log_sequence,"log_digest":log_digest,"log_receipts":log_receipts,"log_rows":log_rows,
                "status_snapshot":{
                    "source":"simulated_development",
                    "profile":"org.ozma.indicators/1",
                    "generation":7,
                    "sequence":11,
                    "captured_at_ms":fixture.status_captured_at_ms.ok_or("fixture omitted StatusRead capture timestamp")?,
                    "flags_v1":5,
                    "flags":{"online":true,"muted":false,"charging":true}
                },
                "calls":{"workload_get":"passed"},
                "workload_get_observation":{
                    "source":"scm_test_host_owned_observed_only",
                    "workload_id":"dashboard-self",
                    "desired_phase":"running",
                    "observed_phase":"running",
                    "artifact_sha256":dashboard.executable_sha256,
                    "client_selected_process_fields":false
                },
                "old_identity":{"pid":dashboard.identity.pid,"process_created_filetime":dashboard.identity.created,"executable_path":dashboard.identity.image,"token_user_sid":sid_to_sddl(&dashboard.identity.sid)?},
                "new_identity":{"pid":second.2.pid,"process_created_filetime":second.2.created,"executable_path":second.2.image,"token_user_sid":sid_to_sddl(&second.2.sid)?},
                "catalog_entry_binding":{
                    "process_id":replay_entry.process_id,
                    "process_created_filetime":replay_entry.process_created_filetime,
                    "token_user_sid_hex":replay_entry.token_user_sid_hex,
                    "executable_path":replay_entry.executable_path,
                    "artifact_sha256":replay_entry.context.artifact_sha256,
                    "app_id":replay_entry.context.settings.as_ref().unwrap().app_id,
                    "app_instance":replay_entry.context.app_instance,
                    "session":replay_entry.context.session,
                    "owner":replay_entry.context.owner,
                    "granted_capabilities":replay_entry.granted_capabilities,
                    "allowed_operations":replay_entry.allowed_operations,
                    "settings":{"namespace":replay_entry.context.settings.as_ref().unwrap().namespace,"max_value_bytes":replay_entry.context.settings.as_ref().unwrap().limits.max_value_bytes},
                    "log_limits":replay_entry.context.session_log_limits.as_ref().unwrap()
                },
                "dashboard_executable_sha256":dashboard.executable_sha256,
                "file_entry_resume":{
                    "owner":dashboard.catalog_entry.context.owner,
                    "app_instance":dashboard.catalog_entry.context.app_instance,
                    "session":dashboard.catalog_entry.context.session,
                    "service_pid_before":dashboard_service_pid_before_replay,
                    "service_pid_after_restart":dashboard_service_pid_after_replay,
                    "owner_continuity":true,
                    "feed_cursor":{"owner":dashboard.catalog_entry.context.owner,"watermark":2,"after_sequence":1},
                    "feed_page":{
                        "watermark":2,
                        "entries":[{
                            "sequence":2,
                            "kind":"created",
                            "entry_id":dashboard.file_entry_entries[1].0,
                            "old_path":null,
                            "path":"/dashboard/b",
                            "item":"dashboard-file-b",
                            "item_revision":dashboard.file_entry_entries[1].1,
                            "replaced_entry_id":null
                        }],
                        "next":null
                    },
                    "snapshot_cursor":{
                        "owner":dashboard.catalog_entry.context.owner,
                        "entry_sequence":2,
                        "content_sequence":3,
                        "after_path":"/dashboard/a"
                    },
                    "snapshot_page":{
                        "entry_sequence":2,
                        "content_sequence":3,
                        "entries":[{
                            "entry_id":dashboard.file_entry_entries[1].0,
                            "path":"/dashboard/b",
                            "item":"dashboard-file-b",
                            "item_revision":dashboard.file_entry_entries[1].1
                        }],
                        "next":null
                    }
                },
                "child_exit_code":replay_exit
            }));
            run_service_cli(fixture, "stop")?;
            restore_dashboard_catalog(fixture)?;
            run_service_cli(fixture, "start")?;
            first_pid = wait_running(
                &fixture.service_name,
                Some(first_pid),
                Duration::from_secs(45),
            )?;
        }

        set_stage(&mut evidence, "pipe_settings_and_ozmafs_put");
        let settings_put = json!({"key":"lifecycle/theme","value":"blue","expected_revision":0});
        let settings_request_id = request_id_for("settings_put", &settings_put)?;
        let (settings_receipt, settings_put_attempts) =
            retry_idempotent_pipe_request_with_attempts(
                &fixture.pipe_name,
                "settings_put",
                settings_put.clone(),
                Duration::from_secs(30),
            )
            .map_err(|error| {
                let trace =
                    fs::read_to_string(fixture.root.join("state").join("workload.startup-trace"))
                        .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
                let status = query_status(&fixture.service_name)
                    .map(|status| format!("{status:?}"))
                    .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
                format!("{error}; service runtime trace: {trace:?}; SCM status: {status}")
            })?;
        expect_revision(&settings_receipt, 1, "initial SettingsPut")?;
        expect_request_id(&settings_receipt, "settings_put", &settings_put)?;
        let item_put =
            json!({"item":"lifecycle/item","bytes":[111,122,109,97],"expected_revision":0});
        let (item_receipt, ozmafs_put_attempts) = retry_idempotent_pipe_request_with_attempts(
            &fixture.pipe_name,
            "ozma_fs_put",
            item_put.clone(),
            Duration::from_secs(30),
        )
        .map_err(|error| {
            let trace =
                fs::read_to_string(fixture.root.join("state").join("workload.startup-trace"))
                    .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
            format!("{error}; service runtime trace: {trace:?}; SCM status: {status}")
        })?;
        expect_revision(&item_receipt, 4, "initial OzmaFsPut")?;
        expect_request_id(&item_receipt, "ozma_fs_put", &item_put)?;
        expect_item_outcome(&item_receipt)?;
        evidence.cases.insert(
            "pipe_settings_and_ozmafs_put".into(),
            json!({
                "status":"passed",
                "settings_put_attempts":settings_put_attempts,
                "ozma_fs_put_attempts":ozmafs_put_attempts,
                "settings_put_request_id":settings_receipt["request_id"],
                "settings_put_revision":settings_receipt["revision"],
                "ozma_fs_put_request_id":item_receipt["request_id"],
                "ozma_fs_put_revision":item_receipt["revision"]
            }),
        );

        set_stage(&mut evidence, "stale_peer_authorization");
        let stale_peer_case = exercise_stale_peer_service_denial(fixture, first_pid)?;
        let stale_peer_restored_pid = stale_peer_case["service_pid_after_catalog_restore"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or("stale-peer service report omitted the restored service PID")?;
        evidence
            .cases
            .insert("stale_peer_authorization".into(), stale_peer_case);

        set_stage(&mut evidence, "file_entry_service_routes_before_restart");
        for (item, bytes) in [
            (SCM_FILE_ENTRY_A_ITEM, b"scm-entry-a".as_slice()),
            (SCM_FILE_ENTRY_B_ITEM, b"scm-entry-b".as_slice()),
        ] {
            let put = pipe_request(
                &fixture.pipe_name,
                "ozma_fs_put",
                json!({
                    "item":item,
                    "bytes":bytes,
                    "expected_revision":0
                }),
            )?;
            if put["revision"]
                .as_u64()
                .is_none_or(|revision| revision == 0)
                || put["outcome"] != "committed"
            {
                return Err(format!(
                    "SCM file-entry item setup failed for {item}: {put}"
                ));
            }
        }
        let ozmafs_database = fixture.root.join("state").join("ozmafs.sqlite");
        let seeded_entry_ids = seed_scm_file_entries(
            &ozmafs_database,
            SCM_FILE_ENTRY_OWNER,
            &[
                (SCM_FILE_ENTRY_A_PATH, SCM_FILE_ENTRY_A_ITEM),
                (SCM_FILE_ENTRY_B_PATH, SCM_FILE_ENTRY_B_ITEM),
            ],
        )?;
        if seeded_entry_ids.len() != 2
            || seeded_entry_ids[0].0 == 0
            || seeded_entry_ids[0].0 >= seeded_entry_ids[1].0
            || seeded_entry_ids[1].0 == 0
            || seeded_entry_ids[0].1 == 0
            || seeded_entry_ids[1].1 == 0
        {
            return Err(format!(
                "SCM file-entry fixture received unexpected entry IDs/revisions: {seeded_entry_ids:?}"
            ));
        }
        let entry_a_id = seeded_entry_ids[0].0;
        let entry_b_id = seeded_entry_ids[1].0;
        let entry_a_revision = seeded_entry_ids[0].1;
        let entry_b_revision = seeded_entry_ids[1].1;
        let service_pid_before_file_entries = query_status(&fixture.service_name)
            .map_err(|error| format!("query service PID before file-entry routes: {error}"))?
            .process_id
            .ok_or("service status omitted PID before file-entry routes")?;
        let file_entry_lookup = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_lookup",
            json!({"path":SCM_FILE_ENTRY_A_PATH}),
        )?;
        if file_entry_lookup
            != json!({
                "entry_id":entry_a_id,
                "path":SCM_FILE_ENTRY_A_PATH,
                "item":SCM_FILE_ENTRY_A_ITEM,
                "item_revision":entry_a_revision
            })
        {
            return Err(format!(
                "SCM file-entry lookup returned unexpected data: {file_entry_lookup}"
            ));
        }
        let feed_first = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":null,"limit":1}),
        )?;
        if feed_first["entries"].as_array().map(Vec::len) != Some(1)
            || feed_first["entries"][0]
                != json!({
                    "sequence":1,
                    "kind":"created",
                    "entry_id":entry_a_id,
                    "old_path":null,
                    "path":SCM_FILE_ENTRY_A_PATH,
                    "item":SCM_FILE_ENTRY_A_ITEM,
                    "item_revision":entry_a_revision,
                    "replaced_entry_id":null
                })
            || feed_first["next"]["owner"] != SCM_FILE_ENTRY_OWNER
            || feed_first["next"]["watermark"] != feed_first["watermark"]
            || feed_first["next"]["after_sequence"] != 1
        {
            return Err(format!(
                "SCM file-entry feed first page was invalid: {feed_first}"
            ));
        }
        let snapshot_first = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":null,"limit":1}),
        )?;
        if snapshot_first["entries"].as_array().map(Vec::len) != Some(1)
            || snapshot_first["entries"][0]
                != json!({
                    "entry_id":entry_a_id,
                    "path":SCM_FILE_ENTRY_A_PATH,
                    "item":SCM_FILE_ENTRY_A_ITEM,
                    "item_revision":entry_a_revision
                })
            || snapshot_first["next"]["owner"] != SCM_FILE_ENTRY_OWNER
            || snapshot_first["next"]["entry_sequence"] != snapshot_first["entry_sequence"]
            || snapshot_first["next"]["content_sequence"] != snapshot_first["content_sequence"]
            || snapshot_first["next"]["after_path"] != SCM_FILE_ENTRY_A_PATH
        {
            return Err(format!(
                "SCM file-entry snapshot first page was invalid: {snapshot_first}"
            ));
        }
        file_entry_route_state = Some(FileEntryServiceRouteState {
            owner: SCM_FILE_ENTRY_OWNER.to_owned(),
            service_pid_before: service_pid_before_file_entries,
            entry_a_id,
            entry_b_id,
            entry_a_revision,
            entry_b_revision,
            lookup: file_entry_lookup,
            feed_first,
            snapshot_first,
        });

        set_stage(&mut evidence, "pipe_windows_logs_append_quota_and_read");
        let log_append = json!({"stream":"stdout","payload":[111,107,49]});
        let migration_request_id = request_id_for("ozma_log_append", &log_append)?;
        let log_receipt = pipe_request(&fixture.pipe_name, "ozma_log_append", log_append.clone())?;
        if log_receipt["sequence"] != 1 || log_receipt["replayed"] != false {
            return Err(format!("unexpected initial log receipt: {log_receipt}"));
        }
        set_stage(&mut evidence, "seed_legacy_log_schema_v1");
        let log_config: Value = serde_json::from_slice(
            &fs::read(&fixture.config_path)
                .map_err(|error| format!("read config for log migration fixture: {error}"))?,
        )
        .map_err(|error| format!("parse config for log migration fixture: {error}"))?;
        let logs_database = PathBuf::from(
            log_config["stores"]["logs_database"]
                .as_str()
                .ok_or("service config omitted stores.logs_database")?,
        );
        let migration_pid_before = query_status(&fixture.service_name)
            .map_err(|error| format!("query service PID before log migration: {error}"))?
            .process_id
            .ok_or("service status omitted PID before log migration")?;
        if migration_pid_before != stale_peer_restored_pid {
            return Err(format!(
                "log migration began in unexpected service process: current={migration_pid_before}, stale-peer-restore={stale_peer_restored_pid}"
            ));
        }
        run_service_cli(fixture, "stop")?;
        let seeded_log_schema = seed_log_schema_v1(&logs_database)?;
        if seeded_log_schema.0 != 2
            || seeded_log_schema.1 != 1
            || seeded_log_schema.2 == 0
            || seeded_log_schema.2 != seeded_log_schema.3
        {
            return Err(format!(
                "unexpected legacy log schema seed: {seeded_log_schema:?}"
            ));
        }
        set_stage(&mut evidence, "migrate_legacy_log_schema_v1");
        run_service_cli(fixture, "start")?;
        let migration_pid_after = wait_running(
            &fixture.service_name,
            Some(migration_pid_before),
            Duration::from_secs(45),
        )?;
        let migrated_log_replay =
            pipe_request(&fixture.pipe_name, "ozma_log_append", log_append.clone())?;
        let migrated_log_head = pipe_request(
            &fixture.pipe_name,
            "ozma_log_head",
            json!({"stream":"stdout"}),
        )?;
        let migrated_log_schema_version = query_log_schema_version(&logs_database)?;
        let migrated_log_receipt_counts = query_log_receipt_counts(&logs_database)?;
        if migrated_log_schema_version != 2
            || migrated_log_replay["sequence"] != log_receipt["sequence"]
            || migrated_log_replay["digest"] != log_receipt["digest"]
            || migrated_log_replay["replayed"] != true
            || migrated_log_head["latest_sequence"] != 1
            || migrated_log_receipt_counts.0 != seeded_log_schema.2
            || migrated_log_receipt_counts.1 != 0
        {
            return Err(format!(
                "legacy log migration did not preserve and replay its receipt: version={migrated_log_schema_version}; replay={migrated_log_replay}; head={migrated_log_head}; receipt_counts={migrated_log_receipt_counts:?}"
            ));
        }
        first_pid = migration_pid_after;
        let second_log_append = json!({"stream":"stdout","payload":[111,107,50]});
        let second_log_receipt =
            pipe_request(&fixture.pipe_name, "ozma_log_append", second_log_append)?;
        if second_log_receipt["sequence"] != 2 {
            return Err(format!(
                "unexpected second log receipt: {second_log_receipt}"
            ));
        }
        let oversized_log_append = json!({"stream":"stdout","payload":[1,2,3,4,5,6,7,8,9]});
        let record_size_error =
            pipe_request(&fixture.pipe_name, "ozma_log_append", oversized_log_append)
                .expect_err("the signed per-record limit must be enforced");
        let byte_limited_append = json!({"stream":"stdout","payload":[1,2,3,4,5]});
        let byte_rate_error =
            pipe_request(&fixture.pipe_name, "ozma_log_append", byte_limited_append)
                .expect_err("the signed per-minute byte limit must be enforced");
        let third_log_append = json!({"stream":"stdout","payload":[111,107,51]});
        let third_log_receipt =
            pipe_request(&fixture.pipe_name, "ozma_log_append", third_log_append)?;
        if third_log_receipt["sequence"] != 3 {
            return Err(format!("unexpected third log receipt: {third_log_receipt}"));
        }
        let sequenced_head = pipe_request(
            &fixture.pipe_name,
            "ozma_log_head",
            json!({"stream":"stdout"}),
        )?;
        if sequenced_head["latest_sequence"] != 3 {
            return Err(format!(
                "unexpected log head before sequenced append: {sequenced_head}"
            ));
        }
        let sequenced_append = json!({
            "stream":"stdout",
            "expected_previous_sequence":3,
            "payload":[77]
        });
        let sequenced_receipt = pipe_request(
            &fixture.pipe_name,
            "ozma_log_append_sequenced",
            sequenced_append.clone(),
        )?;
        if sequenced_receipt["sequence"] != 4 || sequenced_receipt["replayed"] != false {
            return Err(format!(
                "unexpected sequenced log receipt: {sequenced_receipt}"
            ));
        }
        let rate_limited_append = json!({"stream":"stdout","payload":[99]});
        let record_rate_error =
            pipe_request(&fixture.pipe_name, "ozma_log_append", rate_limited_append)
                .expect_err("the signed per-minute record limit must be enforced");
        for (kind, error) in [
            ("record size", &record_size_error),
            ("byte rate", &byte_rate_error),
            ("record rate", &record_rate_error),
        ] {
            if !error.contains("resource_exhausted") {
                return Err(format!(
                    "{kind} log quota returned an unexpected error: {error}"
                ));
            }
        }
        let log_tail = pipe_request(
            &fixture.pipe_name,
            "ozma_log_tail",
            json!({"stream":"stdout","after_sequence":0,"limit":16}),
        )?;
        if log_tail["entries"].as_array().map(Vec::len) != Some(4)
            || log_tail["entries"][0]["payload"] != json!([111, 107, 49])
            || log_tail["entries"][2]["payload"] != json!([111, 107, 51])
            || log_tail["entries"][3]["payload"] != json!([77])
            || log_tail["dropped_records"] != 3
            || log_tail["dropped_bytes"] != 15
        {
            return Err(format!(
                "log tail or quota drop counters are wrong: {log_tail}"
            ));
        }
        let log_export = pipe_request(
            &fixture.pipe_name,
            "ozma_log_export",
            json!({"stream":"stdout","after_sequence":0,"limit":16}),
        )?;
        let exported_ndjson = log_export["ndjson"]
            .as_str()
            .ok_or("log export did not return NDJSON text")?;
        if log_export["records"] != 4
            || log_export["sha256"] != hex(&Sha256::digest(exported_ndjson.as_bytes()))
            || exported_ndjson.lines().count() != 4
        {
            return Err(format!(
                "log export digest or record count is wrong: {log_export}"
            ));
        }
        evidence.cases.insert(
            "pipe_windows_logs".into(),
            json!({
                "status":"passed",
                "provider":"sqlite",
                "durability":"service-restart",
                "append":log_receipt,
                "sequenced_head_before_append":sequenced_head,
                "sequenced_append":sequenced_receipt,
                "quota_errors": {
                    "record_size":record_size_error,
                    "byte_rate":byte_rate_error,
                    "record_rate":record_rate_error
                },
                "dropped_records":log_tail["dropped_records"],
                "dropped_bytes":log_tail["dropped_bytes"],
                "export_sha256":log_export["sha256"],
                "records_after_restart":0,
                "restart_replay":"pending"
            }),
        );

        set_stage(&mut evidence, "workload_submit_running");
        let submit_payload = json!({
            "workload_id":"lifecycle-ping",
            "expected_store_revision":0,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let submitted = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            submit_payload.clone(),
        )
        .map_err(|error| {
            let startup_trace = fs::read_to_string(
                fixture.root.join("state").join("workload.startup-trace"),
            )
            .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let submit_trace = fs::read_to_string(
                fixture.root.join("state").join("workload.submit-trace"),
            )
            .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let get_trace = fs::read_to_string(
                fixture.root.join("state").join("workload.get-trace"),
            )
            .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
            format!(
                "{error}; service startup trace: {startup_trace:?}; workload submit trace: {submit_trace:?}; workload get trace: {get_trace:?}; SCM status: {status}"
            )
        })?;
        if submitted["store_revision"] != 1 || submitted["workload_revision"] != 1 {
            return Err(format!("unexpected WorkloadSubmit receipt: {submitted}"));
        }
        let submit_trace =
            fs::read_to_string(fixture.root.join("state").join("workload.submit-trace"))
                .unwrap_or_default();
        let candidate_sid_probe = json!({
            "raw_trace_lines": submit_trace.lines().collect::<Vec<_>>(),
            "boundary_checks": "diagnostic-only-unqualified",
        });
        evidence.cases.insert(
            "workload_submit_running".into(),
            json!({
                "status":"exercised",
                "store_revision":submitted["store_revision"],
                "workload_revision":submitted["workload_revision"],
                "candidate_sid_probe":candidate_sid_probe
            }),
        );
        let running_workload = wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-ping",
            "running",
            "running",
            Duration::from_secs(30),
        )
        .map_err(|error| {
            let startup_trace = fs::read_to_string(
                fixture.root.join("state").join("workload.startup-trace"),
            )
            .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let submit_trace = fs::read_to_string(
                fixture.root.join("state").join("workload.submit-trace"),
            )
            .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let get_trace = fs::read_to_string(
                fixture.root.join("state").join("workload.get-trace"),
            )
            .unwrap_or_else(|read_error| format!("unavailable: {read_error}"));
            let status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
            format!(
                "{error}; service startup trace: {startup_trace:?}; workload submit trace: {submit_trace:?}; workload get trace: {get_trace:?}; SCM status: {status}"
            )
        })?;
        let state_dir = fixture.root.join("state");
        let sidecar_probe_path = state_dir.join("sqlite-sidecar-probe-wal");
        let sidecar_rename_source = state_dir.join("sqlite-sidecar-probe-existing");
        let sidecar_rename_destination =
            PathBuf::from(format!("{}.moved", sidecar_rename_source.display()));
        for _ in 0..5 {
            if sidecar_probe_path.exists()
                || sidecar_rename_destination.exists()
                || !sidecar_rename_source.is_file()
                || fs::read(&sidecar_rename_source)
                    .map_err(|error| format!("read protected sidecar rename sentinel: {error}"))?
                    != b"protected SQLite sidecar sentinel"
            {
                return Err(
                    "restricted workload changed SQLite state-directory sidecar files".into(),
                );
            }
            let stable_observation = pipe_request(
                &fixture.pipe_name,
                "workload_get",
                json!({"workload_id":"lifecycle-ping"}),
            )?;
            if stable_observation["desired"]["phase"] != "running"
                || stable_observation["observed"]["phase"] != "running"
            {
                return Err(format!(
                    "restricted workload exited instead of reporting sidecar mutations denied: {stable_observation}"
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
        let final_observation = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-ping"}),
        )?;
        if sidecar_probe_path.exists() || sidecar_rename_destination.exists() {
            return Err(
                "restricted workload created or renamed a SQLite sidecar probe file".into(),
            );
        }
        if final_observation["desired"]["phase"] != "running"
            || final_observation["observed"]["phase"] != "running"
            || !sidecar_rename_source.is_file()
            || fs::read(&sidecar_rename_source)
                .map_err(|error| format!("read protected sidecar sentinel after probe: {error}"))?
                != b"protected SQLite sidecar sentinel"
        {
            return Err(format!(
                "restricted workload did not retain its running state and unchanged sidecar sentinel: {final_observation}"
            ));
        }
        evidence.cases.insert(
            "sqlite_sidecar_path_acl".into(),
            json!({
                "status":"passed",
                "probe_path":sidecar_probe_path,
                "rename_source":sidecar_rename_source,
                "rename_destination":sidecar_rename_destination,
                "restricted_workload_create_denied":true,
                "restricted_workload_rename_denied":true,
                "expected_denial":"ERROR_ACCESS_DENIED",
                "source_unchanged":true,
                "destination_absent":true,
                "stable_running_observations":5
            }),
        );
        evidence.cases.insert(
            "workload_submit_running".into(),
            json!({
                "status":"passed",
                "store_revision":running_workload["store_revision"],
                "workload_revision":running_workload["desired"]["revision"],
                "observation":running_workload["observed"]["phase"],
                "candidate_sid_probe":candidate_sid_probe,
            }),
        );

        let overlap_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            json!({
                "workload_id":"lifecycle-overlap",
                "expected_store_revision":1,
                "backend":"native_process",
                "artifact_digest":fixture.artifact_sha256
            }),
        )?;
        if overlap_submit["store_revision"] != 2 || overlap_submit["workload_revision"] != 1 {
            return Err(format!(
                "unexpected overlapping WorkloadSubmit receipt: {overlap_submit}"
            ));
        }
        let overlap_running = wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-overlap",
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        set_stage(&mut evidence, "workload_active_admission_capacity");
        let workload_database = fixture.root.join("state/workload.sqlite");
        let admission_cap_config_sha256 = evidence
            .config_sha256
            .clone()
            .ok_or("SCM report omitted the initial workload-cap config digest")?;
        let capacity_before = query_workload_record_capacity_snapshot(&workload_database)?;
        let active_before = query_active_workload_record_count(&workload_database)?;
        if capacity_before.store_revision != 2 || active_before != 2 {
            return Err(format!(
                "workload admission cap fixture did not reach exactly two active workloads: snapshot={capacity_before:?}; active={active_before}"
            ));
        }
        let overflow_payload = json!({
            "workload_id":"lifecycle-cap-overflow",
            "expected_store_revision":2,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let overflow_request_id = request_id_for("workload_submit", &overflow_payload)?;
        let submit_trace_path = fixture.root.join("state/workload.submit-trace");
        let launch_count_before_denial = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read launch trace before workload-cap denial: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        let denied_service = query_status(&fixture.service_name)
            .map_err(|error| format!("query service before workload-cap denial: {error}"))?;
        let overflow_error = pipe_request(&fixture.pipe_name, "workload_submit", overflow_payload)
            .expect_err("a third Submit at the host-owned active workload cap must fail");
        if !overflow_error.contains(r#"{"Err":"resource_exhausted"}"#) {
            return Err(format!(
                "workload-cap denial returned the wrong typed fault: {overflow_error}"
            ));
        }
        let capacity_after_denial = query_workload_record_capacity_snapshot(&workload_database)?;
        let active_after_denial = query_active_workload_record_count(&workload_database)?;
        let launch_count_after_denial = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read launch trace after workload-cap denial: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        let denied_service_after = query_status(&fixture.service_name)
            .map_err(|error| format!("query service after workload-cap denial: {error}"))?;
        if capacity_after_denial != capacity_before
            || active_after_denial != active_before
            || launch_count_after_denial != launch_count_before_denial
            || denied_service.current_state != ServiceState::Running
            || denied_service.process_id != denied_service_after.process_id
            || denied_service_after.current_state != ServiceState::Running
        {
            return Err(format!(
                "workload-cap denial changed state, launched a process, or interrupted the service: before={capacity_before:?}; after={capacity_after_denial:?}; active={active_after_denial}; launches={launch_count_before_denial}->{launch_count_after_denial}; service={denied_service:?}->{denied_service_after:?}"
            ));
        }
        let overlap_stop = pipe_request(
            &fixture.pipe_name,
            "workload_stop",
            json!({
                "workload_id":"lifecycle-overlap",
                "expected_workload_revision":1
            }),
        )?;
        if overlap_stop["store_revision"] != 3 || overlap_stop["workload_revision"] != 2 {
            return Err(format!(
                "unexpected overlapping WorkloadStop receipt: {overlap_stop}"
            ));
        }
        let active_after_release = query_active_workload_record_count(&workload_database)?;
        let capacity_after_overlap_stop =
            query_workload_record_capacity_snapshot(&workload_database)?;
        if active_after_release != 1 || capacity_after_overlap_stop.store_revision != 3 {
            return Err(format!(
                "a committed Stop did not release exactly one workload slot: stop={overlap_stop}; active_after_stop={active_after_release}; snapshot={capacity_after_overlap_stop:?}"
            ));
        }

        let concurrent_a = json!({
            "workload_id":"lifecycle-cap-race-a",
            "expected_store_revision":3,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let concurrent_b = json!({
            "workload_id":"lifecycle-cap-race-b",
            "expected_store_revision":3,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let concurrent_a_request_id = request_id_for("workload_submit", &concurrent_a)?;
        let concurrent_b_request_id = request_id_for("workload_submit", &concurrent_b)?;
        let pipe_a = fixture.pipe_name.clone();
        let pipe_b = fixture.pipe_name.clone();
        let payload_a = concurrent_a.clone();
        let payload_b = concurrent_b.clone();
        let submit_a = thread::spawn(move || pipe_request(&pipe_a, "workload_submit", payload_a));
        let submit_b = thread::spawn(move || pipe_request(&pipe_b, "workload_submit", payload_b));
        let result_a = submit_a
            .join()
            .map_err(|_| "concurrent workload Submit A panicked".to_owned())?;
        let result_b = submit_b
            .join()
            .map_err(|_| "concurrent workload Submit B panicked".to_owned())?;
        let (winner_id, winner_request_id, winner_receipt, loser_id, loser_request_id, loser_error) =
            match (result_a, result_b) {
                (Ok(receipt), Err(error)) if error.contains(r#"{"Err":"resource_exhausted"}"#) => (
                    "lifecycle-cap-race-a",
                    concurrent_a_request_id,
                    receipt,
                    "lifecycle-cap-race-b",
                    concurrent_b_request_id,
                    error,
                ),
                (Err(error), Ok(receipt)) if error.contains(r#"{"Err":"resource_exhausted"}"#) => (
                    "lifecycle-cap-race-b",
                    concurrent_b_request_id,
                    receipt,
                    "lifecycle-cap-race-a",
                    concurrent_a_request_id,
                    error,
                ),
                (a, b) => {
                    return Err(format!(
                        "concurrent Submit at the active-workload cap must admit exactly one: A={a:?}; B={b:?}"
                    ));
                }
            };
        if winner_receipt["store_revision"] != 4 || winner_receipt["workload_revision"] != 1 {
            return Err(format!(
                "concurrent active-slot winner returned an unexpected receipt: {winner_receipt}"
            ));
        }
        let capacity_after_concurrent_start =
            query_workload_record_capacity_snapshot(&workload_database)?;
        let active_after_concurrent_start = query_active_workload_record_count(&workload_database)?;
        let launch_count_after_concurrent_start = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read launch trace after concurrent Submit: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        if capacity_after_concurrent_start.store_revision != 4
            || capacity_after_concurrent_start.record_count
                != capacity_after_overlap_stop.record_count + 1
            || capacity_after_concurrent_start.receipt_count
                != capacity_after_overlap_stop.receipt_count + 1
            || active_after_concurrent_start != 2
            || launch_count_after_concurrent_start != launch_count_before_denial + 1
            || !workload_record_absent(&workload_database, loser_id, &loser_request_id)?
        {
            return Err(format!(
                "concurrent active-slot admission committed more than one effect or failed to reach capacity: snapshot={capacity_after_concurrent_start:?}; active={active_after_concurrent_start}; launches={launch_count_after_concurrent_start}; loser={loser_id}/{loser_request_id}"
            ));
        }
        let winner_running = wait_workload_phase(
            &fixture.pipe_name,
            winner_id,
            "running",
            "running",
            Duration::from_secs(30),
        )?;

        let after_stop_payload = json!({
            "workload_id":"lifecycle-cap-after-stop",
            "expected_store_revision":4,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let after_stop_request_id = request_id_for("workload_submit", &after_stop_payload)?;
        let stop_pipe = fixture.pipe_name.clone();
        let submit_pipe = fixture.pipe_name.clone();
        let winner_id_owned = winner_id.to_owned();
        let after_stop_payload_race = after_stop_payload.clone();
        let racing_stop = thread::spawn(move || {
            pipe_request(
                &stop_pipe,
                "workload_stop",
                json!({"workload_id":winner_id_owned,"expected_workload_revision":1}),
            )
        });
        let racing_submit = thread::spawn(move || {
            pipe_request(&submit_pipe, "workload_submit", after_stop_payload_race)
        });
        let racing_stop_receipt = racing_stop
            .join()
            .map_err(|_| "Stop-at-cap thread panicked".to_owned())??;
        let stop_race_error = racing_submit
            .join()
            .map_err(|_| "Submit racing the cap-releasing Stop panicked".to_owned())?
            .expect_err("Submit racing Stop must not pass the full-capacity fence");
        if !(stop_race_error.contains(r#"{"Err":"resource_exhausted"}"#)
            || stop_race_error.contains(r#"{"Err":"conflict"}"#))
            || racing_stop_receipt["store_revision"] != 5
            || racing_stop_receipt["workload_revision"] != 2
        {
            return Err(format!(
                "Stop-at-cap race violated capacity or receipt order: stop={racing_stop_receipt}; racing Submit={stop_race_error}"
            ));
        }
        let winner_stopped = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":winner_id}),
        )?;
        let active_after_racing_stop = query_active_workload_record_count(&workload_database)?;
        let launches_after_stop_race = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read launch trace after Stop race: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        if winner_stopped["desired"]["phase"] != "stopped"
            || winner_stopped["observed"]["phase"] != "stopped"
            || active_after_racing_stop != 1
            || launches_after_stop_race != launch_count_after_concurrent_start
            || !workload_record_absent(
                &workload_database,
                "lifecycle-cap-after-stop",
                &after_stop_request_id,
            )?
        {
            return Err(format!(
                "Stop-at-cap race admitted an effect before freeing its slot: state={winner_stopped}; active={active_after_racing_stop}; launches={launches_after_stop_race}; request={after_stop_request_id}"
            ));
        }
        let readmission_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            json!({
                "workload_id":"lifecycle-cap-after-stop",
                "expected_store_revision":5,
                "backend":"native_process",
                "artifact_digest":fixture.artifact_sha256
            }),
        )?;
        if readmission_submit["store_revision"] != 6 || readmission_submit["workload_revision"] != 1
        {
            return Err(format!(
                "released workload slot did not admit exactly one retry: {readmission_submit}"
            ));
        }
        let readmission_running = wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-cap-after-stop",
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        let active_after_readmission = query_active_workload_record_count(&workload_database)?;
        let readmission_stop = pipe_request(
            &fixture.pipe_name,
            "workload_stop",
            json!({
                "workload_id":"lifecycle-cap-after-stop",
                "expected_workload_revision":1
            }),
        )?;
        let readmission_stopped = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-cap-after-stop"}),
        )?;
        let active_after_cleanup = query_active_workload_record_count(&workload_database)?;
        if readmission_stop["store_revision"] != 7
            || readmission_stop["workload_revision"] != 2
            || readmission_stopped["desired"]["phase"] != "stopped"
            || readmission_stopped["observed"]["phase"] != "stopped"
            || active_after_readmission != 2
            || active_after_cleanup != 1
        {
            return Err(format!(
                "readmitted workload did not consume and release one slot: stop={readmission_stop}; state={readmission_stopped}; active_at_cap={active_after_readmission}; active_after_stop={active_after_cleanup}"
            ));
        }
        let original_still_running = wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-ping",
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        evidence.cases.insert(
            "workload_overlap_lifecycle".into(),
            json!({
                "status":"passed",
                "normal_stop": {
                    "overlapping_workloads":2,
                    "stopped_workload":"lifecycle-overlap",
                    "stopped_workload_observation":overlap_running["observed"]["phase"],
                    "surviving_workload":"lifecycle-ping",
                    "surviving_workload_observation":original_still_running["observed"]["phase"]
                }
            }),
        );
        let restored_admission_cap_config_sha256 = set_fixture_max_active_workloads(fixture, 64)?;
        let before_policy_restore_pid = denied_service_after
            .process_id
            .ok_or("service report omitted the pre-policy-restore PID")?;
        run_service_cli(fixture, "restart")?;
        let after_policy_restore_pid = wait_running(
            &fixture.service_name,
            Some(before_policy_restore_pid),
            Duration::from_secs(45),
        )?;
        evidence.config_sha256 = Some(restored_admission_cap_config_sha256.clone());
        evidence.cases.insert(
            "workload_active_admission_capacity".into(),
            json!({
                "status":"passed",
                "policy_origin":"trusted_service_config",
                "max_active_workloads":2,
                "policy_config_sha256":admission_cap_config_sha256,
                "client_selected_limit":false,
                "overflow_request_id":overflow_request_id,
                "overflow_fault":"resource_exhausted",
                "active_records_before_denial":active_before,
                "active_records_after_denial":active_after_denial,
                "state_unchanged_after_denial":capacity_after_denial == capacity_before,
                "receipt_and_store_state_unchanged":capacity_after_denial == capacity_before,
                "launch_count_before_denial":launch_count_before_denial,
                "launch_count_after_denial":launch_count_after_denial,
                "service_pid_before_denial":denied_service.process_id,
                "service_pid_after_denial":denied_service_after.process_id,
                "service_running_after_denial":denied_service_after.current_state == ServiceState::Running,
                "released_workload":"lifecycle-overlap",
                "release_receipt":overlap_stop,
                "active_records_after_release":active_after_release,
                "concurrent_start": {
                    "workload_ids":["lifecycle-cap-race-a","lifecycle-cap-race-b"],
                    "accepted_workload_id":winner_id,
                    "accepted_request_id":winner_request_id,
                    "accepted_receipt":winner_receipt,
                    "accepted_observation":winner_running["observed"]["phase"],
                    "denied_workload_id":loser_id,
                    "denied_request_id":loser_request_id,
                    "denied_fault":"resource_exhausted",
                    "denied_error":loser_error,
                    "denied_record_and_receipt_absent":true,
                    "active_workloads_after_race":active_after_concurrent_start
                },
                "stop_at_capacity_race": {
                    "racing_workload_id":"lifecycle-cap-after-stop",
                    "stop_receipt":racing_stop_receipt,
                    "racing_submit_fault":if stop_race_error.contains("resource_exhausted") { "resource_exhausted" } else { "conflict" },
                    "racing_submit_error":stop_race_error,
                    "record_and_receipt_absent_before_stop_commit":true,
                    "launch_count_after_race":launches_after_stop_race,
                    "launch_count_before_race":launch_count_after_concurrent_start,
                    "active_workloads_after_stop":active_after_racing_stop,
                    "workload_after_stop":winner_stopped
                },
                "replacement_workload":"lifecycle-cap-after-stop",
                "replacement_submit_receipt":readmission_submit,
                "replacement_observation":readmission_running["observed"]["phase"],
                "active_records_at_replacement_cap":active_after_readmission,
                "replacement_stop_receipt":readmission_stop,
                "replacement_final_state":readmission_stopped,
                "active_records_after_cleanup":active_after_cleanup,
                "restored_max_active_workloads":64,
                "restored_policy_config_sha256":restored_admission_cap_config_sha256,
                "service_pid_before_policy_restore":before_policy_restore_pid,
                "service_pid_after_policy_restore":after_policy_restore_pid,
                "service_restart_revalidated_policy":true
            }),
        );
        if diagnostic_private_window_objects {
            let submit_trace = fs::read_to_string(fixture.root.join("state/workload.submit-trace"))
                .unwrap_or_default();
            let object_release = submit_trace
                .lines()
                .find(|line| line.starts_with("stop:private-window-objects:release=passed:"))
                .ok_or_else(|| {
                    format!("private station/desktop cleanup evidence missing from submit trace: {submit_trace:?}")
                })?;
            if !object_release.contains(":station_absent=true:desktop_absent=true") {
                return Err(format!(
                    "private station/desktop cleanup was incomplete: {object_release}"
                ));
            }
            evidence.cases.insert(
                "window_object_lifecycle".into(),
                json!({
                    "status":"passed",
                    "normal_stop": {
                        "overlapping_workloads":2,
                        "stopped_workload":"lifecycle-overlap",
                        "stopped_workload_observation":overlap_running["observed"]["phase"],
                        "surviving_workload":"lifecycle-ping",
                        "surviving_workload_observation":original_still_running["observed"]["phase"],
                        "station_absent":true,
                        "desktop_absent":true,
                        "trace":object_release
                    }
                }),
            );
        }

        set_stage(&mut evidence, "restart_and_durable_replay");
        set_stage(&mut evidence, "restart_service");
        run_service_cli(fixture, "restart")?;
        set_stage(&mut evidence, "restart_wait_for_new_pid");
        let mut restart_pid = wait_running(
            &fixture.service_name,
            Some(first_pid),
            Duration::from_secs(45),
        )?;
        set_stage(&mut evidence, "restart_settings_receipt_replay");
        let replay = pipe_request(&fixture.pipe_name, "settings_put", settings_put.clone())?;
        expect_revision(&replay, 1, "SettingsPut receipt replay after restart")?;
        expect_request_id(&replay, "settings_put", &settings_put)?;
        set_stage(&mut evidence, "restart_ozmafs_receipt_replay");
        let item_replay = pipe_request(&fixture.pipe_name, "ozma_fs_put", item_put.clone())?;
        expect_revision(&item_replay, 4, "OzmaFsPut receipt replay after restart")?;
        expect_request_id(&item_replay, "ozma_fs_put", &item_put)?;
        expect_item_outcome(&item_replay)?;
        set_stage(&mut evidence, "restart_settings_read");
        let setting = pipe_request(
            &fixture.pipe_name,
            "settings_get",
            json!({"key":"lifecycle/theme"}),
        )?;
        if setting["value"] != "blue" || setting["revision"] != 1 {
            return Err(format!("settings did not survive restart: {setting}"));
        }
        set_stage(&mut evidence, "restart_settings_stale_cas_conflict");
        let stale_cas_settings_body = json!({
            "key":"lifecycle/theme",
            "value":"red",
            "expected_revision":0
        });
        let settings_stale_cas_request_id =
            request_id_for("settings_put", &stale_cas_settings_body)?;
        if settings_stale_cas_request_id == settings_request_id {
            return Err("stale-CAS SettingsPut unexpectedly reused the replay request ID".into());
        }
        let settings_stale_cas_error =
            pipe_request(&fixture.pipe_name, "settings_put", stale_cas_settings_body).unwrap_err();
        if !settings_stale_cas_error.contains(r#"{"Err":"conflict"}"#) {
            return Err(format!(
                "stale-CAS SettingsPut did not return a typed conflict after restart: {settings_stale_cas_error}"
            ));
        }
        let setting_after_stale_cas = pipe_request(
            &fixture.pipe_name,
            "settings_get",
            json!({"key":"lifecycle/theme"}),
        )?;
        if setting_after_stale_cas != setting {
            return Err(format!(
                "stale-CAS SettingsPut altered the committed setting: before={setting}; after={setting_after_stale_cas}"
            ));
        }

        set_stage(&mut evidence, "settings_receipt_capacity_stop_and_seed");
        run_service_cli_at_stage(fixture, "stop", "settings_receipt_capacity_stop_and_seed")?;
        let settings_database = fixture.root.join("state/settings.sqlite");
        let settings_capacity = seed_settings_receipts_to_capacity(
            &settings_database,
            "org.ozma.scm-test",
            "org.ozma.scm-test.private",
            "windows-scm-integration-instance",
            &settings_request_id,
            restart_pid,
        )?;
        if settings_capacity.receipt_count_before >= SETTINGS_RECEIPT_CAPACITY {
            return Err(format!(
                "settings receipt table was already at capacity before seeding: {:?}",
                settings_capacity
            ));
        }

        set_stage(&mut evidence, "settings_receipt_capacity_restart");
        run_service_cli_at_stage(fixture, "start", "settings_receipt_capacity_restart")?;
        let settings_capacity_pid_after = wait_running(
            &fixture.service_name,
            Some(restart_pid),
            Duration::from_secs(45),
        )?;
        restart_pid = settings_capacity_pid_after;
        set_stage(&mut evidence, "settings_receipt_capacity_exact_replay");
        let settings_replay_at_capacity =
            pipe_request(&fixture.pipe_name, "settings_put", settings_put.clone())?;
        if settings_replay_at_capacity != replay {
            return Err(format!(
                "exact SettingsPut retry changed at receipt capacity: original={replay}; replay={settings_replay_at_capacity}"
            ));
        }

        set_stage(&mut evidence, "settings_receipt_capacity_new_put_denial");
        let settings_overflow_payload = json!({
            "key":"lifecycle/capacity-overflow",
            "value":"must-not-commit",
            "expected_revision":0
        });
        let settings_overflow_request_id =
            request_id_for("settings_put", &settings_overflow_payload)?;
        if settings_overflow_request_id == settings_request_id {
            return Err(
                "receipt-cap SettingsPut unexpectedly reused the original request ID".into(),
            );
        }
        let settings_overflow_error = pipe_request(
            &fixture.pipe_name,
            "settings_put",
            settings_overflow_payload,
        )
        .expect_err("new SettingsPut must fail at the installed provider receipt cap");
        if !settings_overflow_error.contains(r#"{"Err":"resource_exhausted"}"#) {
            return Err(format!(
                "receipt-cap SettingsPut returned the wrong typed error: {settings_overflow_error}"
            ));
        }
        let settings_after_capacity = read_settings_receipt_capacity_state(
            &settings_database,
            "org.ozma.scm-test",
            "org.ozma.scm-test.private",
            "lifecycle/theme",
            &settings_request_id,
            &settings_overflow_request_id,
        )?;
        if settings_after_capacity.setting_revision != 1
            || settings_after_capacity.setting_value != "\"blue\""
            || settings_after_capacity.receipt_count != SETTINGS_RECEIPT_CAPACITY
            || !settings_after_capacity.original_receipt_present
            || settings_after_capacity.overflow_receipt_present
        {
            return Err(format!(
                "settings receipt cap changed durable state: {settings_after_capacity:?}"
            ));
        }
        let settings_capacity_status = query_status(&fixture.service_name).map_err(|error| {
            format!("query service after Settings receipt-cap requests: {error}")
        })?;
        if settings_capacity_status.current_state != ServiceState::Running
            || settings_capacity_status.process_id != Some(settings_capacity_pid_after)
        {
            return Err(format!(
                "Settings receipt-cap requests did not complete on the restarted service PID {settings_capacity_pid_after}: {settings_capacity_status:?}"
            ));
        }
        let settings_value_after_capacity: Value =
            serde_json::from_str(&settings_after_capacity.setting_value)
                .map_err(|error| format!("decode Settings value after cap denial: {error}"))?;

        set_stage(&mut evidence, "restart_ozmafs_read");
        let item = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_get",
            json!({"item":"lifecycle/item","revision":null}),
        )?;
        if item["revision"] != 4 || item["bytes"] != json!([111, 122, 109, 97]) {
            return Err(format!("OzmaFS item did not survive restart: {item}"));
        }
        set_stage(&mut evidence, "restart_file_entry_lookup_and_cursor_resume");
        let file_entry_state = file_entry_route_state
            .as_ref()
            .ok_or("initial file-entry route state was not recorded")?;
        let lookup_after_restart = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_lookup",
            json!({"path":SCM_FILE_ENTRY_A_PATH}),
        )?;
        if lookup_after_restart != file_entry_state.lookup {
            return Err(format!(
                "file-entry lookup changed after restart: before={}, after={lookup_after_restart}",
                file_entry_state.lookup
            ));
        }
        let feed_resumed = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":file_entry_state.feed_first["next"].clone(),"limit":1}),
        )?;
        if feed_resumed["watermark"] != file_entry_state.feed_first["watermark"]
            || feed_resumed["entries"].as_array().map(Vec::len) != Some(1)
            || feed_resumed["entries"][0]
                != json!({
                    "sequence":2,
                    "kind":"created",
                    "entry_id":file_entry_state.entry_b_id,
                    "old_path":null,
                    "path":SCM_FILE_ENTRY_B_PATH,
                    "item":SCM_FILE_ENTRY_B_ITEM,
                    "item_revision":file_entry_state.entry_b_revision,
                    "replaced_entry_id":null
                })
            || !feed_resumed["next"].is_null()
        {
            return Err(format!(
                "file-entry feed cursor did not resume after restart: {feed_resumed}"
            ));
        }
        let snapshot_resumed = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":file_entry_state.snapshot_first["next"].clone(),"limit":1}),
        )?;
        if snapshot_resumed["entry_sequence"] != file_entry_state.snapshot_first["entry_sequence"]
            || snapshot_resumed["content_sequence"]
                != file_entry_state.snapshot_first["content_sequence"]
            || snapshot_resumed["entries"].as_array().map(Vec::len) != Some(1)
            || snapshot_resumed["entries"][0]
                != json!({
                    "entry_id":file_entry_state.entry_b_id,
                    "path":SCM_FILE_ENTRY_B_PATH,
                    "item":SCM_FILE_ENTRY_B_ITEM,
                    "item_revision":file_entry_state.entry_b_revision
                })
            || !snapshot_resumed["next"].is_null()
        {
            return Err(format!(
                "file-entry snapshot cursor did not resume after restart: {snapshot_resumed}"
            ));
        }
        evidence.cases.insert(
            "file_entry_service_restart".into(),
            json!({
                "status":"passed",
                "owner":file_entry_state.owner.clone(),
                "service_pid_before":file_entry_state.service_pid_before,
                "service_pid_after":restart_pid,
                "entry_a_id":file_entry_state.entry_a_id,
                "entry_b_id":file_entry_state.entry_b_id,
                "entry_a_revision":file_entry_state.entry_a_revision,
                "entry_b_revision":file_entry_state.entry_b_revision,
                "lookup":file_entry_state.lookup.clone(),
                "lookup_after_restart":lookup_after_restart,
                "feed_first":file_entry_state.feed_first.clone(),
                "feed_resumed":feed_resumed,
                "snapshot_first":file_entry_state.snapshot_first.clone(),
                "snapshot_resumed":snapshot_resumed
            }),
        );

        set_stage(&mut evidence, "file_entry_cursor_authorization_matrix");
        let ozmafs_database = fixture.root.join("state").join("ozmafs.sqlite");
        let initial_file_entry_counts =
            query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?;
        let catalog_config: Value = serde_json::from_slice(
            &fs::read(&fixture.config_path)
                .map_err(|error| format!("read fixture config for catalog variant: {error}"))?,
        )
        .map_err(|error| format!("parse fixture config for catalog variant: {error}"))?;
        let catalog_path = PathBuf::from(
            catalog_config["catalog"]["path"]
                .as_str()
                .ok_or("fixture config omitted catalog path")?,
        );
        let original_catalog = fs::read(&catalog_path)
            .map_err(|error| format!("read original catalog for cursor authorization: {error}"))?;
        let service_pid_before_foreign_catalog = restart_pid;
        let foreign_owner = "foreign-scm-integration-owner";
        let foreign_catalog = scm_catalog_variant(
            &original_catalog,
            "native-scm-foreign-owner-cursor",
            Some(foreign_owner),
            None,
        )?;
        run_service_cli_at_stage(fixture, "stop", "stop_before_foreign_owner_catalog")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        fs::write(&catalog_path, &foreign_catalog)
            .map_err(|error| format!("write foreign-owner signed catalog: {error}"))?;
        run_service_cli_at_stage(fixture, "start", "start_with_foreign_owner_catalog")?;
        let foreign_service_pid = wait_running(
            &fixture.service_name,
            Some(restart_pid),
            Duration::from_secs(45),
        )?;
        for (item, bytes) in [
            ("scm-foreign-a", b"foreign-a".as_slice()),
            ("scm-foreign-b", b"foreign-b".as_slice()),
        ] {
            let put = pipe_request(
                &fixture.pipe_name,
                "ozma_fs_put",
                json!({"item":item,"bytes":bytes,"expected_revision":0}),
            )?;
            if put["outcome"] != "committed" {
                return Err(format!(
                    "foreign-owner cursor fixture item was not committed: {put}"
                ));
            }
        }
        append_scm_file_entry(
            &ozmafs_database,
            foreign_owner,
            "/foreign/a",
            "scm-foreign-a",
        )?;
        append_scm_file_entry(
            &ozmafs_database,
            foreign_owner,
            "/foreign/b",
            "scm-foreign-b",
        )?;
        let foreign_owner_counts_before =
            query_scm_file_entry_counts(&ozmafs_database, foreign_owner)?;
        let foreign_feed_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":null,"limit":1}),
        )?;
        let foreign_snapshot_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":null,"limit":1}),
        )?;
        if foreign_feed_page["next"].is_null() || foreign_snapshot_page["next"].is_null() {
            return Err("foreign-owner fixture did not produce resumable cursors".into());
        }
        run_service_cli_at_stage(fixture, "stop", "stop_before_restore_owner_catalog")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        fs::write(&catalog_path, &original_catalog)
            .map_err(|error| format!("restore owner catalog for cursor rejection: {error}"))?;
        run_service_cli_at_stage(fixture, "start", "start_after_restore_owner_catalog")?;
        wait_running(
            &fixture.service_name,
            Some(foreign_service_pid),
            Duration::from_secs(45),
        )?;
        let foreign_feed_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":foreign_feed_page["next"].clone(),"limit":1}),
        )
        .expect_err("the installed service must reject a foreign-owner feed cursor");
        let foreign_snapshot_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":foreign_snapshot_page["next"].clone(),"limit":1}),
        )
        .expect_err("the installed service must reject a foreign-owner snapshot cursor");
        let foreign_owner_counts_after =
            query_scm_file_entry_counts(&ozmafs_database, foreign_owner)?;
        if !foreign_feed_denial.contains("invalid_request")
            || !foreign_snapshot_denial.contains("invalid_request")
            || query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?
                != initial_file_entry_counts
            || foreign_owner_counts_after != foreign_owner_counts_before
        {
            return Err(format!(
                "foreign-owner file-entry cursor denial was incorrect or changed rows: feed={foreign_feed_denial}; snapshot={foreign_snapshot_denial}"
            ));
        }

        let item_create_case = exercise_scm_interrupted_item_create(
            fixture,
            &ozmafs_database,
            &file_entry_state.owner,
        )?;
        evidence.cases.insert(
            "ozmafs_item_create_interrupted_write_recovery".into(),
            item_create_case,
        );
        let content_revision_snapshot_before = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":null,"limit":1}),
        )?;
        let content_revision_counts_before =
            query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?;
        let content_revision_lookup_before = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_lookup",
            json!({"path":SCM_FILE_ENTRY_A_PATH}),
        )?;
        if content_revision_snapshot_before["entries"]
            .as_array()
            .map(Vec::len)
            != Some(1)
            || content_revision_snapshot_before["entries"][0]["entry_id"]
                != file_entry_state.entry_a_id
            || content_revision_snapshot_before["entries"][0]["path"] != SCM_FILE_ENTRY_A_PATH
            || content_revision_snapshot_before["entries"][0]["item"] != SCM_FILE_ENTRY_A_ITEM
            || content_revision_snapshot_before["entries"][0]["item_revision"]
                != file_entry_state.entry_a_revision
            || content_revision_snapshot_before["next"].is_null()
            || content_revision_lookup_before["item_revision"] != file_entry_state.entry_a_revision
        {
            return Err(format!(
                "content-revision cursor fixture did not capture the first mapped item: snapshot={content_revision_snapshot_before}; lookup={content_revision_lookup_before}"
            ));
        }
        let feed_before_interrupted_put = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":null,"limit":1}),
        )?;
        let committed_feed_before_sequence = committed_feed_head(&fixture.pipe_name)?;
        let (mut interrupted_write_case, content_revision_put, recovered_after_interrupted_put_pid) =
            exercise_scm_interrupted_item_put(
                fixture,
                file_entry_state,
                &ozmafs_database,
                &content_revision_snapshot_before,
                &content_revision_lookup_before,
                &feed_before_interrupted_put,
                committed_feed_before_sequence,
                file_entry_state.entry_a_revision,
            )?;
        restart_pid = recovered_after_interrupted_put_pid;
        let content_revision_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({
                "cursor":content_revision_snapshot_before["next"].clone(),
                "limit":1
            }),
        )
        .expect_err(
            "the installed service must reject a snapshot cursor after item content changes",
        );
        let content_revision_counts_after =
            query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?;
        let content_revision_lookup_after = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_lookup",
            json!({"path":SCM_FILE_ENTRY_A_PATH}),
        )?;
        let content_revision_snapshot_after = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":null,"limit":1}),
        )?;
        let updated_item_revision = content_revision_put["revision"].as_u64();
        if content_revision_put["outcome"] != "committed"
            || updated_item_revision
                .is_none_or(|revision| revision <= file_entry_state.entry_a_revision)
            || !content_revision_denial.contains("invalid_request")
            || content_revision_counts_after != content_revision_counts_before
            || content_revision_lookup_after["entry_id"] != file_entry_state.entry_a_id
            || content_revision_lookup_after["path"] != SCM_FILE_ENTRY_A_PATH
            || content_revision_lookup_after["item"] != SCM_FILE_ENTRY_A_ITEM
            || content_revision_lookup_after["item_revision"] != updated_item_revision.unwrap()
            || content_revision_snapshot_after["entry_sequence"]
                != content_revision_snapshot_before["entry_sequence"]
            || content_revision_snapshot_after["content_sequence"]
                .as_u64()
                .is_none_or(|sequence| {
                    sequence
                        <= content_revision_snapshot_before["content_sequence"]
                            .as_u64()
                            .unwrap_or(0)
                })
            || content_revision_snapshot_after["entries"]
                .as_array()
                .map(Vec::len)
                != Some(1)
            || content_revision_snapshot_after["entries"][0]
                != json!({
                    "entry_id":file_entry_state.entry_a_id,
                    "path":SCM_FILE_ENTRY_A_PATH,
                    "item":SCM_FILE_ENTRY_A_ITEM,
                    "item_revision":updated_item_revision.unwrap()
                })
        {
            return Err(format!(
                "content-revision cursor invalidation was incorrect: put={content_revision_put}; cursor_error={content_revision_denial}; rows_before={content_revision_counts_before:?}; rows_after={content_revision_counts_after:?}; lookup_before={content_revision_lookup_before}; lookup_after={content_revision_lookup_after}; snapshot_before={content_revision_snapshot_before}; snapshot_after={content_revision_snapshot_after}"
            ));
        }

        run_service_cli_at_stage(
            fixture,
            "stop",
            "stop_before_foreign_owner_committed_feed_catalog",
        )?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30)).map_err(|error| {
            format!("SCM substage wait_before_foreign_owner_committed_feed_catalog: {error}")
        })?;
        fs::write(&catalog_path, &foreign_catalog).map_err(|error| {
            format!("write foreign-owner catalog for committed-feed isolation: {error}")
        })?;
        run_service_cli_at_stage(
            fixture,
            "start",
            "start_foreign_owner_committed_feed_catalog",
        )?;
        let foreign_feed_service_pid = wait_running(
            &fixture.service_name,
            Some(restart_pid),
            Duration::from_secs(45),
        )?;
        let foreign_committed_feed_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_committed_feed",
            json!({"after_sequence":0,"limit":128}),
        )?;
        if foreign_committed_feed_page["entries"]
            .as_array()
            .is_none_or(|entries| {
                entries
                    .iter()
                    .any(|entry| entry["item"] == SCM_FILE_ENTRY_A_ITEM)
            })
        {
            return Err(format!(
                "foreign owner committed feed exposed another owner's content: {foreign_committed_feed_page}"
            ));
        }
        interrupted_write_case["committed_feed"]["foreign_owner_page"] =
            foreign_committed_feed_page.clone();
        evidence.cases.insert(
            "file_entry_interrupted_write_recovery".into(),
            interrupted_write_case.clone(),
        );
        run_service_cli_at_stage(
            fixture,
            "stop",
            "stop_before_restore_owner_committed_feed_catalog",
        )?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30)).map_err(|error| {
            format!("SCM substage wait_before_restore_owner_committed_feed_catalog: {error}")
        })?;
        fs::write(&catalog_path, &original_catalog).map_err(|error| {
            format!("restore owner catalog after committed-feed isolation: {error}")
        })?;
        run_service_cli_at_stage(
            fixture,
            "start",
            "start_restored_owner_committed_feed_catalog",
        )?;
        restart_pid = wait_running(
            &fixture.service_name,
            Some(foreign_feed_service_pid),
            Duration::from_secs(45),
        )?;

        let stale_feed_cursor = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":null,"limit":1}),
        )?["next"]
            .clone();
        let stale_snapshot_cursor = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":null,"limit":1}),
        )?["next"]
            .clone();
        if stale_feed_cursor.is_null() || stale_snapshot_cursor.is_null() {
            return Err("SCM stale-cursor fixture did not produce fresh cursors".into());
        }

        let third_item = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_put",
            json!({
                "item":"scm-entry-c",
                "bytes":[115,99,109,45,101,110,116,114,121,45,99],
                "expected_revision":0
            }),
        )?;
        if third_item["outcome"] != "committed" {
            return Err(format!(
                "SCM stale-cursor fixture item was not committed: {third_item}"
            ));
        }
        append_scm_file_entry(
            &ozmafs_database,
            &file_entry_state.owner,
            "/scm/c",
            "scm-entry-c",
        )?;
        let stale_baseline =
            query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?;
        let stale_feed_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":stale_feed_cursor,"limit":1}),
        )
        .expect_err("the installed service must reject a stale feed cursor");
        let stale_snapshot_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":stale_snapshot_cursor,"limit":1}),
        )
        .expect_err("the installed service must reject a stale snapshot cursor");
        if !stale_feed_denial.contains("invalid_request")
            || !stale_snapshot_denial.contains("invalid_request")
            || query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?
                != stale_baseline
        {
            return Err(format!(
                "stale file-entry cursor denial was incorrect or changed rows: feed={stale_feed_denial}; snapshot={stale_snapshot_denial}"
            ));
        }

        let current_feed_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":null,"limit":1}),
        )?;
        let current_snapshot_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":null,"limit":1}),
        )?;
        let authorization_baseline =
            query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?;
        let service_pid_before_catalog_revocation = restart_pid;
        let revoked_catalog = scm_catalog_variant(
            &original_catalog,
            "native-scm-file-entry-read-revoked",
            None,
            Some("org.ozma.fs.read"),
        )?;
        let revoked_catalog_sha256 = hex(&Sha256::digest(&revoked_catalog));
        run_service_cli_at_stage(
            fixture,
            "stop",
            "stop_before_file_entry_read_grant_revocation",
        )?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30)).map_err(|error| {
            format!("SCM substage wait_before_file_entry_read_grant_revocation: {error}")
        })?;
        fs::write(&catalog_path, &revoked_catalog)
            .map_err(|error| format!("write read-revoked signed catalog: {error}"))?;
        run_service_cli_at_stage(fixture, "start", "start_file_entry_read_grant_revoked")?;
        let service_pid_without_read = wait_running(
            &fixture.service_name,
            Some(restart_pid),
            Duration::from_secs(45),
        )?;
        let revoked_feed_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":current_feed_page["next"].clone(),"limit":1}),
        )
        .expect_err("the installed service must deny file-entry feed after catalog grant removal");
        let revoked_snapshot_denial = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":current_snapshot_page["next"].clone(),"limit":1}),
        )
        .expect_err("the installed service must deny snapshot after catalog grant removal");
        let counts_after_revocation =
            query_scm_file_entry_counts(&ozmafs_database, &file_entry_state.owner)?;
        if !revoked_feed_denial.contains("denied")
            || !revoked_snapshot_denial.contains("denied")
            || counts_after_revocation != authorization_baseline
        {
            return Err(format!(
                "catalog read-grant revocation did not deny without effects: feed={revoked_feed_denial}; snapshot={revoked_snapshot_denial}; before={authorization_baseline:?}; after={counts_after_revocation:?}"
            ));
        }
        let stop_cli_evidence =
            run_service_cli_at_stage(fixture, "stop", "stop_before_restore_file_entry_read_grant")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30)).map_err(|error| {
            let startup_trace = read_trace_tail(fixture.root.join("state/workload.startup-trace"));
            let status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
            format!(
                "SCM substage wait_before_restore_file_entry_read_grant: {error}; final SCM status: {status}; stop CLI evidence: {stop_cli_evidence}; service startup/shutdown trace: {startup_trace}"
            )
        })?;
        fs::write(&catalog_path, &original_catalog).map_err(|error| {
            format!("restore original signed catalog after revocation: {error}")
        })?;
        run_service_cli_at_stage(fixture, "start", "start_restored_file_entry_read_grant")?;
        let service_pid_after_catalog_restore = wait_running(
            &fixture.service_name,
            Some(service_pid_without_read),
            Duration::from_secs(45),
        )?;
        let restored_feed_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_feed",
            json!({"cursor":current_feed_page["next"].clone(),"limit":1}),
        )?;
        let restored_snapshot_page = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_entry_snapshot",
            json!({"cursor":current_snapshot_page["next"].clone(),"limit":1}),
        )?;
        if restored_feed_page["entries"].as_array().map(Vec::len) != Some(1)
            || restored_feed_page["entries"][0]
                != json!({
                    "sequence":2,
                    "kind":"created",
                    "entry_id":file_entry_state.entry_b_id,
                    "old_path":null,
                    "path":SCM_FILE_ENTRY_B_PATH,
                    "item":SCM_FILE_ENTRY_B_ITEM,
                    "item_revision":file_entry_state.entry_b_revision,
                    "replaced_entry_id":null
                })
            || restored_snapshot_page["entries"].as_array().map(Vec::len) != Some(1)
            || restored_snapshot_page["entries"][0]
                != json!({
                    "entry_id":file_entry_state.entry_b_id,
                    "path":SCM_FILE_ENTRY_B_PATH,
                    "item":SCM_FILE_ENTRY_B_ITEM,
                    "item_revision":file_entry_state.entry_b_revision
                })
        {
            return Err(format!(
                "file-entry requests did not recover after catalog restoration: feed={restored_feed_page}; snapshot={restored_snapshot_page}"
            ));
        }
        restart_pid = service_pid_after_catalog_restore;
        evidence.cases.insert(
            "file_entry_cursor_authorization".into(),
            json!({
                "status":"passed",
                "owner":file_entry_state.owner,
                "entry_a_id":file_entry_state.entry_a_id,
                "entry_b_id":file_entry_state.entry_b_id,
                "entry_b_revision":file_entry_state.entry_b_revision,
                "valid_owner_cursor_resume":"passed",
                "foreign_owner":{
                    "feed_error":"invalid_request",
                    "snapshot_error":"invalid_request",
                    "rows_before":{"entries":initial_file_entry_counts.0,"changes":initial_file_entry_counts.1},
                    "rows_after":{"entries":initial_file_entry_counts.0,"changes":initial_file_entry_counts.1},
                    "foreign_rows_before":{"entries":foreign_owner_counts_before.0,"changes":foreign_owner_counts_before.1},
                    "foreign_rows_after":{"entries":foreign_owner_counts_after.0,"changes":foreign_owner_counts_after.1},
                    "cursor_owner":foreign_owner,
                    "service_pid_before":service_pid_before_foreign_catalog,
                    "service_pid_as_foreign_owner":foreign_service_pid,
                    "service_pid_after_owner_restore":restart_pid
                },
                "stale":{
                    "feed_error":"invalid_request",
                    "snapshot_error":"invalid_request",
                    "rows_before":{"entries":stale_baseline.0,"changes":stale_baseline.1},
                    "rows_after":{"entries":stale_baseline.0,"changes":stale_baseline.1}
                },
                "content_revision_update":{
                    "snapshot_error":"invalid_request",
                    "rows_before":{"entries":content_revision_counts_before.0,"changes":content_revision_counts_before.1},
                    "rows_after":{"entries":content_revision_counts_after.0,"changes":content_revision_counts_after.1},
                    "put_outcome":content_revision_put["outcome"],
                    "old_item_revision":file_entry_state.entry_a_revision,
                    "new_item_revision":updated_item_revision.unwrap(),
                    "committed_feed":interrupted_write_case["committed_feed"],
                    "lookup_before":content_revision_lookup_before,
                    "lookup_after":content_revision_lookup_after,
                    "snapshot_before":content_revision_snapshot_before,
                    "snapshot_after":content_revision_snapshot_after
                },
                "catalog_revocation":{
                    "removed_capability":"org.ozma.fs.read",
                    "revoked_catalog_sha256":revoked_catalog_sha256,
                    "service_pid_before":service_pid_before_catalog_revocation,
                    "service_pid_without_read":service_pid_without_read,
                    "service_pid_after_restore":service_pid_after_catalog_restore,
                    "feed_error":"denied",
                    "snapshot_error":"denied",
                    "rows_before":{"entries":authorization_baseline.0,"changes":authorization_baseline.1},
                    "rows_after":{"entries":counts_after_revocation.0,"changes":counts_after_revocation.1},
                    "restored_capability_requests_succeeded":true,
                    "restored_feed_entries":restored_feed_page["entries"],
                    "restored_snapshot_entries":restored_snapshot_page["entries"]
                }
            }),
        );
        set_stage(&mut evidence, "file_entry_mutation_receipts");
        let mutation_case =
            exercise_scm_file_entry_mutation_receipts(fixture, &ozmafs_database, restart_pid)?;
        restart_pid = mutation_case["service_pid_after_move_restart"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or("file-entry mutation report omitted the final service PID")?;
        evidence
            .cases
            .insert("file_entry_mutation_receipts".into(), mutation_case);
        set_stage(&mut evidence, "file_entry_capacity_boundary");
        let capacity_case =
            exercise_scm_file_entry_capacity_boundary(fixture, &ozmafs_database, restart_pid)?;
        restart_pid = capacity_case["service_pid_after_capacity_restore"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or("file-entry capacity report omitted service PID after restoring limits")?;
        evidence
            .cases
            .insert("file_entry_capacity_boundary".into(), capacity_case);
        set_stage(&mut evidence, "restart_logs_receipt_and_tail");
        let log_replay = pipe_request(&fixture.pipe_name, "ozma_log_append", log_append.clone())?;
        if log_replay["replayed"] != true
            || log_replay["sequence"] != 1
            || log_replay["digest"] != log_receipt["digest"]
        {
            return Err(format!(
                "log append receipt did not replay after restart: {log_replay}"
            ));
        }
        let sequenced_replay = pipe_request(
            &fixture.pipe_name,
            "ozma_log_append_sequenced",
            sequenced_append,
        )?;
        if sequenced_replay["replayed"] != true
            || sequenced_replay["sequence"] != 4
            || sequenced_replay["digest"] != sequenced_receipt["digest"]
        {
            return Err(format!(
                "sequenced log receipt did not replay after restart: {sequenced_replay}"
            ));
        }
        let sequenced_head_after_restart = pipe_request(
            &fixture.pipe_name,
            "ozma_log_head",
            json!({"stream":"stdout"}),
        )?;
        if sequenced_head_after_restart["latest_sequence"] != 4 {
            return Err(format!(
                "sequenced log head did not persist after restart: {sequenced_head_after_restart}"
            ));
        }
        let stale_sequence_error = pipe_request(
            &fixture.pipe_name,
            "ozma_log_append_sequenced",
            json!({
                "stream":"stdout",
                "expected_previous_sequence":2,
                "payload":[88]
            }),
        )
        .expect_err("a stale sequenced append must conflict after restart");
        if !stale_sequence_error.contains("conflict") {
            return Err(format!(
                "stale sequenced append returned the wrong error: {stale_sequence_error}"
            ));
        }
        let restarted_log_tail = pipe_request(
            &fixture.pipe_name,
            "ozma_log_tail",
            json!({"stream":"stdout","after_sequence":0,"limit":16}),
        )?;
        if restarted_log_tail["latest_sequence"] != 4
            || restarted_log_tail["dropped_records"] != 3
            || restarted_log_tail["dropped_bytes"] != 15
        {
            return Err(format!(
                "log records or quota counters did not survive restart: {restarted_log_tail}"
            ));
        }

        set_stage(&mut evidence, "restart_logs_legacy_receipt_cap");
        let log_config: Value = serde_json::from_slice(
            &fs::read(&fixture.config_path)
                .map_err(|error| format!("read config for log-cap fixture: {error}"))?,
        )
        .map_err(|error| format!("parse config for log-cap fixture: {error}"))?;
        let logs_database = PathBuf::from(
            log_config["stores"]["logs_database"]
                .as_str()
                .ok_or("service config omitted stores.logs_database")?,
        );
        let cap_service_pid_before = restart_pid;
        run_service_cli(fixture, "stop")?;
        let seeded_log_receipts = seed_legacy_log_receipt_cap(
            &logs_database,
            "windows-scm-integration-owner",
            "windows-scm-integration-instance",
        )?;
        // Three administrative log writes plus the manifest-bound Dashboard
        // append were committed before this global receipt-cap transition.
        if seeded_log_receipts.0 != 4 || seeded_log_receipts.1 != LEGACY_LOG_RECEIPT_CAP as u64 {
            return Err(format!(
                "unexpected legacy log receipt seed counts: before={}, after={}",
                seeded_log_receipts.0, seeded_log_receipts.1
            ));
        }
        run_service_cli(fixture, "start")?;
        let cap_service_pid = wait_running(
            &fixture.service_name,
            Some(cap_service_pid_before),
            Duration::from_secs(45),
        )?;

        let cap_legacy_append = json!({"stream":"stdout","payload":[100]});
        let legacy_cap_error =
            pipe_request(&fixture.pipe_name, "ozma_log_append", cap_legacy_append)
                .expect_err("legacy operation 20 must reject a new request at its receipt cap");
        if !legacy_cap_error.contains("resource_exhausted") {
            return Err(format!(
                "legacy operation 20 returned the wrong cap error: {legacy_cap_error}"
            ));
        }
        let cap_counts_after_legacy_rejection = query_log_receipt_counts(&logs_database)?;
        if cap_counts_after_legacy_rejection != (LEGACY_LOG_RECEIPT_CAP as u64, 1) {
            return Err(format!(
                "legacy rejection changed or lost cap receipts: {cap_counts_after_legacy_rejection:?}"
            ));
        }
        let cap_head = pipe_request(
            &fixture.pipe_name,
            "ozma_log_head",
            json!({"stream":"stdout"}),
        )?;
        if cap_head["latest_sequence"] != 4 {
            return Err(format!("unexpected head at legacy receipt cap: {cap_head}"));
        }
        let cap_sequenced_append = json!({
            "stream":"stdout",
            "expected_previous_sequence":4,
            "payload":[88]
        });
        let cap_sequenced_receipt = pipe_request(
            &fixture.pipe_name,
            "ozma_log_append_sequenced",
            cap_sequenced_append.clone(),
        )?;
        if cap_sequenced_receipt["sequence"] != 5 || cap_sequenced_receipt["replayed"] != false {
            return Err(format!(
                "sequenced operation 44 failed at the legacy receipt cap: {cap_sequenced_receipt}"
            ));
        }
        let cap_counts_after_sequenced_append = query_log_receipt_counts(&logs_database)?;
        if cap_counts_after_sequenced_append != (LEGACY_LOG_RECEIPT_CAP as u64, 1) {
            return Err(format!(
                "sequenced append changed the bounded receipt counts: {cap_counts_after_sequenced_append:?}"
            ));
        }
        let cap_status_after_legacy_rejection = query_status(&fixture.service_name)
            .map_err(|error| format!("query SCM status after log-cap operations: {error}"))?;
        let cap_service_running_after_operations = cap_status_after_legacy_rejection.current_state
            == ServiceState::Running
            && cap_status_after_legacy_rejection.process_id == Some(cap_service_pid);
        if !cap_service_running_after_operations {
            return Err(format!(
                "service did not stay Running while testing the log cap: {cap_status_after_legacy_rejection:?}"
            ));
        }

        run_service_cli(fixture, "stop")?;
        run_service_cli(fixture, "start")?;
        let cap_replay_service_pid = wait_running(
            &fixture.service_name,
            Some(cap_service_pid),
            Duration::from_secs(45),
        )?;
        let cap_sequenced_replay = pipe_request(
            &fixture.pipe_name,
            "ozma_log_append_sequenced",
            cap_sequenced_append,
        )?;
        if cap_sequenced_replay["sequence"] != 5
            || cap_sequenced_replay["replayed"] != true
            || cap_sequenced_replay["digest"] != cap_sequenced_receipt["digest"]
        {
            return Err(format!(
                "sequenced receipt did not replay at the legacy receipt cap: {cap_sequenced_replay}"
            ));
        }
        let cap_head_after_restart = pipe_request(
            &fixture.pipe_name,
            "ozma_log_head",
            json!({"stream":"stdout"}),
        )?;
        let cap_tail_after_restart = pipe_request(
            &fixture.pipe_name,
            "ozma_log_tail",
            json!({"stream":"stdout","after_sequence":0,"limit":16}),
        )?;
        let cap_counts_after_restart = query_log_receipt_counts(&logs_database)?;
        if cap_head_after_restart["latest_sequence"] != 5
            || cap_tail_after_restart["latest_sequence"] != 5
            || cap_tail_after_restart["dropped_records"] != 4
            || cap_tail_after_restart["dropped_bytes"] != 16
            || cap_counts_after_restart != (LEGACY_LOG_RECEIPT_CAP as u64, 1)
        {
            return Err(format!(
                "log-cap state did not survive restart: head={cap_head_after_restart}; tail={cap_tail_after_restart}; counts={cap_counts_after_restart:?}"
            ));
        }
        let legacy_receipt_cap = json!({
            "status":"passed",
            "legacy_append_operation":20,
            "head_operation":45,
            "sequenced_append_operation":44,
            "legacy_receipts_before_seed":seeded_log_receipts.0,
            "legacy_receipts_at_cap":seeded_log_receipts.1,
            "legacy_append_error":"resource_exhausted",
            "legacy_receipts_after_rejection":cap_counts_after_legacy_rejection.0,
            "head_before_sequenced_append":cap_head,
            "sequenced_append":cap_sequenced_receipt,
            "sequenced_receipts_after_append":cap_counts_after_sequenced_append.1,
            "service_running_after_operations":cap_service_running_after_operations,
            "rate_window_expired_by_fixture_reset_while_stopped":true,
            "sequenced_restart_replay":cap_sequenced_replay,
            "head_after_restart":cap_head_after_restart,
            "tail_after_restart":{
                "latest_sequence":cap_tail_after_restart["latest_sequence"],
                "dropped_records":cap_tail_after_restart["dropped_records"],
                "dropped_bytes":cap_tail_after_restart["dropped_bytes"]
            },
            "legacy_receipts_after_restart":cap_counts_after_restart.0,
            "sequenced_receipts_after_restart":cap_counts_after_restart.1,
            "service_pid_before":cap_service_pid_before,
            "service_pid_at_cap":cap_service_pid,
            "service_pid_after_replay_restart":cap_replay_service_pid
        });
        evidence.cases.insert(
            "pipe_windows_logs".into(),
            json!({
                "status":"passed",
                "provider":"sqlite",
                "durability":"service-restart",
                "append":log_receipt,
                "schema_migration":{
                    "status":"passed",
                    "schema_before_seed":seeded_log_schema.0,
                    "schema_seeded":seeded_log_schema.1,
                    "schema_after_startup":migrated_log_schema_version,
                    "sequenced_table_absent_before_start":true,
                    "legacy_receipts_before_seed":seeded_log_schema.2,
                    "legacy_receipts_after_migration":migrated_log_receipt_counts.0,
                    "sequenced_receipts_after_migration":migrated_log_receipt_counts.1,
                    "request_id":migration_request_id,
                    "replay":migrated_log_replay,
                    "head":migrated_log_head,
                    "service_pid_before":migration_pid_before,
                    "service_pid_after":migration_pid_after
                },
                "quota_errors": {
                    "record_size":"resource_exhausted",
                    "byte_rate":"resource_exhausted",
                    "record_rate":"resource_exhausted"
                },
                "dropped_records":restarted_log_tail["dropped_records"],
                "dropped_bytes":restarted_log_tail["dropped_bytes"],
                "export_sha256":log_export["sha256"],
                "export_ndjson":exported_ndjson,
                "records_after_restart":restarted_log_tail["latest_sequence"],
                "restart_replay":log_replay,
                "sequenced_head_before_append":sequenced_head,
                "sequenced_append":sequenced_receipt,
                "sequenced_restart_replay":sequenced_replay,
                "sequenced_head_after_restart":sequenced_head_after_restart,
                "stale_sequence_error":"conflict",
                "legacy_receipt_cap_transition":legacy_receipt_cap
            }),
        );
        set_stage(&mut evidence, "restart_workload_get_lost");
        let lost_workload = pipe_request_with_workload_trace(
            fixture,
            "restart_workload_get_lost",
            "workload_get",
            json!({"workload_id":"lifecycle-ping"}),
        )?;
        if lost_workload["desired"]["phase"] != "running"
            || lost_workload["observed"]["phase"] != "lost"
        {
            return Err(format!(
                "running workload did not recover as Lost: {lost_workload}"
            ));
        }
        set_stage(&mut evidence, "restart_workload_submit_replay");
        let submit_replay = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            submit_payload.clone(),
        )?;
        if submit_replay["replayed"] != true || submit_replay["workload_revision"] != 1 {
            return Err(format!(
                "WorkloadSubmit replay changed the committed record: {submit_replay}"
            ));
        }
        set_stage(&mut evidence, "restart_workload_get_after_replay");
        let after_submit_replay = pipe_request_with_workload_trace(
            fixture,
            "restart_workload_get_after_replay",
            "workload_get",
            json!({"workload_id":"lifecycle-ping"}),
        )?;
        if after_submit_replay["observed"]["phase"] != "lost" {
            return Err(format!(
                "WorkloadSubmit replay relaunched Lost workload: {after_submit_replay}"
            ));
        }
        let stop_payload = json!({
            "workload_id":"lifecycle-ping",
            "expected_workload_revision":1
        });
        set_stage(&mut evidence, "restart_workload_stop_lost");
        let stopped_workload =
            pipe_request(&fixture.pipe_name, "workload_stop", stop_payload.clone())?;
        if stopped_workload["workload_revision"] != 2 || stopped_workload["store_revision"] != 8 {
            return Err(format!(
                "Stop did not commit Lost workload: {stopped_workload}"
            ));
        }
        set_stage(&mut evidence, "restart_workload_get_stopped");
        let stopped_state = pipe_request_with_workload_trace(
            fixture,
            "restart_workload_get_stopped",
            "workload_get",
            json!({"workload_id":"lifecycle-ping"}),
        )?;
        if stopped_state["desired"]["phase"] != "stopped"
            || stopped_state["desired"]["revision"] != 2
        {
            return Err(format!(
                "Stop did not persist stopped state: {stopped_state}"
            ));
        }
        evidence.cases.insert(
            "workload_recovery_lost_stop".into(),
            json!({
                "status":"passed",
                "recovered_observation":"lost",
                "replay_did_not_relaunch":true,
                "stopped_revision":stopped_state["desired"]["revision"]
            }),
        );
        evidence.cases.insert(
            "restart_and_durable_replay".into(),
            json!({
                "status":"passed",
                "pid_before":first_pid,
                "pid_after":restart_pid,
                "settings_replay_request_id":settings_request_id,
                "settings_replay_revision":replay["revision"],
                "settings_stale_cas_request_id":settings_stale_cas_request_id,
                "settings_stale_cas_conflict":true,
                "settings_stale_cas_error":settings_stale_cas_error,
                "settings_value_after_stale_cas":setting_after_stale_cas["value"],
                "settings_revision_after_stale_cas":setting_after_stale_cas["revision"],
                "settings_receipt_cap": {
                    "status":"passed",
                    "app_id":"org.ozma.scm-test",
                    "namespace":"org.ozma.scm-test.private",
                    "receipt_count_before":settings_capacity.receipt_count_before,
                    "receipt_count_added":settings_capacity.receipt_count_added,
                    "receipt_count_at_capacity":settings_capacity.receipt_count_at_capacity,
                    "receipt_count_after_rejected_put":settings_after_capacity.receipt_count,
                    "original_request_id":settings_request_id,
                    "original_replay_request_id":settings_replay_at_capacity["request_id"],
                    "original_replay_revision":settings_replay_at_capacity["revision"],
                    "original_replay_exact":true,
                    "overflow_request_id":settings_overflow_request_id,
                    "overflow_error":settings_overflow_error,
                    "setting_revision_after_rejected_put":settings_after_capacity.setting_revision,
                    "setting_value_after_rejected_put":settings_value_after_capacity,
                    "original_receipt_present":settings_after_capacity.original_receipt_present,
                    "overflow_receipt_present":settings_after_capacity.overflow_receipt_present,
                    "pid_before_seed":settings_capacity.pid_before_seed,
                    "pid_after_restart":settings_capacity_pid_after,
                    "pid_after_requests":settings_capacity_status.process_id,
                    "service_running_after_requests":settings_capacity_status.current_state == ServiceState::Running
                }
            }),
        );

        set_stage(&mut evidence, "crash_recovery");
        let crash_submit_payload = json!({
            "workload_id":"lifecycle-hard-crash",
            "expected_store_revision":8,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let crash_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            crash_submit_payload.clone(),
        )?;
        if crash_submit["store_revision"] != 9 || crash_submit["workload_revision"] != 1 {
            return Err(format!(
                "unexpected live-crash Submit receipt: {crash_submit}"
            ));
        }
        wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-hard-crash",
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        let submit_trace = fs::read_to_string(fixture.root.join("state/workload.submit-trace"))
            .map_err(|error| format!("read live-crash Submit trace: {error}"))?;
        let crash_job_name = trace_value_after_marker(&submit_trace, "submit:process:job:name=")
            .ok_or_else(|| {
                format!("persisted named job identity missing from Submit trace: {submit_trace:?}")
            })?;
        let persisted_job_marker = submit_trace
            .lines()
            .rev()
            .find(|line| {
                line.contains(&format!(
                    "submit:job-identity:persisted:name={crash_job_name}"
                ))
            })
            .ok_or_else(|| {
                format!(
                    "Submit job identity was not durably committed before resume: {submit_trace:?}"
                )
            })?
            .to_owned();
        let workload_job_access_marker = submit_trace
            .lines()
            .rev()
            .find(|line| {
                line.contains(&format!(
                    "job:restricted-token-open:denied:name={crash_job_name}:win32=5"
                ))
            })
            .ok_or_else(|| {
                format!(
                    "restricted workload token was not denied reopening its named job: {submit_trace:?}"
                )
            })?
            .to_owned();
        let workload_resume_marker = submit_trace
            .lines()
            .rev()
            .find(|line| *line == "submit:process:resume:ready")
            .ok_or_else(|| {
                format!("workload was not resumed after its durable job commit: {submit_trace:?}")
            })?
            .to_owned();
        let submit_lines = submit_trace.lines().collect::<Vec<_>>();
        let access_index = submit_lines
            .iter()
            .position(|line| *line == workload_job_access_marker.as_str())
            .ok_or("workload job access denial marker disappeared from Submit trace")?;
        let persisted_index = submit_lines
            .iter()
            .position(|line| *line == persisted_job_marker.as_str())
            .ok_or("persisted job identity marker disappeared from Submit trace")?;
        let resume_index = submit_lines
            .iter()
            .rposition(|line| *line == workload_resume_marker.as_str())
            .ok_or("workload resume marker disappeared from Submit trace")?;
        let submit_launch_order = vec![
            workload_job_access_marker.clone(),
            persisted_job_marker.clone(),
            workload_resume_marker.clone(),
        ];
        if !(access_index < persisted_index && persisted_index < resume_index) {
            return Err(format!(
                "job identity, workload-token denial, and resume markers are out of order: {submit_launch_order:?}"
            ));
        }
        let root_pid = trace_u32_after_marker(&submit_trace, "process:create:ready:pid=")
            .ok_or_else(|| {
                format!("root workload PID missing from Submit trace: {submit_trace:?}")
            })?;
        let root_process = open_process_for_wait(root_pid, "open live workload root")?;
        let (child_pid, child_process) =
            wait_workload_descendant(root_pid, Duration::from_secs(15))?;

        let (terminated_pid, _service_process) =
            terminate_isolated_service(&fixture.service_name, &fixture.service_exe)?;
        wait_stopped(&fixture.service_name, Duration::from_secs(15))?;
        require_process_alive_after_service_termination(root_process.0, "workload root")?;
        require_process_alive_after_service_termination(child_process.0, "workload descendant")?;
        set_stage(&mut evidence, "workload_stop_receipt_capacity_seed");
        let admin_catalog: ScmSignedCatalogEnvelope = serde_json::from_slice(
            &fixture
                .dashboard_service_session
                .as_ref()
                .ok_or("Dashboard fixture is missing")?
                .original_catalog,
        )
        .map_err(|error| {
            format!("parse signed caller scope for workload receipt seeding: {error}")
        })?;
        let admin_scope = &admin_catalog
            .payload
            .entries
            .first()
            .ok_or("signed administrative catalog entry is missing")?
            .context;
        let lifecycle_ping_request_id = request_id_for("workload_submit", &submit_payload)?;
        let workload_database = fixture.root.join("state/workload.sqlite");
        let workload_capacity_seed = seed_workload_receipts_to_capacity(
            &workload_database,
            &admin_scope.owner,
            &admin_scope.app_instance,
            &admin_scope.session,
            "lifecycle-ping",
            &fixture.artifact_sha256,
            &lifecycle_ping_request_id,
        )?;
        run_service_cli(fixture, "start")?;
        let recovered_pid = wait_running(
            &fixture.service_name,
            Some(terminated_pid),
            Duration::from_secs(60),
        )?;
        let after_recovery = pipe_request(
            &fixture.pipe_name,
            "settings_get",
            json!({"key":"lifecycle/theme"}),
        )?;
        if after_recovery["value"] != "blue" || after_recovery["revision"] != 1 {
            return Err(format!(
                "settings unavailable after crash recovery: {after_recovery}"
            ));
        }
        let recovered_item = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_get",
            json!({"item":"lifecycle/item","revision":null}),
        )?;
        if recovered_item["revision"] != 4 || recovered_item["bytes"] != json!([111, 122, 109, 97])
        {
            return Err(format!(
                "OzmaFS item unavailable after crash recovery: {recovered_item}"
            ));
        }
        let crash_settings_replay =
            pipe_request(&fixture.pipe_name, "settings_put", settings_put.clone())?;
        let crash_item_replay = pipe_request(&fixture.pipe_name, "ozma_fs_put", item_put.clone())?;
        let crash_log_replay =
            pipe_request(&fixture.pipe_name, "ozma_log_append", log_append.clone())?;
        let crash_log_head = pipe_request(
            &fixture.pipe_name,
            "ozma_log_head",
            json!({"stream":"stdout"}),
        )?;
        let crash_log_tail = pipe_request(
            &fixture.pipe_name,
            "ozma_log_tail",
            json!({"stream":"stdout","after_sequence":0,"limit":16}),
        )?;
        let crash_settings_after_replay = pipe_request(
            &fixture.pipe_name,
            "settings_get",
            json!({"key":"lifecycle/theme"}),
        )?;
        let crash_item_after_replay = pipe_request(
            &fixture.pipe_name,
            "ozma_fs_get",
            json!({"item":"lifecycle/item","revision":null}),
        )?;
        if crash_settings_replay["request_id"] != settings_receipt["request_id"]
            || crash_settings_replay["revision"] != settings_receipt["revision"]
            || crash_item_replay["request_id"] != item_receipt["request_id"]
            || crash_item_replay["revision"] != item_receipt["revision"]
            || crash_settings_after_replay["value"] != "blue"
            || crash_settings_after_replay["revision"] != settings_receipt["revision"]
            || crash_item_after_replay["bytes"] != recovered_item["bytes"]
            || crash_item_after_replay["revision"] != item_receipt["revision"]
            || crash_log_replay["replayed"] != true
            || crash_log_replay["sequence"] != log_receipt["sequence"]
            || crash_log_replay["digest"] != log_receipt["digest"]
            || crash_log_head["latest_sequence"] != 5
            || crash_log_tail["latest_sequence"] != 5
            || crash_log_tail["dropped_records"] != 4
            || crash_log_tail["dropped_bytes"] != 16
        {
            return Err(format!(
                "durable receipts changed after hard crash: settings={crash_settings_replay}; item={crash_item_replay}; log={crash_log_replay}; head={crash_log_head}; tail={crash_log_tail}"
            ));
        }
        evidence.cases.insert(
            "durable_receipts_after_hard_crash".into(),
            json!({
                "status":"passed",
                "settings":{
                    "request_id":crash_settings_replay["request_id"],
                    "revision":crash_settings_replay["revision"],
                    "value_after_replay":crash_settings_after_replay["value"]
                },
                "ozmafs":{
                    "request_id":crash_item_replay["request_id"],
                    "revision":crash_item_replay["revision"],
                    "bytes_after_replay":crash_item_after_replay["bytes"]
                },
                "logs":{
                    "replayed":crash_log_replay["replayed"],
                    "sequence":crash_log_replay["sequence"],
                    "digest":crash_log_replay["digest"],
                    "head_after_replay":crash_log_head["latest_sequence"],
                    "tail_after_replay":{
                        "latest_sequence":crash_log_tail["latest_sequence"],
                        "dropped_records":crash_log_tail["dropped_records"],
                        "dropped_bytes":crash_log_tail["dropped_bytes"]
                    }
                }
            }),
        );
        let startup_trace_full =
            fs::read_to_string(fixture.root.join("state/workload.startup-trace"))
                .map_err(|error| format!("read hard-crash startup trace: {error}"))?;
        let startup_begin = startup_trace_full
            .rfind("runtime-start:begin")
            .ok_or_else(|| {
                format!("service startup marker missing after hard crash: {startup_trace_full:?}")
            })?;
        let startup_trace = &startup_trace_full[startup_begin..];
        let recovered_job_marker = format!("startup:workload-job:recovered:name={crash_job_name}:");
        let recovered_job_line = startup_trace
            .lines()
            .find(|line| line.contains(&recovered_job_marker))
            .ok_or_else(|| {
                format!("startup did not report recovery of the exact named job: {startup_trace:?}")
            })?;
        if !recovered_job_line.contains("active_processes_after=0") {
            return Err(format!(
                "startup did not confirm the crashed job empty: {recovered_job_line}"
            ));
        }
        let active_before = trace_u32_after_marker(recovered_job_line, "active_processes_before=")
            .ok_or_else(|| {
                format!("startup omitted pre-drain Job Object count: {recovered_job_line}")
            })?;
        let terminated_during_startup =
            trace_value_after_marker(recovered_job_line, "terminated=") == Some("true");
        let active_after = trace_u32_after_marker(recovered_job_line, "active_processes_after=")
            .ok_or_else(|| {
                format!("startup omitted post-drain Job Object count: {recovered_job_line}")
            })?;
        if active_before < 2 || !terminated_during_startup || active_after != 0 {
            return Err(format!(
                "startup must drain both still-live hard-crash processes before ACE pruning: {recovered_job_line}"
            ));
        }
        wait_for_process_exit(root_process.0, Duration::from_secs(15), "workload root")?;
        wait_for_process_exit(
            child_process.0,
            Duration::from_secs(15),
            "workload descendant",
        )?;
        let job_drain_offset = startup_trace
            .find(recovered_job_line)
            .ok_or("recovered job marker offset missing")?;
        let ace_prune_offset = startup_trace
            .find("startup:window-station:ace-journal=")
            .ok_or_else(|| {
                format!("startup did not record ACE reconciliation: {startup_trace:?}")
            })?;
        let all_jobs_drained_offset = startup_trace
            .find("startup:workload-jobs:drained:")
            .ok_or_else(|| {
                format!("startup did not report workload job drain completion: {startup_trace:?}")
            })?;
        if job_drain_offset > all_jobs_drained_offset || all_jobs_drained_offset > ace_prune_offset
        {
            return Err(format!(
                "workload job recovery must finish before ACE pruning: {startup_trace:?}"
            ));
        }
        let crash_lost = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-hard-crash"}),
        )?;
        if crash_lost["desired"]["phase"] != "running" || crash_lost["observed"]["phase"] != "lost"
        {
            return Err(format!(
                "hard-crashed workload did not recover Lost: {crash_lost}"
            ));
        }
        let crash_replay = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            crash_submit_payload.clone(),
        )?;
        if crash_replay["replayed"] != true || crash_replay["workload_revision"] != 1 {
            return Err(format!(
                "hard-crashed Submit replay changed its receipt: {crash_replay}"
            ));
        }
        let crash_after_replay = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-hard-crash"}),
        )?;
        if crash_after_replay["observed"]["phase"] != "lost" {
            return Err(format!(
                "hard-crashed Submit replay relaunched the workload: {crash_after_replay}"
            ));
        }
        let crash_stop_payload = json!({
            "workload_id":"lifecycle-hard-crash",
            "expected_workload_revision":1
        });
        let crash_stop_request_id = request_id_for("workload_stop", &crash_stop_payload)?;
        let crash_stop = pipe_request(
            &fixture.pipe_name,
            "workload_stop",
            crash_stop_payload.clone(),
        )?;
        if crash_stop["store_revision"] != 10 || crash_stop["workload_revision"] != 2 {
            return Err(format!(
                "unexpected Stop receipt for crashed workload: {crash_stop}"
            ));
        }
        evidence.cases.insert(
            "crash_recovery".into(),
            json!({
                "status":"passed",
                "pid_terminated":terminated_pid,
                "pid_after":recovered_pid,
                "live_workload_id":"lifecycle-hard-crash",
                "root_pid":root_pid,
                "descendant_pid":child_pid,
                "root_alive_after_service_termination":true,
                "descendant_alive_after_service_termination":true,
                "root_exited_after_recovery":true,
                "descendant_exited_after_recovery":true,
                "named_job_identity_sha256":hex(&Sha256::digest(crash_job_name.as_bytes())),
                "persisted_job_identity_marker":persisted_job_marker,
                "workload_job_access_denied_marker":workload_job_access_marker,
                "submit_launch_order":submit_launch_order,
                "job_empty_before_ace_pruning":true,
                "recovered_observation":"lost",
                "exact_submit_replay_did_not_relaunch":true,
                "startup_trace":startup_trace.lines().filter(|line| line.starts_with("startup:workload-job:") || line.starts_with("startup:workload-jobs:") || line.starts_with("startup:window-station:ace-journal=")).collect::<Vec<_>>()
            }),
        );

        set_stage(
            &mut evidence,
            "workload_stop_receipt_capacity_ping_submit_replay",
        );
        let ping_state_after_crash = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-ping"}),
        )?;
        if ping_state_after_crash["desired"]["phase"] != "stopped"
            || ping_state_after_crash["desired"]["revision"] != 2
            || ping_state_after_crash["observed"]["phase"].as_str()
                != Some(workload_capacity_seed.original_record_observation.as_str())
        {
            return Err(format!(
                "lifecycle-ping record did not survive hard-crash recovery in its stopped state: {ping_state_after_crash}"
            ));
        }
        let submit_trace_path = fixture.root.join("state/workload.submit-trace");
        let resume_count_before_replay =
            count_trace_marker(&submit_trace_path, "submit:process:resume:ready")?;
        let ping_submit_replay = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            submit_payload.clone(),
        )?;
        let mut expected_ping_replay = submitted.clone();
        expected_ping_replay["replayed"] = json!(true);
        if ping_submit_replay != expected_ping_replay {
            return Err(format!(
                "lifecycle-ping Submit receipt changed after receipt seeding and hard-crash recovery: original={submitted}; replay={ping_submit_replay}"
            ));
        }
        let ping_state_after_replay = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-ping"}),
        )?;
        let resume_count_after_replay =
            count_trace_marker(&submit_trace_path, "submit:process:resume:ready")?;
        if ping_state_after_replay["desired"]["phase"] != "stopped"
            || ping_state_after_replay["observed"]["phase"].as_str()
                != Some(workload_capacity_seed.original_record_observation.as_str())
            || resume_count_after_replay != resume_count_before_replay
        {
            return Err(format!(
                "lifecycle-ping Submit replay changed its stopped record or launched a process: get={ping_state_after_replay}; resume markers={resume_count_before_replay}->{resume_count_after_replay}"
            ));
        }

        set_stage(&mut evidence, "workload_stop_receipt_capacity_stop_at_cap");
        let crash_stopped = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-hard-crash"}),
        )?;
        if crash_stopped["desired"]["phase"] != "stopped"
            || crash_stopped["desired"]["revision"] != 2
            || crash_stopped["observed"]["phase"] != "lost"
        {
            return Err(format!(
                "hard-crash workload Stop did not persist stopped state at full Submit receipt capacity: {crash_stopped}"
            ));
        }
        let snapshot_after_stop = query_workload_capacity_snapshot(
            &workload_database,
            &admin_scope.owner,
            &admin_scope.app_instance,
            &admin_scope.session,
            "lifecycle-hard-crash",
            &request_id_for("workload_submit", &crash_submit_payload)?,
            &crash_stop_request_id,
            "",
        )?;
        if snapshot_after_stop.receipt_count != WORKLOAD_RECEIPT_CAPACITY + 1
            || snapshot_after_stop.record_count != workload_capacity_seed.record_count_before
            || snapshot_after_stop.store_revision != 10
            || snapshot_after_stop
                .target_record
                .as_ref()
                .map(|record| record.3)
                != Some(2)
            || snapshot_after_stop.original_receipt.is_none()
            || snapshot_after_stop.stop_receipt.is_none()
        {
            return Err(format!(
                "workload Stop-at-cap durable state is wrong: {snapshot_after_stop:?}"
            ));
        }
        let stop_status = query_status(&fixture.service_name)
            .map_err(|error| format!("query service after Stop at receipt capacity: {error}"))?;
        if stop_status.current_state != ServiceState::Running
            || stop_status.process_id != Some(recovered_pid)
        {
            return Err(format!(
                "service was not Running after Stop at receipt capacity: {stop_status:?}"
            ));
        }

        set_stage(
            &mut evidence,
            "workload_stop_receipt_capacity_restart_and_exact_replay",
        );
        run_service_cli(fixture, "restart")?;
        let stop_replay_pid = wait_running(
            &fixture.service_name,
            Some(recovered_pid),
            Duration::from_secs(45),
        )?;
        let crash_stop_replay = pipe_request(
            &fixture.pipe_name,
            "workload_stop",
            crash_stop_payload.clone(),
        )?;
        let mut expected_stop_replay = crash_stop.clone();
        expected_stop_replay["replayed"] = json!(true);
        if crash_stop_replay != expected_stop_replay {
            return Err(format!(
                "hard-crash workload Stop replay changed its durable receipt: original={crash_stop}; replay={crash_stop_replay}"
            ));
        }
        let crash_stopped_after_replay = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-hard-crash"}),
        )?;
        let snapshot_after_stop_replay = query_workload_capacity_snapshot(
            &workload_database,
            &admin_scope.owner,
            &admin_scope.app_instance,
            &admin_scope.session,
            "lifecycle-hard-crash",
            &request_id_for("workload_submit", &crash_submit_payload)?,
            &crash_stop_request_id,
            "",
        )?;
        let resume_count_after_stop_replay =
            count_trace_marker(&submit_trace_path, "submit:process:resume:ready")?;
        let replay_status = query_status(&fixture.service_name)
            .map_err(|error| format!("query service after Stop replay: {error}"))?;
        if crash_stopped_after_replay["desired"]["phase"] != "stopped"
            || crash_stopped_after_replay["observed"]["phase"] != "lost"
            || snapshot_after_stop_replay != snapshot_after_stop
            || resume_count_after_stop_replay != resume_count_before_replay
            || replay_status.current_state != ServiceState::Running
            || replay_status.process_id != Some(stop_replay_pid)
        {
            return Err(format!(
                "Stop replay changed durable state, relaunched a workload, or lost service readiness: get={crash_stopped_after_replay}; state={snapshot_after_stop_replay:?}; service={replay_status:?}"
            ));
        }

        set_stage(
            &mut evidence,
            "workload_stop_receipt_capacity_new_submit_denial",
        );
        let overflow_payload = json!({
            "workload_id":"lifecycle-stop-cap-overflow",
            "expected_store_revision":10,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let overflow_request_id = request_id_for("workload_submit", &overflow_payload)?;
        let overflow_error = pipe_request(&fixture.pipe_name, "workload_submit", overflow_payload)
            .expect_err("new Submit must be denied at the ordinary workload receipt cap");
        if !overflow_error.contains(r#"{"Err":"resource_exhausted"}"#) {
            return Err(format!(
                "new Submit at workload receipt capacity returned the wrong fault: {overflow_error}"
            ));
        }
        let snapshot_after_overflow = query_workload_capacity_snapshot(
            &workload_database,
            &admin_scope.owner,
            &admin_scope.app_instance,
            &admin_scope.session,
            "lifecycle-hard-crash",
            &request_id_for("workload_submit", &crash_submit_payload)?,
            &crash_stop_request_id,
            &overflow_request_id,
        )?;
        let overflow_status = query_status(&fixture.service_name)
            .map_err(|error| format!("query service after workload receipt-cap denial: {error}"))?;
        let resume_count_after_overflow =
            count_trace_marker(&submit_trace_path, "submit:process:resume:ready")?;
        if snapshot_after_overflow != snapshot_after_stop_replay
            || snapshot_after_overflow.overflow_record_present
            || snapshot_after_overflow.overflow_receipt_present
            || overflow_status.current_state != ServiceState::Running
            || overflow_status.process_id != Some(stop_replay_pid)
            || resume_count_after_overflow != resume_count_before_replay
        {
            return Err(format!(
                "resource-exhausted Submit changed records/receipts, launched a process, or stopped SCM: state={snapshot_after_overflow:?}; service={overflow_status:?}; resume markers={resume_count_before_replay}->{resume_count_after_overflow}"
            ));
        }

        // Remove only the synthetic same-scope seed rows so later lifecycle
        // Submit cases continue to exercise a non-full receipt table.
        run_service_cli(fixture, "stop")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        let seeded_rows_removed = remove_workload_receipt_seeds(
            &workload_database,
            &admin_scope.owner,
            &admin_scope.app_instance,
            &admin_scope.session,
        )?;
        let cleaned_capacity_state = query_workload_capacity_snapshot(
            &workload_database,
            &admin_scope.owner,
            &admin_scope.app_instance,
            &admin_scope.session,
            "lifecycle-hard-crash",
            &request_id_for("workload_submit", &crash_submit_payload)?,
            &crash_stop_request_id,
            &overflow_request_id,
        )?;
        if seeded_rows_removed != workload_capacity_seed.receipt_count_added
            || cleaned_capacity_state.receipt_count
                != workload_capacity_seed.receipt_count_before + 1
            || cleaned_capacity_state.store_revision != 10
            || cleaned_capacity_state
                .target_record
                .as_ref()
                .map(|record| record.3)
                != Some(2)
            || cleaned_capacity_state.original_receipt.is_none()
            || cleaned_capacity_state.stop_receipt.is_none()
            || cleaned_capacity_state.overflow_record_present
            || cleaned_capacity_state.overflow_receipt_present
        {
            return Err(format!(
                "temporary workload receipt seeds were not removed cleanly: removed={seeded_rows_removed}; state={cleaned_capacity_state:?}"
            ));
        }
        run_service_cli(fixture, "start")?;
        let service_after_seed_cleanup = wait_running(
            &fixture.service_name,
            Some(stop_replay_pid),
            Duration::from_secs(45),
        )?;
        evidence.cases.insert(
            "workload_stop_receipt_capacity".into(),
            json!({
                "status":"passed",
                "receipt_capacity":WORKLOAD_RECEIPT_CAPACITY,
                "seed_scope":{"owner":admin_scope.owner,"app_instance":admin_scope.app_instance,"session":admin_scope.session},
                "seed_operation":"submit",
                "seed_rows_validated":true,
                "seed_receipt_prefix":WORKLOAD_RECEIPT_SEED_PREFIX,
                "service_pid_terminated":terminated_pid,
                "service_pid_after_crash_recovery":recovered_pid,
                "service_pid_after_stop_replay":stop_replay_pid,
                "service_pid_after_seed_cleanup":service_after_seed_cleanup,
                "receipt_count_before_seed":workload_capacity_seed.receipt_count_before,
                "seed_receipts_added":workload_capacity_seed.receipt_count_added,
                "receipt_count_at_submit_capacity":workload_capacity_seed.receipt_count_at_capacity,
                "record_count_before_seed":workload_capacity_seed.record_count_before,
                "record_count_at_submit_capacity":snapshot_after_stop.record_count,
                "store_revision_before_seed":workload_capacity_seed.store_revision,
                "preserved_lifecycle_ping":{"workload_id":"lifecycle-ping","receipt":{"request_id":lifecycle_ping_request_id,"operation":"submit","store_revision":workload_capacity_seed.original_submit_store_revision,"workload_revision":workload_capacity_seed.original_submit_workload_revision,"request_hash_sha256":workload_capacity_seed.original_submit_hash_sha256},"replay_request_id":request_id_for("workload_submit", &submit_payload)?,"record_after_crash":{"desired":"stopped","observed":workload_capacity_seed.original_record_observation,"workload_revision":2},"record_after_replay":{"desired":ping_state_after_replay["desired"]["phase"],"observed":ping_state_after_replay["observed"]["phase"],"workload_revision":ping_state_after_replay["desired"]["revision"]},"exact_replay":ping_submit_replay,"replay_did_not_launch":true},
                "hard_crash_submit_replay":{"workload_id":"lifecycle-hard-crash","replay_request_id":request_id_for("workload_submit", &crash_submit_payload)?,"get_after_restart":{"desired":"running","observed":"lost"},"exact_replay":crash_replay,"replay_did_not_launch":true},
                "resume_markers_before_replay":resume_count_before_replay,
                "resume_markers_after_replay":resume_count_after_replay,
                "stop_request_id":crash_stop_request_id,
                "stop_at_capacity":crash_stop,
                "receipt_count_after_stop":snapshot_after_stop.receipt_count,
                "stop_replay_after_restart":crash_stop_replay,
                "receipt_count_after_stop_replay":snapshot_after_stop_replay.receipt_count,
                "record_after_stop":{"desired":"stopped","observed":crash_stopped["observed"]["phase"],"workload_revision":2},
                "stop_replay_exact":true,
                "stop_replay_preserved_state":true,
                "resume_markers_after_stop_replay":resume_count_after_stop_replay,
                "service_running_after_stop":true,
                "service_running_after_stop_replay":true,
                "overflow_request_id":overflow_request_id,
                "overflow_fault":"resource_exhausted",
                "overflow_record_present":snapshot_after_overflow.overflow_record_present,
                "overflow_receipt_present":snapshot_after_overflow.overflow_receipt_present,
                "receipt_count_after_overflow":snapshot_after_overflow.receipt_count,
                "record_count_after_overflow":snapshot_after_overflow.record_count,
                "resume_markers_after_overflow":resume_count_after_overflow,
                "service_running_after_overflow":true,
                "receipt_seed_rows_removed_after_case":seeded_rows_removed,
                "receipt_count_after_seed_cleanup":cleaned_capacity_state.receipt_count,
                "record_count_after_seed_cleanup":cleaned_capacity_state.record_count
            }),
        );

        set_stage(&mut evidence, "workload_record_capacity");
        let workload_record_case = run_workload_record_capacity_case(
            fixture,
            admin_scope,
            &submit_payload,
            &submitted,
            &fixture.artifact_sha256,
        )?;
        evidence
            .cases
            .insert("workload_record_capacity".into(), workload_record_case);

        set_stage(&mut evidence, "ozmafs_revision_capacity");
        let ozmafs_revision_case = run_ozmafs_revision_capacity_case(fixture, admin_scope)?;
        evidence
            .cases
            .insert("ozmafs_revision_capacity".into(), ozmafs_revision_case);

        set_stage(&mut evidence, "ozmafs_item_capacity");
        let ozmafs_item_case = run_ozmafs_item_capacity_case(fixture, admin_scope)?;
        evidence
            .cases
            .insert("ozmafs_item_capacity".into(), ozmafs_item_case);

        set_stage(&mut evidence, "ozmafs_receipt_capacity");
        let ozmafs_receipt_case = run_ozmafs_receipt_capacity_case(fixture, admin_scope)?;
        evidence
            .cases
            .insert("ozmafs_receipt_capacity".into(), ozmafs_receipt_case);

        set_stage(&mut evidence, "workload_resource_limits");
        let initial_service_pid = query_status(&fixture.service_name)
            .map_err(|error| {
                format!("query service status before resource-limit restart: {error}")
            })?
            .process_id
            .ok_or("service status omitted PID before resource-limit restart")?;
        let restricted_config_sha256 = set_fixture_active_process_limit(fixture, 1)?;
        let submit_trace_path = fixture.root.join("state/workload.submit-trace");
        let get_trace_path = fixture.root.join("state/workload.get-trace");
        let _ = fs::remove_file(&submit_trace_path);
        let _ = fs::remove_file(&get_trace_path);
        run_service_cli(fixture, "restart")?;
        let limited_service_pid = wait_running(
            &fixture.service_name,
            Some(initial_service_pid),
            Duration::from_secs(45),
        )?;
        let limited_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            json!({
                "workload_id":"lifecycle-process-limit",
            "expected_store_revision":10,
                "backend":"native_process",
                "artifact_digest":fixture.artifact_sha256
            }),
        )?;
        if limited_submit["store_revision"] != 11 || limited_submit["workload_revision"] != 1 {
            return Err(format!(
                "unexpected process-limit WorkloadSubmit receipt: {limited_submit}"
            ));
        }
        let limited_submit_trace = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read process-limit Submit trace: {error}"))?;
        let configured_readback_marker = "submit:process:job:resource-limits:readback:cpu_rate_basis_points=10000:job_memory_limit_bytes=67108864:active_process_limit=1:verified=true";
        if !limited_submit_trace
            .lines()
            .any(|line| line == configured_readback_marker)
        {
            return Err(format!(
                "authorized Submit omitted exact native Job Object readback marker `{configured_readback_marker}`: {limited_submit_trace:?}"
            ));
        }
        let limited_lost = wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-process-limit",
            "running",
            "lost",
            Duration::from_secs(30),
        )
        .map_err(|error| {
            let service_status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
            let startup_trace = read_trace_tail(fixture.root.join("state/workload.startup-trace"));
            let submit_trace = read_trace_tail(&submit_trace_path);
            let get_trace = read_trace_tail(&get_trace_path);
            format!(
                "{error}; service status: {service_status}; workload startup trace: {startup_trace:?}; workload Submit trace: {submit_trace:?}; workload Get trace: {get_trace:?}"
            )
        })?;
        let process_limit_exit_marker = "get:process-exit:code=0xe2000718";
        let deadline = Instant::now() + Duration::from_secs(10);
        let root_pid = trace_u32_after_marker(&limited_submit_trace, "process:create:ready:pid=")
            .ok_or_else(|| {
            format!("process-limit root PID missing: {limited_submit_trace:?}")
        })?;
        let root_process = open_process_for_wait(root_pid, "open process-limit workload root")?;
        wait_for_process_exit(
            root_process.0,
            deadline.saturating_duration_since(Instant::now()),
            "process-limit workload root",
        )?;
        let get_trace = fs::read_to_string(&get_trace_path)
            .map_err(|error| format!("read process-limit Get trace: {error}"))?;
        if !get_trace
            .lines()
            .any(|line| line == process_limit_exit_marker)
            || limited_lost["observed"]["phase"] != "lost"
            || limited_lost["observed"]["failure"] != "process_exited"
        {
            return Err(format!(
                "process limit did not deny the fixture child with ERROR_NOT_ENOUGH_QUOTA and report Lost/ProcessExited: get={limited_lost}; trace={get_trace:?}"
            ));
        }
        let limited_stop = pipe_request(
            &fixture.pipe_name,
            "workload_stop",
            json!({"workload_id":"lifecycle-process-limit","expected_workload_revision":1}),
        )?;
        if limited_stop["store_revision"] != 12 || limited_stop["workload_revision"] != 2 {
            return Err(format!(
                "process-limit workload cleanup did not commit Stop: {limited_stop}"
            ));
        }
        let restored_config_sha256 = set_fixture_active_process_limit(fixture, 2)?;
        evidence.config_sha256 = Some(restored_config_sha256.clone());
        run_service_cli(fixture, "restart")?;
        let restored_service_pid = wait_running(
            &fixture.service_name,
            Some(limited_service_pid),
            Duration::from_secs(45),
        )?;
        evidence.cases.insert(
            "workload_resource_limits".into(),
            json!({
                "status":"passed",
                "authorized_artifact_sha256":fixture.artifact_sha256,
                "restricted_config_sha256":restricted_config_sha256,
                "restored_config_sha256":restored_config_sha256,
                "service_pid_before":initial_service_pid,
                "service_pid_limited":limited_service_pid,
                "service_pid_restored":restored_service_pid,
                "submit_store_revision":limited_submit["store_revision"],
                "submit_workload_revision":limited_submit["workload_revision"],
                "configured_readback_marker":configured_readback_marker,
                "process_limit_exit_marker":process_limit_exit_marker,
                "observed":"lost",
                "failure":"process_exited",
                "error":"ERROR_NOT_ENOUGH_QUOTA",
                "root_exited":true,
                "descendant_created":false,
                "stop_workload_revision":limited_stop["workload_revision"],
                "stop_store_revision":limited_stop["store_revision"],
                "restored_active_process_limit":2
            }),
        );

        set_stage(&mut evidence, "shutdown_drain_active_workload");
        let drain_submit_payload = json!({
            "workload_id":"lifecycle-shutdown-drain",
            "expected_store_revision":12,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let drain_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            drain_submit_payload.clone(),
        )?;
        if drain_submit["store_revision"] != 13 || drain_submit["workload_revision"] != 1 {
            return Err(format!(
                "unexpected shutdown-drain Submit receipt: {drain_submit}"
            ));
        }
        let drain_running = wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-shutdown-drain",
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        if drain_running["observed"]["phase"] != "running" {
            return Err(format!(
                "shutdown-drain workload was not running: {drain_running}"
            ));
        }

        set_stage(&mut evidence, "stop_with_active_workload");
        let keeper_release_marker_path = fixture.root.join("state/workload.keeper-release-crash");
        fs::write(
            &keeper_release_marker_path,
            b"crash-after-keeper-release-pending\n",
        )
        .map_err(|error| format!("arm keeper release outbox crash cut: {error}"))?;
        let service_pid_before_keeper_cut = query_status(&fixture.service_name)
            .map_err(|error| format!("query service PID before keeper release cut: {error}"))?
            .process_id
            .ok_or("service status omitted PID before keeper release cut")?;
        run_service_cli(fixture, "stop")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        if keeper_release_marker_path.exists() {
            return Err("keeper release outbox crash marker was not consumed".into());
        }
        let shutdown_trace = fs::read_to_string(fixture.root.join("state/workload.shutdown-trace"))
            .map_err(|error| format!("read workload shutdown trace: {error}"))?;
        let shutdown_start = shutdown_trace
            .rfind("shutdown:begin")
            .ok_or_else(|| format!("missing shutdown begin marker: {shutdown_trace:?}"))?;
        let shutdown_trace = &shutdown_trace[shutdown_start..];
        let drain_start = shutdown_trace
            .lines()
            .find(|line| line.starts_with("shutdown:job:start:active_processes="))
            .ok_or_else(|| {
                format!("missing job drain start in shutdown trace: {shutdown_trace:?}")
            })?;
        let active_processes = drain_start
            .strip_prefix("shutdown:job:start:active_processes=")
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| format!("invalid job drain start marker: {drain_start}"))?;
        let pre_release_job_empty_marker = "shutdown:job:drained:active_processes=0";
        let pending_release_marker = "shutdown:keeper-release:pending:name=";
        let pre_release_job_empty_offset = shutdown_trace
            .find(pre_release_job_empty_marker)
            .ok_or("shutdown omitted the pre-release empty Job Object observation")?;
        let pending_release_offset = shutdown_trace
            .find(pending_release_marker)
            .ok_or("shutdown omitted the durable pending keeper-release marker")?;
        if active_processes == 0
            || pre_release_job_empty_offset >= pending_release_offset
            || shutdown_trace
                .contains("shutdown:job:empty:process_signaled=true:active_processes=0")
            || shutdown_trace.contains("shutdown:drain:complete:groups=1")
        {
            return Err(format!(
                "keeper release fault cut did not occur after draining and before shutdown completed: {shutdown_trace:?}"
            ));
        }
        let workload_database = fixture.root.join("state/workload.sqlite");
        let (drained_job_name, drained_observation, drained_desired, pending_state): (
            Option<String>,
            String,
            String,
            Option<String>,
        ) = {
            let connection =
                Connection::open_with_flags(&workload_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(|error| format!("open workload journal after keeper cut: {error}"))?;
            let (job_name, observation, desired): (Option<String>, String, String) = connection
                .query_row(
                    "SELECT job_name,observation,desired_phase FROM workload_records WHERE workload_id='lifecycle-shutdown-drain'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|error| format!("read drained workload record: {error}"))?;
            let name = shutdown_trace
                .lines()
                .find_map(|line| line.strip_prefix("shutdown:keeper-release:pending:name="))
                .map(str::to_owned)
                .ok_or("shutdown trace omitted durable keeper release identity")?;
            let pending = connection
                .query_row(
                    "SELECT state FROM workload_keeper_releases WHERE job_name=?1",
                    [&name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| format!("query pending keeper release row: {error}"))?;
            if pending.as_deref() != Some("release_pending") {
                return Err(format!(
                    "keeper release was not durably pending: {pending:?}"
                ));
            }
            (job_name, observation, desired, pending)
        };
        if drained_job_name.is_some()
            || drained_observation != "lost"
            || drained_desired != "running"
            || pending_state.as_deref() != Some("release_pending")
        {
            return Err(format!(
                "keeper release cut did not preserve the expected durable state: job={drained_job_name:?}, observation={drained_observation}, desired={drained_desired}, pending={pending_state:?}"
            ));
        }
        let release_job_name = shutdown_trace
            .lines()
            .find_map(|line| line.strip_prefix("shutdown:keeper-release:pending:name="))
            .ok_or("shutdown trace omitted pending keeper job name")?
            .to_owned();
        let release_pending_before_restart = 1u64;
        set_stage(&mut evidence, "restart_after_keeper_release_cut");
        run_service_cli(fixture, "start")?;
        let service_pid_after_keeper_cut = wait_running(
            &fixture.service_name,
            Some(service_pid_before_keeper_cut),
            Duration::from_secs(45),
        )?;
        let startup_trace_full =
            fs::read_to_string(fixture.root.join("state/workload.startup-trace"))
                .map_err(|error| format!("read keeper release recovery startup trace: {error}"))?;
        let startup_begin = startup_trace_full
            .rfind("runtime-start:begin")
            .ok_or("keeper release recovery omitted runtime-start marker")?;
        let startup_trace = &startup_trace_full[startup_begin..];
        let keeper_release_marker = format!(
            "workload-keeper-release:signaled:name_sha256={}:event=present:outbox=deleted",
            hex(&Sha256::digest(release_job_name.as_bytes()))
        );
        let release_marker_offset =
            startup_trace.find(&keeper_release_marker).ok_or_else(|| {
                format!("startup did not signal/delete pending keeper release: {startup_trace:?}")
            })?;
        let startup_ready_offset = startup_trace
            .find("runtime-start:ready")
            .ok_or("service startup did not reach ready after keeper release")?;
        if release_marker_offset >= startup_ready_offset {
            return Err("listener readiness preceded keeper release reconciliation".into());
        }
        let release_pending_after_restart: u64 =
            Connection::open_with_flags(&workload_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .and_then(|connection| {
                    connection.query_row(
                        "SELECT count(*) FROM workload_keeper_releases",
                        [],
                        |row| row.get(0),
                    )
                })
                .map_err(|error| format!("count keeper release rows after restart: {error}"))?;
        if release_pending_after_restart != 0 {
            return Err(format!(
                "keeper release outbox was not cleared during restart: {release_pending_after_restart}"
            ));
        }
        let drained_lost = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-shutdown-drain"}),
        )?;
        let submit_trace_path = fixture.root.join("state/workload.submit-trace");
        let create_count_before_replay = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read workload launch trace before replay: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        let drained_replay = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            drain_submit_payload.clone(),
        )?;
        let create_count_after_replay = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read workload launch trace after replay: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        if drained_lost["observed"]["phase"] != "lost"
            || drained_replay["replayed"] != true
            || drained_replay["workload_revision"] != drain_submit["workload_revision"]
            || create_count_after_replay != create_count_before_replay
        {
            return Err(format!(
                "keeper release recovery changed workload state or replay: get={drained_lost}; replay={drained_replay}"
            ));
        }
        evidence.cases.insert(
            "keeper_release_outbox_crash".into(),
            json!({
                "status":"passed",
                "workload_id":"lifecycle-shutdown-drain",
                "job_name_sha256":hex(&Sha256::digest(release_job_name.as_bytes())),
                "service_pid_before":service_pid_before_keeper_cut,
                "service_pid_after":service_pid_after_keeper_cut,
                "service_terminated_after_cut":true,
                "starting_active_processes":active_processes,
                "pre_release_job_empty_marker":pre_release_job_empty_marker,
                "pre_release_marker_precedes_pending":pre_release_job_empty_offset < pending_release_offset,
                "job_empty_before_release_commit":true,
                "record_after_cut":{"desired":drained_desired,"observation":drained_observation,"job_name":drained_job_name},
                "release_pending_before_restart":release_pending_before_restart,
                "release_pending_after_restart":release_pending_after_restart,
                "release_signal_marker":keeper_release_marker,
                "release_before_listener_ready":true,
                "lost_get_after_restart":drained_lost,
                "exact_submit_replay":drained_replay,
                "exact_replay_did_not_relaunch":create_count_after_replay == create_count_before_replay
            }),
        );

        let cleanup_submit_payload = json!({
            "workload_id":"lifecycle-shutdown-cleanup",
            "expected_store_revision":13,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let cleanup_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            cleanup_submit_payload.clone(),
        )?;
        if cleanup_submit["store_revision"] != 14 {
            return Err(format!(
                "unexpected cleanup Submit receipt: {cleanup_submit}"
            ));
        }
        wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-shutdown-cleanup",
            "running",
            "running",
            Duration::from_secs(30),
        )?;

        set_stage(&mut evidence, "keeper_release_signaled_crash_cut");
        let keeper_signaled_marker_path = fixture
            .root
            .join("state/workload.keeper-release-signaled-crash");
        fs::write(
            &keeper_signaled_marker_path,
            b"crash-after-keeper-release-signaled\n",
        )
        .map_err(|error| format!("arm keeper release signaled crash cut: {error}"))?;
        let service_pid_before_signaled_cut = query_status(&fixture.service_name)
            .map_err(|error| format!("query service PID before signaled keeper cut: {error}"))?
            .process_id
            .ok_or("service status omitted PID before signaled keeper cut")?;
        run_service_cli(fixture, "stop")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        if keeper_signaled_marker_path.exists() {
            return Err("keeper release signaled crash marker was not consumed".into());
        }
        let signaled_shutdown_full =
            fs::read_to_string(fixture.root.join("state/workload.shutdown-trace"))
                .map_err(|error| format!("read signaled keeper shutdown trace: {error}"))?;
        let signaled_shutdown_start =
            signaled_shutdown_full
                .rfind("shutdown:begin")
                .ok_or_else(|| {
                    format!("missing signaled-cut shutdown begin: {signaled_shutdown_full:?}")
                })?;
        let signaled_shutdown_trace = &signaled_shutdown_full[signaled_shutdown_start..];
        let signaled_job_name = signaled_shutdown_trace
            .lines()
            .find_map(|line| line.strip_prefix("shutdown:keeper-release:pending:name="))
            .ok_or("signaled cut omitted pending keeper job name")?
            .to_owned();
        let signaled_job_hash = hex(&Sha256::digest(signaled_job_name.as_bytes()));
        let signaled_cut_marker = format!(
            "shutdown:keeper-release:signaled:name_sha256={signaled_job_hash}:event=present:keeper_exited=true"
        );
        let pending_signaled_offset = signaled_shutdown_trace
            .find("shutdown:keeper-release:pending:name=")
            .ok_or("signaled cut omitted durable pending trace")?;
        let signaled_marker_offset = signaled_shutdown_trace
            .find(&signaled_cut_marker)
            .ok_or("signaled cut omitted successful SetEvent trace")?;
        if pending_signaled_offset >= signaled_marker_offset
            || signaled_shutdown_trace.contains("shutdown:keeper-release:complete:")
            || signaled_shutdown_trace.contains("shutdown:drain:complete:groups=1")
        {
            return Err(format!(
                "signaled crash cut did not occur after SetEvent and before outbox deletion: {signaled_shutdown_trace:?}"
            ));
        }
        let signaled_workload_database = fixture.root.join("state/workload.sqlite");
        let signaled_record_after_cut: Value = {
            let connection = Connection::open_with_flags(
                &signaled_workload_database,
                OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(|error| format!("open journal after signaled keeper cut: {error}"))?;
            let (job_name, observation, desired): (Option<String>, String, String) = connection
                .query_row(
                    "SELECT job_name,observation,desired_phase FROM workload_records WHERE workload_id='lifecycle-shutdown-cleanup'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(|error| format!("read signaled-cut workload record: {error}"))?;
            let pending: Option<String> = connection
                .query_row(
                    "SELECT state FROM workload_keeper_releases WHERE job_name=?1",
                    [&signaled_job_name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| format!("read signaled-cut release row: {error}"))?;
            if job_name.is_some()
                || observation != "lost"
                || desired != "running"
                || pending.as_deref() != Some("release_pending")
            {
                return Err(format!(
                    "signaled cut did not preserve Lost/release_pending state: job={job_name:?}, observation={observation}, desired={desired}, pending={pending:?}"
                ));
            }
            json!({"desired":desired,"observation":observation,"job_name":job_name,"outbox_state":pending})
        };
        set_stage(&mut evidence, "restart_after_keeper_release_signaled_cut");
        run_service_cli(fixture, "start")?;
        let service_pid_after_signaled_cut = wait_running(
            &fixture.service_name,
            Some(service_pid_before_signaled_cut),
            Duration::from_secs(45),
        )?;
        let signaled_startup_full =
            fs::read_to_string(fixture.root.join("state/workload.startup-trace"))
                .map_err(|error| format!("read signaled-cut recovery startup trace: {error}"))?;
        let signaled_startup_begin = signaled_startup_full
            .rfind("runtime-start:begin")
            .ok_or("signaled-cut recovery omitted runtime-start marker")?;
        let signaled_startup_trace = &signaled_startup_full[signaled_startup_begin..];
        let missing_event_marker = format!(
            "workload-keeper-release:reconciled:name_sha256={signaled_job_hash}:event=missing:outbox=deleted"
        );
        let missing_event_offset = signaled_startup_trace
            .find(&missing_event_marker)
            .ok_or_else(|| format!("restart did not safely reconcile a missing keeper event: {signaled_startup_trace:?}"))?;
        let signaled_ready_offset = signaled_startup_trace
            .find("runtime-start:ready")
            .ok_or("signaled-cut recovery did not reach listener readiness")?;
        if missing_event_offset >= signaled_ready_offset {
            return Err("listener readiness preceded missing-event outbox reconciliation".into());
        }
        let signaled_outbox_after_restart: u64 = Connection::open_with_flags(
            &signaled_workload_database,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .and_then(|connection| {
            connection.query_row("SELECT count(*) FROM workload_keeper_releases", [], |row| {
                row.get(0)
            })
        })
        .map_err(|error| format!("count outbox after signaled-cut recovery: {error}"))?;
        if signaled_outbox_after_restart != 0 {
            return Err(format!(
                "signaled-cut outbox remained after recovery: {signaled_outbox_after_restart}"
            ));
        }
        let signaled_lost = pipe_request(
            &fixture.pipe_name,
            "workload_get",
            json!({"workload_id":"lifecycle-shutdown-cleanup"}),
        )?;
        let signaled_launch_count_before_replay = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read launch trace before signaled-cut replay: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        let signaled_replay = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            cleanup_submit_payload.clone(),
        )?;
        let signaled_launch_count_after_replay = fs::read_to_string(&submit_trace_path)
            .map_err(|error| format!("read launch trace after signaled-cut replay: {error}"))?
            .lines()
            .filter(|line| line.starts_with("process:create:ready:pid="))
            .count();
        if signaled_lost["observed"]["phase"] != "lost"
            || signaled_replay["replayed"] != true
            || signaled_replay["workload_revision"] != cleanup_submit["workload_revision"]
            || signaled_launch_count_after_replay != signaled_launch_count_before_replay
        {
            return Err(format!(
                "signaled-cut recovery changed workload state or replay: get={signaled_lost}; replay={signaled_replay}"
            ));
        }
        evidence.cases.insert(
            "keeper_release_outbox_signaled_crash".into(),
            json!({
                "status":"passed",
                "workload_id":"lifecycle-shutdown-cleanup",
                "job_name_sha256":signaled_job_hash,
                "service_pid_before":service_pid_before_signaled_cut,
                "service_pid_after":service_pid_after_signaled_cut,
                "service_terminated_after_cut":true,
                "event_signaled_before_cut":true,
                "signaled_cut_marker":signaled_cut_marker,
                "pending_marker_precedes_signaled_cut":pending_signaled_offset < signaled_marker_offset,
                "keeper_exit_wait_timeout_ms":10000,
                "keeper_exited_before_abort":true,
                "record_after_cut":signaled_record_after_cut,
                "release_pending_before_restart":1,
                "release_pending_after_restart":signaled_outbox_after_restart,
                "missing_event_recovery_marker":missing_event_marker,
                "missing_event_before_listener_ready":true,
                "lost_get_after_restart":signaled_lost,
                "exact_submit_replay":signaled_replay,
                "exact_replay_did_not_relaunch":signaled_launch_count_after_replay == signaled_launch_count_before_replay
            }),
        );

        set_stage(&mut evidence, "ozmafs_logical_byte_capacity");
        let ozmafs_byte_capacity = run_ozmafs_logical_byte_capacity_case(fixture, admin_scope)?;
        evidence
            .cases
            .insert("ozmafs_logical_byte_capacity".into(), ozmafs_byte_capacity);

        let final_cleanup_submit = pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            json!({
                "workload_id":"lifecycle-shutdown-final-cleanup",
                "expected_store_revision":14,
                "backend":"native_process",
                "artifact_digest":fixture.artifact_sha256
            }),
        )?;
        if final_cleanup_submit["store_revision"] != 15 {
            return Err(format!(
                "unexpected final cleanup Submit receipt: {final_cleanup_submit}"
            ));
        }
        wait_workload_phase(
            &fixture.pipe_name,
            "lifecycle-shutdown-final-cleanup",
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        set_stage(&mut evidence, "normal_stop_after_keeper_release_recovery");
        run_service_cli(fixture, "stop")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        let shutdown_trace = fs::read_to_string(fixture.root.join("state/workload.shutdown-trace"))
            .map_err(|error| format!("read final workload shutdown trace: {error}"))?;
        let shutdown_start = shutdown_trace
            .rfind("shutdown:begin")
            .ok_or_else(|| format!("missing final shutdown begin marker: {shutdown_trace:?}"))?;
        let shutdown_trace = &shutdown_trace[shutdown_start..];
        if !shutdown_trace.contains("shutdown:drain:complete:groups=1") {
            return Err(format!(
                "final service stop did not drain cleanup workload: {shutdown_trace:?}"
            ));
        }
        let station_cleanup = shutdown_trace.lines().any(|line| {
            line.starts_with("shutdown:ace-cleanup:object:kind=window_station:")
                && line.contains(":tracked=2:removed=2:readback=passed:baseline-preserved=true")
        });
        let desktop_cleanup = shutdown_trace.lines().any(|line| {
            line.starts_with("shutdown:ace-cleanup:object:kind=desktop:")
                && line.contains(":tracked=2:removed=2:readback=passed:baseline-preserved=true")
        });
        let cleanup_complete = shutdown_trace.contains(
            "shutdown:ace-cleanup:complete:objects=2:aces=4:tracked-objects=2:tracked-aces=4:baseline-preserved=true",
        );
        if !station_cleanup || !desktop_cleanup || !cleanup_complete {
            return Err(format!(
                "final service stop omitted verified ACE cleanup: {shutdown_trace:?}"
            ));
        }
        let runtime_trace =
            fs::read_to_string(fixture.root.join("state/workload.startup-trace"))
                .map_err(|error| format!("read final service shutdown trace: {error}"))?;
        let runtime_shutdown_start =
            runtime_trace
                .rfind("shutdown:workloads:start")
                .ok_or_else(|| {
                    format!("missing final runtime shutdown start marker: {runtime_trace:?}")
                })?;
        let runtime_shutdown_trace = &runtime_trace[runtime_shutdown_start..];
        if !runtime_shutdown_trace.contains("shutdown:workloads:drained")
            || !runtime_shutdown_trace.contains("shutdown:bridge-dropped")
            || runtime_shutdown_trace.find("shutdown:workloads:drained")
                > runtime_shutdown_trace.find("shutdown:bridge-dropped")
        {
            return Err(format!(
                "service bridge was dropped before workload drain: {runtime_shutdown_trace:?}"
            ));
        }
        evidence.cases.insert(
            "service_stop_workload_drain".into(),
            json!({
                "status":"passed",
                "workload_id":"lifecycle-shutdown-drain",
                "starting_active_processes":active_processes,
                "process_signaled":true,
                "job_empty":true,
                "bridge_dropped_after_drain":true,
                "owned_station_aces_removed":2,
                "owned_desktop_aces_removed":2,
                "dacl_readback_verified":true,
                "baseline_acl_preserved":true,
                "cleanup_before_bridge_drop":true
            }),
        );
        evidence.cases.insert("stop".into(), json!("passed"));
        set_stage(&mut evidence, "remove");
        run_service_cli(fixture, "remove")?;
        fixture.installed_or_attempted = false;
        if service_exists(&fixture.service_name) {
            return Err("service still exists after remove command".into());
        }
        evidence.cases.insert("remove".into(), json!("passed"));

        set_stage(&mut evidence, "ace_journal_crash_pending_persisted");
        let pending_recovery = run_ace_journal_crash_recovery_scenario("pending_persisted")?;
        evidence.cases.insert(
            "ace_journal_crash_pending_persisted".into(),
            pending_recovery,
        );
        set_stage(&mut evidence, "ace_journal_crash_dacl_written");
        let dacl_recovery = run_ace_journal_crash_recovery_scenario("dacl_written")?;
        evidence
            .cases
            .insert("ace_journal_crash_dacl_written".into(), dacl_recovery);
        evidence.cases.insert(
            "ace_journal_crash_recovery".into(),
            json!({"status":"passed"}),
        );
        Ok(())
    })();

    let primary_failure = result.as_ref().err().cloned();
    preserve_failure_stage(&mut evidence, primary_failure.is_some());
    let cleanup_result = match fixture.as_mut() {
        Some(fixture) => {
            set_stage(&mut evidence, "cleanup");
            fixture.cleanup()
        }
        None => Ok(()),
    };
    evidence.cleanup = Some(match &cleanup_result {
        Ok(()) => "passed".to_owned(),
        Err(error) => format!("failed: {error}"),
    });
    if let Err(error) = &cleanup_result {
        evidence
            .cases
            .insert("cleanup".into(), json!({"status":"failed","error":error}));
    } else {
        evidence.cases.insert("cleanup".into(), json!("passed"));
    }
    let cleanup_failure = cleanup_result
        .as_ref()
        .err()
        .map(|error| format!("cleanup failed: {error}"));
    preserve_failure_stage(&mut evidence, cleanup_failure.is_some());
    let report_failure = primary_failure.or(cleanup_failure);
    let report_result = write_report(&evidence, report_failure.as_ref());
    if let Err(report_error) = report_result {
        panic!("lifecycle result: {result:?}; report write failed: {report_error}");
    }
    if let Err(error) = result {
        panic!("native SCM lifecycle failed: {error}");
    }
    if let Some(cleanup_error) = evidence
        .cleanup
        .as_ref()
        .filter(|value| value.starts_with("failed"))
    {
        panic!("native SCM lifecycle cleanup failed: {cleanup_error}");
    }
}

fn create_fixture(
    evidence: &mut Evidence,
    fixture_slot: &mut Option<Fixture>,
    diagnostic_private_window_objects: bool,
) -> Result<(), String> {
    create_fixture_with_ace_crash(
        evidence,
        fixture_slot,
        diagnostic_private_window_objects,
        None,
        true,
    )
}

fn create_fixture_with_ace_crash(
    evidence: &mut Evidence,
    fixture_slot: &mut Option<Fixture>,
    diagnostic_private_window_objects: bool,
    diagnostic_crash_after_ace_phase: Option<&str>,
    include_dashboard_service_session: bool,
) -> Result<(), String> {
    let program_files = std::env::var_os("ProgramFiles").ok_or("ProgramFiles is missing")?;
    let nonce = format!(
        "{}{:x}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            & 0xffffffffff
    );
    let service_name = OsString::from(format!("OzmaScm{nonce}"));
    let root = PathBuf::from(program_files).join(format!("OzmaScmFixture-{nonce}"));
    evidence.fixture_root = Some(root.to_string_lossy().into_owned());
    evidence.service_name = Some(service_name.to_string_lossy().into_owned());
    let bin_dir = root.join("bin");
    let control_dir = root.join("control");
    let state_dir = root.join("state");
    let sidecar_probe_path = state_dir.join("sqlite-sidecar-probe-wal");
    let sidecar_rename_source = state_dir.join("sqlite-sidecar-probe-existing");
    let launch_root = root.join("launch");
    let service_exe = bin_dir.join("ozmaos-windows-service.exe");
    let config_path = control_dir.join("service.json");
    *fixture_slot = Some(Fixture {
        root: root.clone(),
        service_name: service_name.clone(),
        service_exe: service_exe.clone(),
        config_path: config_path.clone(),
        pipe_name: String::new(),
        client_sid: String::new(),
        artifact_sha256: String::new(),
        installed_or_attempted: false,
        dashboard_service_session: None,
        status_captured_at_ms: None,
    });
    for directory in [&bin_dir, &control_dir, &state_dir, &launch_root] {
        fs::create_dir_all(directory)
            .map_err(|error| format!("create fixture directory: {error}"))?;
    }
    let launch_image = build_workload_fixture(&control_dir, &launch_root)?;
    fs::copy(SERVICE_BINARY, &service_exe)
        .map_err(|error| format!("copy service executable: {error}"))?;
    let job_keeper_exe = bin_dir.join("ozmaos-windows-job-keeper.exe");
    fs::copy(JOB_KEEPER_BINARY, &job_keeper_exe)
        .map_err(|error| format!("copy job keeper executable: {error}"))?;
    let service_sha = sha256_file(&service_exe)?;
    evidence.service_binary_sha256 = Some(service_sha.clone());
    evidence.job_keeper_binary_sha256 = Some(sha256_file(&job_keeper_exe)?);
    let artifact_sha256 = sha256_file(&launch_image)?;
    evidence.launch_artifact_sha256 = Some(artifact_sha256.clone());
    fixture_slot.as_mut().unwrap().artifact_sha256 = artifact_sha256.clone();

    let client = current_peer()?;
    let client_sid = sid_to_sddl(&client.sid)?;
    fixture_slot.as_mut().unwrap().client_sid = client_sid.clone();
    let signing_key = SigningKey::from_bytes(&[0x4a; 32]);
    let context = AppSessionContext {
        app_instance: "windows-scm-integration-instance".into(),
        session: "windows-scm-integration-session".into(),
        owner: "windows-scm-integration-owner".into(),
        artifact_sha256: None,
        session_log_limits: Some(SessionLogLimits {
            max_record_bytes: 8,
            max_records_per_minute: 4,
            max_total_bytes_per_minute: 10,
        }),
        settings: Some(SessionSettingsScope {
            app_id: "org.ozma.scm-test".into(),
            namespace: "org.ozma.scm-test.private".into(),
            limits: ManifestSettingsLimits {
                max_value_bytes: 1024,
                max_total_bytes: Some(16 * 1024),
            },
            instance_continuity_authorized: true,
        }),
    };
    let payload = SignedCatalogPayload {
        revision: "native-scm-fixture-1".into(),
        entries: vec![SignedCatalogEntry {
            process_id: client.pid,
            process_created_filetime: client.created,
            token_user_sid_hex: hex(&client.sid),
            executable_path: client.image.clone(),
            context,
            granted_capabilities: vec![
                "org.ozma.app.settings.private".into(),
                "org.ozma.fs.read".into(),
                "org.ozma.fs.write".into(),
                "org.ozma.workload.submit".into(),
                "org.ozma.workload.get".into(),
                "org.ozma.workload.stop".into(),
                "org.ozma.log.append".into(),
                "org.ozma.log.read".into(),
            ],
            allowed_operations: vec![2, 3, 4, 5, 6, 7, 8, 14, 20, 21, 22, 35, 36, 37, 46, 47],
            allowed_workload_artifact_digests: vec![artifact_sha256.clone()],
        }],
    };
    let canonical = serde_json::to_vec(&payload).map_err(|error| error.to_string())?;
    let signature = signing_key.sign(&canonical);
    let signature_hex = hex(&signature.to_bytes());
    let catalog_path = control_dir.join("catalog.json");
    let catalog_bytes = serde_json::to_vec(&json!({
        "format": 1,
        "payload": payload,
        "signature_hex": signature_hex,
    }))
    .map_err(|error| error.to_string())?;
    fs::write(&catalog_path, &catalog_bytes).map_err(|error| format!("write catalog: {error}"))?;
    let catalog_sha = hex(&Sha256::digest(&catalog_bytes));

    let service_name_string = service_name.to_string_lossy().into_owned();
    let pipe_name = format!(r"\\.\pipe\ozma-{service_name_string}");
    let status_captured_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("read fixture clock for StatusRead snapshot: {error}"))?
        .as_millis() as u64;
    if include_dashboard_service_session {
        fixture_slot.as_mut().unwrap().status_captured_at_ms = Some(status_captured_at_ms);
    }
    let mut config = json!({
        "format_version": 1,
        "service": {
            "name": service_name_string,
            "display_name": format!("Ozma SCM Harness {nonce}"),
            "binary_path": service_exe,
            "account": {"kind":"virtual_service"},
            "start_type":"on_demand",
            "recovery": {
                "reset_period_seconds": 86400,
                "restart_on_non_crash_failures": true,
                "actions": [
                    {"action":"restart","delay_millis":3600000},
                    {"action":"restart","delay_millis":3600000},
                    {"action":"none","delay_millis":0}
                ]
            }
        },
        "pipe": {
            "name": pipe_name,
            "dacl_sddl": format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{})", client_sid)
        },
        "catalog": {"path":catalog_path,"public_key_hex":hex(&signing_key.verifying_key().to_bytes())},
        "trusted_launch_root": launch_root,
        "stores": {
            "settings_database": state_dir.join("settings.sqlite"),
            "ozmafs_database": state_dir.join("ozmafs.sqlite"),
            "workload_database": state_dir.join("workload.sqlite"),
            "logs_database": state_dir.join("logs.sqlite")
        },
        "health": {"supervisor_generation":1,"desired_workloads":0,"workload_backend":"native_process"},
        "max_active_workloads":2,
        "timeouts": {"startup_millis":30000,"shutdown_millis":30000},
        "diagnostic_private_window_objects": diagnostic_private_window_objects,
        "diagnostic_dashboard_self_workload_get": include_dashboard_service_session,
        "launches": [{
            "artifact_sha256":artifact_sha256,
            "image":launch_image,
            "arguments":["--spawn-descendant",format!("--probe-write={}",sidecar_probe_path.display()),format!("--probe-rename={}",sidecar_rename_source.display())],
            "working_directory":null,
            "resources":{"cpu_rate_basis_points":10000,"job_memory_limit_bytes":67108864,"active_process_limit":2}
        }]
    });
    if include_dashboard_service_session {
        config["status_source"] = json!({
            "kind":"simulated_development",
            "profile":"org.ozma.indicators/1",
            "generation":7,
            "sequence":11,
            "captured_at_ms":status_captured_at_ms,
            "flags_v1":5,
            "max_age_ms":300000
        });
    }
    if let Some(phase) = diagnostic_crash_after_ace_phase {
        config["diagnostic_crash_after_ace_phase"] = json!(phase);
        config["service"]["recovery"]["actions"] = json!([
            // Keep the required restart policy, but make automatic recovery
            // long enough for the harness to clear the one-shot fault and
            // explicitly start the service after verifying the crash cut.
            {"action":"restart","delay_millis":3600000}
        ]);
    }
    let config_bytes = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
    fs::write(&config_path, &config_bytes).map_err(|error| format!("write config: {error}"))?;
    evidence.config_sha256 = Some(hex(&Sha256::digest(&config_bytes)));

    // Before service creation, config and catalog are readable only to SYSTEM
    // and Administrators. The service SID is resolved and granted read access
    // after CreateService has registered the virtual account.
    evidence.catalog_sha256 = Some(catalog_sha);
    fixture_slot.as_mut().unwrap().pipe_name = pipe_name.clone();
    if include_dashboard_service_session {
        let original_catalog = fs::read(&catalog_path)
            .map_err(|error| format!("read admin-only signed catalog: {error}"))?;
        let dashboard = create_dashboard_service_session(
            &pipe_name,
            &original_catalog,
            &control_dir,
            &bin_dir,
            status_captured_at_ms,
            format!("dashboard-scm-owner-{nonce}"),
        )?;
        fixture_slot.as_mut().unwrap().dashboard_service_session = Some(dashboard);
    }
    let fixture = fixture_slot.as_ref().expect("fixture was just stored");
    let fixture_root = fixture.root.clone();
    let fixture_service_name = fixture.service_name.clone();
    run_acl_script(&fixture_root, &fixture_service_name, false)?;
    Ok(())
}

fn create_dashboard_service_session(
    pipe_name: &str,
    original_catalog: &[u8],
    control_dir: &Path,
    bin_dir: &Path,
    status_captured_at_ms: u64,
    dashboard_owner: String,
) -> Result<DashboardServiceSession, String> {
    let manifest_path = std::env::var_os("OZMA_DASHBOARD_PORTABLE_MANIFEST")
        .map(PathBuf::from)
        .ok_or("OZMA_DASHBOARD_PORTABLE_MANIFEST is missing")?;
    let runtime_path = std::env::var_os("OZMA_DASHBOARD_RUNTIME_MANIFEST")
        .map(PathBuf::from)
        .ok_or("OZMA_DASHBOARD_RUNTIME_MANIFEST is missing")?;
    let source_executable = std::env::var_os("OZMA_DASHBOARD_EXECUTABLE")
        .map(PathBuf::from)
        .ok_or("OZMA_DASHBOARD_EXECUTABLE is missing")?;
    let deployment_path = std::env::var_os("OZMA_DASHBOARD_DEPLOYMENT_MANIFEST")
        .map(PathBuf::from)
        .ok_or("OZMA_DASHBOARD_DEPLOYMENT_MANIFEST is missing")?;
    let manifest_bytes = fs::read(&manifest_path)
        .map_err(|error| format!("read portable Dashboard manifest: {error}"))?;
    let runtime_bytes = fs::read(&runtime_path)
        .map_err(|error| format!("read Dashboard runtime manifest: {error}"))?;
    let staged_runtime_path = control_dir.join("dashboard-runtime-manifest.json");
    fs::write(&staged_runtime_path, &runtime_bytes)
        .map_err(|error| format!("stage Dashboard runtime manifest: {error}"))?;
    let deployment_bytes = fs::read(&deployment_path)
        .map_err(|error| format!("read Dashboard deployment metadata: {error}"))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("parse portable Dashboard manifest: {error}"))?;
    let runtime: Value = serde_json::from_slice(&runtime_bytes)
        .map_err(|error| format!("parse Dashboard runtime manifest: {error}"))?;
    let app_id = manifest["app_id"]
        .as_str()
        .ok_or("portable Dashboard manifest omitted app_id")?
        .to_owned();
    let package_digest = manifest["package_digest"]
        .as_str()
        .ok_or("portable Dashboard manifest omitted package_digest")?
        .to_owned();
    let required_capabilities =
        string_array(&runtime["required_capabilities"], "required_capabilities")?;
    let optional_capabilities =
        string_array(&runtime["optional_capabilities"], "optional_capabilities")?;
    let selected_optional_capabilities = vec![
        "org.ozma.log.append".to_owned(),
        "org.ozma.workload.get".to_owned(),
    ];
    if !optional_capabilities.contains(&"org.ozma.log.append".to_owned()) {
        return Err("runtime manifest does not declare optional org.ozma.log.append".into());
    }
    if !optional_capabilities.contains(&"org.ozma.workload.get".to_owned()) {
        return Err("runtime manifest does not declare optional org.ozma.workload.get".into());
    }
    let mut granted_capabilities = required_capabilities.clone();
    granted_capabilities.extend(selected_optional_capabilities.clone());
    granted_capabilities.sort();
    granted_capabilities.dedup();
    let mut allowed_operations = Vec::new();
    for capability in &granted_capabilities {
        match capability.as_str() {
            "org.ozma.app.settings.private" => allowed_operations.extend([5, 6]),
            "org.ozma.fs.read" => allowed_operations.extend([14, 35, 36, 37]),
            "org.ozma.status.read" => allowed_operations.push(30),
            "org.ozma.log.append" => allowed_operations.push(20),
            "org.ozma.workload.get" => allowed_operations.push(3),
            other => {
                return Err(format!(
                    "no SCM operation mapping for manifest capability {other}"
                ));
            }
        }
    }
    allowed_operations.sort_unstable();
    allowed_operations.dedup();
    let settings_namespace = runtime["settings"]["namespace"]
        .as_str()
        .ok_or("runtime manifest omitted settings namespace")?
        .to_owned();
    let settings_max_value_bytes = runtime["settings"]["max_value_bytes"]
        .as_u64()
        .and_then(|value| usize::try_from(value).ok())
        .ok_or("runtime manifest has invalid settings max_value_bytes")?;
    let log_limits = SessionLogLimits {
        max_record_bytes: runtime["log_limits"]["max_record_bytes"]
            .as_u64()
            .ok_or("runtime manifest omitted max_record_bytes")? as usize,
        max_records_per_minute: runtime["log_limits"]["max_records_per_minute"]
            .as_u64()
            .ok_or("runtime manifest omitted max_records_per_minute")?
            as usize,
        max_total_bytes_per_minute: runtime["log_limits"]["max_total_bytes_per_minute"]
            .as_u64()
            .ok_or("runtime manifest omitted max_total_bytes_per_minute")?
            as usize,
    };
    if settings_namespace != "org.ozma.core-dashboard-cli.private"
        || settings_max_value_bytes != 4096
        || log_limits.max_record_bytes != 1024
        || log_limits.max_records_per_minute != 100
        || log_limits.max_total_bytes_per_minute != 1024
    {
        return Err("rendered Dashboard limits do not match the portable manifest contract".into());
    }
    let executable = bin_dir.join("ozma-dashboard.exe");
    fs::copy(&source_executable, &executable)
        .map_err(|error| format!("stage Dashboard executable in fixture: {error}"))?;
    let source_dll = source_executable.with_file_name("ozmaos_sdk_abi.dll");
    fs::copy(source_dll, executable.with_file_name("ozmaos_sdk_abi.dll"))
        .map_err(|error| format!("stage Dashboard C ABI DLL in fixture: {error}"))?;
    let executable_sha256 = sha256_file(&executable)?;
    let (process, child_thread, identity) = spawn_suspended_dashboard(
        &executable,
        pipe_name,
        &staged_runtime_path,
        false,
        status_captured_at_ms,
        &dashboard_owner,
    )?;
    let context = AppSessionContext {
        app_instance: format!("dashboard-scm-{}", identity.pid),
        session: format!("dashboard-scm-session-{}", identity.pid),
        owner: dashboard_owner,
        artifact_sha256: Some(executable_sha256.clone()),
        session_log_limits: Some(log_limits.clone()),
        settings: Some(SessionSettingsScope {
            app_id: app_id.clone(),
            namespace: settings_namespace.clone(),
            limits: ManifestSettingsLimits {
                max_value_bytes: settings_max_value_bytes,
                max_total_bytes: None,
            },
            instance_continuity_authorized: true,
        }),
    };
    let catalog_entry = SignedCatalogEntry {
        process_id: identity.pid,
        process_created_filetime: identity.created,
        token_user_sid_hex: hex(&identity.sid),
        executable_path: identity.image.clone(),
        context,
        granted_capabilities: granted_capabilities.clone(),
        allowed_operations: allowed_operations.clone(),
        allowed_workload_artifact_digests: Vec::new(),
    };
    Ok(DashboardServiceSession {
        child_process: Handle(process),
        child_thread: Handle(child_thread),
        identity,
        app_id,
        package_digest,
        manifest_source: "apps/core-dashboard-cli/app-manifest.json".into(),
        deployment_source: "apps/core-dashboard-cli/deployment-v1.json".into(),
        runtime_manifest_path: "control/dashboard-runtime-manifest.json".into(),
        manifest_sha256: sha256_normalized_text(&manifest_bytes),
        deployment_sha256: sha256_normalized_text(&deployment_bytes),
        runtime_manifest_sha256: sha256_file(&staged_runtime_path)?,
        runtime_manifest: runtime,
        executable_sha256,
        settings_namespace,
        settings_max_value_bytes,
        log_limits,
        required_capabilities,
        selected_optional_capabilities,
        granted_capabilities,
        allowed_operations,
        catalog_entry,
        original_catalog: original_catalog.to_vec(),
        file_entry_entries: Vec::new(),
        exit_code: None,
    })
}

fn install_dashboard_catalog_entry(fixture: &mut Fixture) -> Result<String, String> {
    let dashboard = fixture
        .dashboard_service_session
        .as_ref()
        .ok_or("Dashboard session was not prepared")?;
    let config: Value =
        serde_json::from_slice(&fs::read(&fixture.config_path).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    let catalog_path = PathBuf::from(
        config["catalog"]["path"]
            .as_str()
            .ok_or("service config omitted catalog path")?,
    );
    install_dashboard_catalog_variant(
        &catalog_path,
        &dashboard.original_catalog,
        &dashboard.catalog_entry,
    )
}

fn install_dashboard_catalog_variant(
    catalog_path: &Path,
    original_catalog: &[u8],
    dashboard_entry: &SignedCatalogEntry,
) -> Result<String, String> {
    let mut envelope: ScmSignedCatalogEnvelope = serde_json::from_slice(original_catalog)
        .map_err(|error| format!("parse admin catalog before Dashboard grant: {error}"))?;
    if envelope.format != 1 || envelope.payload.entries.len() != 1 {
        return Err("expected exactly one distinct administrative catalog entry".into());
    }
    envelope.payload.revision = "native-scm-fixture-dashboard-session-1".into();
    envelope.payload.entries.push(dashboard_entry.clone());
    let signing_key = SigningKey::from_bytes(&[0x4a; 32]);
    envelope.signature_hex = hex(&signing_key
        .sign(&serde_json::to_vec(&envelope.payload).map_err(|error| error.to_string())?)
        .to_bytes());
    let bytes = serde_json::to_vec(&envelope).map_err(|error| error.to_string())?;
    fs::write(catalog_path, bytes)
        .map_err(|error| format!("write Dashboard-bound signed catalog: {error}"))?;
    sha256_file(&catalog_path)
}

fn install_status_read_authorized_catalog(
    catalog_path: &Path,
    original_catalog: &[u8],
    dashboard_entry: &SignedCatalogEntry,
) -> Result<(String, Vec<String>, Vec<u32>), String> {
    let mut envelope: ScmSignedCatalogEnvelope =
        serde_json::from_slice(original_catalog).map_err(|error| {
            format!("parse administrative catalog for unavailable-source case: {error}")
        })?;
    if envelope.format != 1 || envelope.payload.entries.len() != 1 {
        return Err(
            "expected one administrative entry before adding the unavailable-source grants".into(),
        );
    }
    let administrative = &mut envelope.payload.entries[0];
    if administrative
        .granted_capabilities
        .iter()
        .any(|grant| grant == "org.ozma.status.read")
        || administrative.allowed_operations.contains(&30)
    {
        return Err("administrative fixture unexpectedly already has StatusRead authority".into());
    }
    administrative
        .granted_capabilities
        .push("org.ozma.status.read".into());
    administrative.granted_capabilities.sort();
    administrative.allowed_operations.push(30);
    administrative.allowed_operations.sort_unstable();
    let grants = administrative.granted_capabilities.clone();
    let operations = administrative.allowed_operations.clone();
    envelope.payload.revision = "native-scm-fixture-status-read-unavailable-source".into();
    envelope.payload.entries.push(dashboard_entry.clone());
    let signing_key = SigningKey::from_bytes(&[0x4a; 32]);
    envelope.signature_hex = hex(&signing_key
        .sign(&serde_json::to_vec(&envelope.payload).map_err(|error| error.to_string())?)
        .to_bytes());
    fs::write(
        catalog_path,
        serde_json::to_vec(&envelope).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("write authorized unavailable-source catalog: {error}"))?;
    let digest = sha256_file(catalog_path)?;
    Ok((digest, grants, operations))
}

fn restore_dashboard_catalog(fixture: &Fixture) -> Result<(), String> {
    let dashboard = fixture
        .dashboard_service_session
        .as_ref()
        .ok_or("Dashboard session was not prepared")?;
    let config: Value =
        serde_json::from_slice(&fs::read(&fixture.config_path).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    let catalog_path = PathBuf::from(
        config["catalog"]["path"]
            .as_str()
            .ok_or("service config omitted catalog path")?,
    );
    fs::write(catalog_path, &dashboard.original_catalog)
        .map_err(|error| format!("restore admin-only catalog: {error}"))
}

fn install_dashboard_replay_catalog(
    config_path: &Path,
    original_catalog: &[u8],
    replay_entry: &SignedCatalogEntry,
) -> Result<String, String> {
    let config: Value =
        serde_json::from_slice(&fs::read(config_path).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    let catalog_path = PathBuf::from(
        config["catalog"]["path"]
            .as_str()
            .ok_or("service config omitted catalog path")?,
    );
    let mut envelope: ScmSignedCatalogEnvelope = serde_json::from_slice(original_catalog)
        .map_err(|error| format!("parse admin catalog before Dashboard replay grant: {error}"))?;
    if envelope.format != 1 || envelope.payload.entries.len() != 1 {
        return Err("expected exactly one administrative catalog entry for replay".into());
    }
    envelope.payload.revision = "native-scm-fixture-dashboard-session-replay".into();
    envelope.payload.entries.push(replay_entry.clone());
    let signing_key = SigningKey::from_bytes(&[0x4a; 32]);
    envelope.signature_hex = hex(&signing_key
        .sign(&serde_json::to_vec(&envelope.payload).map_err(|error| error.to_string())?)
        .to_bytes());
    fs::write(
        &catalog_path,
        serde_json::to_vec(&envelope).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("write replay Dashboard catalog: {error}"))?;
    sha256_file(&catalog_path)
}

fn string_array(value: &Value, label: &str) -> Result<Vec<String>, String> {
    value
        .as_array()
        .ok_or_else(|| format!("runtime manifest {label} is not an array"))?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("runtime manifest {label} contains non-string"))
        })
        .collect()
}

fn spawn_suspended_dashboard(
    executable: &Path,
    pipe_name: &str,
    runtime_manifest_path: &Path,
    expect_replay: bool,
    status_captured_at_ms: u64,
    owner: &str,
) -> Result<(HANDLE, HANDLE, ClientIdentity), String> {
    let executable_w: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let command = format!(
        "\"{}\" --scm-service-smoke \"{}\" \"{}\" {} \"{}\"{}",
        executable.display(),
        pipe_name,
        runtime_manifest_path.display(),
        status_captured_at_ms,
        owner,
        if expect_replay {
            " --expect-replay"
        } else {
            ""
        }
    );
    let mut command_w: Vec<u16> = command.encode_utf16().chain(Some(0)).collect();
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let created = unsafe {
        CreateProcessW(
            executable_w.as_ptr(),
            command_w.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED,
            null(),
            null(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error("create suspended manifest-bound Dashboard"));
    }
    let identity = match identity_from_process(info.hProcess, info.dwProcessId) {
        Ok(identity) => identity,
        Err(error) => {
            unsafe {
                TerminateProcess(info.hProcess, 0xe200071b);
                WaitForSingleObject(info.hProcess, 5_000);
                CloseHandle(info.hThread);
                CloseHandle(info.hProcess);
            }
            return Err(error);
        }
    };
    Ok((info.hProcess, info.hThread, identity))
}

fn identity_from_process(process: HANDLE, pid: u32) -> Result<ClientIdentity, String> {
    let mut creation = unsafe { std::mem::zeroed() };
    let mut exit = unsafe { std::mem::zeroed() };
    let mut kernel = unsafe { std::mem::zeroed() };
    let mut user = unsafe { std::mem::zeroed() };
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(last_error("query Dashboard process creation time"));
    }
    let created = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("open Dashboard process token"));
    }
    let _guard = Handle(token);
    let mut needed = 0;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(last_error("size Dashboard token user SID"));
    }
    let mut storage = vec![0u64; needed.div_ceil(8) as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error("read Dashboard token user SID"));
    }
    let token_user = unsafe { &*(storage.as_ptr().cast::<TOKEN_USER>()) };
    let sid_len = unsafe { GetLengthSid(token_user.User.Sid) } as usize;
    let sid =
        unsafe { std::slice::from_raw_parts(token_user.User.Sid.cast::<u8>(), sid_len) }.to_vec();
    Ok(ClientIdentity {
        pid,
        created,
        sid,
        image: process_image(process)?,
    })
}

fn run_ace_journal_crash_recovery_scenario(phase: &str) -> Result<Value, String> {
    if !matches!(phase, "pending_persisted" | "dacl_written") {
        return Err(format!("unsupported ACE journal crash phase: {phase}"));
    }
    let expected_reconciliation = "startup:window-station:ace-journal=stale-object-absent";
    let mut fixture_slot = None;
    let mut fixture_metadata = Evidence::default();
    let result = (|| -> Result<Value, String> {
        create_fixture_with_ace_crash(
            &mut fixture_metadata,
            &mut fixture_slot,
            false,
            Some(phase),
            false,
        )?;
        let fixture = fixture_slot.as_mut().expect("fixture was just created");
        fixture.installed_or_attempted = true;
        run_service_cli(fixture, "install")?;
        apply_service_acl(fixture)?;
        fixture_metadata.config_sha256 = Some(sha256_file(&fixture.config_path)?);
        run_service_cli(fixture, "start")?;
        let pid_before = wait_running(&fixture.service_name, None, Duration::from_secs(45))?;
        let readiness_payload = json!({
            "key":format!("ace-crash/{phase}/readiness"),
            "value":phase,
            "expected_revision":0
        });
        let readiness_put = retry_idempotent_pipe_request(
            &fixture.pipe_name,
            "settings_put",
            readiness_payload,
            Duration::from_secs(30),
        )?;
        if readiness_put["revision"] != 1 {
            return Err(format!(
                "ACE crash readiness SettingsPut was not committed: {readiness_put}"
            ));
        }

        let workload_id = format!("ace-journal-{}", phase.replace('_', "-"));
        let submit_payload = json!({
            "workload_id":workload_id,
            "expected_store_revision":0,
            "backend":"native_process",
            "artifact_digest":fixture.artifact_sha256
        });
        let crash_error = match pipe_request(
            &fixture.pipe_name,
            "workload_submit",
            submit_payload.clone(),
        ) {
            Ok(receipt) => {
                return Err(format!(
                    "ACE journal crash hook `{phase}` returned a Submit receipt instead of crashing: {receipt}"
                ));
            }
            Err(error) => error,
        };
        let crash_trace = read_trace_tail(fixture.root.join("state/workload.submit-trace"));
        let pending_stage = "process:create:window-station:ace-journal=pending";
        if !crash_trace.contains(pending_stage) {
            let status = query_status(&fixture.service_name)
                .map(|status| format!("{status:?}"))
                .unwrap_or_else(|error| format!("unavailable: {error}"));
            let startup_trace = read_trace_tail(fixture.root.join("state/workload.startup-trace"));
            let journal_path = fixture.root.join("state/workload.sqlite");
            let journal = fs::metadata(&journal_path)
                .map(|metadata| format!("present:{}", metadata.len()))
                .unwrap_or_else(|error| format!("unavailable: {error}"));
            return Err(format!(
                "ACE journal crash hook `{phase}` did not retain `{pending_stage}`: submit_trace={crash_trace:?}; request_error={crash_error}; service_status={status}; startup_trace={startup_trace:?}; journal={journal}"
            ));
        }
        let crashed_station = trace_object_after_marker(&crash_trace, pending_stage)
            .ok_or_else(|| "pending ACE marker omitted its station object name".to_owned())?;
        let readback_stage = "process:create:window-station:ace-readback=passed";
        let mut crash_trace_markers = vec![pending_stage];
        if phase == "dacl_written" && crash_trace.contains(readback_stage) {
            crash_trace_markers.push(readback_stage);
        } else if phase == "dacl_written" {
            return Err(format!(
                "dacl_written hook did not occur after station ACE readback: {crash_trace:?}"
            ));
        } else if crash_trace.contains(readback_stage) {
            return Err(format!(
                "pending_persisted hook occurred after DACL readback: {crash_trace:?}"
            ));
        }

        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        let crash_config_sha256 = fixture_metadata.config_sha256.clone();
        let mut recovery_config: Value = serde_json::from_slice(
            &fs::read(&fixture.config_path)
                .map_err(|error| format!("read ACE crash config after restart: {error}"))?,
        )
        .map_err(|error| format!("parse ACE crash config after restart: {error}"))?;
        recovery_config
            .as_object_mut()
            .expect("service config must be a JSON object")
            .remove("diagnostic_crash_after_ace_phase");
        let recovery_config_bytes =
            serde_json::to_vec_pretty(&recovery_config).map_err(|error| error.to_string())?;
        fs::write(&fixture.config_path, recovery_config_bytes)
            .map_err(|error| format!("clear ACE crash fault before restart: {error}"))?;
        fixture_metadata.config_sha256 = Some(sha256_file(&fixture.config_path)?);
        run_service_cli(fixture, "start")?;
        let pid_after = wait_running(
            &fixture.service_name,
            Some(pid_before),
            Duration::from_secs(45),
        )?;
        let startup_trace = fs::read_to_string(fixture.root.join("state/workload.startup-trace"))
            .map_err(|error| format!("read ACE recovery startup trace: {error}"))?;
        let expected_startup_marker = format!("{expected_reconciliation}:object={crashed_station}");
        if !startup_trace.contains(&expected_startup_marker) {
            let startup_ace_events = relevant_ace_trace_lines(&startup_trace);
            return Err(format!(
                "ACE journal `{phase}` startup did not confirm the old station absent; expected `{expected_startup_marker}`; startup ACE events: {startup_ace_events:?}"
            ));
        }
        let recovered_setting = wait_for_setting_value(
            &fixture.pipe_name,
            &format!("ace-crash/{phase}/readiness"),
            phase,
            Duration::from_secs(30),
        )?;
        let submit = pipe_request_with_workload_trace(
            fixture,
            "ace_journal_submit_after_restart",
            "workload_submit",
            submit_payload,
        )?;
        if submit["workload_revision"] != 1 {
            return Err(format!(
                "Submit after ACE journal recovery returned an unexpected receipt: {submit}"
            ));
        }
        let running = wait_workload_phase(
            &fixture.pipe_name,
            &workload_id,
            "running",
            "running",
            Duration::from_secs(30),
        )?;
        let stop = pipe_request(
            &fixture.pipe_name,
            "workload_stop",
            json!({"workload_id":workload_id,"expected_workload_revision":1}),
        )?;
        if stop["workload_revision"] != 2 {
            return Err(format!("WorkloadStop after ACE recovery failed: {stop}"));
        }
        run_service_cli(fixture, "stop")?;
        wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
        run_service_cli(fixture, "remove")?;
        fixture.installed_or_attempted = false;
        if service_exists(&fixture.service_name) {
            return Err("ACE journal scenario service still exists after removal".into());
        }
        Ok(json!({
            "status":"passed",
            "phase":phase,
            "service_name":fixture.service_name.to_string_lossy(),
            "fixture_root":fixture.root.to_string_lossy(),
            "service_binary_sha256":fixture_metadata.service_binary_sha256,
            "job_keeper_binary_sha256":fixture_metadata.job_keeper_binary_sha256,
            "launch_artifact_sha256":fixture_metadata.launch_artifact_sha256,
            "catalog_sha256":fixture_metadata.catalog_sha256,
            "pid_before":pid_before,
            "pid_after":pid_after,
            "restart_observed":pid_before != pid_after,
            "crash_request_error":crash_error,
            "crash_config_sha256":crash_config_sha256,
            "recovery_config_sha256":fixture_metadata.config_sha256,
            "stale_station_name":crashed_station,
            "submit_after_restart":submit,
            "get_after_restart":running,
            "reconciliation_marker":expected_reconciliation,
            "pipe_ready_before_submit":true,
            "recovered_setting_revision":recovered_setting["revision"],
            "crash_trace_markers":crash_trace_markers,
            "recovery_trace_markers":[expected_reconciliation]
        }))
    })();

    let cleanup = match fixture_slot.as_mut() {
        Some(fixture) => fixture.cleanup(),
        None => Ok(()),
    };
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => Err(format!(
            "ACE journal `{phase}` scenario passed but fixture cleanup failed: {cleanup_error}"
        )),
        (Err(error), Err(cleanup_error)) => Err(format!(
            "ACE journal `{phase}` scenario failed: {error}; fixture cleanup failed: {cleanup_error}"
        )),
    }
}

fn build_workload_fixture(control_dir: &Path, launch_root: &Path) -> Result<PathBuf, String> {
    let source = control_dir.join("workload-fixture.c");
    let object = control_dir.join("workload-fixture.obj");
    let image = launch_root.join("workload-fixture.exe");
    fs::write(&source, WORKLOAD_FIXTURE_SOURCE)
        .map_err(|error| format!("write native workload fixture source: {error}"))?;
    let mut command = Command::new("cl.exe");
    command
        .arg("/nologo")
        .arg("/O2")
        .arg("/GS-")
        .arg(format!("/Fo{}", object.display()))
        .arg(format!("/Fe{}", image.display()))
        .arg(&source)
        .arg("/link")
        .arg("/NODEFAULTLIB")
        .arg("/ENTRY:workload_entry")
        .arg("/SUBSYSTEM:CONSOLE")
        .arg("/MACHINE:X64")
        .arg("kernel32.lib")
        .arg("ntdll.lib");
    let output = output_bounded(
        command,
        "native workload fixture compiler",
        Duration::from_secs(60),
    )?;
    if !output.status.success() {
        return Err(format!(
            "native workload fixture compiler exited {}: stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let mut inspect = Command::new("dumpbin.exe");
    inspect.arg("/imports").arg(&image);
    let imports = output_bounded(
        inspect,
        "native workload fixture import inspection",
        Duration::from_secs(30),
    )?;
    if !imports.status.success() {
        return Err(format!(
            "native workload fixture import inspection exited {}: stdout={} stderr={}",
            imports.status,
            String::from_utf8_lossy(&imports.stdout),
            String::from_utf8_lossy(&imports.stderr)
        ));
    }
    let mut imported_modules = String::from_utf8_lossy(&imports.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| line.to_ascii_lowercase().ends_with(".dll"))
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    imported_modules.sort();
    if imported_modules != ["kernel32.dll", "ntdll.dll"] {
        return Err(format!(
            "native workload fixture must import only kernel32.dll and ntdll.dll, found {imported_modules:?}: {}",
            String::from_utf8_lossy(&imports.stdout)
        ));
    }
    Ok(image)
}

fn set_fixture_active_process_limit(fixture: &Fixture, limit: u32) -> Result<String, String> {
    let mut config: Value = serde_json::from_slice(
        &fs::read(&fixture.config_path)
            .map_err(|error| format!("read service config for process-limit fixture: {error}"))?,
    )
    .map_err(|error| format!("parse service config for process-limit fixture: {error}"))?;
    let launches = config["launches"]
        .as_array_mut()
        .ok_or("service config launches must be an array")?;
    let launch = launches
        .iter_mut()
        .find(|launch| launch["artifact_sha256"] == fixture.artifact_sha256)
        .ok_or("service config omitted the authorized workload artifact")?;
    launch["resources"]["active_process_limit"] = json!(limit);
    let encoded = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
    fs::write(&fixture.config_path, &encoded)
        .map_err(|error| format!("write process-limit service config: {error}"))?;
    Ok(hex(&Sha256::digest(&encoded)))
}

fn set_fixture_max_active_workloads(fixture: &Fixture, limit: u32) -> Result<String, String> {
    let mut config: Value = serde_json::from_slice(
        &fs::read(&fixture.config_path)
            .map_err(|error| format!("read service config for workload-cap fixture: {error}"))?,
    )
    .map_err(|error| format!("parse service config for workload-cap fixture: {error}"))?;
    config["max_active_workloads"] = json!(limit);
    let encoded = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
    fs::write(&fixture.config_path, &encoded)
        .map_err(|error| format!("write workload-cap service config: {error}"))?;
    Ok(hex(&Sha256::digest(&encoded)))
}

fn apply_service_acl(fixture: &Fixture) -> Result<ServiceAclSetupEvidence, String> {
    let (service_sid, trusted_launch_root) =
        run_acl_script(&fixture.root, &fixture.service_name, true)?
            .ok_or("ACL helper did not resolve the virtual service SID")?;
    let mut config: Value = serde_json::from_slice(
        &fs::read(&fixture.config_path).map_err(|error| format!("read service config: {error}"))?,
    )
    .map_err(|error| format!("parse service config: {error}"))?;
    config["pipe"]["dacl_sddl"] = Value::String(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{service_sid})(A;;GRGW;;;{})",
        fixture.client_sid
    ));
    let encoded = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
    fs::write(&fixture.config_path, encoded)
        .map_err(|error| format!("write explicit service pipe DACL: {error}"))?;
    let state_dir = fixture.root.join("state");
    let probe_path = state_dir.join("sqlite-sidecar-probe-wal");
    let rename_source = state_dir.join("sqlite-sidecar-probe-existing");
    let rename_destination = PathBuf::from(format!("{}.moved", rename_source.display()));
    if probe_path.exists() || rename_source.exists() || rename_destination.exists() {
        return Err("SQLite sidecar ACL probe paths were not initially empty".into());
    }
    fs::write(&rename_source, b"protected SQLite sidecar sentinel")
        .map_err(|error| format!("create protected sidecar rename sentinel: {error}"))?;
    Ok(ServiceAclSetupEvidence {
        service_sid,
        trusted_launch_root,
    })
}

fn run_acl_script(
    root: &Path,
    service_name: &OsStr,
    after_install: bool,
) -> Result<Option<(String, TrustedLaunchRootAclEvidence)>, String> {
    let workload_sid = RestrictedWorkloadLaunchToken::restricting_sid_string_for_service(
        &service_name.to_string_lossy(),
    )
    .map_err(|error| format!("derive workload restricting SID: {error:?}"))?;
    let temp = std::env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let script = temp.join(format!("ozma-scm-acl-{}.ps1", std::process::id()));
    fs::write(&script, ACL_SCRIPT).map_err(|error| format!("write ACL helper: {error}"))?;
    let mut command = Command::new("pwsh");
    command.args([
        OsStr::new("-NoProfile"),
        OsStr::new("-File"),
        script.as_os_str(),
    ]);
    command.arg(root);
    command.arg(service_name);
    command.arg(workload_sid);
    if after_install {
        command.arg("-AfterInstall");
    }
    let result = match output_bounded(command, "PowerShell ACL helper", Duration::from_secs(90)) {
        Ok(result) => result,
        Err(error) => {
            let _ = fs::remove_file(&script);
            return Err(format!("run ACL helper: {error}"));
        }
    };
    let _ = fs::remove_file(&script);
    if !result.status.success() {
        return Err(format!(
            "ACL helper failed (after_install={after_install}): {}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    if after_install {
        let output = String::from_utf8_lossy(&result.stdout);
        let sid = output
            .lines()
            .find_map(|line| line.strip_prefix("service_sid="))
            .filter(|sid| sid.starts_with("S-1-"))
            .ok_or("ACL helper output did not include a valid service SID")?;
        let launch_root_acl = output
            .lines()
            .find_map(|line| line.strip_prefix("launch_root_acl="))
            .ok_or("ACL helper output omitted trusted launch root readback")?;
        let launch_root_acl = serde_json::from_str::<TrustedLaunchRootAclEvidence>(launch_root_acl)
            .map_err(|error| format!("parse trusted launch root ACL readback: {error}"))?;
        Ok(Some((sid.to_owned(), launch_root_acl)))
    } else {
        Ok(None)
    }
}

fn run_service_cli(fixture: &Fixture, command: &str) -> Result<(), String> {
    command_success(command, run_service_cli_output(fixture, command)?)
}

fn run_service_cli_output(fixture: &Fixture, command: &str) -> Result<Output, String> {
    let mut child = Command::new(&fixture.service_exe);
    child.arg(command).arg("--config").arg(&fixture.config_path);
    let output = output_bounded(
        child,
        &format!("service CLI {command}"),
        Duration::from_secs(60),
    )?;
    Ok(output)
}

fn run_service_cli_at_stage(
    fixture: &Fixture,
    command: &str,
    stage: &str,
) -> Result<String, String> {
    if matches!(command, "start" | "stop") {
        let policy = verify_scm_recovery_actions_are_outside_test_window(&fixture.service_name)
            .map_err(|error| format!("SCM substage {stage}: {error}"))?;
        eprintln!("SCM recovery policy verified before {command} at {stage}: {policy}");
    }
    let output = run_service_cli_output(fixture, command).map_err(|error| {
        format!(
            "SCM substage {stage}: {error}; {}",
            scm_failure_context(fixture)
        )
    })?;
    let cli_evidence = format!(
        "stdout={:?}; stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if command == "stop" {
        eprintln!("SCM substage {stage} stop CLI output: {cli_evidence}");
    }
    command_success(command, output).map_err(|error| {
        format!(
            "SCM substage {stage}: {error}; {}",
            scm_failure_context(fixture)
        )
    })?;
    Ok(cli_evidence)
}

fn verify_scm_recovery_actions_are_outside_test_window(name: &OsStr) -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|error| format!("connect to SCM to inspect recovery policy: {error}"))?;
    let service = manager
        .open_service(name, ServiceAccess::QUERY_CONFIG)
        .map_err(|error| format!("open SCM service recovery policy: {error}"))?;
    let policy = service
        .get_failure_actions()
        .map_err(|error| format!("query installed SCM recovery actions: {error}"))?;
    let expected_actions = vec![
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: SCM_TEST_RECOVERY_DELAY,
        },
        ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: SCM_TEST_RECOVERY_DELAY,
        },
        ServiceAction {
            action_type: ServiceActionType::None,
            delay: Duration::ZERO,
        },
    ];
    if policy.reset_period != ServiceFailureResetPeriod::After(Duration::from_secs(86_400))
        || policy.actions.as_ref() != Some(&expected_actions)
        || !service
            .get_failure_actions_on_non_crash_failures()
            .map_err(|error| format!("query SCM non-crash recovery flag: {error}"))?
    {
        return Err(format!(
            "installed SCM recovery policy does not match the bounded test window: {policy:?}"
        ));
    }
    if expected_actions.iter().any(|action| {
        action.action_type == ServiceActionType::Restart
            && action.delay <= SCM_TEST_STOP_START_WINDOW
    }) {
        return Err(format!(
            "SCM recovery delay must exceed the test stop/start window of {:?}",
            SCM_TEST_STOP_START_WINDOW
        ));
    }
    Ok(format!(
        "actions={:?}; reset_period={:?}; restart_on_non_crash_failures=true; stop_start_window={:?}",
        policy.actions, policy.reset_period, SCM_TEST_STOP_START_WINDOW
    ))
}

fn scm_failure_context(fixture: &Fixture) -> String {
    let status = query_status(&fixture.service_name)
        .map(|status| format!("{status:?}"))
        .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
    let trace = read_trace_tail(fixture.root.join("state/workload.startup-trace"));
    format!("SCM status after failure: {status}; service trace tail: {trace}")
}

fn output_bounded(command: Command, label: &str, timeout: Duration) -> Result<Output, String> {
    let temp = std::env::var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let prefix = format!("ozma-scm-child-{}-{nonce}", std::process::id());
    let stdout_path = temp.join(format!("{prefix}.stdout"));
    let stderr_path = temp.join(format!("{prefix}.stderr"));
    let stdout = fs::File::create(&stdout_path)
        .map_err(|error| format!("create {label} stdout capture: {error}"))?;
    let stderr = fs::File::create(&stderr_path)
        .map_err(|error| format!("create {label} stderr capture: {error}"))?;
    let mut command = command;
    command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    let mut child = command.spawn().map_err(|error| {
        let _ = fs::remove_file(&stdout_path);
        let _ = fs::remove_file(&stderr_path);
        format!("launch {label}: {error}")
    })?;
    let status = wait_child(&mut child, timeout);
    let (status, wait_error) = match status {
        Ok(status) => (status, None),
        Err(wait_error) => {
            let _ = child.kill();
            let status = child.wait().map_err(|error| {
                format!("{label}: {wait_error}; wait after termination: {error}")
            })?;
            (status, Some(wait_error))
        }
    };
    let stdout =
        fs::read(&stdout_path).map_err(|error| format!("read {label} stdout capture: {error}"));
    let stderr =
        fs::read(&stderr_path).map_err(|error| format!("read {label} stderr capture: {error}"));
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    let output = Output {
        status,
        stdout: stdout?,
        stderr: stderr?,
    };
    if let Some(wait_error) = wait_error {
        Err(format!(
            "{label}: {wait_error}; process terminated; exit={}; stdout={}; stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    } else {
        Ok(output)
    }
}

fn wait_child(child: &mut Child, timeout: Duration) -> Result<ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("failed to inspect child process: {error}"))?
        {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(format!("exceeded {timeout:?}"));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn set_stage(evidence: &mut Evidence, stage: &str) {
    evidence.current_stage = Some(stage.to_owned());
    evidence.stages.push(stage.to_owned());
    eprintln!("SCM lifecycle stage: {stage}");
}

fn preserve_failure_stage(evidence: &mut Evidence, failed: bool) {
    if failed && evidence.failure_stage.is_none() {
        evidence.failure_stage = evidence.current_stage.clone();
    }
}

#[cfg(test)]
mod failure_stage_tests {
    use super::*;

    #[test]
    fn primary_failure_stage_survives_cleanup_stage() {
        let mut evidence = Evidence::default();
        set_stage(&mut evidence, "settings_receipt_capacity_restart");
        preserve_failure_stage(&mut evidence, true);
        set_stage(&mut evidence, "cleanup");
        assert_eq!(evidence.current_stage.as_deref(), Some("cleanup"));
        assert_eq!(
            evidence.failure_stage.as_deref(),
            Some("settings_receipt_capacity_restart")
        );
    }

    #[test]
    fn cleanup_failure_records_cleanup_as_failure_stage() {
        let mut evidence = Evidence::default();
        set_stage(&mut evidence, "cleanup");
        preserve_failure_stage(&mut evidence, true);
        assert_eq!(evidence.failure_stage.as_deref(), Some("cleanup"));
    }
}

fn command_success(label: &str, output: Output) -> Result<(), String> {
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "service CLI {label} exited {}: stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn service_exists(name: &OsStr) -> bool {
    ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .and_then(|manager| manager.open_service(name, ServiceAccess::QUERY_STATUS))
        .is_ok()
}

fn wait_running(name: &OsStr, previous_pid: Option<u32>, timeout: Duration) -> Result<u32, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(status) = query_status(name) {
            if status.current_state == ServiceState::Running {
                if let Some(pid) = status.process_id {
                    if previous_pid.is_none_or(|previous| previous != pid) {
                        return Ok(pid);
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "service did not reach the required Running state within {timeout:?}"
            ));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn wait_stopped(name: &OsStr, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let last_observation = loop {
        let observation = match query_status(name) {
            Ok(status) => {
                if status.current_state == ServiceState::Stopped {
                    return Ok(());
                }
                format!("{status:?}")
            }
            Err(error) => format!("query failed: {error}"),
        };
        if Instant::now() >= deadline {
            break observation;
        }
        thread::sleep(Duration::from_millis(200));
    };
    Err(format!(
        "service did not reach Stopped state within {timeout:?}; last SCM observation: {last_observation}"
    ))
}

fn query_status(name: &OsStr) -> windows_service::Result<windows_service::service::ServiceStatus> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(name, ServiceAccess::QUERY_STATUS)?;
    service.query_status()
}

fn terminate_isolated_service(
    name: &OsStr,
    expected_image: &Path,
) -> Result<(u32, Handle), String> {
    let status = query_status(name).map_err(|error| error.to_string())?;
    let pid = status
        .process_id
        .ok_or("SCM reported no service PID before crash-recovery test")?;
    if pid == unsafe { GetCurrentProcessId() } {
        return Err("refusing to terminate the integration test process".into());
    }
    let process = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(last_error("open isolated service process"));
    }
    let process = Handle(process);
    let actual_image = process_image(process.0)?;
    if !actual_image.eq_ignore_ascii_case(&expected_image.to_string_lossy()) {
        return Err(format!(
            "refusing to terminate unexpected SCM pid image: {actual_image}"
        ));
    }
    if unsafe { TerminateProcess(process.0, 137) } == 0 {
        return Err(last_error("terminate isolated service process"));
    }
    match unsafe { WaitForSingleObject(process.0, 15_000) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            return Err("terminated service process did not exit within 15 seconds".into());
        }
        WAIT_FAILED => return Err(last_error("wait for terminated service process")),
        result => return Err(format!("unexpected service process wait result: {result}")),
    }
    Ok((pid, process))
}

fn open_process_for_wait(pid: u32, operation: &str) -> Result<Handle, String> {
    let process = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(last_error(operation));
    }
    Ok(Handle(process))
}

fn wait_for_process_exit(process: HANDLE, timeout: Duration, label: &str) -> Result<(), String> {
    let milliseconds = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    match unsafe { WaitForSingleObject(process, milliseconds) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(format!("{label} remained alive after {timeout:?}")),
        WAIT_FAILED => Err(last_error(&format!("wait for {label} exit"))),
        result => Err(format!(
            "wait for {label} exit returned unexpected result {result}"
        )),
    }
}

fn require_process_alive_after_service_termination(
    process: HANDLE,
    label: &str,
) -> Result<(), String> {
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_TIMEOUT => {}
        WAIT_OBJECT_0 => {
            return Err(format!(
                "{label} exited when the service process terminated"
            ));
        }
        WAIT_FAILED => {
            return Err(last_error(&format!(
                "check {label} after service termination"
            )));
        }
        result => {
            return Err(format!(
                "check {label} returned unexpected wait result {result}"
            ));
        }
    }
    // A SYNCHRONIZE-only handle is intentional for workload descendants:
    // their restricted process DACL may deny PROCESS_QUERY_LIMITED_INFORMATION
    // even though the service runner can wait for process termination.
    Ok(())
}

fn trace_value_after_marker<'a>(trace: &'a str, marker: &str) -> Option<&'a str> {
    trace.lines().rev().find_map(|line| {
        let (_, value) = line.split_once(marker)?;
        Some(value.split(':').next().unwrap_or(value))
    })
}

fn trace_u32_after_marker(trace: &str, marker: &str) -> Option<u32> {
    trace_value_after_marker(trace, marker)?.parse().ok()
}

fn pipe_request(pipe_name: &str, operation_name: &str, payload: Value) -> Result<Value, String> {
    let request_id = request_id_for(operation_name, &payload)?;
    pipe_request_with_request_id(pipe_name, operation_name, &request_id, payload)
}

fn committed_feed_head(pipe_name: &str) -> Result<u64, String> {
    let mut after_sequence = 0u64;
    for _ in 0..256 {
        let page = pipe_request(
            pipe_name,
            "ozma_fs_committed_feed",
            json!({"after_sequence":after_sequence,"limit":128}),
        )?;
        let next_sequence = page["next_sequence"]
            .as_u64()
            .ok_or("committed-feed page omitted next_sequence")?;
        if next_sequence < after_sequence {
            return Err("committed-feed sequence moved backwards".into());
        }
        if page["has_more"] == false {
            return Ok(next_sequence);
        }
        if page["has_more"] != true || next_sequence == after_sequence {
            return Err("committed-feed pagination did not advance".into());
        }
        after_sequence = next_sequence;
    }
    Err("committed-feed head exceeded the bounded pagination limit".into())
}

fn pipe_request_with_request_id(
    pipe_name: &str,
    operation_name: &str,
    request_id: &str,
    payload: Value,
) -> Result<Value, String> {
    let body = serde_json::to_vec(&json!({
        "protocol_version":1,
        "request_id":request_id,
        "operation":operation_name,
        "payload":payload
    }))
    .map_err(|error| error.to_string())?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    let handle = connect_pipe(pipe_name, Duration::from_secs(15))?;
    let _guard = Handle(handle);
    write_all(handle, &frame)
        .map_err(|error| format!("{operation_name} request write failed: {error}"))?;
    let mut prefix = [0u8; 4];
    read_exact(handle, &mut prefix)
        .map_err(|error| format!("{operation_name} response header read failed: {error}"))?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > 64 * 1024 {
        return Err(format!("invalid response frame size: {length}"));
    }
    let mut response = vec![0; length];
    read_exact(handle, &mut response)
        .map_err(|error| format!("{operation_name} response body read failed: {error}"))?;
    let envelope: Value = serde_json::from_slice(&response)
        .map_err(|error| format!("invalid pipe response JSON: {error}"))?;
    if envelope["request_id"] != request_id {
        return Err("pipe response request id mismatch".into());
    }
    match envelope.get("result") {
        Some(Value::Object(result)) if result.contains_key("Ok") => Ok(result["Ok"].clone()),
        Some(error) => Err(format!("pipe operation {operation_name} failed: {error}")),
        None => Err("pipe response has no result".into()),
    }
}

fn seed_scm_file_entries(
    database: &Path,
    owner: &str,
    entries: &[(&str, &str)],
) -> Result<Vec<(u64, u64)>, String> {
    let connection =
        Connection::open(database).map_err(|error| format!("open SCM OzmaFS database: {error}"))?;
    connection
        .busy_timeout(Duration::from_secs(10))
        .map_err(|error| format!("set SCM OzmaFS seed timeout: {error}"))?;
    connection
        .execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;")
        .map_err(|error| format!("begin SCM file-entry seed: {error}"))?;
    let existing: u64 = connection
        .query_row(
            "SELECT count(*) FROM file_entries WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("inspect SCM file-entry baseline: {error}"))?;
    if existing != 0 {
        return Err(format!(
            "SCM file-entry fixture unexpectedly has {existing} rows"
        ));
    }

    let mut sequence = 0_u64;
    let mut entry_ids = Vec::with_capacity(entries.len());
    for (path, item) in entries {
        let revision: u64 = connection
            .query_row(
                "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                params![owner, item],
                |row| row.get(0),
            )
            .map_err(|error| format!("read SCM item head for {item}: {error}"))?;
        connection
            .execute(
                "INSERT INTO file_entries(owner,path,item) VALUES(?1,?2,?3)",
                params![owner, path, item],
            )
            .map_err(|error| format!("insert SCM file entry {path}: {error}"))?;
        let entry_id = connection.last_insert_rowid() as u64;
        entry_ids.push((entry_id, revision));
        sequence += 1;
        connection
            .execute(
                "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
                 VALUES(?1,?2,'created',?3,NULL,?4,?5,?6,NULL)",
                params![owner, sequence, entry_id, path, item, revision],
            )
            .map_err(|error| format!("insert SCM file-entry feed row for {path}: {error}"))?;
    }
    connection
        .execute_batch("COMMIT;")
        .map_err(|error| format!("commit SCM file-entry seed: {error}"))?;
    Ok(entry_ids)
}

fn seed_dashboard_file_entry_items(
    database: &Path,
    dashboard_owner: &str,
    foreign_owner: &str,
) -> Result<(Vec<(u64, u64)>, Vec<(u64, u64)>), String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open Dashboard OzmaFS database: {error}"))?;
    connection
        .busy_timeout(Duration::from_secs(10))
        .map_err(|error| format!("set Dashboard OzmaFS seed timeout: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin Dashboard item seed: {error}"))?;
    for (owner, item, payload) in [
        (
            dashboard_owner,
            "dashboard-file-a",
            b"dashboard-a".as_slice(),
        ),
        (
            dashboard_owner,
            "dashboard-file-b",
            b"dashboard-b".as_slice(),
        ),
        (
            foreign_owner,
            "dashboard-file-foreign",
            b"dashboard-foreign".as_slice(),
        ),
    ] {
        let revision: u64 = transaction
            .query_row(
                "SELECT COALESCE(MAX(revision),0)+1 FROM revisions",
                [],
                |row| row.get(0),
            )
            .map_err(|error| format!("allocate Dashboard item revision: {error}"))?;
        let digest = hex(&Sha256::digest(payload));
        transaction
            .execute(
                "INSERT INTO revisions(owner,item,revision,digest,payload) VALUES(?1,?2,?3,?4,?5)",
                params![owner, item, revision, digest, payload],
            )
            .map_err(|error| format!("seed Dashboard item revision {item}: {error}"))?;
        transaction
            .execute(
                "INSERT INTO heads(owner,item,revision) VALUES(?1,?2,?3)",
                params![owner, item, revision],
            )
            .map_err(|error| format!("seed Dashboard item head {item}: {error}"))?;
    }
    transaction
        .commit()
        .map_err(|error| format!("commit Dashboard item seed: {error}"))?;

    let dashboard_entries = seed_scm_file_entries(
        database,
        dashboard_owner,
        &[
            ("/dashboard/a", "dashboard-file-a"),
            ("/dashboard/b", "dashboard-file-b"),
        ],
    )?;
    let foreign_entries = seed_scm_file_entries(
        database,
        foreign_owner,
        &[("/dashboard/foreign", "dashboard-file-foreign")],
    )?;
    Ok((dashboard_entries, foreign_entries))
}

fn append_scm_file_entry(
    database: &Path,
    owner: &str,
    path: &str,
    item: &str,
) -> Result<(u64, u64), String> {
    let mut connection =
        Connection::open(database).map_err(|error| format!("open SCM OzmaFS database: {error}"))?;
    connection
        .busy_timeout(Duration::from_secs(10))
        .map_err(|error| format!("set SCM OzmaFS append timeout: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin SCM file-entry append: {error}"))?;
    let revision: u64 = transaction
        .query_row(
            "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
            params![owner, item],
            |row| row.get(0),
        )
        .map_err(|error| format!("read SCM appended item head for {item}: {error}"))?;
    let sequence: u64 = transaction
        .query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM file_entry_changes WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("read SCM file-entry append sequence: {error}"))?;
    transaction
        .execute(
            "INSERT INTO file_entries(owner,path,item) VALUES(?1,?2,?3)",
            params![owner, path, item],
        )
        .map_err(|error| format!("insert SCM appended file entry {path}: {error}"))?;
    let entry_id = transaction.last_insert_rowid() as u64;
    transaction
        .execute(
            "INSERT INTO file_entry_changes(owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id) \
             VALUES(?1,?2,'created',?3,NULL,?4,?5,?6,NULL)",
            params![owner, sequence, entry_id, path, item, revision],
        )
        .map_err(|error| format!("insert SCM appended feed row for {path}: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("commit SCM file-entry append: {error}"))?;
    Ok((entry_id, revision))
}

fn query_scm_file_entry_counts(database: &Path, owner: &str) -> Result<(u64, u64), String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open SCM OzmaFS database for row counts: {error}"))?;
    let entries = connection
        .query_row(
            "SELECT count(*) FROM file_entries WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("count SCM owner file entries: {error}"))?;
    let changes = connection
        .query_row(
            "SELECT count(*) FROM file_entry_changes WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("count SCM owner file-entry changes: {error}"))?;
    Ok((entries, changes))
}

fn query_scm_file_entry_mutation_state(database: &Path, owner: &str) -> Result<Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open SCM file-entry mutation state: {error}"))?;
    let integrity_check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check SCM file-entry database integrity: {error}"))?;
    let foreign_key_violations = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|error| format!("prepare SCM file-entry foreign-key check: {error}"))?
        .query_map([], |_| Ok(()))
        .map_err(|error| format!("query SCM file-entry foreign-key check: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read SCM file-entry foreign-key check: {error}"))?
        .len();
    let entry_rows = {
        let mut statement = connection
            .prepare("SELECT entry_id,path,item FROM file_entries WHERE owner=?1 ORDER BY entry_id")
            .map_err(|error| format!("prepare SCM file-entry row snapshot: {error}"))?;
        let rows = statement
            .query_map([owner], |row| {
                Ok(json!([
                    row.get::<_, u64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?
                ]))
            })
            .map_err(|error| format!("query SCM file-entry row snapshot: {error}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read SCM file-entry row snapshot: {error}"))?;
        rows
    };
    let change_rows = {
        let mut statement = connection
            .prepare(
                "SELECT sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id \
                      FROM file_entry_changes WHERE owner=?1 ORDER BY sequence",
            )
            .map_err(|error| format!("prepare SCM file-entry change snapshot: {error}"))?;
        let rows = statement
            .query_map([owner], |row| {
                Ok(json!([
                    row.get::<_, u64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, u64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, u64>(6)?,
                    row.get::<_, Option<u64>>(7)?
                ]))
            })
            .map_err(|error| format!("query SCM file-entry change snapshot: {error}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read SCM file-entry change snapshot: {error}"))?;
        rows
    };
    let receipt_rows = {
        let mut statement = connection
            .prepare(
                "SELECT owner,request_id,operation,request_sha256,response_json \
                      FROM file_entry_mutation_receipts WHERE owner=?1 ORDER BY request_id",
            )
            .map_err(|error| {
                format!("prepare SCM file-entry mutation receipt snapshot: {error}")
            })?;
        let rows = statement
            .query_map([owner], |row| {
                Ok(json!([
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?
                ]))
            })
            .map_err(|error| format!("query SCM file-entry mutation receipt snapshot: {error}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read SCM file-entry mutation receipt snapshot: {error}"))?;
        rows
    };
    let digest_rows = |rows: &Value| -> Result<String, String> {
        Ok(hex(&Sha256::digest(
            serde_json::to_vec(rows).map_err(|error| error.to_string())?,
        )))
    };
    let entry_rows = Value::Array(entry_rows);
    let change_rows = Value::Array(change_rows);
    let receipt_rows = Value::Array(receipt_rows);
    Ok(json!({
        "owner":owner,
        "integrity_check":integrity_check,
        "foreign_key_violations":foreign_key_violations,
        "entry_count":entry_rows.as_array().map(Vec::len).unwrap_or_default(),
        "entry_rows_sha256":digest_rows(&entry_rows)?,
        "entry_rows":entry_rows,
        "change_count":change_rows.as_array().map(Vec::len).unwrap_or_default(),
        "change_rows_sha256":digest_rows(&change_rows)?,
        "change_rows":change_rows,
        "receipt_count":receipt_rows.as_array().map(Vec::len).unwrap_or_default(),
        "receipt_rows_sha256":digest_rows(&receipt_rows)?,
        "receipt_rows":receipt_rows
    }))
}

fn read_scm_ozmafs_recovery_snapshot(
    database: &Path,
    owner: &str,
    item: &str,
    request_id: &str,
) -> Result<Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS recovery snapshot: {error}"))?;
    let integrity_check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check OzmaFS integrity after crash cut: {error}"))?;
    let mut foreign_key_check = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|error| format!("prepare OzmaFS foreign-key check: {error}"))?;
    let foreign_key_violations = foreign_key_check
        .query_map([], |_| Ok(()))
        .map_err(|error| format!("query OzmaFS foreign-key check: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read OzmaFS foreign-key check: {error}"))?
        .len() as u64;

    let revisions = {
        let mut statement = connection
            .prepare("SELECT owner,item,revision,digest,payload FROM revisions ORDER BY owner,item,revision")
            .map_err(|error| format!("prepare complete OzmaFS revision snapshot: {error}"))?;
        let rows = statement
            .query_map([], |row| {
                let payload: Vec<u8> = row.get(4)?;
                Ok(json!({
                    "owner":row.get::<_,String>(0)?,
                    "item":row.get::<_,String>(1)?,
                    "revision":row.get::<_,u64>(2)?,
                    "digest":row.get::<_,String>(3)?,
                    "payload_sha256":hex(&Sha256::digest(&payload)),
                    "payload_bytes":payload.len()
                }))
            })
            .map_err(|error| format!("query complete OzmaFS revision snapshot: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read complete OzmaFS revision snapshot: {error}"))?
    };
    let heads = {
        let mut statement = connection
            .prepare("SELECT owner,item,revision FROM heads ORDER BY owner,item")
            .map_err(|error| format!("prepare complete OzmaFS head snapshot: {error}"))?;
        let rows = statement
            .query_map([], |row| {
                Ok(json!({
                    "owner":row.get::<_,String>(0)?,
                    "item":row.get::<_,String>(1)?,
                    "revision":row.get::<_,u64>(2)?
                }))
            })
            .map_err(|error| format!("query complete OzmaFS head snapshot: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read complete OzmaFS head snapshot: {error}"))?
    };
    let receipts = {
        let mut statement = connection
            .prepare("SELECT owner,request_id,item,expected_revision,digest,payload_bytes,result_revision,current_revision,outcome FROM receipts ORDER BY owner,request_id")
            .map_err(|error| format!("prepare complete OzmaFS receipt snapshot: {error}"))?;
        let rows = statement
            .query_map([], |row| {
                Ok(json!({
                    "owner":row.get::<_,String>(0)?,
                    "request_id":row.get::<_,String>(1)?,
                    "item":row.get::<_,String>(2)?,
                    "expected_revision":row.get::<_,u64>(3)?,
                    "digest":row.get::<_,String>(4)?,
                    "payload_bytes":row.get::<_,u64>(5)?,
                    "result_revision":row.get::<_,Option<u64>>(6)?,
                    "current_revision":row.get::<_,Option<u64>>(7)?,
                    "outcome":row.get::<_,String>(8)?
                }))
            })
            .map_err(|error| format!("query complete OzmaFS receipt snapshot: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read complete OzmaFS receipt snapshot: {error}"))?
    };
    let entries = {
        let mut statement = connection
            .prepare("SELECT owner,entry_id,path,item FROM file_entries ORDER BY owner,path")
            .map_err(|error| format!("prepare complete OzmaFS entry snapshot: {error}"))?;
        let rows = statement
            .query_map([], |row| {
                Ok(json!({
                    "owner":row.get::<_,String>(0)?,
                    "entry_id":row.get::<_,u64>(1)?,
                    "path":row.get::<_,String>(2)?,
                    "item":row.get::<_,String>(3)?
                }))
            })
            .map_err(|error| format!("query complete OzmaFS entry snapshot: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read complete OzmaFS entry snapshot: {error}"))?
    };
    let changes = {
        let mut statement = connection
            .prepare("SELECT owner,sequence,kind,entry_id,old_path,path,item,item_revision,replaced_entry_id FROM file_entry_changes ORDER BY owner,sequence")
            .map_err(|error| format!("prepare complete OzmaFS change snapshot: {error}"))?;
        let rows = statement
            .query_map([], |row| {
                Ok(json!({
                    "owner":row.get::<_,String>(0)?,
                    "sequence":row.get::<_,u64>(1)?,
                    "kind":row.get::<_,String>(2)?,
                    "entry_id":row.get::<_,u64>(3)?,
                    "old_path":row.get::<_,Option<String>>(4)?,
                    "path":row.get::<_,Option<String>>(5)?,
                    "item":row.get::<_,Option<String>>(6)?,
                    "item_revision":row.get::<_,Option<u64>>(7)?,
                    "replaced_entry_id":row.get::<_,Option<u64>>(8)?
                }))
            })
            .map_err(|error| format!("query complete OzmaFS change snapshot: {error}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read complete OzmaFS change snapshot: {error}"))?
    };
    let head = connection
        .query_row(
            "SELECT r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.owner=h.owner AND r.item=h.item AND r.revision=h.revision WHERE h.owner=?1 AND h.item=?2",
            params![owner, item],
            |row| {
                let payload: Vec<u8> = row.get(2)?;
                Ok(json!({
                    "revision":row.get::<_,u64>(0)?,
                    "digest":row.get::<_,String>(1)?,
                    "payload_sha256":hex(&Sha256::digest(&payload)),
                    "payload_bytes":payload.len()
                }))
            },
        )
        .optional()
        .map_err(|error| format!("read target OzmaFS item head: {error}"))?;
    let request_receipt_present: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM receipts WHERE owner=?1 AND request_id=?2)",
            params![owner, request_id],
            |row| row.get(0),
        )
        .map_err(|error| format!("read interrupted OzmaFS receipt presence: {error}"))?;
    let digest = |value: &Value| -> Result<String, String> {
        serde_json::to_vec(value)
            .map(|bytes| hex(&Sha256::digest(bytes)))
            .map_err(|error| format!("serialize OzmaFS recovery snapshot digest: {error}"))
    };
    Ok(json!({
        "owner":owner,
        "item":item,
        "integrity_check":integrity_check,
        "foreign_key_violations":foreign_key_violations,
        "revision_count":revisions.len(),
        "revision_rows_sha256":digest(&json!(revisions))?,
        "head_count":heads.len(),
        "head_rows_sha256":digest(&json!(heads))?,
        "receipt_count":receipts.len(),
        "receipt_rows_sha256":digest(&json!(receipts))?,
        "entry_count":entries.len(),
        "entry_rows_sha256":digest(&json!(entries))?,
        "change_count":changes.len(),
        "change_rows_sha256":digest(&json!(changes))?,
        "item_head":head,
        "request_receipt_present":request_receipt_present
    }))
}

fn include_scm_max_revision(database: &Path, state: &mut Value) -> Result<(), String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open database for max revision evidence: {error}"))?;
    let max_revision = connection
        .query_row(
            "SELECT COALESCE(MAX(revision),0) FROM revisions",
            [],
            |row| row.get::<_, u64>(0),
        )
        .map_err(|error| format!("read maximum OzmaFS revision: {error}"))?;
    state["max_revision"] = json!(max_revision);
    Ok(())
}

fn exercise_scm_interrupted_item_create(
    fixture: &mut Fixture,
    database: &Path,
    owner: &str,
) -> Result<Value, String> {
    const ITEM: &str = "scm-item-create-crash";
    const BYTES: &[u8] = b"scm-item-create-crash";
    let payload = json!({"item":ITEM,"bytes":BYTES,"expected_revision":0});
    let request_id = request_id_for("ozma_fs_put", &payload)?;
    let payload_sha256 = hex(&Sha256::digest(
        serde_json::to_vec(&payload)
            .map_err(|error| format!("serialize interrupted create payload: {error}"))?,
    ));
    let mut state_before = read_scm_ozmafs_recovery_snapshot(database, owner, ITEM, &request_id)?;
    include_scm_max_revision(database, &mut state_before)?;
    if state_before["integrity_check"] != "ok"
        || state_before["foreign_key_violations"] != 0
        || state_before["item_head"] != Value::Null
        || state_before["request_receipt_present"] != false
    {
        return Err(format!(
            "invalid interrupted create baseline: {state_before}"
        ));
    }
    let missing_before = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_get",
        json!({"item":ITEM,"revision":null}),
    )
    .expect_err("new signed-create target must not exist before the cut");
    if !missing_before.contains("not_found") {
        return Err(format!(
            "missing create target returned wrong error: {missing_before}"
        ));
    }

    let status_before = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before create crash cut: {error}"))?;
    let service_pid_before_cut = status_before
        .process_id
        .ok_or("service status omitted PID before create crash cut")?;
    let original_config = fs::read(&fixture.config_path)
        .map_err(|error| format!("read config before create crash cut: {error}"))?;
    let mut crash_config: Value = serde_json::from_slice(&original_config)
        .map_err(|error| format!("parse config before create crash cut: {error}"))?;
    crash_config["diagnostic_crash_after_ozmafs_item_head"] = json!({"owner":owner,"item":ITEM});
    crash_config["service"]["recovery"]["actions"] = json!([
        {"action":"restart","delay_millis":3600000}
    ]);
    let crash_config_bytes = serde_json::to_vec_pretty(&crash_config)
        .map_err(|error| format!("serialize create crash config: {error}"))?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    fs::write(&fixture.config_path, &crash_config_bytes)
        .map_err(|error| format!("write create crash config: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_at_cut = wait_running(
        &fixture.service_name,
        Some(service_pid_before_cut),
        Duration::from_secs(45),
    )?;
    let transport_error = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())
        .expect_err("test failpoint must terminate before create receipt commit");
    if !is_peer_authorization_transport_denial(&transport_error) {
        return Err(format!(
            "interrupted signed create did not lose pipe response: {transport_error}"
        ));
    }
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let mut state_after_crash =
        read_scm_ozmafs_recovery_snapshot(database, owner, ITEM, &request_id)?;
    include_scm_max_revision(database, &mut state_after_crash)?;
    if state_after_crash != state_before {
        return Err(format!("interrupted create changed durable state: before={state_before}; after={state_after_crash}"));
    }

    fs::write(&fixture.config_path, &original_config)
        .map_err(|error| format!("restore config after create crash: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_recovery = wait_running(
        &fixture.service_name,
        Some(service_pid_at_cut),
        Duration::from_secs(45),
    )?;
    let missing_after = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_get",
        json!({"item":ITEM,"revision":null}),
    )
    .expect_err("rolled-back create must remain absent after service restart");
    if !missing_after.contains("not_found") {
        return Err(format!(
            "rolled-back create returned wrong error: {missing_after}"
        ));
    }
    let mut state_before_retry =
        read_scm_ozmafs_recovery_snapshot(database, owner, ITEM, &request_id)?;
    include_scm_max_revision(database, &mut state_before_retry)?;
    if state_before_retry != state_before {
        return Err(format!(
            "restart changed create state before exact retry: {state_before_retry}"
        ));
    }
    let retry = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())?;
    expect_request_id(&retry, "ozma_fs_put", &payload)?;
    expect_item_outcome(&retry)?;
    let mut state_after_retry =
        read_scm_ozmafs_recovery_snapshot(database, owner, ITEM, &request_id)?;
    include_scm_max_revision(database, &mut state_after_retry)?;
    let replay = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())?;
    expect_request_id(&replay, "ozma_fs_put", &payload)?;
    expect_item_outcome(&replay)?;
    let mut state_after_replay =
        read_scm_ozmafs_recovery_snapshot(database, owner, ITEM, &request_id)?;
    include_scm_max_revision(database, &mut state_after_replay)?;
    let created_revision = retry["revision"]
        .as_u64()
        .ok_or("signed create retry omitted committed revision")?;
    let expected_created_revision = state_before["max_revision"]
        .as_u64()
        .and_then(|revision| revision.checked_add(1))
        .ok_or("baseline maximum revision cannot be incremented")?;
    let created_item = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_get",
        json!({"item":ITEM,"revision":null}),
    )?;
    if created_revision != expected_created_revision
        || state_after_retry["item_head"]["revision"] != created_revision
        || state_after_retry["revision_count"].as_u64()
            != state_before["revision_count"].as_u64().map(|n| n + 1)
        || state_after_retry["head_count"].as_u64()
            != state_before["head_count"].as_u64().map(|n| n + 1)
        || state_after_retry["receipt_count"].as_u64()
            != state_before["receipt_count"].as_u64().map(|n| n + 1)
        || state_after_retry["entry_count"] != state_before["entry_count"]
        || state_after_retry["change_count"] != state_before["change_count"]
        || state_after_retry["entry_rows_sha256"] != state_before["entry_rows_sha256"]
        || state_after_retry["change_rows_sha256"] != state_before["change_rows_sha256"]
        || !state_after_retry["request_receipt_present"]
            .as_bool()
            .unwrap_or(false)
        || state_after_replay != state_after_retry
        || retry != replay
        || created_item["revision"] != created_revision
        || created_item["bytes"] != json!(BYTES)
    {
        return Err(format!("signed create retry/replay was not atomic: before={state_before}; after={state_after_retry}; replay={state_after_replay}; retry={retry}; replay_response={replay}; item={created_item}"));
    }
    let mut cleanup_connection = Connection::open(database)
        .map_err(|error| format!("open database to clean temporary created item: {error}"))?;
    let cleanup = cleanup_connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin temporary created item cleanup: {error}"))?;
    cleanup
        .execute(
            "DELETE FROM receipts WHERE owner=?1 AND item=?2",
            params![owner, ITEM],
        )
        .map_err(|error| format!("delete temporary created item receipt: {error}"))?;
    cleanup
        .execute(
            "DELETE FROM heads WHERE owner=?1 AND item=?2",
            params![owner, ITEM],
        )
        .map_err(|error| format!("delete temporary created item head: {error}"))?;
    cleanup
        .execute(
            "DELETE FROM revisions WHERE owner=?1 AND item=?2",
            params![owner, ITEM],
        )
        .map_err(|error| format!("delete temporary created item revisions: {error}"))?;
    cleanup
        .commit()
        .map_err(|error| format!("commit temporary created item cleanup: {error}"))?;
    let mut state_after_cleanup =
        read_scm_ozmafs_recovery_snapshot(database, owner, ITEM, &request_id)?;
    include_scm_max_revision(database, &mut state_after_cleanup)?;
    if state_after_cleanup != state_before {
        return Err(format!("temporary created item cleanup did not restore baseline: before={state_before}; after={state_after_cleanup}"));
    }
    Ok(json!({
            "status":"passed",
            "owner":owner,
            "item":ITEM,
            "cut_point":"item_put_after_head",
            "request_id":request_id,
            "payload":payload,
            "payload_sha256":payload_sha256,
            "crash_config_sha256":hex(&Sha256::digest(&crash_config_bytes)),
            "transport_error":transport_error,
            "missing_before":missing_before,
            "missing_after_crash":missing_after,
            "service_pid_before_cut":service_pid_before_cut,
            "service_pid_at_cut":service_pid_at_cut,
            "service_pid_after_recovery":service_pid_after_recovery,
            "state_before":state_before,
            "state_after_crash":state_after_crash,
            "state_before_retry":state_before_retry,
            "state_after_retry":state_after_retry,
            "state_after_exact_replay":state_after_replay,
        "state_after_cleanup":state_after_cleanup,
            "retry":retry,
            "replay":replay,
            "created_item":created_item
    }))
}

fn exercise_scm_interrupted_item_put(
    fixture: &mut Fixture,
    route: &FileEntryServiceRouteState,
    database: &Path,
    snapshot_before: &Value,
    lookup_before: &Value,
    feed_before: &Value,
    committed_feed_before_sequence: u64,
    expected_revision: u64,
) -> Result<(Value, Value, u32), String> {
    let item = SCM_FILE_ENTRY_A_ITEM;
    let path = SCM_FILE_ENTRY_A_PATH;
    let owner = route.owner.as_str();
    let payload = json!({
        "item":item,
        "bytes":[115,99,109,45,101,110,116,114,121,45,97,45,99,114,97,115,104],
        "expected_revision":expected_revision
    });
    let request_id = request_id_for("ozma_fs_put", &payload)?;
    let payload_sha256 = hex(&Sha256::digest(
        serde_json::to_vec(&payload)
            .map_err(|error| format!("serialize interrupted OzmaFS Put payload: {error}"))?,
    ));
    let state_before = read_scm_ozmafs_recovery_snapshot(database, owner, item, &request_id)?;
    if state_before["integrity_check"] != "ok"
        || state_before["foreign_key_violations"] != 0
        || state_before["request_receipt_present"] != false
        || state_before["item_head"]["revision"] != expected_revision
        || lookup_before["entry_id"] != route.entry_a_id
        || lookup_before["path"] != path
        || lookup_before["item"] != item
        || lookup_before["item_revision"] != expected_revision
        || snapshot_before["entries"].as_array().map(Vec::len) != Some(1)
        || snapshot_before["entries"][0]["entry_id"] != route.entry_a_id
        || snapshot_before["entries"][0]["item_revision"] != expected_revision
        || feed_before["entries"].as_array().map(Vec::len) != Some(1)
        || feed_before["next"].is_null()
    {
        return Err(format!(
            "invalid interrupted Put baseline: state={state_before}; lookup={lookup_before}; feed={feed_before}; snapshot={snapshot_before}"
        ));
    }

    let status_before = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before OzmaFS crash cut: {error}"))?;
    let service_pid_before_cut = status_before
        .process_id
        .ok_or("service status omitted PID before OzmaFS crash cut")?;
    let original_config = fs::read(&fixture.config_path)
        .map_err(|error| format!("read service config before OzmaFS crash cut: {error}"))?;
    let mut crash_config: Value = serde_json::from_slice(&original_config)
        .map_err(|error| format!("parse service config before OzmaFS crash cut: {error}"))?;
    crash_config["diagnostic_crash_after_ozmafs_item_head"] = json!({
        "owner":owner,
        "item":item
    });
    crash_config["service"]["recovery"]["actions"] = json!([
        {"action":"restart","delay_millis":3600000}
    ]);
    let crash_config_bytes = serde_json::to_vec_pretty(&crash_config)
        .map_err(|error| format!("serialize service config with crash cut: {error}"))?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    fs::write(&fixture.config_path, &crash_config_bytes)
        .map_err(|error| format!("write service config with OzmaFS crash cut: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_at_cut = wait_running(
        &fixture.service_name,
        Some(service_pid_before_cut),
        Duration::from_secs(45),
    )?;
    let transport_error = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())
        .expect_err("test failpoint must terminate the service before Put receipt commit");
    if !is_peer_authorization_transport_denial(&transport_error) {
        return Err(format!(
            "interrupted OzmaFS Put did not lose its pipe response: {transport_error}"
        ));
    }
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let status_after_cut = query_status(&fixture.service_name)
        .map_err(|error| format!("query service after OzmaFS crash cut: {error}"))?;
    if status_after_cut.current_state != ServiceState::Stopped {
        return Err(format!(
            "SCM service did not stop at the OzmaFS transaction cut: {status_after_cut:?}"
        ));
    }
    let state_after_crash = read_scm_ozmafs_recovery_snapshot(database, owner, item, &request_id)?;
    if state_after_crash != state_before {
        return Err(format!(
            "interrupted OzmaFS Put changed database state: before={state_before}; after={state_after_crash}"
        ));
    }

    fs::write(&fixture.config_path, &original_config)
        .map_err(|error| format!("restore service config after OzmaFS crash cut: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_recovery = wait_running(
        &fixture.service_name,
        Some(service_pid_at_cut),
        Duration::from_secs(45),
    )?;
    let lookup_after_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_lookup",
        json!({"path":path}),
    )?;
    let feed_after_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_feed",
        json!({"cursor":feed_before["next"].clone(),"limit":1}),
    )?;
    let snapshot_after_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_snapshot",
        json!({"cursor":snapshot_before["next"].clone(),"limit":1}),
    )?;
    let committed_feed_after_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_committed_feed",
        json!({"after_sequence":committed_feed_before_sequence,"limit":8}),
    )?;
    let expected_feed_entry = json!({
        "sequence":2,
        "kind":"created",
        "entry_id":route.entry_b_id,
        "old_path":null,
        "path":SCM_FILE_ENTRY_B_PATH,
        "item":SCM_FILE_ENTRY_B_ITEM,
        "item_revision":route.entry_b_revision,
        "replaced_entry_id":null
    });
    let expected_snapshot_entry = json!({
        "entry_id":route.entry_b_id,
        "path":SCM_FILE_ENTRY_B_PATH,
        "item":SCM_FILE_ENTRY_B_ITEM,
        "item_revision":route.entry_b_revision
    });
    if lookup_after_crash != *lookup_before
        || feed_after_crash["watermark"] != feed_before["watermark"]
        || feed_after_crash["entries"] != json!([expected_feed_entry])
        || !feed_after_crash["next"].is_null()
        || snapshot_after_crash["entry_sequence"] != snapshot_before["entry_sequence"]
        || snapshot_after_crash["content_sequence"] != snapshot_before["content_sequence"]
        || snapshot_after_crash["entries"] != json!([expected_snapshot_entry])
        || !snapshot_after_crash["next"].is_null()
        || committed_feed_after_crash["next_sequence"] != committed_feed_before_sequence
        || committed_feed_after_crash["has_more"] != false
        || committed_feed_after_crash["entries"] != json!([])
    {
        return Err(format!(
            "signed file-entry or committed-item reads did not recover after interrupted Put: lookup={lookup_after_crash}; entry_feed={feed_after_crash}; snapshot={snapshot_after_crash}; committed_feed={committed_feed_after_crash}"
        ));
    }
    let state_before_retry = read_scm_ozmafs_recovery_snapshot(database, owner, item, &request_id)?;
    if state_before_retry != state_before {
        return Err(format!(
            "service restart changed OzmaFS state before the exact retry: before={state_before}; after={state_before_retry}"
        ));
    }

    let put_retry = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())?;
    expect_request_id(&put_retry, "ozma_fs_put", &payload)?;
    expect_item_outcome(&put_retry)?;
    let state_after_retry = read_scm_ozmafs_recovery_snapshot(database, owner, item, &request_id)?;
    let committed_feed_after_retry = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_committed_feed",
        json!({"after_sequence":committed_feed_before_sequence,"limit":8}),
    )?;
    let put_exact_replay = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())?;
    expect_request_id(&put_exact_replay, "ozma_fs_put", &payload)?;
    expect_item_outcome(&put_exact_replay)?;
    if put_exact_replay["revision"] != put_retry["revision"] {
        return Err(format!(
            "exact retry did not replay committed revision: retry={put_retry}; replay={put_exact_replay}"
        ));
    }
    let state_after_exact_replay =
        read_scm_ozmafs_recovery_snapshot(database, owner, item, &request_id)?;
    let cursor_denial = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_snapshot",
        json!({"cursor":snapshot_before["next"].clone(),"limit":1}),
    )
    .expect_err("committed exact retry must invalidate the earlier content snapshot cursor");
    let committed_revision = put_retry["revision"]
        .as_u64()
        .ok_or("exact retry omitted committed revision")?;
    let expected_payload_sha256 = hex(&Sha256::digest([
        115u8, 99, 109, 45, 101, 110, 116, 114, 121, 45, 97, 45, 99, 114, 97, 115, 104,
    ]));
    let expected_committed_feed_record = json!({
        "sequence":committed_feed_before_sequence + 1,
        "item":item,
        "revision":committed_revision,
        "digest":expected_payload_sha256,
        "bytes":17
    });
    let item_after_retry = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_get",
        json!({"item":item,"revision":null}),
    )?;
    let snapshot_after_retry = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_snapshot",
        json!({"cursor":null,"limit":1}),
    )?;
    let lookup_after_retry = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_lookup",
        json!({"path":path}),
    )?;
    let feed_after_retry = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_feed",
        json!({"cursor":feed_before["next"].clone(),"limit":1}),
    )?;
    let committed_feed_after_replay = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_committed_feed",
        json!({"after_sequence":committed_feed_before_sequence,"limit":8}),
    )?;
    let committed_feed_after_commit_cursor = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_committed_feed",
        json!({"after_sequence":committed_feed_after_retry["next_sequence"],"limit":8}),
    )?;
    if state_after_retry["integrity_check"] != "ok"
        || state_after_retry["foreign_key_violations"] != 0
        || state_after_retry["request_receipt_present"] != true
        || state_after_retry["revision_count"].as_u64()
            != state_before["revision_count"]
                .as_u64()
                .map(|count| count + 1)
        || state_after_retry["receipt_count"].as_u64()
            != state_before["receipt_count"]
                .as_u64()
                .map(|count| count + 1)
        || state_after_retry["head_count"] != state_before["head_count"]
        || state_after_retry["entry_count"] != state_before["entry_count"]
        || state_after_retry["change_count"] != state_before["change_count"]
        || state_after_retry["entry_rows_sha256"] != state_before["entry_rows_sha256"]
        || state_after_retry["change_rows_sha256"] != state_before["change_rows_sha256"]
        || state_after_retry["item_head"]["revision"] != committed_revision
        || state_after_retry["item_head"]["payload_sha256"] != expected_payload_sha256
        || state_after_retry["item_head"] == state_before["item_head"]
        || state_after_retry["revision_rows_sha256"] == state_before["revision_rows_sha256"]
        || state_after_retry["head_rows_sha256"] == state_before["head_rows_sha256"]
        || state_after_retry["receipt_rows_sha256"] == state_before["receipt_rows_sha256"]
        || state_after_exact_replay != state_after_retry
        || item_after_retry["revision"] != committed_revision
        || item_after_retry["bytes"]
            != json!([115, 99, 109, 45, 101, 110, 116, 114, 121, 45, 97, 45, 99, 114, 97, 115, 104])
        || lookup_after_retry["entry_id"] != route.entry_a_id
        || lookup_after_retry["path"] != path
        || lookup_after_retry["item"] != item
        || lookup_after_retry["item_revision"] != committed_revision
        || snapshot_after_retry["entry_sequence"] != snapshot_before["entry_sequence"]
        || snapshot_after_retry["content_sequence"]
            .as_u64()
            .is_none_or(|sequence| {
                sequence <= snapshot_before["content_sequence"].as_u64().unwrap_or(0)
            })
        || snapshot_after_retry["entries"].as_array().map(Vec::len) != Some(1)
        || snapshot_after_retry["entries"][0]["item_revision"] != committed_revision
        || !cursor_denial.contains("invalid_request")
        || feed_after_retry != feed_after_crash
        || committed_feed_after_retry["entries"] != json!([expected_committed_feed_record])
        || committed_feed_after_retry["next_sequence"] != committed_feed_before_sequence + 1
        || committed_feed_after_retry["has_more"] != false
        || committed_feed_after_replay != committed_feed_after_retry
        || committed_feed_after_commit_cursor["entries"] != json!([])
        || committed_feed_after_commit_cursor["next_sequence"] != committed_feed_before_sequence + 1
        || committed_feed_after_commit_cursor["has_more"] != false
    {
        return Err(format!(
            "exact retry did not commit one atomic OzmaFS revision while preserving path/feed state: before={state_before}; after={state_after_retry}; item={item_after_retry}; lookup={lookup_after_retry}; entry_feed={feed_after_retry}; committed_feed={committed_feed_after_retry}; replay_feed={committed_feed_after_replay}; committed_feed_cursor={committed_feed_after_commit_cursor}; snapshot={snapshot_after_retry}; cursor={cursor_denial}"
        ));
    }

    let case = json!({
        "status":"passed",
        "owner":owner,
        "item":item,
        "path":path,
        "cut_point":"item_put_after_head",
        "request_id":request_id,
        "put_payload":payload,
        "payload_sha256":payload_sha256,
        "crash_config_sha256":hex(&Sha256::digest(&crash_config_bytes)),
        "transport_error":transport_error,
        "cursor_error_after_commit":cursor_denial,
        "service_pid_before_cut":service_pid_before_cut,
        "service_pid_at_cut":service_pid_at_cut,
        "service_pid_after_recovery":service_pid_after_recovery,
        "service_stopped_after_cut":true,
        "state_before":state_before,
        "state_after_crash":state_after_crash,
        "state_before_retry":state_before_retry,
        "state_after_retry":state_after_retry,
        "state_after_exact_replay":state_after_exact_replay,
        "lookup_before":lookup_before,
        "lookup_after_crash":lookup_after_crash,
        "lookup_after_retry":lookup_after_retry,
        "feed_before":feed_before,
        "feed_after_crash":feed_after_crash,
        "feed_after_retry":feed_after_retry,
        "committed_feed":{
            "before_sequence":committed_feed_before_sequence,
            "after_crash":committed_feed_after_crash,
            "after_retry":committed_feed_after_retry,
            "after_replay":committed_feed_after_replay,
            "after_commit_cursor":committed_feed_after_commit_cursor
        },
        "snapshot_before":snapshot_before,
        "snapshot_after_crash":snapshot_after_crash,
        "snapshot_after_retry":snapshot_after_retry,
        "put_retry":put_retry,
        "put_exact_replay":put_exact_replay,
        "exact_replay_added_no_rows":true
    });
    Ok((case, put_retry, service_pid_after_recovery))
}

fn exercise_scm_file_entry_mutation_receipts(
    fixture: &mut Fixture,
    database: &Path,
    service_pid_before: u32,
) -> Result<Value, String> {
    const CREATED_PATH: &str = "/scm/mutation-created";
    const MOVED_PATH: &str = "/scm/mutation-moved";
    let owner = SCM_FILE_ENTRY_OWNER;
    let create_payload = json!({
        "item":SCM_FILE_ENTRY_A_ITEM,
        "path":CREATED_PATH,
        "replace":false
    });
    let create_request_id = request_id_for("ozma_fs_entry_create", &create_payload)?;
    let before = query_scm_file_entry_mutation_state(database, owner)?;
    if before["integrity_check"] != "ok"
        || before["foreign_key_violations"] != 0
        || before["entry_count"] != 3
        || before["change_count"] != 3
        || before["receipt_count"] != 0
    {
        return Err(format!(
            "invalid file-entry mutation receipt baseline: {before}"
        ));
    }

    let original_config = fs::read(&fixture.config_path)
        .map_err(|error| format!("read config before file-entry mutation crash: {error}"))?;
    let mut crash_config: Value = serde_json::from_slice(&original_config)
        .map_err(|error| format!("parse config before file-entry mutation crash: {error}"))?;
    crash_config["diagnostic_crash_after_ozmafs_file_entry_mutation"] = json!({
        "owner":owner,
        "item":SCM_FILE_ENTRY_A_ITEM
    });
    crash_config["service"]["recovery"]["actions"] = json!([
        {"action":"restart","delay_millis":3600000}
    ]);
    let crash_config_bytes = serde_json::to_vec_pretty(&crash_config)
        .map_err(|error| format!("serialize file-entry mutation crash config: {error}"))?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    fs::write(&fixture.config_path, &crash_config_bytes)
        .map_err(|error| format!("write file-entry mutation crash config: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_at_cut = wait_running(
        &fixture.service_name,
        Some(service_pid_before),
        Duration::from_secs(45),
    )?;
    let transport_error = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_create",
        create_payload.clone(),
    )
    .expect_err("SCM failpoint must cut after entry/feed mutation and before receipt");
    if !is_peer_authorization_transport_denial(&transport_error) {
        return Err(format!(
            "file-entry mutation crash did not lose the pipe reply: {transport_error}"
        ));
    }
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let after_crash = query_scm_file_entry_mutation_state(database, owner)?;
    if after_crash != before {
        return Err(format!(
            "file-entry mutation crash left partial rows or a receipt: before={before}; after={after_crash}"
        ));
    }

    fs::write(&fixture.config_path, &original_config)
        .map_err(|error| format!("restore config after file-entry mutation crash: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_recovery = wait_running(
        &fixture.service_name,
        Some(service_pid_at_cut),
        Duration::from_secs(45),
    )?;
    let absent_after_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_lookup",
        json!({"path":CREATED_PATH}),
    )
    .expect_err("rolled-back create path must be absent after service restart");
    if !absent_after_crash.contains("not_found") {
        return Err(format!(
            "rolled-back file-entry create returned the wrong error: {absent_after_crash}"
        ));
    }
    let create_response = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_create",
        create_payload.clone(),
    )?;
    let expected_entry_id = create_response["entry_id"]
        .as_u64()
        .filter(|entry_id| *entry_id > 0)
        .ok_or("file-entry create response omitted a positive entry ID")?;
    if create_response["path"] != CREATED_PATH
        || create_response["item"] != SCM_FILE_ENTRY_A_ITEM
        || create_response["item_revision"]
            .as_u64()
            .is_none_or(|revision| revision == 0)
    {
        return Err(format!(
            "unexpected file-entry create response: {create_response}"
        ));
    }
    let create_state = query_scm_file_entry_mutation_state(database, owner)?;
    let create_replay = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_create",
        create_payload.clone(),
    )?;
    if create_replay != create_response
        || query_scm_file_entry_mutation_state(database, owner)? != create_state
    {
        return Err(format!(
            "file-entry create exact retry changed its response or rows: first={create_response}; replay={create_replay}; state={create_state}"
        ));
    }

    let move_payload = json!({
        "from":CREATED_PATH,
        "to":MOVED_PATH,
        "replace":false
    });
    let move_request_id = request_id_for("ozma_fs_entry_move", &move_payload)?;
    let before_move_crash = query_scm_file_entry_mutation_state(database, owner)?;
    if before_move_crash != create_state {
        return Err(format!(
            "file-entry move crash baseline differs from committed create: before_move_crash={before_move_crash}; after_create={create_state}"
        ));
    }

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    fs::write(&fixture.config_path, &crash_config_bytes)
        .map_err(|error| format!("write config before file-entry move crash: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_at_move_cut = wait_running(
        &fixture.service_name,
        Some(service_pid_after_recovery),
        Duration::from_secs(45),
    )?;
    let move_transport_error = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_move",
        move_payload.clone(),
    )
    .expect_err("SCM failpoint must cut after move entry/feed mutation and before receipt");
    if !is_peer_authorization_transport_denial(&move_transport_error) {
        return Err(format!(
            "file-entry move crash did not lose the pipe reply: {move_transport_error}"
        ));
    }
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let after_move_crash = query_scm_file_entry_mutation_state(database, owner)?;
    if after_move_crash != before_move_crash {
        return Err(format!(
            "file-entry move crash left partial rows or a receipt: before={before_move_crash}; after={after_move_crash}"
        ));
    }

    fs::write(&fixture.config_path, &original_config)
        .map_err(|error| format!("restore config after file-entry move crash: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_move_recovery = wait_running(
        &fixture.service_name,
        Some(service_pid_at_move_cut),
        Duration::from_secs(45),
    )?;
    let old_path_after_move_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_lookup",
        json!({"path":CREATED_PATH}),
    )?;
    let absent_move_destination_after_crash = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_lookup",
        json!({"path":MOVED_PATH}),
    )
    .expect_err("rolled-back move destination must be absent after service restart");
    if old_path_after_move_crash != create_response
        || !absent_move_destination_after_crash.contains("not_found")
    {
        return Err(format!(
            "rolled-back move did not restore the old path after restart: old_path={old_path_after_move_crash}; destination_error={absent_move_destination_after_crash}"
        ));
    }

    let move_response = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_move",
        move_payload.clone(),
    )?;
    if move_response["entry_id"] != expected_entry_id
        || move_response["path"] != MOVED_PATH
        || move_response["item"] != SCM_FILE_ENTRY_A_ITEM
        || move_response["item_revision"] != create_response["item_revision"]
    {
        return Err(format!(
            "unexpected file-entry move response: {move_response}"
        ));
    }
    let move_state = query_scm_file_entry_mutation_state(database, owner)?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_move_restart = wait_running(
        &fixture.service_name,
        Some(service_pid_after_move_recovery),
        Duration::from_secs(45),
    )?;
    let create_replay_after_restart =
        pipe_request(&fixture.pipe_name, "ozma_fs_entry_create", create_payload)?;
    let move_replay_after_restart =
        pipe_request(&fixture.pipe_name, "ozma_fs_entry_move", move_payload)?;
    let state_after_replay = query_scm_file_entry_mutation_state(database, owner)?;
    let feed_after_restart = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_feed",
        json!({"cursor":null,"limit":16}),
    )?;
    let entries = feed_after_restart["entries"]
        .as_array()
        .ok_or("file-entry feed after mutations omitted entries")?;
    if create_state["entry_count"] != 4
        || create_state["change_count"] != 4
        || create_state["receipt_count"] != 1
        || move_state["entry_count"] != 4
        || move_state["change_count"] != 5
        || move_state["receipt_count"] != 2
        || create_replay_after_restart != create_response
        || move_replay_after_restart != move_response
        || state_after_replay != move_state
        || entries.len() != 5
        || entries[3]
            != json!({
                "sequence":4,
                "kind":"created",
                "entry_id":expected_entry_id,
                "old_path":null,
                "path":CREATED_PATH,
                "item":SCM_FILE_ENTRY_A_ITEM,
                "item_revision":create_response["item_revision"],
                "replaced_entry_id":null
            })
        || entries[4]
            != json!({
                "sequence":5,
                "kind":"moved",
                "entry_id":expected_entry_id,
                "old_path":CREATED_PATH,
                "path":MOVED_PATH,
                "item":SCM_FILE_ENTRY_A_ITEM,
                "item_revision":create_response["item_revision"],
                "replaced_entry_id":null
            })
    {
        return Err(format!(
            "SCM file-entry mutation receipts or change-feed state were not exact: baseline={before}; after_create={create_state}; after_move={move_state}; after_replay={state_after_replay}; create={create_response}; move={move_response}; feed={feed_after_restart}"
        ));
    }

    Ok(json!({
        "status":"passed",
        "owner":owner,
        "write_capability":"org.ozma.fs.write",
        "allowed_operations":[46,47],
        "create_request_id":create_request_id,
        "create_payload":{"item":SCM_FILE_ENTRY_A_ITEM,"path":CREATED_PATH,"replace":false},
        "move_request_id":move_request_id,
        "move_payload":{"from":CREATED_PATH,"to":MOVED_PATH,"replace":false},
        "cut_point":"entry_mutation_before_receipt",
        "crash_config_sha256":hex(&Sha256::digest(&crash_config_bytes)),
        "transport_error":transport_error,
        "absent_after_crash_error":absent_after_crash,
        "move_cut_point":"entry_mutation_before_receipt",
        "move_crash_config_sha256":hex(&Sha256::digest(&crash_config_bytes)),
        "move_transport_error":move_transport_error,
        "old_path_after_move_crash":old_path_after_move_crash,
        "absent_move_destination_after_crash_error":absent_move_destination_after_crash,
        "service_pid_before":service_pid_before,
        "service_pid_at_cut":service_pid_at_cut,
        "service_pid_after_recovery":service_pid_after_recovery,
        "service_pid_at_move_cut":service_pid_at_move_cut,
        "service_pid_after_move_recovery":service_pid_after_move_recovery,
        "service_pid_after_move_restart":service_pid_after_move_restart,
        "baseline":before,
        "after_crash":after_crash,
        "after_create":create_state,
        "before_move_crash":before_move_crash,
        "after_move_crash":after_move_crash,
        "after_move":move_state,
        "after_replay":state_after_replay,
        "create_response":create_response,
        "create_exact_replay":create_replay,
        "create_replay_after_restart":create_replay_after_restart,
        "move_response":move_response,
        "move_replay_after_restart":move_replay_after_restart,
        "feed_after_restart":feed_after_restart,
        "exact_replays_added_no_rows":true
    }))
}

fn exercise_scm_file_entry_capacity_boundary(
    fixture: &mut Fixture,
    database: &Path,
    service_pid_before: u32,
) -> Result<Value, String> {
    let owner = SCM_FILE_ENTRY_OWNER;
    let owner_counts = query_scm_file_entry_capacity_counts(database, owner)?;
    if owner_counts.owner_entries == 0
        || owner_counts.owner_changes == 0
        || owner_counts.owner_entries >= owner_counts.global_entries
        || owner_counts.owner_changes >= owner_counts.global_changes
    {
        return Err(format!(
            "file-entry capacity fixture requires an existing owner baseline with global headroom: {owner_counts:?}"
        ));
    }
    let before = query_scm_file_entry_capacity_snapshot(database)?;
    let original_config = fs::read(&fixture.config_path)
        .map_err(|error| format!("read config before file-entry capacity fixture: {error}"))?;
    let (global_phase, service_pid_after_global_restore) = run_scm_file_entry_capacity_phase(
        fixture,
        database,
        &original_config,
        service_pid_before,
        &before,
        ScmFileEntryCapacityLimits {
            owner_entries: owner_counts.global_entries,
            global_entries: owner_counts.global_entries,
            owner_changes: owner_counts.global_changes,
            global_changes: owner_counts.global_changes,
        },
        "global",
    )?;
    let (owner_phase, service_pid_after_capacity_restore) = run_scm_file_entry_capacity_phase(
        fixture,
        database,
        &original_config,
        service_pid_after_global_restore,
        &before,
        ScmFileEntryCapacityLimits {
            owner_entries: owner_counts.owner_entries,
            global_entries: owner_counts.global_entries + 1,
            owner_changes: owner_counts.owner_changes,
            global_changes: owner_counts.global_changes + 1,
        },
        "owner",
    )?;

    Ok(json!({
        "status":"passed",
        "owner":owner,
        "owner_counts":{
            "entries":owner_counts.owner_entries,
            "global_entries":owner_counts.global_entries,
            "changes":owner_counts.owner_changes,
            "global_changes":owner_counts.global_changes
        },
        "global_limit_phase":global_phase,
        "owner_limit_phase":owner_phase,
        "service_pid_before":service_pid_before,
        "service_pid_after_capacity_restore":service_pid_after_capacity_restore,
        "capacity_override_restored":true
    }))
}

#[derive(Debug, Clone, Copy)]
struct ScmFileEntryCapacityLimits {
    owner_entries: u64,
    global_entries: u64,
    owner_changes: u64,
    global_changes: u64,
}

fn run_scm_file_entry_capacity_phase(
    fixture: &mut Fixture,
    database: &Path,
    original_config: &[u8],
    service_pid_before: u32,
    state_before: &Value,
    limits: ScmFileEntryCapacityLimits,
    scope: &str,
) -> Result<(Value, u32), String> {
    let mut capacity_config: Value = serde_json::from_slice(original_config)
        .map_err(|error| format!("parse config for {scope} file-entry capacity phase: {error}"))?;
    capacity_config["diagnostic_ozmafs_file_entry_limits"] = json!({
        "owner_entries":limits.owner_entries,
        "global_entries":limits.global_entries,
        "owner_changes":limits.owner_changes,
        "global_changes":limits.global_changes
    });
    let capacity_config_bytes = serde_json::to_vec_pretty(&capacity_config)
        .map_err(|error| format!("serialize {scope} file-entry capacity config: {error}"))?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    fs::write(&fixture.config_path, capacity_config_bytes)
        .map_err(|error| format!("write {scope} file-entry capacity config: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_with_capacity = wait_running(
        &fixture.service_name,
        Some(service_pid_before),
        Duration::from_secs(45),
    )?;

    let create_error = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_create",
        json!({
            "item":SCM_FILE_ENTRY_A_ITEM,
            "path":format!("/scm/capacity-denied-{scope}-create"),
            "replace":false
        }),
    );
    let move_error = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_entry_move",
        json!({
            "from":"/scm/mutation-moved",
            "to":format!("/scm/capacity-denied-{scope}-move"),
            "replace":false
        }),
    );
    let state_after_denials = query_scm_file_entry_capacity_snapshot(database)?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    fs::write(&fixture.config_path, original_config)
        .map_err(|error| format!("restore config after {scope} capacity fixture: {error}"))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_restore = wait_running(
        &fixture.service_name,
        Some(service_pid_with_capacity),
        Duration::from_secs(45),
    )?;
    let state_after_restore = query_scm_file_entry_capacity_snapshot(database)?;

    let expected_fault = r#"{"Err":"resource_exhausted"}"#;
    let create_error = create_error
        .err()
        .ok_or_else(|| format!("signed create unexpectedly succeeded at the {scope} cap"))?;
    let move_error = move_error
        .err()
        .ok_or_else(|| format!("signed move unexpectedly succeeded at the {scope} change cap"))?;
    if !create_error.contains(expected_fault)
        || !move_error.contains(expected_fault)
        || state_before != &state_after_denials
        || state_before != &state_after_restore
    {
        return Err(format!(
            "signed {scope} capacity denials were not atomic: create={create_error}; move={move_error}; before={state_before}; after_denials={state_after_denials}; after_restore={state_after_restore}"
        ));
    }

    Ok((
        json!({
            "scope":scope,
            "limits":{
                "owner_entries":limits.owner_entries,
                "global_entries":limits.global_entries,
                "owner_changes":limits.owner_changes,
                "global_changes":limits.global_changes
            },
            "create_fault":"resource_exhausted",
            "move_fault":"resource_exhausted",
            "state_before":state_before,
            "state_after_denials":state_after_denials,
            "state_after_restore":state_after_restore,
            "service_pid_before":service_pid_before,
            "service_pid_with_capacity":service_pid_with_capacity,
            "service_pid_after_restore":service_pid_after_restore,
            "capacity_override_restored":true
        }),
        service_pid_after_restore,
    ))
}

#[derive(Debug)]
struct ScmFileEntryCapacityCounts {
    owner_entries: u64,
    global_entries: u64,
    owner_changes: u64,
    global_changes: u64,
}

fn query_scm_file_entry_capacity_counts(
    database: &Path,
    owner: &str,
) -> Result<ScmFileEntryCapacityCounts, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open file-entry capacity counts: {error}"))?;
    let owner_entries = connection
        .query_row(
            "SELECT count(*) FROM file_entries WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("count owner file entries: {error}"))?;
    let owner_changes = connection
        .query_row(
            "SELECT count(*) FROM file_entry_changes WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("count owner file-entry changes: {error}"))?;
    let global_entries = connection
        .query_row("SELECT count(*) FROM file_entries", [], |row| row.get(0))
        .map_err(|error| format!("count global file entries: {error}"))?;
    let global_changes = connection
        .query_row("SELECT count(*) FROM file_entry_changes", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("count global file-entry changes: {error}"))?;
    Ok(ScmFileEntryCapacityCounts {
        owner_entries,
        global_entries,
        owner_changes,
        global_changes,
    })
}

fn query_scm_file_entry_capacity_snapshot(database: &Path) -> Result<Value, String> {
    use rusqlite::types::ValueRef;

    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open full file-entry capacity snapshot: {error}"))?;
    let integrity_check: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check file-entry capacity database integrity: {error}"))?;
    let foreign_key_violations = connection
        .prepare("PRAGMA foreign_key_check")
        .map_err(|error| format!("prepare file-entry capacity foreign-key check: {error}"))?
        .query_map([], |_| Ok(()))
        .map_err(|error| format!("query file-entry capacity foreign-key check: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read file-entry capacity foreign-key check: {error}"))?
        .len();
    let table_names = connection
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .map_err(|error| format!("prepare file-entry capacity table list: {error}"))?
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| format!("query file-entry capacity table list: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read file-entry capacity table list: {error}"))?;
    let mut tables = serde_json::Map::new();
    for name in table_names {
        let escaped = name.replace('"', "\"\"");
        let mut statement = connection
            .prepare(&format!("SELECT * FROM \"{escaped}\""))
            .map_err(|error| format!("prepare full file-entry capacity table {name}: {error}"))?;
        let width = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                let mut values = Vec::with_capacity(width);
                for index in 0..width {
                    let value = match row.get_ref(index)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(value) => json!(value),
                        ValueRef::Real(value) => json!(value),
                        ValueRef::Text(value) => json!(String::from_utf8_lossy(value).into_owned()),
                        ValueRef::Blob(value) => json!(hex(value)),
                    };
                    values.push(value);
                }
                Ok(Value::Array(values))
            })
            .map_err(|error| format!("query full file-entry capacity table {name}: {error}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("read full file-entry capacity table {name}: {error}"))?;
        let mut rows = rows;
        rows.sort_by_key(Value::to_string);
        let rows = Value::Array(rows);
        let serialized = serde_json::to_vec(&rows)
            .map_err(|error| format!("serialize file-entry capacity table {name}: {error}"))?;
        tables.insert(
            name,
            json!({
                "row_count":rows.as_array().map(Vec::len).unwrap_or_default(),
                "rows_sha256":hex(&Sha256::digest(serialized))
            }),
        );
    }
    Ok(json!({
        "integrity_check":integrity_check,
        "foreign_key_violations":foreign_key_violations,
        "tables":Value::Object(tables)
    }))
}

fn scm_catalog_variant(
    original_catalog: &[u8],
    revision: &str,
    owner: Option<&str>,
    removed_capability: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut envelope: ScmSignedCatalogEnvelope = serde_json::from_slice(original_catalog)
        .map_err(|error| format!("parse signed catalog for capability removal: {error}"))?;
    if envelope.format != 1 || envelope.payload.entries.len() != 1 {
        return Err("unexpected SCM fixture catalog shape for capability removal".into());
    }
    if let Some(owner) = owner {
        envelope.payload.entries[0].context.owner = owner.to_owned();
    }
    if let Some(capability) = removed_capability {
        let granted = &mut envelope.payload.entries[0].granted_capabilities;
        let old_len = granted.len();
        granted.retain(|candidate| candidate != capability);
        if granted.len() == old_len {
            return Err(format!("SCM fixture catalog did not grant {capability}"));
        }
    }
    envelope.payload.revision = revision.to_owned();
    let signing_key = SigningKey::from_bytes(&[0x4a; 32]);
    let canonical = serde_json::to_vec(&envelope.payload)
        .map_err(|error| format!("serialize catalog variant payload: {error}"))?;
    envelope.signature_hex = hex(&signing_key.sign(&canonical).to_bytes());
    serde_json::to_vec(&envelope).map_err(|error| format!("serialize catalog variant: {error}"))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ScmSignedCatalogEnvelope {
    format: u32,
    payload: SignedCatalogPayload,
    signature_hex: String,
}

fn exercise_stale_peer_service_denial(
    fixture: &Fixture,
    service_pid: u32,
) -> Result<Value, String> {
    let config: Value = serde_json::from_slice(
        &fs::read(&fixture.config_path).map_err(|error| format!("read fixture config: {error}"))?,
    )
    .map_err(|error| format!("parse fixture config: {error}"))?;
    let path_from_config = |section: &str, key: &str| -> Result<PathBuf, String> {
        config[section][key]
            .as_str()
            .map(PathBuf::from)
            .ok_or_else(|| format!("fixture config omitted {section}.{key}"))
    };
    let catalog_path = path_from_config("catalog", "path")?;
    let settings_database = path_from_config("stores", "settings_database")?;
    let ozmafs_database = path_from_config("stores", "ozmafs_database")?;
    let original_catalog = fs::read(&catalog_path)
        .map_err(|error| format!("read original signed catalog: {error}"))?;
    let mut envelope: ScmSignedCatalogEnvelope = serde_json::from_slice(&original_catalog)
        .map_err(|error| format!("parse original signed catalog: {error}"))?;
    if envelope.format != 1 || envelope.payload.entries.len() != 1 {
        return Err("unexpected SCM fixture signed catalog shape".into());
    }
    let current = current_peer()?;
    let entry = &envelope.payload.entries[0];
    if entry.process_id != current.pid
        || entry.process_created_filetime != current.created
        || !entry.executable_path.eq_ignore_ascii_case(&current.image)
        || entry.token_user_sid_hex != hex(&current.sid)
    {
        return Err("original SCM fixture catalog does not bind the current test process".into());
    }

    let settings_payload = json!({
        "key":"lifecycle/stale-peer-settings",
        "value":"must-not-commit",
        "expected_revision":0
    });
    let ozmafs_payload = json!({
        "item":"lifecycle/stale-peer-ozmafs",
        "bytes":[115,116,97,108,101],
        "expected_revision":0
    });
    let settings_request_id = request_id_for("settings_put", &settings_payload)?;
    let ozmafs_request_id = request_id_for("ozma_fs_put", &ozmafs_payload)?;
    let settings_scope = ("org.ozma.scm-test", "org.ozma.scm-test.private");
    let owner = "windows-scm-integration-owner";

    let settings_before =
        Connection::open_with_flags(&settings_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open Settings database for stale-peer baseline: {error}"))?;
    let settings_baseline = query_settings_effects(
        &settings_before,
        settings_scope.0,
        settings_scope.1,
        "lifecycle/stale-peer-settings",
        &settings_request_id,
    )?;
    drop(settings_before);
    let ozmafs_before =
        Connection::open_with_flags(&ozmafs_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open OzmaFS database for stale-peer baseline: {error}"))?;
    let ozmafs_baseline = query_ozmafs_effects(
        &ozmafs_before,
        owner,
        "lifecycle/stale-peer-ozmafs",
        &ozmafs_request_id,
    )?;
    drop(ozmafs_before);
    if settings_baseline != (None, false)
        || ozmafs_baseline.item_revision.is_some()
        || ozmafs_baseline.receipt_present
    {
        return Err(format!(
            "stale-peer fixture keys were not empty before denial: settings={settings_baseline:?}; ozmafs={ozmafs_baseline:?}"
        ));
    }

    run_service_cli(fixture, "stop")?;
    let original_created = envelope.payload.entries[0].process_created_filetime;
    let stale_created = original_created
        .checked_add(1)
        .ok_or("SCM fixture process creation timestamp overflowed")?;
    envelope.payload.revision = "native-scm-stale-peer-denial".into();
    envelope.payload.entries[0].process_created_filetime = stale_created;
    let signing_key = SigningKey::from_bytes(&[0x4a; 32]);
    let canonical = serde_json::to_vec(&envelope.payload)
        .map_err(|error| format!("serialize stale-peer catalog payload: {error}"))?;
    envelope.signature_hex = hex(&signing_key.sign(&canonical).to_bytes());
    let stale_catalog = serde_json::to_vec(&envelope)
        .map_err(|error| format!("serialize stale-peer catalog envelope: {error}"))?;
    fs::write(&catalog_path, &stale_catalog)
        .map_err(|error| format!("write stale-peer signed catalog: {error}"))?;
    let stale_catalog_sha256 = hex(&Sha256::digest(&stale_catalog));

    run_service_cli(fixture, "start")?;
    let stale_catalog_service_pid = wait_running(
        &fixture.service_name,
        Some(service_pid),
        Duration::from_secs(45),
    )?;
    let settings_denial =
        pipe_request(&fixture.pipe_name, "settings_put", settings_payload.clone())
            .expect_err("the installed service must reject a stale signed peer before SettingsPut");
    if !is_peer_authorization_transport_denial(&settings_denial) {
        return Err(format!(
            "stale signed peer SettingsPut did not fail at the pipe authorization boundary: {settings_denial}"
        ));
    }
    let ozmafs_denial = pipe_request(&fixture.pipe_name, "ozma_fs_put", ozmafs_payload.clone())
        .expect_err("the installed service must reject a stale signed peer before OzmaFsPut");
    if !is_peer_authorization_transport_denial(&ozmafs_denial) {
        return Err(format!(
            "stale signed peer OzmaFsPut did not fail at the pipe authorization boundary: {ozmafs_denial}"
        ));
    }
    let status_after_denial = query_status(&fixture.service_name)
        .map_err(|error| format!("query SCM status after stale-peer denials: {error}"))?;
    let service_running_after_denial = status_after_denial.current_state == ServiceState::Running
        && status_after_denial.process_id == Some(stale_catalog_service_pid);
    if !service_running_after_denial {
        return Err(format!(
            "service did not remain Running as PID {stale_catalog_service_pid} after stale-peer denials: {status_after_denial:?}"
        ));
    }

    let settings_after_denial =
        Connection::open_with_flags(&settings_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open Settings database after stale-peer denial: {error}"))?;
    let settings_denied_effects = query_settings_effects(
        &settings_after_denial,
        settings_scope.0,
        settings_scope.1,
        "lifecycle/stale-peer-settings",
        &settings_request_id,
    )?;
    drop(settings_after_denial);
    let ozmafs_after_denial =
        Connection::open_with_flags(&ozmafs_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open OzmaFS database after stale-peer denial: {error}"))?;
    let ozmafs_denied_effects = query_ozmafs_effects(
        &ozmafs_after_denial,
        owner,
        "lifecycle/stale-peer-ozmafs",
        &ozmafs_request_id,
    )?;
    drop(ozmafs_after_denial);
    if settings_denied_effects != (None, false)
        || ozmafs_denied_effects.item_revision.is_some()
        || ozmafs_denied_effects.receipt_present
        || ozmafs_denied_effects.global_revision_count != ozmafs_baseline.global_revision_count
        || ozmafs_denied_effects.global_revision_max != ozmafs_baseline.global_revision_max
    {
        return Err(format!(
            "stale signed peer caused provider effects: settings={settings_denied_effects:?}; ozmafs={ozmafs_denied_effects:?}"
        ));
    }

    run_service_cli(fixture, "stop")?;
    fs::write(&catalog_path, &original_catalog)
        .map_err(|error| format!("restore original signed catalog: {error}"))?;
    run_service_cli(fixture, "start")?;
    let restored_catalog_service_pid = wait_running(
        &fixture.service_name,
        Some(stale_catalog_service_pid),
        Duration::from_secs(45),
    )?;
    let settings_commit = pipe_request(&fixture.pipe_name, "settings_put", settings_payload)?;
    let ozmafs_commit = pipe_request(&fixture.pipe_name, "ozma_fs_put", ozmafs_payload)?;
    if settings_commit["revision"] != 1 {
        return Err(format!(
            "valid peer SettingsPut did not create revision 1 after denial: {settings_commit}"
        ));
    }
    let settings_after_retry =
        Connection::open_with_flags(&settings_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open Settings database after authorized retry: {error}"))?;
    let settings_retry_effects = query_settings_effects(
        &settings_after_retry,
        settings_scope.0,
        settings_scope.1,
        "lifecycle/stale-peer-settings",
        &settings_request_id,
    )?;
    drop(settings_after_retry);
    let ozmafs_after_retry =
        Connection::open_with_flags(&ozmafs_database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open OzmaFS database after authorized retry: {error}"))?;
    let ozmafs_retry_effects = query_ozmafs_effects(
        &ozmafs_after_retry,
        owner,
        "lifecycle/stale-peer-ozmafs",
        &ozmafs_request_id,
    )?;
    let ozmafs_global_revision_after_retry = ozmafs_retry_effects.global_revision_max;
    let ozmafs_authorized_retry_revision = ozmafs_commit["revision"]
        .as_u64()
        .ok_or("authorized OzmaFS retry omitted its global revision ID")?;
    let expected_ozmafs_global_revision = ozmafs_baseline
        .global_revision_max
        .checked_add(1)
        .ok_or("OzmaFS global revision overflowed")?;
    if settings_retry_effects != (Some(1), true)
        || ozmafs_retry_effects.item_revision != Some(ozmafs_authorized_retry_revision)
        || !ozmafs_retry_effects.receipt_present
        || ozmafs_retry_effects.global_revision_count != ozmafs_baseline.global_revision_count + 1
        || ozmafs_global_revision_after_retry != expected_ozmafs_global_revision
        || ozmafs_authorized_retry_revision != expected_ozmafs_global_revision
    {
        return Err(format!(
            "authorized retries did not create exactly one receipt and revision: settings={settings_retry_effects:?}; ozmafs={ozmafs_retry_effects:?}"
        ));
    }
    Ok(json!({
        "status":"passed",
        "signature_verified_by_service_start":true,
        "stale_catalog_sha256":stale_catalog_sha256,
        "actual_process_id":current.pid,
        "bound_process_id":envelope.payload.entries[0].process_id,
        "bound_process_created_filetime":stale_created,
        "actual_process_created_filetime":current.created,
        "service_pid_before":service_pid,
        "service_pid_with_stale_catalog":stale_catalog_service_pid,
        "service_running_after_denial":service_running_after_denial,
        "service_pid_after_catalog_restore":restored_catalog_service_pid,
        "settings_denial":"pipe-authorization-rejected",
        "ozmafs_denial":"pipe-authorization-rejected",
        "settings_effects_after_denial":{"revision":settings_denied_effects.0,"receipt_present":settings_denied_effects.1},
        "ozmafs_effects_after_denial":{"revision":ozmafs_denied_effects.item_revision,"receipt_present":ozmafs_denied_effects.receipt_present},
        "settings_effects_after_authorized_retry":{"revision":settings_retry_effects.0,"receipt_present":settings_retry_effects.1},
        "ozmafs_effects_after_authorized_retry":{"revision":ozmafs_retry_effects.item_revision,"receipt_present":ozmafs_retry_effects.receipt_present},
        "ozmafs_global_revisions_before_denial":{"count":ozmafs_baseline.global_revision_count,"max":ozmafs_baseline.global_revision_max},
        "ozmafs_global_revisions_after_denial":{"count":ozmafs_denied_effects.global_revision_count,"max":ozmafs_denied_effects.global_revision_max},
        "ozmafs_global_revisions_after_authorized_retry":{"count":ozmafs_retry_effects.global_revision_count,"max":ozmafs_global_revision_after_retry},
        "settings_authorized_retry_revision":settings_commit["revision"],
        "ozmafs_expected_item_revision":0,
        "ozmafs_authorized_retry_global_revision":ozmafs_authorized_retry_revision
    }))
}

fn query_settings_effects(
    connection: &Connection,
    app_id: &str,
    namespace: &str,
    key: &str,
    request_id: &str,
) -> Result<(Option<u64>, bool), String> {
    let revision = connection
        .query_row(
            "SELECT revision FROM private_settings WHERE app_id=?1 AND namespace=?2 AND key=?3",
            rusqlite::params![app_id, namespace, key],
            |row| row.get::<_, u64>(0),
        )
        .optional()
        .map_err(|error| format!("query Settings revision: {error}"))?;
    let receipt_present = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM private_settings_receipts WHERE app_id=?1 AND namespace=?2 AND request_id=?3)",
            rusqlite::params![app_id, namespace, request_id],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|error| format!("query Settings receipt: {error}"))?;
    Ok((revision, receipt_present))
}

#[derive(Debug)]
struct SettingsReceiptCapacityState {
    setting_revision: u64,
    setting_value: String,
    receipt_count: u64,
    original_receipt_present: bool,
    overflow_receipt_present: bool,
}

#[derive(Debug)]
struct SettingsReceiptCapacitySeed {
    receipt_count_before: u64,
    receipt_count_added: u64,
    receipt_count_at_capacity: u64,
    pid_before_seed: u32,
}

#[derive(Debug)]
struct WorkloadReceiptCapacitySeed {
    receipt_count_before: u64,
    receipt_count_added: u64,
    receipt_count_at_capacity: u64,
    record_count_before: u64,
    store_revision: u64,
    original_submit_store_revision: u64,
    original_submit_workload_revision: u64,
    original_submit_hash_sha256: String,
    original_record_observation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct WorkloadRecordCapacitySnapshot {
    store_revision: u64,
    record_count: u64,
    receipt_count: u64,
    records_sha256: String,
    receipts_sha256: String,
    integrity: String,
}

fn workload_record_table_digest(connection: &Connection) -> Result<String, String> {
    let mut statement = connection
        .prepare(
            "SELECT workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name FROM workload_records ORDER BY workload_id",
        )
        .map_err(|error| format!("prepare workload-record digest query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, Option<String>>(11)?,
            ))
        })
        .map_err(|error| format!("query workload-record digest rows: {error}"))?;
    let mut records = Vec::new();
    for row in rows {
        records.push(row.map_err(|error| format!("read workload-record digest row: {error}"))?);
    }
    let bytes = serde_json::to_vec(&records)
        .map_err(|error| format!("serialize workload-record digest rows: {error}"))?;
    Ok(hex(&Sha256::digest(bytes)))
}

fn workload_receipt_table_digest(connection: &Connection) -> Result<String, String> {
    let mut statement = connection
        .prepare(
            "SELECT owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision FROM workload_receipts ORDER BY owner,app_instance,session_id,request_id",
        )
        .map_err(|error| format!("prepare workload-receipt digest query: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })
        .map_err(|error| format!("query workload-receipt digest rows: {error}"))?;
    let mut receipts = Vec::new();
    for row in rows {
        receipts.push(row.map_err(|error| format!("read workload-receipt digest row: {error}"))?);
    }
    let bytes = serde_json::to_vec(&receipts)
        .map_err(|error| format!("serialize workload-receipt digest rows: {error}"))?;
    Ok(hex(&Sha256::digest(bytes)))
}

fn query_workload_record_capacity_snapshot(
    database: &Path,
) -> Result<WorkloadRecordCapacitySnapshot, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open workload journal for record-cap snapshot: {error}"))?;
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check workload journal integrity at record cap: {error}"))?;
    let (store_revision, record_count, receipt_count): (u64, u64, u64) = connection
        .query_row(
            "SELECT store_revision,(SELECT count(*) FROM workload_records),(SELECT count(*) FROM workload_receipts) FROM workload_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| format!("read workload-record capacity counts: {error}"))?;
    Ok(WorkloadRecordCapacitySnapshot {
        store_revision,
        record_count,
        receipt_count,
        records_sha256: workload_record_table_digest(&connection)?,
        receipts_sha256: workload_receipt_table_digest(&connection)?,
        integrity,
    })
}

fn query_active_workload_record_count(database: &Path) -> Result<u64, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open workload journal for active count: {error}"))?;
    connection
        .query_row(
            "SELECT count(*) FROM workload_records WHERE desired_phase='running'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("count active workload records: {error}"))
}

fn workload_record_absent(
    database: &Path,
    workload_id: &str,
    request_id: &str,
) -> Result<bool, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open workload journal for absence check: {error}"))?;
    let (records, receipts): (u64, u64) = connection
        .query_row(
            "SELECT (SELECT count(*) FROM workload_records WHERE workload_id=?1),(SELECT count(*) FROM workload_receipts WHERE request_id=?2)",
            params![workload_id, request_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| format!("query denied workload effect/receipt: {error}"))?;
    Ok(records == 0 && receipts == 0)
}

fn seed_workload_records_to_capacity(
    database: &Path,
    owner: &str,
    app_instance: &str,
    session: &str,
    artifact_digest: &str,
) -> Result<(WorkloadRecordCapacitySnapshot, u64), String> {
    let baseline = query_workload_record_capacity_snapshot(database)?;
    if baseline.integrity != "ok"
        || baseline.record_count == 0
        || baseline.record_count >= WORKLOAD_RECORD_CAPACITY
        || baseline.store_revision == 0
        || artifact_digest.len() != 64
        || !artifact_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(format!(
            "workload record table is not seedable: baseline={baseline:?}"
        ));
    }
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open workload journal to seed record cap: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service workload record-cap seed: {error}"))?;
    let mut added = 0_u64;
    let missing = WORKLOAD_RECORD_CAPACITY - baseline.record_count;
    for index in 0..missing {
        let workload_id = format!("{WORKLOAD_RECORD_CAP_SEED_PREFIX}{index:04}");
        transaction
            .execute(
                "INSERT INTO workload_records(workload_id,owner,app_instance,session_id,workload_revision,backend,artifact_digest,desired_phase,observation,failure,admission_reservation_id,job_name) VALUES(?1,?2,?3,?4,1,'native_process',?5,'stopped','stopped',NULL,NULL,NULL)",
                params![workload_id, owner, app_instance, session, artifact_digest],
            )
            .map_err(|error| format!("insert valid stopped workload record seed: {error}"))?;
        added += 1;
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service workload record-cap seed: {error}"))?;
    drop(connection);
    let capacity = query_workload_record_capacity_snapshot(database)?;
    if capacity.integrity != "ok"
        || capacity.store_revision != baseline.store_revision
        || capacity.record_count != WORKLOAD_RECORD_CAPACITY
        || capacity.receipt_count != baseline.receipt_count
        || added != missing
        || capacity.records_sha256 == baseline.records_sha256
        || capacity.receipts_sha256 != baseline.receipts_sha256
    {
        return Err(format!(
            "workload record-cap seed failed validation: baseline={baseline:?}; capacity={capacity:?}; added={added}"
        ));
    }
    Ok((baseline, added))
}

fn remove_workload_record_seeds(
    database: &Path,
    owner: &str,
    app_instance: &str,
    session: &str,
) -> Result<u64, String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open workload journal to clean record seeds: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin workload record seed cleanup: {error}"))?;
    let removed = transaction
        .execute(
            "DELETE FROM workload_records WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND workload_id LIKE ?4",
            params![owner, app_instance, session, format!("{WORKLOAD_RECORD_CAP_SEED_PREFIX}%")],
        )
        .map_err(|error| format!("remove temporary workload record seeds: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("commit workload record seed cleanup: {error}"))?;
    drop(connection);
    Ok(removed as u64)
}

fn run_workload_record_capacity_case(
    fixture: &Fixture,
    signed_scope: &AppSessionContext,
    ping_payload: &Value,
    ping_response: &Value,
    artifact_digest: &str,
) -> Result<Value, String> {
    let database = fixture.root.join("state/workload.sqlite");
    let service_before_seed = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before workload record-cap seed: {error}"))?;
    let pid_before_seed = service_before_seed
        .process_id
        .ok_or("service status omitted PID before workload record-cap seed")?;
    if service_before_seed.current_state != ServiceState::Running {
        return Err("service must be Running before workload record-cap seed".into());
    }
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let (baseline, seed_rows_added) = seed_workload_records_to_capacity(
        &database,
        &signed_scope.owner,
        &signed_scope.app_instance,
        &signed_scope.session,
        artifact_digest,
    )?;
    run_service_cli(fixture, "start")?;
    let pid_at_capacity = wait_running(
        &fixture.service_name,
        Some(pid_before_seed),
        Duration::from_secs(45),
    )?;
    let capacity = query_workload_record_capacity_snapshot(&database)?;
    if capacity.integrity != "ok"
        || capacity.record_count != WORKLOAD_RECORD_CAPACITY
        || capacity.store_revision != baseline.store_revision
        || capacity.receipt_count != baseline.receipt_count
    {
        return Err(format!(
            "service did not load workload record cap: {capacity:?}"
        ));
    }
    let ping_request_id = request_id_for("workload_submit", ping_payload)?;
    let trace_path = fixture.root.join("state/workload.submit-trace");
    let resume_markers_before = count_trace_marker(&trace_path, "submit:process:resume:ready")?;
    let ping_replay = pipe_request(&fixture.pipe_name, "workload_submit", ping_payload.clone())?;
    let mut expected_replay = ping_response.clone();
    expected_replay["replayed"] = json!(true);
    if ping_replay != expected_replay {
        return Err(format!("exact Submit replay changed at workload record capacity: expected={expected_replay}; actual={ping_replay}"));
    }
    let resume_markers_after_replay =
        count_trace_marker(&trace_path, "submit:process:resume:ready")?;
    let after_replay = query_workload_record_capacity_snapshot(&database)?;
    if after_replay != capacity || resume_markers_after_replay != resume_markers_before {
        return Err(format!("exact Submit replay mutated capped workload state or relaunched: before={capacity:?}; after={after_replay:?}; resumes={resume_markers_before}->{resume_markers_after_replay}"));
    }
    let overflow_payload = json!({
        "workload_id":"lifecycle-record-cap-overflow",
        "expected_store_revision":baseline.store_revision,
        "backend":"native_process",
        "artifact_digest":artifact_digest
    });
    let overflow_request_id = request_id_for("workload_submit", &overflow_payload)?;
    let overflow_error = pipe_request(
        &fixture.pipe_name,
        "workload_submit",
        overflow_payload.clone(),
    )
    .expect_err("new Submit must be denied at workload record capacity");
    if !overflow_error.contains(r#"{"Err":"resource_exhausted"}"#) {
        return Err(format!(
            "new Submit at workload record capacity returned wrong fault: {overflow_error}"
        ));
    }
    let after_denial = query_workload_record_capacity_snapshot(&database)?;
    let status_after_denial = query_status(&fixture.service_name)
        .map_err(|error| format!("query service after workload record-cap denial: {error}"))?;
    let resume_markers_after_denial =
        count_trace_marker(&trace_path, "submit:process:resume:ready")?;
    if after_denial != capacity
        || status_after_denial.current_state != ServiceState::Running
        || status_after_denial.process_id != Some(pid_at_capacity)
        || resume_markers_after_denial != resume_markers_before
    {
        return Err(format!("record-cap Submit denial changed state or service: before={capacity:?}; after={after_denial:?}; service={status_after_denial:?}; resumes={resume_markers_before}->{resume_markers_after_denial}"));
    }
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let seed_rows_removed = remove_workload_record_seeds(
        &database,
        &signed_scope.owner,
        &signed_scope.app_instance,
        &signed_scope.session,
    )?;
    let after_cleanup = query_workload_record_capacity_snapshot(&database)?;
    if seed_rows_removed != seed_rows_added || after_cleanup != baseline {
        return Err(format!("record-cap seed cleanup did not restore exact baseline: removed={seed_rows_removed}/{seed_rows_added}; baseline={baseline:?}; cleanup={after_cleanup:?}"));
    }
    run_service_cli(fixture, "start")?;
    let pid_after_cleanup = wait_running(
        &fixture.service_name,
        Some(pid_at_capacity),
        Duration::from_secs(45),
    )?;
    Ok(json!({
        "status":"passed",
        "record_capacity":WORKLOAD_RECORD_CAPACITY,
        "seed_scope":{"owner":signed_scope.owner,"app_instance":signed_scope.app_instance,"session":signed_scope.session},
        "seed_prefix":WORKLOAD_RECORD_CAP_SEED_PREFIX,
        "seed_operation":"stopped_record",
        "seed_rows_validated":true,
        "seed_rows_added":seed_rows_added,
        "seed_rows_removed":seed_rows_removed,
        "service_pid_before_seed":pid_before_seed,
        "service_pid_at_capacity":pid_at_capacity,
        "service_pid_after_cleanup":pid_after_cleanup,
        "baseline":baseline,
        "capacity":capacity,
        "state_after_exact_replay":after_replay,
        "state_after_denial":after_denial,
        "state_after_cleanup":after_cleanup,
        "exact_replay":{"workload_id":"lifecycle-ping","request_id":ping_request_id,"response":ping_replay,"did_not_launch":resume_markers_after_replay==resume_markers_before},
        "overflow":{"payload":overflow_payload,"request_id":overflow_request_id,"fault":"resource_exhausted","record_present":false,"receipt_present":false},
        "resume_markers_before":resume_markers_before,
        "resume_markers_after_replay":resume_markers_after_replay,
        "resume_markers_after_denial":resume_markers_after_denial,
        "service_running_after_denial":status_after_denial.current_state==ServiceState::Running
    }))
}

const SCM_OZMAFS_REVISION_CAPACITY: u64 = 8192;
const SCM_OZMAFS_REVISION_CAP_ITEM: &str = "scm-revision-cap-2c6";

fn run_ozmafs_revision_capacity_case(
    fixture: &Fixture,
    signed_scope: &AppSessionContext,
) -> Result<serde_json::Value, String> {
    let database = fixture.root.join("state/ozmafs.sqlite");
    let status_before_seed = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before OzmaFS revision-cap seed: {error}"))?;
    let pid_before_seed = status_before_seed
        .process_id
        .ok_or("service status omitted PID before OzmaFS revision-cap seed")?;
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let (baseline_state, capacity_state, revisions_added) = seed_ozmafs_revisions_to_capacity(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
    )?;
    let expected_revision = capacity_state["synthetic_item_head"]["revision"]
        .as_u64()
        .ok_or("OzmaFS revision-cap seed omitted its synthetic head revision")?;
    let payload_v1 = json!({
        "item":SCM_OZMAFS_REVISION_CAP_ITEM,
        "bytes":b"revision-cap-v1",
        "expected_revision":expected_revision
    });
    let payload_v2 = json!({
        "item":SCM_OZMAFS_REVISION_CAP_ITEM,
        "bytes":b"revision-cap-v2",
        "expected_revision":expected_revision
    });
    let request_id_v1 = request_id_for("ozma_fs_put", &payload_v1)?;
    let request_id_v2 = request_id_for("ozma_fs_put", &payload_v2)?;
    run_service_cli(fixture, "start")?;
    let service_pid_seeded = wait_running(
        &fixture.service_name,
        Some(pid_before_seed),
        Duration::from_secs(45),
    )?;
    let first_response = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload_v1.clone())?;
    require_ozmafs_quota_receipt(&first_response, &request_id_v1)?;
    let state_after_first = read_ozmafs_revision_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
        &signed_scope.owner,
    )?;
    ensure_ozmafs_revision_snapshot_transition(
        &capacity_state,
        &state_after_first,
        1,
        "first quota request",
    )?;

    run_service_cli(fixture, "restart")?;
    let service_pid_after_first_replay = wait_running(
        &fixture.service_name,
        Some(service_pid_seeded),
        Duration::from_secs(45),
    )?;
    let first_replay = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload_v1.clone())?;
    require_ozmafs_quota_receipt(&first_replay, &request_id_v1)?;
    if first_replay != first_response {
        return Err(format!(
            "OzmaFS quota receipt changed after service restart: initial={first_response}; replay={first_replay}"
        ));
    }
    let state_after_first_replay = read_ozmafs_revision_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
        &signed_scope.owner,
    )?;
    ensure_ozmafs_revision_snapshot_transition(
        &state_after_first,
        &state_after_first_replay,
        0,
        "first quota exact replay",
    )?;

    let distinct_response = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload_v2.clone())?;
    require_ozmafs_quota_receipt(&distinct_response, &request_id_v2)?;
    if request_id_v1 == request_id_v2 {
        return Err("distinct OzmaFS quota payloads generated the same request ID".into());
    }
    let state_after_distinct = read_ozmafs_revision_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
        &signed_scope.owner,
    )?;
    ensure_ozmafs_revision_snapshot_transition(
        &state_after_first_replay,
        &state_after_distinct,
        1,
        "distinct quota request",
    )?;

    run_service_cli(fixture, "restart")?;
    let service_pid_after_distinct_replay = wait_running(
        &fixture.service_name,
        Some(service_pid_after_first_replay),
        Duration::from_secs(45),
    )?;
    let distinct_replay = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload_v2.clone())?;
    require_ozmafs_quota_receipt(&distinct_replay, &request_id_v2)?;
    if distinct_replay != distinct_response {
        return Err(format!(
            "distinct OzmaFS quota receipt changed after service restart: initial={distinct_response}; replay={distinct_replay}"
        ));
    }
    let state_after_distinct_replay = read_ozmafs_revision_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
        &signed_scope.owner,
    )?;
    ensure_ozmafs_revision_snapshot_transition(
        &state_after_distinct,
        &state_after_distinct_replay,
        0,
        "distinct quota exact replay",
    )?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let cleanup = remove_ozmafs_revision_cap_seed(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
        &request_id_v1,
        &request_id_v2,
        revisions_added,
    )?;
    let state_after_cleanup = read_ozmafs_revision_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_REVISION_CAP_ITEM,
        &signed_scope.owner,
    )?;
    if state_after_cleanup != baseline_state {
        return Err(format!(
            "OzmaFS revision-cap cleanup did not restore the original provider state: baseline={baseline_state}; after={state_after_cleanup}"
        ));
    }
    run_service_cli(fixture, "start")?;
    let service_pid_after_cleanup = wait_running(
        &fixture.service_name,
        Some(service_pid_after_distinct_replay),
        Duration::from_secs(45),
    )?;
    let running = query_status(&fixture.service_name)
        .map_err(|error| format!("query service after OzmaFS revision-cap cleanup: {error}"))?;
    if running.current_state != ServiceState::Running
        || running.process_id != Some(service_pid_after_cleanup)
    {
        return Err(format!(
            "service did not return to Running after OzmaFS revision-cap cleanup: {running:?}"
        ));
    }
    Ok(json!({
        "status":"passed",
        "revision_capacity":SCM_OZMAFS_REVISION_CAPACITY,
        "seed_scope":{"owner":signed_scope.owner,"app_instance":signed_scope.app_instance,"session":signed_scope.session},
        "seed_operation":"direct_sqlite_while_service_stopped",
        "seed_rows_validated":capacity_state["revision_count_total"] == SCM_OZMAFS_REVISION_CAPACITY,
        "synthetic_item":SCM_OZMAFS_REVISION_CAP_ITEM,
        "service_pid_seeded":service_pid_seeded,
        "service_pid_after_first_replay":service_pid_after_first_replay,
        "service_pid_after_distinct_replay":service_pid_after_distinct_replay,
        "service_pid_after_cleanup":service_pid_after_cleanup,
        "baseline_state":baseline_state,
        "capacity_state":capacity_state,
        "first_request":{"payload":payload_v1,"request_id":request_id_v1,"initial_response":first_response,"replay_response":first_replay},
        "state_after_first":state_after_first,
        "state_after_first_replay":state_after_first_replay,
        "distinct_request":{"payload":payload_v2,"request_id":request_id_v2,"initial_response":distinct_response,"replay_response":distinct_replay},
        "state_after_distinct":state_after_distinct,
        "state_after_distinct_replay":state_after_distinct_replay,
        "cleanup":cleanup,
        "state_after_cleanup":state_after_cleanup,
        "original_item_snapshot_after_cleanup":state_after_cleanup["original_item_snapshot"]
    }))
}

fn require_ozmafs_quota_receipt(
    response: &serde_json::Value,
    expected_request_id: &str,
) -> Result<(), String> {
    if response["request_id"] != expected_request_id
        || response["outcome"] != "quota_exceeded"
        || !response["revision"].is_null()
    {
        return Err(format!(
            "OzmaFS revision-cap route did not return the expected terminal quota receipt: {response}"
        ));
    }
    Ok(())
}

fn ensure_ozmafs_revision_snapshot_transition(
    before: &serde_json::Value,
    after: &serde_json::Value,
    receipt_delta: u64,
    description: &str,
) -> Result<(), String> {
    for field in [
        "revision_count_total",
        "revision_count_owner",
        "max_revision",
        "payload_bytes_total",
        "payload_bytes_owner",
        "synthetic_item_head",
        "original_item_snapshot",
    ] {
        if before[field] != after[field] {
            return Err(format!(
                "OzmaFS {description} changed {field}: before={}; after={}",
                before[field], after[field]
            ));
        }
    }
    let before_receipts = before["receipt_count_total"]
        .as_u64()
        .ok_or("OzmaFS snapshot omitted total receipt count")?;
    let after_receipts = after["receipt_count_total"]
        .as_u64()
        .ok_or("OzmaFS snapshot omitted total receipt count")?;
    let before_owner_receipts = before["receipt_count_owner"]
        .as_u64()
        .ok_or("OzmaFS snapshot omitted owner receipt count")?;
    let after_owner_receipts = after["receipt_count_owner"]
        .as_u64()
        .ok_or("OzmaFS snapshot omitted owner receipt count")?;
    if after_receipts != before_receipts + receipt_delta
        || after_owner_receipts != before_owner_receipts + receipt_delta
    {
        return Err(format!(
            "OzmaFS {description} changed receipt counts unexpectedly: total {before_receipts}->{after_receipts}, owner {before_owner_receipts}->{after_owner_receipts}, expected delta {receipt_delta}"
        ));
    }
    Ok(())
}

fn read_ozmafs_revision_capacity_state(
    database: &Path,
    owner: &str,
    synthetic_item: &str,
    original_owner: &str,
) -> Result<serde_json::Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS database for revision-cap snapshot: {error}"))?;
    let revision_count_total: u64 = connection
        .query_row("SELECT count(*) FROM revisions", [], |row| row.get(0))
        .map_err(|error| format!("count OzmaFS revisions: {error}"))?;
    let revision_count_owner: u64 = connection
        .query_row(
            "SELECT count(*) FROM revisions WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("count owner OzmaFS revisions: {error}"))?;
    let max_revision: u64 = connection
        .query_row(
            "SELECT COALESCE(MAX(revision),0) FROM revisions",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("read maximum OzmaFS revision: {error}"))?;
    let payload_bytes_total: u64 = connection
        .query_row(
            "SELECT COALESCE(SUM(length(payload)),0) FROM revisions",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("sum OzmaFS payload bytes: {error}"))?;
    let payload_bytes_owner: u64 = connection
        .query_row(
            "SELECT COALESCE(SUM(length(payload)),0) FROM revisions WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("sum owner OzmaFS payload bytes: {error}"))?;
    let receipt_count_total: u64 = connection
        .query_row("SELECT count(*) FROM receipts", [], |row| row.get(0))
        .map_err(|error| format!("count OzmaFS receipts: {error}"))?;
    let receipt_count_owner: u64 = connection
        .query_row(
            "SELECT count(*) FROM receipts WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("count owner OzmaFS receipts: {error}"))?;
    let synthetic_item_head: Option<(u64, String, Vec<u8>)> = connection
        .query_row(
            "SELECT r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.revision=h.revision AND r.owner=h.owner AND r.item=h.item WHERE h.owner=?1 AND h.item=?2",
            params![owner, synthetic_item],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| format!("read synthetic OzmaFS head: {error}"))?;
    let original_item_snapshot: Option<(u64, String, Vec<u8>)> = connection
        .query_row(
            "SELECT r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.revision=h.revision AND r.owner=h.owner AND r.item=h.item WHERE h.owner=?1 AND h.item='lifecycle/item'",
            [original_owner],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|error| format!("read original lifecycle OzmaFS item head: {error}"))?;
    let digest_payload = |bytes: &[u8]| hex(&Sha256::digest(bytes));
    let synthetic_item_head = synthetic_item_head.map(|(revision, digest, bytes)| {
        json!({
            "revision":revision,
            "digest_sha256":digest,
            "bytes_sha256":digest_payload(&bytes),
            "bytes_length":bytes.len()
        })
    });
    let original_item_snapshot = original_item_snapshot.map(|(revision, digest, bytes)| {
        json!({
            "item":"lifecycle/item",
            "revision":revision,
            "digest_sha256":digest,
            "bytes_sha256":digest_payload(&bytes),
            "bytes_length":bytes.len()
        })
    });
    Ok(json!({
        "revision_count_total":revision_count_total,
        "revision_count_owner":revision_count_owner,
        "max_revision":max_revision,
        "payload_bytes_total":payload_bytes_total,
        "payload_bytes_owner":payload_bytes_owner,
        "receipt_count_total":receipt_count_total,
        "receipt_count_owner":receipt_count_owner,
        "synthetic_item_head":synthetic_item_head,
        "original_item_snapshot":original_item_snapshot
    }))
}

fn seed_ozmafs_revisions_to_capacity(
    database: &Path,
    owner: &str,
    synthetic_item: &str,
) -> Result<(serde_json::Value, serde_json::Value, u64), String> {
    let mut connection = Connection::open(database).map_err(|error| {
        format!("open OzmaFS DB while SCM is stopped for revision seed: {error}")
    })?;
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check OzmaFS DB before revision seed: {error}"))?;
    if integrity != "ok" {
        return Err(format!(
            "OzmaFS integrity check failed before revision seed: {integrity}"
        ));
    }
    let baseline = read_ozmafs_revision_capacity_state(database, owner, synthetic_item, owner)?;
    if !baseline["synthetic_item_head"].is_null()
        || baseline["original_item_snapshot"].is_null()
        || baseline["revision_count_total"]
            .as_u64()
            .unwrap_or(u64::MAX)
            >= SCM_OZMAFS_REVISION_CAPACITY
    {
        return Err(format!(
            "OzmaFS revision-cap fixture is not seedable: {baseline}"
        ));
    }
    let revisions_added = SCM_OZMAFS_REVISION_CAPACITY
        - baseline["revision_count_total"]
            .as_u64()
            .ok_or("baseline omitted total revision count")?;
    let max_revision = baseline["max_revision"]
        .as_u64()
        .ok_or("baseline omitted maximum revision")?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS revision seed: {error}"))?;
    for offset in 1..=revisions_added {
        let revision = max_revision + offset;
        let bytes = revision.to_be_bytes();
        let digest = hex(&Sha256::digest(bytes));
        transaction
            .execute(
                "INSERT INTO revisions(revision,owner,item,digest,payload) VALUES(?1,?2,?3,?4,?5)",
                params![revision, owner, synthetic_item, digest, bytes.as_slice()],
            )
            .map_err(|error| format!("insert synthetic OzmaFS revision {revision}: {error}"))?;
    }
    let head_revision = max_revision + revisions_added;
    transaction
        .execute(
            "INSERT INTO heads(owner,item,revision) VALUES(?1,?2,?3)",
            params![owner, synthetic_item, head_revision],
        )
        .map_err(|error| format!("insert synthetic OzmaFS revision-cap head: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS revision seed: {error}"))?;
    drop(connection);
    let capacity = read_ozmafs_revision_capacity_state(database, owner, synthetic_item, owner)?;
    if capacity["revision_count_total"] != SCM_OZMAFS_REVISION_CAPACITY
        || capacity["revision_count_owner"].as_u64()
            != baseline["revision_count_owner"]
                .as_u64()
                .map(|count| count + revisions_added)
        || capacity["synthetic_item_head"]["revision"] != head_revision
        || capacity["synthetic_item_head"]["bytes_length"] != 8
    {
        return Err(format!(
            "OzmaFS revision seed did not reach the owner quota: baseline={baseline}; capacity={capacity}; added={revisions_added}"
        ));
    }
    validate_ozmafs_revision_seed_rows(database, owner, synthetic_item, revisions_added)?;
    Ok((baseline, capacity, revisions_added))
}

fn validate_ozmafs_revision_seed_rows(
    database: &Path,
    owner: &str,
    synthetic_item: &str,
    expected_rows: u64,
) -> Result<(), String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS DB to validate synthetic revision rows: {error}"))?;
    let mut statement = connection
        .prepare("SELECT revision,digest,payload FROM revisions WHERE owner=?1 AND item=?2 ORDER BY revision")
        .map_err(|error| format!("prepare synthetic revision validation: {error}"))?;
    let rows = statement
        .query_map(params![owner, synthetic_item], |row| {
            Ok((
                row.get::<_, u64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(|error| format!("query synthetic revision rows: {error}"))?;
    let mut seen = 0_u64;
    for row in rows {
        let (revision, digest, payload) =
            row.map_err(|error| format!("read synthetic revision row: {error}"))?;
        if payload != revision.to_be_bytes() || digest != hex(&Sha256::digest(&payload)) {
            return Err(format!(
                "synthetic OzmaFS revision row {revision} has invalid payload or digest"
            ));
        }
        seen += 1;
    }
    if seen != expected_rows {
        return Err(format!(
            "synthetic OzmaFS revision rows were not fully validated: seen={seen}, expected={expected_rows}"
        ));
    }
    Ok(())
}

fn remove_ozmafs_revision_cap_seed(
    database: &Path,
    owner: &str,
    synthetic_item: &str,
    request_id_v1: &str,
    request_id_v2: &str,
    revisions_added: u64,
) -> Result<serde_json::Value, String> {
    let mut connection = Connection::open(database).map_err(|error| {
        format!("open OzmaFS DB while SCM is stopped for revision cleanup: {error}")
    })?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS revision cleanup: {error}"))?;
    let receipt_rows_removed = transaction
        .execute(
            "DELETE FROM receipts WHERE owner=?1 AND request_id IN (?2,?3)",
            params![owner, request_id_v1, request_id_v2],
        )
        .map_err(|error| format!("delete synthetic OzmaFS quota receipts: {error}"))?;
    let head_rows_removed = transaction
        .execute(
            "DELETE FROM heads WHERE owner=?1 AND item=?2",
            params![owner, synthetic_item],
        )
        .map_err(|error| format!("delete synthetic OzmaFS head: {error}"))?;
    let revision_rows_removed = transaction
        .execute(
            "DELETE FROM revisions WHERE owner=?1 AND item=?2",
            params![owner, synthetic_item],
        )
        .map_err(|error| format!("delete synthetic OzmaFS revision rows: {error}"))?;
    if receipt_rows_removed != 2
        || head_rows_removed != 1
        || revision_rows_removed as u64 != revisions_added
    {
        return Err(format!(
            "OzmaFS revision-cap cleanup removed unexpected rows: receipts={receipt_rows_removed}, heads={head_rows_removed}, revisions={revision_rows_removed}, expected={revisions_added}"
        ));
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS revision cleanup: {error}"))?;
    Ok(json!({
        "revision_rows_removed":revision_rows_removed,
        "head_rows_removed":head_rows_removed,
        "receipt_rows_removed":receipt_rows_removed,
        "seed_scope_rows_only":true
    }))
}

fn run_ozmafs_item_capacity_case(
    fixture: &Fixture,
    signed_scope: &AppSessionContext,
) -> Result<serde_json::Value, String> {
    let database = fixture.root.join("state/ozmafs.sqlite");
    let committed_payload = json!({
        "item":SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM,
        "bytes":b"item-cap-replay",
        "expected_revision":0
    });
    let committed_request_id = request_id_for("ozma_fs_put", &committed_payload)?;
    let committed_response =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", committed_payload.clone())?;
    if committed_response["request_id"] != committed_request_id
        || committed_response["outcome"] != "committed"
        || committed_response["revision"].as_u64().is_none()
    {
        return Err(format!(
            "item-cap replay seed did not commit through signed SCM OzmaFS route: {committed_response}"
        ));
    }

    let status_before_seed = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before OzmaFS item-cap seed: {error}"))?;
    let pid_before_seed = status_before_seed
        .process_id
        .ok_or("service status omitted PID before OzmaFS item-cap seed")?;
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let (baseline_state, capacity_state, items_added) = seed_ozmafs_items_to_capacity(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM,
        SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM,
    )?;
    if capacity_state["item_count_total"] != SCM_OZMAFS_ITEM_CAPACITY
        || capacity_state["item_count_owner"]
            .as_u64()
            .unwrap_or(u64::MAX)
            >= SCM_OZMAFS_ITEM_CAPACITY
        || capacity_state["item_count_owner"]
            != baseline_state["item_count_owner"]
                .as_u64()
                .unwrap_or(u64::MAX)
                + items_added
        || capacity_state["revision_count_total"]
            .as_u64()
            .map_or(true, |count| count >= SCM_OZMAFS_REVISION_CAPACITY)
    {
        return Err(format!(
            "OzmaFS item-cap seed did not isolate the item limit: {capacity_state}"
        ));
    }
    let other_quota_headroom = read_ozmafs_item_capacity_headroom(
        &database,
        &signed_scope.owner,
        b"item-cap-overflow".len() as u64,
    )?;
    let integrity_after_seed = check_ozmafs_database_integrity(&database, "after item-cap seed")?;

    run_service_cli(fixture, "start")?;
    let service_pid_seeded = wait_running(
        &fixture.service_name,
        Some(pid_before_seed),
        Duration::from_secs(45),
    )?;
    let committed_replay =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", committed_payload.clone())?;
    if committed_replay != committed_response {
        return Err(format!(
            "committed OzmaFS item receipt changed at item capacity: initial={committed_response}; replay={committed_replay}"
        ));
    }
    let state_after_committed_replay = read_ozmafs_item_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM,
        SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM,
    )?;
    ensure_ozmafs_item_snapshot_transition(
        &capacity_state,
        &state_after_committed_replay,
        0,
        "committed replay at item capacity",
    )?;

    let overflow_payload = json!({
        "item":SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM,
        "bytes":b"item-cap-overflow",
        "expected_revision":0
    });
    let overflow_request_id = request_id_for("ozma_fs_put", &overflow_payload)?;
    if overflow_request_id == committed_request_id {
        return Err("distinct OzmaFS item-cap requests generated the same request ID".into());
    }
    let overflow_response =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())?;
    require_ozmafs_quota_receipt(&overflow_response, &overflow_request_id)?;
    let state_after_overflow = read_ozmafs_item_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM,
        SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM,
    )?;
    ensure_ozmafs_item_snapshot_transition(
        &state_after_committed_replay,
        &state_after_overflow,
        1,
        "new item quota receipt",
    )?;

    let status_after_overflow = query_status(&fixture.service_name)
        .map_err(|error| format!("query service after OzmaFS item-cap request: {error}"))?;
    if status_after_overflow.current_state != ServiceState::Running
        || status_after_overflow.process_id != Some(service_pid_seeded)
    {
        return Err(format!(
            "service did not remain Running after OzmaFS item-cap request: {status_after_overflow:?}"
        ));
    }
    run_service_cli(fixture, "restart")?;
    let service_pid_after_overflow_replay = wait_running(
        &fixture.service_name,
        Some(service_pid_seeded),
        Duration::from_secs(45),
    )?;
    let overflow_replay =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())?;
    if overflow_replay != overflow_response {
        return Err(format!(
            "terminal OzmaFS item-cap receipt changed after restart: initial={overflow_response}; replay={overflow_replay}"
        ));
    }
    let state_after_overflow_replay = read_ozmafs_item_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM,
        SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM,
    )?;
    ensure_ozmafs_item_snapshot_transition(
        &state_after_overflow,
        &state_after_overflow_replay,
        0,
        "terminal quota exact replay",
    )?;

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let cleanup = remove_ozmafs_item_cap_seed(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        &overflow_request_id,
        items_added,
    )?;
    let state_after_cleanup = read_ozmafs_item_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        SCM_OZMAFS_ITEM_CAP_REPLAY_ITEM,
        SCM_OZMAFS_ITEM_CAP_OVERFLOW_ITEM,
    )?;
    if state_after_cleanup != baseline_state {
        return Err(format!(
            "OzmaFS item-cap cleanup did not restore provider state: baseline={baseline_state}; after={state_after_cleanup}"
        ));
    }
    let integrity_after_cleanup =
        check_ozmafs_database_integrity(&database, "after item-cap cleanup")?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_cleanup = wait_running(
        &fixture.service_name,
        Some(service_pid_after_overflow_replay),
        Duration::from_secs(45),
    )?;
    Ok(json!({
        "status":"passed",
        "item_capacity":SCM_OZMAFS_ITEM_CAPACITY,
        "seed_scope":{"owner":signed_scope.owner,"app_instance":signed_scope.app_instance,"session":signed_scope.session},
        "seed_operation":"direct_sqlite_while_service_stopped",
        "seed_items_added":items_added,
        "seed_rows_validated":capacity_state["seed_item_count"] == items_added,
        "seed_prefix":SCM_OZMAFS_ITEM_CAP_SEED_PREFIX,
        "other_quota_headroom":other_quota_headroom,
        "integrity_after_seed":integrity_after_seed,
        "integrity_after_cleanup":integrity_after_cleanup,
        "service_pid_seeded":service_pid_seeded,
        "service_pid_after_overflow_replay":service_pid_after_overflow_replay,
        "service_pid_after_cleanup":service_pid_after_cleanup,
        "baseline_state":baseline_state,
        "capacity_state":capacity_state,
        "committed_request":{"payload":committed_payload,"request_id":committed_request_id,"initial_response":committed_response,"replay_response":committed_replay},
        "state_after_committed_replay":state_after_committed_replay,
        "overflow_request":{"payload":overflow_payload,"request_id":overflow_request_id,"initial_response":overflow_response,"replay_response":overflow_replay},
        "state_after_overflow":state_after_overflow,
        "state_after_overflow_replay":state_after_overflow_replay,
        "cleanup":cleanup,
        "state_after_cleanup":state_after_cleanup
    }))
}

fn read_ozmafs_item_capacity_state(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    replay_item: &str,
    overflow_item: &str,
) -> Result<serde_json::Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS database for item-cap snapshot: {error}"))?;
    let count = |sql: &str, parameter: Option<&str>| -> Result<u64, String> {
        match parameter {
            Some(value) => connection
                .query_row(sql, [value], |row| row.get(0))
                .map_err(|error| format!("query OzmaFS item-cap state: {error}")),
            None => connection
                .query_row(sql, [], |row| row.get(0))
                .map_err(|error| format!("query OzmaFS item-cap state: {error}")),
        }
    };
    let item_count_total = count("SELECT count(*) FROM heads", None)?;
    let item_count_owner = count("SELECT count(*) FROM heads WHERE owner=?1", Some(owner))?;
    let mut foreign_heads = Sha256::new();
    let mut foreign_statement = connection
        .prepare("SELECT h.owner,h.item,h.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.owner=h.owner AND r.item=h.item AND r.revision=h.revision WHERE h.owner<>?1 ORDER BY h.owner,h.item")
        .map_err(|error| format!("prepare foreign-owner item-cap snapshot: {error}"))?;
    let foreign_rows = foreign_statement
        .query_map([owner], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, u64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })
        .map_err(|error| format!("query foreign-owner item-cap snapshot: {error}"))?;
    for row in foreign_rows {
        let (foreign_owner, item, revision, digest, payload) =
            row.map_err(|error| format!("read foreign-owner item-cap snapshot: {error}"))?;
        for field in [
            foreign_owner.as_bytes(),
            item.as_bytes(),
            digest.as_bytes(),
            payload.as_slice(),
        ] {
            foreign_heads.update((field.len() as u64).to_le_bytes());
            foreign_heads.update(field);
        }
        foreign_heads.update(revision.to_le_bytes());
    }
    let foreign_heads_sha256 = hex(&foreign_heads.finalize());
    let revision_count_total = count("SELECT count(*) FROM revisions", None)?;
    let revision_count_owner = count("SELECT count(*) FROM revisions WHERE owner=?1", Some(owner))?;
    let max_revision = count("SELECT COALESCE(MAX(revision),0) FROM revisions", None)?;
    let payload_bytes_total = count(
        "SELECT COALESCE(SUM(length(payload)),0) FROM revisions",
        None,
    )?;
    let payload_bytes_owner = count(
        "SELECT COALESCE(SUM(length(payload)),0) FROM revisions WHERE owner=?1",
        Some(owner),
    )?;
    let receipt_count_total = count("SELECT count(*) FROM receipts", None)?;
    let receipt_count_owner = count("SELECT count(*) FROM receipts WHERE owner=?1", Some(owner))?;
    let seed_item_count: u64 = connection
        .query_row(
            "SELECT count(*) FROM heads WHERE owner=?1 AND item LIKE ?2",
            params![owner, format!("{seed_prefix}%")],
            |row| row.get(0),
        )
        .map_err(|error| format!("count synthetic item-cap heads: {error}"))?;
    let read_head = |item: &str| -> Result<Option<serde_json::Value>, String> {
        let row: Option<(u64, String, Vec<u8>)> = connection
            .query_row(
                "SELECT r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.revision=h.revision AND r.owner=h.owner AND r.item=h.item WHERE h.owner=?1 AND h.item=?2",
                params![owner, item],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| format!("read OzmaFS item-cap head {item}: {error}"))?;
        Ok(row.map(|(revision, digest, bytes)| {
            json!({
                "item":item,
                "revision":revision,
                "digest_sha256":digest,
                "bytes_sha256":hex(&Sha256::digest(&bytes)),
                "bytes_length":bytes.len()
            })
        }))
    };
    let seed_item_head: Option<(String, u64, String, Vec<u8>)> = connection
        .query_row(
            "SELECT h.item,r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.revision=h.revision AND r.owner=h.owner AND r.item=h.item WHERE h.owner=?1 AND h.item LIKE ?2 ORDER BY h.item DESC LIMIT 1",
            params![owner, format!("{seed_prefix}%")],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|error| format!("read synthetic item-cap head: {error}"))?;
    let seed_item_head = seed_item_head.map(|(item, revision, digest, bytes)| {
        json!({
            "item":item,
            "revision":revision,
            "digest_sha256":digest,
            "bytes_sha256":hex(&Sha256::digest(&bytes)),
            "bytes_length":bytes.len()
        })
    });
    let overflow_item_present: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM heads WHERE owner=?1 AND item=?2)",
            params![owner, overflow_item],
            |row| row.get(0),
        )
        .map_err(|error| format!("check overflow item head: {error}"))?;
    Ok(json!({
        "item_count_total":item_count_total,
        "item_count_owner":item_count_owner,
        "foreign_heads_sha256":foreign_heads_sha256,
        "revision_count_total":revision_count_total,
        "revision_count_owner":revision_count_owner,
        "max_revision":max_revision,
        "payload_bytes_total":payload_bytes_total,
        "payload_bytes_owner":payload_bytes_owner,
        "receipt_count_total":receipt_count_total,
        "receipt_count_owner":receipt_count_owner,
        "seed_item_count":seed_item_count,
        "seed_item_head":seed_item_head,
        "replay_item_head":read_head(replay_item)?,
        "overflow_item_present":overflow_item_present
    }))
}

fn check_ozmafs_database_integrity(database: &Path, label: &str) -> Result<String, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS database for integrity check {label}: {error}"))?;
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check OzmaFS database integrity {label}: {error}"))?;
    if integrity != "ok" {
        return Err(format!(
            "OzmaFS integrity check failed {label}: {integrity}"
        ));
    }
    Ok(integrity)
}

fn read_ozmafs_item_capacity_headroom(
    database: &Path,
    owner: &str,
    overflow_payload_bytes: u64,
) -> Result<serde_json::Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS database to check item-cap headroom: {error}"))?;
    let query_u64 = |sql: &str, parameter: Option<&str>| -> Result<u64, String> {
        match parameter {
            Some(value) => connection
                .query_row(sql, [value], |row| row.get(0))
                .map_err(|error| format!("read OzmaFS quota headroom: {error}")),
            None => connection
                .query_row(sql, [], |row| row.get(0))
                .map_err(|error| format!("read OzmaFS quota headroom: {error}")),
        }
    };
    let revision_count_total = query_u64("SELECT count(*) FROM revisions", None)?;
    let revision_count_owner =
        query_u64("SELECT count(*) FROM revisions WHERE owner=?1", Some(owner))?;
    let receipt_count_total = query_u64("SELECT count(*) FROM receipts", None)?;
    let receipt_count_owner =
        query_u64("SELECT count(*) FROM receipts WHERE owner=?1", Some(owner))?;
    let stored_payload_bytes_total = query_u64(
        "SELECT COALESCE((SELECT SUM(length(payload)) FROM revisions),0)+COALESCE((SELECT SUM(payload_bytes) FROM receipts),0)",
        None,
    )?;
    let stored_payload_bytes_owner = query_u64(
        "SELECT COALESCE((SELECT SUM(length(payload)) FROM revisions WHERE owner=?1),0)+COALESCE((SELECT SUM(payload_bytes) FROM receipts WHERE owner=?1),0)",
        Some(owner),
    )?;
    let page_count = query_u64("PRAGMA page_count", None)?;
    let page_size = query_u64("PRAGMA page_size", None)?;
    let mut physical_database_bytes = 0u64;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = database.as_os_str().to_os_string();
        name.push(suffix);
        if let Ok(metadata) = fs::metadata(Path::new(&name)) {
            physical_database_bytes = physical_database_bytes.saturating_add(metadata.len());
        }
    }
    let database_bytes = page_count
        .saturating_mul(page_size)
        .max(physical_database_bytes);
    if revision_count_total >= SCM_OZMAFS_REVISION_CAPACITY
        || revision_count_owner >= SCM_OZMAFS_REVISION_CAPACITY
        || receipt_count_total >= 4096
        || receipt_count_owner >= 4096
        || stored_payload_bytes_total.saturating_add(overflow_payload_bytes) >= 64 * 1024 * 1024
        || stored_payload_bytes_owner.saturating_add(overflow_payload_bytes) >= 64 * 1024 * 1024
        || database_bytes
            .saturating_add(overflow_payload_bytes)
            .saturating_add(page_size.saturating_mul(4))
            > 64 * 1024 * 1024
    {
        return Err(format!(
            "OzmaFS item-cap fixture does not isolate the item quota: revisions={revision_count_total}/{revision_count_owner}, receipts={receipt_count_total}/{receipt_count_owner}, stored_payload={stored_payload_bytes_total}/{stored_payload_bytes_owner}, database_bytes={database_bytes}, page_size={page_size}"
        ));
    }
    Ok(json!({
        "revision_count_total":revision_count_total,
        "revision_count_owner":revision_count_owner,
        "receipt_count_total":receipt_count_total,
        "receipt_count_owner":receipt_count_owner,
        "stored_payload_bytes_total":stored_payload_bytes_total,
        "stored_payload_bytes_owner":stored_payload_bytes_owner,
        "database_bytes":database_bytes,
        "page_size":page_size,
        "overflow_payload_bytes":overflow_payload_bytes
    }))
}

fn ensure_ozmafs_item_snapshot_transition(
    before: &serde_json::Value,
    after: &serde_json::Value,
    receipt_delta: u64,
    description: &str,
) -> Result<(), String> {
    let mut expected = before.clone();
    expected["receipt_count_total"] = json!(
        before["receipt_count_total"]
            .as_u64()
            .ok_or("item-cap snapshot omitted total receipt count")?
            + receipt_delta
    );
    expected["receipt_count_owner"] = json!(
        before["receipt_count_owner"]
            .as_u64()
            .ok_or("item-cap snapshot omitted owner receipt count")?
            + receipt_delta
    );
    if *after != expected {
        return Err(format!(
            "OzmaFS item-cap {description} changed durable state unexpectedly: before={before}; after={after}; expected={expected}"
        ));
    }
    Ok(())
}

fn seed_ozmafs_items_to_capacity(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    replay_item: &str,
    overflow_item: &str,
) -> Result<(serde_json::Value, serde_json::Value, u64), String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open OzmaFS DB while SCM is stopped for item seed: {error}"))?;
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check OzmaFS DB before item seed: {error}"))?;
    if integrity != "ok" {
        return Err(format!(
            "OzmaFS integrity check failed before item seed: {integrity}"
        ));
    }
    let baseline =
        read_ozmafs_item_capacity_state(database, owner, seed_prefix, replay_item, overflow_item)?;
    if baseline["seed_item_count"] != 0
        || !baseline["seed_item_head"].is_null()
        || baseline["overflow_item_present"] != false
        || baseline["item_count_owner"].as_u64().unwrap_or(u64::MAX)
            > baseline["item_count_total"].as_u64().unwrap_or(0)
        || baseline["replay_item_head"].is_null()
        || baseline["item_count_total"].as_u64().unwrap_or(u64::MAX) >= SCM_OZMAFS_ITEM_CAPACITY
    {
        return Err(format!(
            "OzmaFS item-cap fixture is not seedable: {baseline}"
        ));
    }
    let items_added = SCM_OZMAFS_ITEM_CAPACITY
        - baseline["item_count_total"]
            .as_u64()
            .ok_or("baseline omitted total item count")?;
    let revision_count = baseline["revision_count_total"]
        .as_u64()
        .ok_or("baseline omitted total revision count")?;
    if revision_count + items_added >= SCM_OZMAFS_REVISION_CAPACITY
        || baseline["payload_bytes_total"].as_u64().unwrap_or(u64::MAX) + items_added * 4
            >= 64 * 1024 * 1024
        || baseline["receipt_count_total"].as_u64().unwrap_or(u64::MAX) >= 4096
    {
        return Err(format!(
            "OzmaFS item-cap seed would cross another provider quota: {baseline}; items_added={items_added}"
        ));
    }
    let max_revision = baseline["max_revision"]
        .as_u64()
        .ok_or("baseline omitted maximum revision")?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS item seed: {error}"))?;
    for offset in 1..=items_added {
        let item = format!("{seed_prefix}{offset:04}");
        let revision = max_revision + offset;
        let bytes = b"seed";
        let digest = hex(&Sha256::digest(bytes));
        transaction
            .execute(
                "INSERT INTO revisions(owner,item,revision,digest,payload) VALUES(?1,?2,?3,?4,?5)",
                params![owner, item, revision, digest, bytes],
            )
            .map_err(|error| format!("insert synthetic OzmaFS item {item}: {error}"))?;
        transaction
            .execute(
                "INSERT INTO heads(owner,item,revision) VALUES(?1,?2,?3)",
                params![owner, item, revision],
            )
            .map_err(|error| format!("insert synthetic OzmaFS item head {item}: {error}"))?;
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS item seed: {error}"))?;
    drop(connection);
    let capacity =
        read_ozmafs_item_capacity_state(database, owner, seed_prefix, replay_item, overflow_item)?;
    if capacity["item_count_total"] != SCM_OZMAFS_ITEM_CAPACITY
        || capacity["item_count_owner"]
            != baseline["item_count_owner"].as_u64().unwrap_or(u64::MAX) + items_added
        || capacity["seed_item_count"] != items_added
        || capacity["revision_count_total"] != revision_count + items_added
        || capacity["max_revision"] != max_revision + items_added
        || capacity["payload_bytes_total"]
            != baseline["payload_bytes_total"].as_u64().unwrap_or(u64::MAX) + items_added * 4
        || capacity["seed_item_head"]["bytes_length"] != 4
        || capacity["overflow_item_present"] != false
    {
        return Err(format!(
            "OzmaFS item seed did not reach item capacity without crossing other quotas: baseline={baseline}; capacity={capacity}"
        ));
    }
    validate_ozmafs_item_seed_rows(database, owner, seed_prefix, items_added)?;
    Ok((baseline, capacity, items_added))
}

fn validate_ozmafs_item_seed_rows(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    expected_rows: u64,
) -> Result<(), String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS DB to validate synthetic items: {error}"))?;
    let mut statement = connection
        .prepare("SELECT h.item,r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.revision=h.revision AND r.owner=h.owner AND r.item=h.item WHERE h.owner=?1 AND h.item LIKE ?2 ORDER BY h.item")
        .map_err(|error| format!("prepare synthetic item validation: {error}"))?;
    let rows = statement
        .query_map(params![owner, format!("{seed_prefix}%")], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(|error| format!("query synthetic item rows: {error}"))?;
    let mut seen = 0_u64;
    for row in rows {
        let (item, revision, digest, payload) =
            row.map_err(|error| format!("read synthetic item row: {error}"))?;
        let expected_item = format!("{seed_prefix}{:04}", seen + 1);
        if item != expected_item
            || payload.as_slice() != b"seed"
            || digest != hex(&Sha256::digest(&payload))
        {
            return Err(format!(
                "synthetic OzmaFS item {item} has invalid identity, payload, or digest"
            ));
        }
        let head_revision: u64 = connection
            .query_row(
                "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
                params![owner, item],
                |row| row.get(0),
            )
            .map_err(|error| format!("read synthetic item head revision: {error}"))?;
        if revision != head_revision {
            return Err(format!(
                "synthetic item {item} has mismatched head revision"
            ));
        }
        seen += 1;
    }
    if seen != expected_rows {
        return Err(format!(
            "synthetic OzmaFS items were not fully validated: seen={seen}, expected={expected_rows}"
        ));
    }
    Ok(())
}

fn remove_ozmafs_item_cap_seed(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    overflow_request_id: &str,
    items_added: u64,
) -> Result<serde_json::Value, String> {
    let mut connection = Connection::open(database).map_err(|error| {
        format!("open OzmaFS DB while SCM is stopped for item cleanup: {error}")
    })?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS item cleanup: {error}"))?;
    let receipt_rows_removed = transaction
        .execute(
            "DELETE FROM receipts WHERE owner=?1 AND request_id=?2",
            params![owner, overflow_request_id],
        )
        .map_err(|error| format!("delete synthetic OzmaFS item quota receipt: {error}"))?;
    let head_rows_removed = transaction
        .execute(
            "DELETE FROM heads WHERE owner=?1 AND item LIKE ?2",
            params![owner, format!("{seed_prefix}%")],
        )
        .map_err(|error| format!("delete synthetic OzmaFS item heads: {error}"))?;
    let revision_rows_removed = transaction
        .execute(
            "DELETE FROM revisions WHERE owner=?1 AND item LIKE ?2",
            params![owner, format!("{seed_prefix}%")],
        )
        .map_err(|error| format!("delete synthetic OzmaFS item revisions: {error}"))?;
    if receipt_rows_removed != 1
        || head_rows_removed as u64 != items_added
        || revision_rows_removed as u64 != items_added
    {
        return Err(format!(
            "OzmaFS item-cap cleanup removed unexpected rows: receipts={receipt_rows_removed}, heads={head_rows_removed}, revisions={revision_rows_removed}, expected_items={items_added}"
        ));
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS item cleanup: {error}"))?;
    Ok(json!({
        "item_rows_removed":head_rows_removed,
        "revision_rows_removed":revision_rows_removed,
        "receipt_rows_removed":receipt_rows_removed,
        "seed_scope_rows_only":true
    }))
}

fn run_ozmafs_receipt_capacity_case(
    fixture: &Fixture,
    signed_scope: &AppSessionContext,
) -> Result<serde_json::Value, String> {
    let database = fixture.root.join("state/ozmafs.sqlite");
    let committed_payload = json!({
        "item":SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        "bytes":b"receipt-cap-original",
        "expected_revision":0
    });
    let committed_request_id = request_id_for("ozma_fs_put", &committed_payload)?;
    let committed_response =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", committed_payload.clone())?;
    if committed_response["request_id"] != committed_request_id
        || committed_response["outcome"] != "committed"
        || committed_response["revision"].as_u64().is_none()
    {
        return Err(format!(
            "OzmaFS receipt-cap replay seed did not commit through signed SCM route: {committed_response}"
        ));
    }
    let baseline_state = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        "",
    )?;
    if baseline_state["receipt_count_total"]
        .as_u64()
        .unwrap_or(u64::MAX)
        >= SCM_OZMAFS_RECEIPT_CAPACITY
        || !baseline_state["overflow_item_head"].is_null()
        || baseline_state["overflow_receipt_present"] != false
        || baseline_state["seed_receipt_count_total"] != 0
        || baseline_state["known_item_head"].is_null()
    {
        return Err(format!(
            "OzmaFS receipt-cap fixture is not seedable: {baseline_state}"
        ));
    }

    let status_before_seed = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before OzmaFS receipt-cap seed: {error}"))?;
    let pid_before_seed = status_before_seed
        .process_id
        .ok_or("service status omitted PID before OzmaFS receipt-cap seed")?;
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let (capacity_state, seed_receipts_added) = seed_ozmafs_receipts_to_capacity(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
    )?;
    if capacity_state["receipt_count_total"] != SCM_OZMAFS_RECEIPT_CAPACITY
        || capacity_state["receipt_count_owner"]
            .as_u64()
            .unwrap_or(u64::MAX)
            != baseline_state["receipt_count_owner"]
                .as_u64()
                .unwrap_or(u64::MAX)
                + seed_receipts_added
    {
        return Err(format!(
            "OzmaFS receipt seed did not reach the global table capacity: {capacity_state}"
        ));
    }
    let other_quota_headroom = read_ozmafs_receipt_capacity_headroom(
        &database,
        &signed_scope.owner,
        b"receipt-cap-overflow".len() as u64,
    )?;
    let integrity_after_seed =
        check_ozmafs_database_integrity(&database, "after receipt-cap seed")?;

    run_service_cli(fixture, "start")?;
    let service_pid_at_capacity = wait_running(
        &fixture.service_name,
        Some(pid_before_seed),
        Duration::from_secs(45),
    )?;
    let committed_replay =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", committed_payload.clone())?;
    if committed_replay != committed_response {
        return Err(format!(
            "existing OzmaFS receipt did not replay at capacity: initial={committed_response}; replay={committed_replay}"
        ));
    }
    let state_after_existing_replay = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        "",
    )?;
    if state_after_existing_replay != capacity_state {
        return Err(format!(
            "existing OzmaFS receipt replay changed full-capacity state: before={capacity_state}; after={state_after_existing_replay}"
        ));
    }

    let overflow_payload = json!({
        "item":SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        "bytes":b"receipt-cap-overflow",
        "expected_revision":0
    });
    let overflow_request_id = request_id_for("ozma_fs_put", &overflow_payload)?;
    if overflow_request_id == committed_request_id {
        return Err("distinct OzmaFS receipt-cap requests generated the same request ID".into());
    }
    let overflow_error = pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())
        .expect_err("unseen OzmaFS Put at receipt capacity must fail before mutation");
    require_ozmafs_receipt_capacity_denial(&overflow_error, &overflow_request_id)?;
    let state_after_denial = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        &overflow_request_id,
    )?;
    if state_after_denial != capacity_state {
        return Err(format!(
            "OzmaFS receipt-cap denial changed durable state: before={capacity_state}; after={state_after_denial}"
        ));
    }
    let status_after_denial = query_status(&fixture.service_name)
        .map_err(|error| format!("query service after OzmaFS receipt-cap denial: {error}"))?;
    if status_after_denial.current_state != ServiceState::Running
        || status_after_denial.process_id != Some(service_pid_at_capacity)
    {
        return Err(format!(
            "service did not remain Running after OzmaFS receipt-cap denial: {status_after_denial:?}"
        ));
    }

    run_service_cli(fixture, "restart")?;
    let service_pid_after_full_restart = wait_running(
        &fixture.service_name,
        Some(service_pid_at_capacity),
        Duration::from_secs(45),
    )?;
    let overflow_retry_while_full =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())
            .expect_err("same unseen OzmaFS Put must remain denied while receipt table is full");
    require_ozmafs_receipt_capacity_denial(&overflow_retry_while_full, &overflow_request_id)?;
    let state_after_full_restart_retry = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        &overflow_request_id,
    )?;
    if state_after_full_restart_retry != capacity_state {
        return Err(format!(
            "repeated OzmaFS receipt-cap denial created a receipt or changed state: expected={capacity_state}; actual={state_after_full_restart_retry}"
        ));
    }

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let seed_receipts_removed = remove_ozmafs_receipt_cap_seed(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        seed_receipts_added,
    )?;
    let state_after_capacity_reclaim = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        &overflow_request_id,
    )?;
    if seed_receipts_removed != seed_receipts_added
        || state_after_capacity_reclaim != baseline_state
    {
        return Err(format!(
            "OzmaFS receipt-cap seed cleanup did not restore the pre-seed state: baseline={baseline_state}; after={state_after_capacity_reclaim}; removed={seed_receipts_removed}"
        ));
    }
    let integrity_after_reclaim =
        check_ozmafs_database_integrity(&database, "after receipt-cap seed reclaim")?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_reclaim = wait_running(
        &fixture.service_name,
        Some(service_pid_after_full_restart),
        Duration::from_secs(45),
    )?;
    let overflow_committed =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())?;
    if overflow_committed["request_id"] != overflow_request_id
        || overflow_committed["outcome"] != "committed"
        || overflow_committed["revision"].as_u64().is_none()
    {
        return Err(format!(
            "same request ID did not execute as a new OzmaFS Put after receipt capacity returned: {overflow_committed}"
        ));
    }
    let state_after_reclaimed_commit = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        &overflow_request_id,
    )?;
    let expected_after_commit = ozmafs_receipt_capacity_state_after_commit(
        &state_after_capacity_reclaim,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &overflow_payload,
        overflow_committed["revision"]
            .as_u64()
            .ok_or("post-reclaim OzmaFS Put omitted revision")?,
    );
    let committed_receipt_digest = state_after_reclaimed_commit["non_seed_receipts_sha256"]
        .as_str()
        .ok_or("post-reclaim receipt snapshot omitted its digest")?;
    let baseline_receipt_digest = baseline_state["non_seed_receipts_sha256"]
        .as_str()
        .ok_or("baseline receipt snapshot omitted its digest")?;
    if committed_receipt_digest.len() != 64
        || !committed_receipt_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || committed_receipt_digest == baseline_receipt_digest
    {
        return Err(format!(
            "post-reclaim commit did not produce a new valid non-seed receipt digest: before={baseline_receipt_digest}, after={committed_receipt_digest}"
        ));
    }
    let mut actual_without_receipt_digest = state_after_reclaimed_commit.clone();
    let expected_without_receipt_digest = expected_after_commit.clone();
    actual_without_receipt_digest
        .as_object_mut()
        .ok_or("post-reclaim state snapshot was not an object")?
        .remove("non_seed_receipts_sha256");
    if actual_without_receipt_digest != expected_without_receipt_digest {
        return Err(format!(
            "post-reclaim OzmaFS request did not commit exactly once: expected={expected_without_receipt_digest}; actual={actual_without_receipt_digest}"
        ));
    }

    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let cleanup = remove_ozmafs_receipt_capacity_rows(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &overflow_request_id,
        0,
    )?;
    let state_after_cleanup = read_ozmafs_receipt_capacity_state(
        &database,
        &signed_scope.owner,
        SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        SCM_OZMAFS_RECEIPT_CAP_REPLAY_ITEM,
        SCM_OZMAFS_RECEIPT_CAP_OVERFLOW_ITEM,
        &committed_request_id,
        &overflow_request_id,
    )?;
    if state_after_cleanup != baseline_state {
        return Err(format!(
            "OzmaFS receipt-cap cleanup failed to restore baseline: baseline={baseline_state}; after={state_after_cleanup}"
        ));
    }
    let integrity_after_cleanup =
        check_ozmafs_database_integrity(&database, "after receipt-cap cleanup")?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_cleanup = wait_running(
        &fixture.service_name,
        Some(service_pid_after_reclaim),
        Duration::from_secs(45),
    )?;
    Ok(json!({
        "status":"passed",
        "receipt_capacity":SCM_OZMAFS_RECEIPT_CAPACITY,
        "seed_scope":{"owner":signed_scope.owner,"app_instance":signed_scope.app_instance,"session":signed_scope.session},
        "seed_operation":"direct_sqlite_while_service_stopped",
        "seed_prefix":SCM_OZMAFS_RECEIPT_CAP_SEED_PREFIX,
        "seed_receipts_added":seed_receipts_added,
        "seed_rows_validated":capacity_state["seed_receipt_count_total"] == seed_receipts_added,
        "seed_receipts_removed":seed_receipts_removed,
        "other_quota_headroom":other_quota_headroom,
        "integrity_after_seed":integrity_after_seed,
        "integrity_after_capacity_reclaim":integrity_after_reclaim,
        "integrity_after_cleanup":integrity_after_cleanup,
        "service_pid_at_capacity":service_pid_at_capacity,
        "service_pid_after_full_restart":service_pid_after_full_restart,
        "service_pid_after_reclaim":service_pid_after_reclaim,
        "service_pid_after_cleanup":service_pid_after_cleanup,
        "baseline_state":baseline_state,
        "capacity_state":capacity_state,
        "existing_request":{"payload":committed_payload,"request_id":committed_request_id,"initial_response":committed_response,"response_at_capacity":committed_replay},
        "state_after_existing_replay":state_after_existing_replay,
        "unseen_request":{"payload":overflow_payload,"request_id":overflow_request_id,"fault_at_capacity":"resource_exhausted","receipt_present_at_capacity":false,"item_present_at_capacity":false,"fault_after_restart_while_full":"resource_exhausted","receipt_present_after_restart":false,"post_reclaim_response":overflow_committed},
        "state_after_denial":state_after_denial,
        "state_after_full_restart_retry":state_after_full_restart_retry,
        "state_after_capacity_reclaim":state_after_capacity_reclaim,
        "state_after_reclaimed_commit":state_after_reclaimed_commit,
        "cleanup":cleanup,
        "state_after_cleanup":state_after_cleanup
    }))
}

fn set_fixture_ozmafs_logical_payload_limit(
    fixture: &Fixture,
    limit_bytes: Option<u64>,
) -> Result<(String, bool), String> {
    let mut config: Value =
        serde_json::from_slice(&fs::read(&fixture.config_path).map_err(|error| {
            format!("read service config for OzmaFS byte-cap fixture: {error}")
        })?)
        .map_err(|error| format!("parse service config for OzmaFS byte-cap fixture: {error}"))?;
    match limit_bytes {
        Some(limit) => {
            config["diagnostic_ozmafs_logical_payload_limit_bytes"] = json!(limit);
        }
        None => {
            config
                .as_object_mut()
                .ok_or("service config must be an object")?
                .remove("diagnostic_ozmafs_logical_payload_limit_bytes");
        }
    }
    let encoded = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
    fs::write(&fixture.config_path, &encoded)
        .map_err(|error| format!("write OzmaFS byte-cap service config: {error}"))?;
    let written: Value = serde_json::from_slice(
        &fs::read(&fixture.config_path)
            .map_err(|error| format!("read back OzmaFS byte-cap service config: {error}"))?,
    )
    .map_err(|error| format!("parse read-back OzmaFS byte-cap service config: {error}"))?;
    let matches = match limit_bytes {
        Some(limit) => written["diagnostic_ozmafs_logical_payload_limit_bytes"] == limit,
        None => written
            .get("diagnostic_ozmafs_logical_payload_limit_bytes")
            .is_none(),
    };
    if !matches {
        return Err(
            "written OzmaFS byte-cap service config did not match requested test mode".into(),
        );
    }
    Ok((hex(&Sha256::digest(&encoded)), matches))
}

fn read_ozmafs_logical_byte_capacity_state(
    database: &Path,
    owner: &str,
    item: &str,
    request_id: &str,
) -> Result<Value, String> {
    let mut state = read_scm_ozmafs_recovery_snapshot(database, owner, item, request_id)?;
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS byte-capacity snapshot: {error}"))?;
    let revision_payload_bytes: u64 = connection
        .query_row(
            "SELECT COALESCE(SUM(length(payload)),0) FROM revisions",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("sum OzmaFS revision payload bytes: {error}"))?;
    let receipt_payload_bytes: u64 = connection
        .query_row(
            "SELECT COALESCE(SUM(payload_bytes),0) FROM receipts",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("sum OzmaFS receipt payload bytes: {error}"))?;
    let revisions = state
        .as_object_mut()
        .ok_or("OzmaFS recovery snapshot must be an object")?;
    revisions.insert(
        "revision_payload_bytes".into(),
        json!(revision_payload_bytes),
    );
    let revision_payload_bytes_owner: u64 = connection
        .query_row(
            "SELECT COALESCE(SUM(length(payload)),0) FROM revisions WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("sum owner OzmaFS revision payload bytes: {error}"))?;
    revisions.insert(
        "revision_payload_bytes_owner".into(),
        json!(revision_payload_bytes_owner),
    );
    revisions.insert("receipt_payload_bytes".into(), json!(receipt_payload_bytes));
    let receipt_payload_bytes_owner: u64 = connection
        .query_row(
            "SELECT COALESCE(SUM(payload_bytes),0) FROM receipts WHERE owner=?1",
            [owner],
            |row| row.get(0),
        )
        .map_err(|error| format!("sum owner OzmaFS receipt payload bytes: {error}"))?;
    revisions.insert(
        "receipt_payload_bytes_owner".into(),
        json!(receipt_payload_bytes_owner),
    );
    revisions.insert(
        "logical_charged_bytes".into(),
        json!(revision_payload_bytes + receipt_payload_bytes),
    );
    revisions.insert(
        "logical_charged_bytes_owner".into(),
        json!(revision_payload_bytes_owner + receipt_payload_bytes_owner),
    );
    Ok(state)
}

fn remove_ozmafs_logical_byte_capacity_rows(
    database: &Path,
    owner: &str,
    item: &str,
    requests: &[String],
) -> Result<Value, String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open OzmaFS database to clean byte-cap fixture: {error}"))?;
    connection
        .busy_timeout(Duration::from_secs(10))
        .map_err(|error| format!("set OzmaFS byte-cap cleanup timeout: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin OzmaFS byte-cap cleanup: {error}"))?;
    let heads_removed = transaction
        .execute(
            "DELETE FROM heads WHERE owner=?1 AND item=?2",
            params![owner, item],
        )
        .map_err(|error| format!("remove byte-cap fixture heads: {error}"))?;
    let revisions_removed = transaction
        .execute(
            "DELETE FROM revisions WHERE owner=?1 AND item=?2",
            params![owner, item],
        )
        .map_err(|error| format!("remove byte-cap fixture revisions: {error}"))?;
    let mut receipts_removed = 0usize;
    for request_id in requests {
        receipts_removed += transaction
            .execute(
                "DELETE FROM receipts WHERE owner=?1 AND request_id=?2",
                params![owner, request_id],
            )
            .map_err(|error| format!("remove byte-cap fixture receipt: {error}"))?;
    }
    transaction
        .commit()
        .map_err(|error| format!("commit OzmaFS byte-cap cleanup: {error}"))?;
    if heads_removed != 1 || revisions_removed != 2 || receipts_removed != 4 {
        return Err(format!(
            "byte-cap cleanup removed unexpected rows: heads={heads_removed}, revisions={revisions_removed}, receipts={receipts_removed}"
        ));
    }
    Ok(json!({
        "heads_removed":heads_removed,
        "revisions_removed":revisions_removed,
        "receipts_removed":receipts_removed
    }))
}

fn run_ozmafs_logical_byte_capacity_case(
    fixture: &mut Fixture,
    signed_scope: &AppSessionContext,
) -> Result<Value, String> {
    let byte_item = format!(
        "{SCM_OZMAFS_BYTE_CAP_ITEM}-{}",
        fixture.service_name.to_string_lossy()
    );
    let original_config_bytes = fs::read(&fixture.config_path)
        .map_err(|error| format!("read original service config for byte-cap fixture: {error}"))?;
    let original_config: Value = serde_json::from_slice(&original_config_bytes)
        .map_err(|error| format!("parse original service config for byte-cap fixture: {error}"))?;
    if original_config
        .get("diagnostic_ozmafs_logical_payload_limit_bytes")
        .is_some()
    {
        return Err(
            "baseline service config unexpectedly contains the test-only byte limit".into(),
        );
    }
    let original_config_sha256 = hex(&Sha256::digest(&original_config_bytes));
    let vector: Value = serde_json::from_str(include_str!(
        "../../../docs/test-vectors/ozmafs-byte-capacity-v1.json"
    ))
    .map_err(|error| format!("parse shared OzmaFS byte-capacity vector: {error}"))?;
    let logical_headroom = vector["logical_byte_limit"]
        .as_u64()
        .ok_or("shared byte-capacity vector omitted logical limit")?;
    if logical_headroom != 12 || vector["commits"].as_array().map(Vec::len) != Some(2) {
        return Err(
            "shared byte-capacity vector changed its expected 12-byte/two-commit shape".into(),
        );
    }
    let database = fixture.root.join("state/ozmafs.sqlite");
    let first_payload = json!({
        "item":byte_item,
        "bytes":[97,98,99],
        "expected_revision":0
    });
    let first_request_id = request_id_for("ozma_fs_put", &first_payload)?;
    let baseline = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        &first_request_id,
    )?;
    if !baseline["item_head"].is_null() || baseline["request_receipt_present"] != false {
        return Err(format!(
            "unique SCM byte-capacity item unexpectedly exists before the case: {baseline}"
        ));
    }
    let base_revision = baseline["item_head"]["revision"].as_u64().unwrap_or(0);
    let baseline_charge = baseline["logical_charged_bytes"]
        .as_u64()
        .ok_or("byte-cap baseline omitted logical payload charge")?;
    let logical_limit = baseline_charge
        .checked_add(logical_headroom)
        .ok_or("byte-cap logical limit overflowed")?;
    if logical_limit > 64 * 1024 * 1024 {
        return Err(format!(
            "SCM fixture baseline leaves insufficient headroom under production logical limit: baseline={baseline_charge}, requested={logical_headroom}"
        ));
    }
    let status_before = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before byte-cap test: {error}"))?;
    let service_pid_before = status_before
        .process_id
        .ok_or("service status omitted PID before byte-cap test")?;
    if status_before.current_state != ServiceState::Running {
        return Err("service must be Running before byte-cap test".into());
    }
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let (test_config_sha256, test_config_matches_limit) =
        set_fixture_ozmafs_logical_payload_limit(fixture, Some(logical_limit))?;
    run_service_cli(fixture, "start")?;
    let service_pid_at_limit = wait_running(
        &fixture.service_name,
        Some(service_pid_before),
        Duration::from_secs(45),
    )?;

    let decode = |hex_payload: &str| -> Result<Vec<u8>, String> {
        if hex_payload.len() % 2 != 0 {
            return Err("shared byte-capacity vector contains odd-length hex".into());
        }
        hex_payload
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                u8::from_str_radix(
                    std::str::from_utf8(pair).map_err(|error| error.to_string())?,
                    16,
                )
                .map_err(|error| error.to_string())
            })
            .collect()
    };
    let overflow_vector = &vector["overflow_put"];
    let overflow_item = overflow_vector["item"]
        .as_str()
        .ok_or("overflow omitted item")?;
    let overflow_payload = json!({
        "item":overflow_item,
        "bytes":decode(overflow_vector["payload_hex"].as_str().ok_or("overflow omitted payload hex")?)?,
        "expected_revision":overflow_vector["expected_revision"].as_u64().ok_or("overflow omitted expected revision")?
    });
    let overflow_request_id = request_id_for("ozma_fs_put", &overflow_payload)?;
    let overflow_baseline = read_scm_ozmafs_recovery_snapshot(
        &database,
        &signed_scope.owner,
        overflow_item,
        &overflow_request_id,
    )?;
    if !overflow_baseline["item_head"].is_null()
        || overflow_baseline["request_receipt_present"] != false
    {
        return Err(format!(
            "shared SCM byte-capacity overflow item unexpectedly exists before the case: {overflow_baseline}"
        ));
    }
    let mut commit_requests = Vec::new();
    let mut commit_responses = Vec::new();
    let mut next_expected_revision = base_revision;
    for commit in vector["commits"]
        .as_array()
        .ok_or("shared byte-capacity commits must be an array")?
    {
        let vector_revision = commit["expected_revision"]
            .as_u64()
            .ok_or("commit omitted expected revision")?;
        if vector_revision != commit_requests.len() as u64 {
            return Err(
                "shared byte-capacity vector commit revisions are not sequential from zero".into(),
            );
        }
        let payload = json!({
            "item":byte_item,
            "bytes":decode(commit["payload_hex"].as_str().ok_or("commit omitted payload hex")?)?,
            "expected_revision":next_expected_revision
        });
        let request_id = request_id_for("ozma_fs_put", &payload)?;
        let response = pipe_request(&fixture.pipe_name, "ozma_fs_put", payload.clone())?;
        if response["outcome"] != "committed" || response["revision"].as_u64().is_none() {
            return Err(format!(
                "signed SCM byte-capacity commit failed: {response}"
            ));
        }
        next_expected_revision = response["revision"]
            .as_u64()
            .ok_or("committed SCM byte-capacity response omitted revision")?;
        commit_requests.push(json!({"payload":payload,"request_id":request_id}));
        commit_responses.push(response);
    }
    let after_commits = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        &first_request_id,
    )?;
    if after_commits["logical_charged_bytes"] != logical_limit
        || after_commits["revision_count"].as_u64()
            != baseline["revision_count"].as_u64().map(|value| value + 2)
        || after_commits["revision_payload_bytes"].as_u64()
            != baseline["revision_payload_bytes"]
                .as_u64()
                .map(|value| value + 6)
        || after_commits["revision_payload_bytes_owner"].as_u64()
            != baseline["revision_payload_bytes_owner"]
                .as_u64()
                .map(|value| value + 6)
        || after_commits["receipt_count"].as_u64()
            != baseline["receipt_count"].as_u64().map(|value| value + 2)
        || after_commits["receipt_payload_bytes"].as_u64()
            != baseline["receipt_payload_bytes"]
                .as_u64()
                .map(|value| value + 6)
        || after_commits["receipt_payload_bytes_owner"].as_u64()
            != baseline["receipt_payload_bytes_owner"]
                .as_u64()
                .map(|value| value + 6)
    {
        return Err(format!(
            "signed SCM commits did not reach exact logical byte capacity: baseline={baseline}, after={after_commits}, limit={logical_limit}"
        ));
    }
    let committed_payload = &commit_requests[1]["payload"];
    let committed_replay =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", committed_payload.clone())?;
    let after_committed_replay = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        commit_requests[1]["request_id"]
            .as_str()
            .ok_or("second commit omitted its request ID")?,
    )?;
    if committed_replay != commit_responses[1] || after_committed_replay != after_commits {
        return Err(format!(
            "SCM exact Put replay at logical byte capacity changed its response or state: initial={}, replay={committed_replay}",
            commit_responses[1]
        ));
    }

    let conflict_vector = &vector["conflict_put"];
    let conflict_revision = base_revision
        .checked_add(
            conflict_vector["expected_revision"]
                .as_u64()
                .ok_or("conflict omitted expected revision")?,
        )
        .ok_or("SCM byte-capacity conflict revision overflowed")?;
    let conflict_payload = json!({
        "item":byte_item,
        "bytes":decode(conflict_vector["payload_hex"].as_str().ok_or("conflict omitted payload hex")?)?,
        "expected_revision":conflict_revision
    });
    let conflict_request_id = request_id_for("ozma_fs_put", &conflict_payload)?;
    let before_conflict = read_scm_ozmafs_recovery_snapshot(
        &database,
        &signed_scope.owner,
        &byte_item,
        &conflict_request_id,
    )?;
    let conflict_response =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", conflict_payload.clone())?;
    if conflict_response["outcome"]["conflict"].is_null()
        || conflict_response["revision"].as_u64().is_some()
        || conflict_response["outcome"]["conflict"]["current_revision"]
            != after_commits["item_head"]["revision"]
    {
        return Err(format!(
            "signed SCM stale-CAS conflict differed from captured head: response={conflict_response}, committed_responses={commit_responses:?}, captured_head={}, before_conflict_head={}, prior_receipt_present={}",
            after_commits["item_head"],
            before_conflict["item_head"],
            before_conflict["request_receipt_present"]
        ));
    }
    let after_conflict = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        &conflict_request_id,
    )?;
    if after_conflict["revision_rows_sha256"] != after_commits["revision_rows_sha256"]
        || after_conflict["head_rows_sha256"] != after_commits["head_rows_sha256"]
        || after_conflict["logical_charged_bytes"].as_u64()
            != after_commits["logical_charged_bytes"]
                .as_u64()
                .map(|value| value + 2)
        || after_conflict["logical_charged_bytes_owner"].as_u64()
            != after_commits["logical_charged_bytes_owner"]
                .as_u64()
                .map(|value| value + 2)
    {
        return Err("SCM stale-CAS receipt changed item state or charged the wrong bytes".into());
    }

    let overflow_response =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())?;
    if overflow_response["outcome"] != "quota_exceeded"
        || overflow_response["revision"].as_u64().is_some()
    {
        return Err(format!("signed SCM byte-capacity overflow was not terminal quota_exceeded: {overflow_response}"));
    }
    let after_quota = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        &overflow_request_id,
    )?;
    if after_quota["revision_rows_sha256"] != after_conflict["revision_rows_sha256"]
        || after_quota["head_rows_sha256"] != after_conflict["head_rows_sha256"]
        || after_quota["logical_charged_bytes"].as_u64()
            != after_conflict["logical_charged_bytes"]
                .as_u64()
                .map(|value| value + 1)
        || after_quota["logical_charged_bytes_owner"].as_u64()
            != after_conflict["logical_charged_bytes_owner"]
                .as_u64()
                .map(|value| value + 1)
    {
        return Err(
            "SCM quota receipt changed revision/head state or charged the wrong bytes".into(),
        );
    }
    let status_before_replay = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before byte-cap replay: {error}"))?;
    let service_pid_before_replay = status_before_replay
        .process_id
        .ok_or("service status omitted PID before byte-cap replay")?;
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    run_service_cli(fixture, "start")?;
    let service_pid_after_replay_restart = wait_running(
        &fixture.service_name,
        Some(service_pid_before_replay),
        Duration::from_secs(45),
    )?;
    let overflow_replay =
        pipe_request(&fixture.pipe_name, "ozma_fs_put", overflow_payload.clone())?;
    let after_replay = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        &overflow_request_id,
    )?;
    if overflow_replay != overflow_response || after_replay != after_quota {
        return Err(format!(
            "SCM terminal quota receipt did not replay exactly after restart: initial={overflow_response}, replay={overflow_replay}"
        ));
    }
    let committed_replay_after_restart = pipe_request(
        &fixture.pipe_name,
        "ozma_fs_put",
        commit_requests[1]["payload"].clone(),
    )?;
    let state_after_committed_replay_after_restart = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        commit_requests[1]["request_id"]
            .as_str()
            .ok_or("second commit omitted its request ID")?,
    )?;
    if committed_replay_after_restart != commit_responses[1]
        || state_after_committed_replay_after_restart != after_quota
    {
        return Err(format!(
            "SCM committed Put did not replay exactly after restart: initial={}, replay={committed_replay_after_restart}",
            commit_responses[1]
        ));
    }

    let status_before_cleanup = query_status(&fixture.service_name)
        .map_err(|error| format!("query service before byte-cap cleanup: {error}"))?;
    let service_pid_before_cleanup = status_before_cleanup
        .process_id
        .ok_or("service status omitted PID before byte-cap cleanup")?;
    run_service_cli(fixture, "stop")?;
    wait_stopped(&fixture.service_name, Duration::from_secs(30))?;
    let cleanup_rows = remove_ozmafs_logical_byte_capacity_rows(
        &database,
        &signed_scope.owner,
        &byte_item,
        &[
            first_request_id.clone(),
            conflict_request_id.clone(),
            overflow_request_id.clone(),
            commit_requests[1]["request_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        ],
    )?;
    fs::write(&fixture.config_path, &original_config_bytes)
        .map_err(|error| format!("restore original SCM byte-cap service config: {error}"))?;
    let restored_config_bytes = fs::read(&fixture.config_path)
        .map_err(|error| format!("read restored SCM byte-cap service config: {error}"))?;
    let restored_config: Value = serde_json::from_slice(&restored_config_bytes)
        .map_err(|error| format!("parse restored SCM byte-cap service config: {error}"))?;
    let restored_config_has_no_test_limit = restored_config
        .get("diagnostic_ozmafs_logical_payload_limit_bytes")
        .is_none();
    if restored_config_bytes != original_config_bytes || !restored_config_has_no_test_limit {
        return Err("SCM byte-cap fixture did not restore the original config bytes".into());
    }
    let restored_config_sha256 = hex(&Sha256::digest(&restored_config_bytes));
    run_service_cli(fixture, "start")?;
    let service_pid_after_cleanup = wait_running(
        &fixture.service_name,
        Some(service_pid_before_cleanup),
        Duration::from_secs(45),
    )?;
    let after_cleanup = read_ozmafs_logical_byte_capacity_state(
        &database,
        &signed_scope.owner,
        &byte_item,
        &first_request_id,
    )?;
    if after_cleanup["revision_rows_sha256"] != baseline["revision_rows_sha256"]
        || after_cleanup["head_rows_sha256"] != baseline["head_rows_sha256"]
        || after_cleanup["receipt_rows_sha256"] != baseline["receipt_rows_sha256"]
        || after_cleanup["entry_rows_sha256"] != baseline["entry_rows_sha256"]
        || after_cleanup["change_rows_sha256"] != baseline["change_rows_sha256"]
        || after_cleanup["logical_charged_bytes"] != baseline["logical_charged_bytes"]
        || after_cleanup["logical_charged_bytes_owner"] != baseline["logical_charged_bytes_owner"]
        || after_cleanup["integrity_check"] != "ok"
        || after_cleanup["foreign_key_violations"] != 0
    {
        return Err(format!(
            "byte-cap cleanup did not restore the baseline database state: baseline={baseline}, after={after_cleanup}"
        ));
    }
    Ok(json!({
        "status":"passed",
        "vector_sha256":hex(&Sha256::digest(include_bytes!("../../../docs/test-vectors/ozmafs-byte-capacity-v1.json"))),
        "signed_scope":{"owner":signed_scope.owner,"app_instance":signed_scope.app_instance,"session":signed_scope.session},
        "logical_limit":logical_limit,
        "baseline_state":baseline,
        "initial_config_sha256":original_config_sha256,
        "test_config_sha256":test_config_sha256,
        "test_config_matches_limit":test_config_matches_limit,
        "restored_config_sha256":restored_config_sha256,
        "restored_config_has_no_test_limit":restored_config_has_no_test_limit,
        "service_pid_before":service_pid_before,
        "service_pid_at_limit":service_pid_at_limit,
        "service_pid_after_replay_restart":service_pid_after_replay_restart,
        "service_pid_after_cleanup":service_pid_after_cleanup,
        "commit_requests":commit_requests,
        "commit_responses":commit_responses,
        "state_at_exact_limit":after_commits,
        "committed_replay":committed_replay,
        "state_after_committed_replay":after_committed_replay,
        "conflict_request":{"payload":conflict_payload,"request_id":conflict_request_id,"response":conflict_response},
        "state_after_conflict":after_conflict,
        "overflow_request":{"payload":overflow_payload,"request_id":overflow_request_id,"response":overflow_response},
        "state_after_quota_receipt":after_quota,
        "quota_receipt_replay_after_restart":overflow_replay,
        "state_after_replay":after_replay,
        "committed_replay_after_restart":committed_replay_after_restart,
        "state_after_committed_replay_after_restart":state_after_committed_replay_after_restart,
        "cleanup_rows":cleanup_rows,
        "state_after_cleanup":after_cleanup
    }))
}

fn require_ozmafs_receipt_capacity_denial(error: &str, request_id: &str) -> Result<(), String> {
    if !error.contains(r#"{"Err":"resource_exhausted"}"#) {
        return Err(format!(
            "unseen OzmaFS Put {request_id} at receipt capacity returned the wrong fault: {error}"
        ));
    }
    Ok(())
}

fn read_ozmafs_receipt_capacity_state(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    replay_item: &str,
    overflow_item: &str,
    replay_request_id: &str,
    overflow_request_id: &str,
) -> Result<serde_json::Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS DB for receipt-cap snapshot: {error}"))?;
    let count = |sql: &str, parameter: Option<&str>| -> Result<u64, String> {
        match parameter {
            Some(value) => connection
                .query_row(sql, [value], |row| row.get(0))
                .map_err(|error| format!("query OzmaFS receipt-cap state: {error}")),
            None => connection
                .query_row(sql, [], |row| row.get(0))
                .map_err(|error| format!("query OzmaFS receipt-cap state: {error}")),
        }
    };
    let item_count_total = count("SELECT count(*) FROM heads", None)?;
    let item_count_owner = count("SELECT count(*) FROM heads WHERE owner=?1", Some(owner))?;
    let revision_count_total = count("SELECT count(*) FROM revisions", None)?;
    let revision_count_owner = count("SELECT count(*) FROM revisions WHERE owner=?1", Some(owner))?;
    let max_revision = count("SELECT COALESCE(MAX(revision),0) FROM revisions", None)?;
    let payload_bytes_total = count(
        "SELECT COALESCE(SUM(length(payload)),0) FROM revisions",
        None,
    )?;
    let payload_bytes_owner = count(
        "SELECT COALESCE(SUM(length(payload)),0) FROM revisions WHERE owner=?1",
        Some(owner),
    )?;
    let receipt_count_total = count("SELECT count(*) FROM receipts", None)?;
    let receipt_count_owner = count("SELECT count(*) FROM receipts WHERE owner=?1", Some(owner))?;
    let receipt_payload_bytes_total =
        count("SELECT COALESCE(SUM(payload_bytes),0) FROM receipts", None)?;
    let receipt_payload_bytes_owner = count(
        "SELECT COALESCE(SUM(payload_bytes),0) FROM receipts WHERE owner=?1",
        Some(owner),
    )?;
    let seed_receipt_count_total: u64 = connection
        .query_row(
            "SELECT count(*) FROM receipts WHERE request_id LIKE ?1",
            [format!("{seed_prefix}%")],
            |row| row.get(0),
        )
        .map_err(|error| format!("count seeded global OzmaFS receipts: {error}"))?;
    let seed_receipt_count_owner: u64 = connection
        .query_row(
            "SELECT count(*) FROM receipts WHERE owner=?1 AND request_id LIKE ?2",
            params![owner, format!("{seed_prefix}%")],
            |row| row.get(0),
        )
        .map_err(|error| format!("count seeded owner OzmaFS receipts: {error}"))?;
    let mut receipt_statement = connection
        .prepare("SELECT owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome FROM receipts WHERE request_id NOT LIKE ?1 ORDER BY owner,request_id")
        .map_err(|error| format!("prepare non-seed OzmaFS receipt digest: {error}"))?;
    let receipt_rows = receipt_statement
        .query_map([format!("{seed_prefix}%")], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, u64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, u64>(6)?,
                row.get::<_, Option<u64>>(7)?,
                row.get::<_, u64>(8)?,
                row.get::<_, String>(9)?,
            ))
        })
        .map_err(|error| format!("query non-seed OzmaFS receipts: {error}"))?;
    let mut receipts = Vec::new();
    for row in receipt_rows {
        receipts.push(row.map_err(|error| format!("read non-seed OzmaFS receipt: {error}"))?);
    }
    let receipt_digest_input = serde_json::to_vec(&receipts)
        .map_err(|error| format!("serialize non-seed OzmaFS receipt rows: {error}"))?;
    let non_seed_receipts_sha256 = hex(&Sha256::digest(&receipt_digest_input));
    let read_head = |item: &str| -> Result<Option<serde_json::Value>, String> {
        let value: Option<(u64, String, Vec<u8>)> = connection
            .query_row(
                "SELECT r.revision,r.digest,r.payload FROM heads h JOIN revisions r ON r.revision=h.revision AND r.owner=h.owner AND r.item=h.item WHERE h.owner=?1 AND h.item=?2",
                params![owner, item],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| format!("read OzmaFS receipt-cap head {item}: {error}"))?;
        Ok(value.map(|(revision, digest, bytes)| {
            json!({
                "item":item,
                "revision":revision,
                "digest_sha256":digest,
                "bytes_sha256":hex(&Sha256::digest(&bytes)),
                "bytes_length":bytes.len()
            })
        }))
    };
    let overflow_receipt_present: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM receipts WHERE owner=?1 AND request_id=?2)",
            params![owner, overflow_request_id],
            |row| row.get(0),
        )
        .map_err(|error| format!("check overflow OzmaFS receipt: {error}"))?;
    let known_receipt_present: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM receipts WHERE owner=?1 AND request_id=?2)",
            params![owner, replay_request_id],
            |row| row.get(0),
        )
        .map_err(|error| format!("check known OzmaFS receipt: {error}"))?;
    Ok(json!({
        "item_count_total":item_count_total,
        "item_count_owner":item_count_owner,
        "revision_count_total":revision_count_total,
        "revision_count_owner":revision_count_owner,
        "max_revision":max_revision,
        "payload_bytes_total":payload_bytes_total,
        "payload_bytes_owner":payload_bytes_owner,
        "receipt_count_total":receipt_count_total,
        "receipt_count_owner":receipt_count_owner,
        "receipt_payload_bytes_total":receipt_payload_bytes_total,
        "receipt_payload_bytes_owner":receipt_payload_bytes_owner,
        "seed_receipt_count_total":seed_receipt_count_total,
        "seed_receipt_count_owner":seed_receipt_count_owner,
        "non_seed_receipts_sha256":non_seed_receipts_sha256,
        "known_item_head":read_head(replay_item)?,
        "overflow_item_head":read_head(overflow_item)?,
        "known_receipt_present":known_receipt_present,
        "overflow_receipt_present":overflow_receipt_present
    }))
}

fn seed_ozmafs_receipts_to_capacity(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    replay_item: &str,
    overflow_item: &str,
    replay_request_id: &str,
) -> Result<(serde_json::Value, u64), String> {
    let mut connection = Connection::open(database).map_err(|error| {
        format!("open OzmaFS DB while SCM is stopped for receipt seed: {error}")
    })?;
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check OzmaFS DB before receipt seed: {error}"))?;
    if integrity != "ok" {
        return Err(format!(
            "OzmaFS integrity failed before receipt seed: {integrity}"
        ));
    }
    let baseline = read_ozmafs_receipt_capacity_state(
        database,
        owner,
        seed_prefix,
        replay_item,
        overflow_item,
        replay_request_id,
        "",
    )?;
    if baseline["seed_receipt_count_total"] != 0
        || baseline["known_receipt_present"] != true
        || baseline["known_item_head"].is_null()
        || !baseline["overflow_item_head"].is_null()
        || baseline["receipt_count_total"].as_u64().unwrap_or(u64::MAX)
            >= SCM_OZMAFS_RECEIPT_CAPACITY
        || baseline["receipt_count_owner"].as_u64().unwrap_or(u64::MAX)
            > baseline["receipt_count_total"].as_u64().unwrap_or(0)
    {
        return Err(format!(
            "OzmaFS receipt-cap seed baseline is invalid: {baseline}"
        ));
    }
    let receipts_added = SCM_OZMAFS_RECEIPT_CAPACITY
        - baseline["receipt_count_total"]
            .as_u64()
            .ok_or("baseline omitted global receipt count")?;
    let owner_before = baseline["receipt_count_owner"]
        .as_u64()
        .ok_or("baseline omitted owner receipt count")?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS receipt seed: {error}"))?;
    for index in 1..=receipts_added {
        let request_id = format!("{seed_prefix}{index:04}");
        let digest = hex(&Sha256::digest(b"seed"));
        transaction
            .execute(
                "INSERT INTO receipts(owner,request_id,item,expected_revision,digest,payload,payload_bytes,result_revision,current_revision,outcome) VALUES(?1,?2,'fixture-receipt-cap-seed',0,?3,x'',0,NULL,0,'conflict')",
                params![owner, request_id, digest],
            )
            .map_err(|error| format!("insert synthetic OzmaFS receipt {request_id}: {error}"))?;
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS receipt seed: {error}"))?;
    drop(connection);
    let capacity = read_ozmafs_receipt_capacity_state(
        database,
        owner,
        seed_prefix,
        replay_item,
        overflow_item,
        replay_request_id,
        "",
    )?;
    if capacity["receipt_count_total"] != SCM_OZMAFS_RECEIPT_CAPACITY
        || capacity["receipt_count_owner"] != owner_before + receipts_added
        || capacity["seed_receipt_count_total"] != receipts_added
        || capacity["seed_receipt_count_owner"] != receipts_added
        || capacity["known_receipt_present"] != true
        || capacity["overflow_receipt_present"] != false
    {
        return Err(format!(
            "OzmaFS receipt seed did not reach global capacity: baseline={baseline}; capacity={capacity}"
        ));
    }
    validate_ozmafs_receipt_seed_rows(database, owner, seed_prefix, receipts_added)?;
    Ok((capacity, receipts_added))
}

fn validate_ozmafs_receipt_seed_rows(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    expected_rows: u64,
) -> Result<(), String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS DB to validate synthetic receipts: {error}"))?;
    let mut statement = connection
        .prepare("SELECT request_id,digest,payload_bytes,result_revision,current_revision,outcome FROM receipts WHERE owner=?1 AND request_id LIKE ?2 ORDER BY request_id")
        .map_err(|error| format!("prepare synthetic receipt validation: {error}"))?;
    let rows = statement
        .query_map(params![owner, format!("{seed_prefix}%")], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, u64>(2)?,
                row.get::<_, Option<u64>>(3)?,
                row.get::<_, u64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })
        .map_err(|error| format!("query synthetic receipt rows: {error}"))?;
    let expected_digest = hex(&Sha256::digest(b"seed"));
    let mut seen = 0_u64;
    for row in rows {
        let (request_id, digest, payload_bytes, result_revision, current_revision, outcome) =
            row.map_err(|error| format!("read synthetic receipt row: {error}"))?;
        let expected_id = format!("{seed_prefix}{:04}", seen + 1);
        if request_id != expected_id
            || digest != expected_digest
            || payload_bytes != 0
            || result_revision.is_some()
            || current_revision != 0
            || outcome != "conflict"
        {
            return Err(format!(
                "synthetic OzmaFS receipt {request_id} is malformed"
            ));
        }
        seen += 1;
    }
    if seen != expected_rows {
        return Err(format!(
            "synthetic OzmaFS receipt rows were not fully validated: seen={seen}, expected={expected_rows}"
        ));
    }
    Ok(())
}

fn remove_ozmafs_receipt_cap_seed(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    expected_rows: u64,
) -> Result<u64, String> {
    let mut connection = Connection::open(database).map_err(|error| {
        format!("open OzmaFS DB while SCM is stopped for receipt-cap reclaim: {error}")
    })?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS receipt reclaim: {error}"))?;
    let removed = transaction
        .execute(
            "DELETE FROM receipts WHERE owner=?1 AND request_id LIKE ?2",
            params![owner, format!("{seed_prefix}%")],
        )
        .map_err(|error| format!("delete synthetic OzmaFS receipt seeds: {error}"))?;
    if removed as u64 != expected_rows {
        return Err(format!(
            "OzmaFS receipt-cap reclaim removed {removed} seed rows, expected {expected_rows}"
        ));
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS receipt reclaim: {error}"))?;
    Ok(removed as u64)
}

fn remove_ozmafs_receipt_capacity_rows(
    database: &Path,
    owner: &str,
    seed_prefix: &str,
    overflow_item: &str,
    overflow_request_id: &str,
    seed_rows: u64,
) -> Result<serde_json::Value, String> {
    let mut connection = Connection::open(database).map_err(|error| {
        format!("open OzmaFS DB while SCM is stopped for receipt-cap cleanup: {error}")
    })?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service OzmaFS receipt-cap cleanup: {error}"))?;
    let seed_receipts_removed = transaction
        .execute(
            "DELETE FROM receipts WHERE owner=?1 AND request_id LIKE ?2",
            params![owner, format!("{seed_prefix}%")],
        )
        .map_err(|error| format!("delete synthetic OzmaFS receipt rows: {error}"))?;
    let overflow_receipts_removed = transaction
        .execute(
            "DELETE FROM receipts WHERE owner=?1 AND request_id=?2",
            params![owner, overflow_request_id],
        )
        .map_err(|error| format!("delete post-reclaim OzmaFS receipt: {error}"))?;
    let overflow_heads_removed = transaction
        .execute(
            "DELETE FROM heads WHERE owner=?1 AND item=?2",
            params![owner, overflow_item],
        )
        .map_err(|error| format!("delete post-reclaim OzmaFS head: {error}"))?;
    let overflow_revisions_removed = transaction
        .execute(
            "DELETE FROM revisions WHERE owner=?1 AND item=?2",
            params![owner, overflow_item],
        )
        .map_err(|error| format!("delete post-reclaim OzmaFS revision: {error}"))?;
    if seed_receipts_removed as u64 != seed_rows
        || overflow_receipts_removed != 1
        || overflow_heads_removed != 1
        || overflow_revisions_removed != 1
    {
        return Err(format!(
            "OzmaFS receipt-cap cleanup removed unexpected rows: seeds={seed_receipts_removed}/{seed_rows}, overflow_receipts={overflow_receipts_removed}, heads={overflow_heads_removed}, revisions={overflow_revisions_removed}"
        ));
    }
    transaction
        .commit()
        .map_err(|error| format!("commit stopped-service OzmaFS receipt-cap cleanup: {error}"))?;
    Ok(json!({
        "seed_receipts_removed":seed_receipts_removed,
        "overflow_receipts_removed":overflow_receipts_removed,
        "overflow_heads_removed":overflow_heads_removed,
        "overflow_revisions_removed":overflow_revisions_removed,
        "seed_scope_rows_only":true
    }))
}

fn read_ozmafs_receipt_capacity_headroom(
    database: &Path,
    owner: &str,
    overflow_payload_bytes: u64,
) -> Result<serde_json::Value, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open OzmaFS DB for receipt-cap headroom: {error}"))?;
    let query_u64 = |sql: &str, parameter: Option<&str>| -> Result<u64, String> {
        match parameter {
            Some(value) => connection
                .query_row(sql, [value], |row| row.get(0))
                .map_err(|error| format!("read OzmaFS receipt-cap headroom: {error}")),
            None => connection
                .query_row(sql, [], |row| row.get(0))
                .map_err(|error| format!("read OzmaFS receipt-cap headroom: {error}")),
        }
    };
    let item_count_total = query_u64("SELECT count(*) FROM heads", None)?;
    let item_count_owner = query_u64("SELECT count(*) FROM heads WHERE owner=?1", Some(owner))?;
    let revision_count_total = query_u64("SELECT count(*) FROM revisions", None)?;
    let revision_count_owner =
        query_u64("SELECT count(*) FROM revisions WHERE owner=?1", Some(owner))?;
    let receipt_count_total = query_u64("SELECT count(*) FROM receipts", None)?;
    let receipt_count_owner =
        query_u64("SELECT count(*) FROM receipts WHERE owner=?1", Some(owner))?;
    let stored_payload_bytes_total = query_u64(
        "SELECT COALESCE((SELECT SUM(length(payload)) FROM revisions),0)+COALESCE((SELECT SUM(payload_bytes) FROM receipts),0)",
        None,
    )?;
    let stored_payload_bytes_owner = query_u64(
        "SELECT COALESCE((SELECT SUM(length(payload)) FROM revisions WHERE owner=?1),0)+COALESCE((SELECT SUM(payload_bytes) FROM receipts WHERE owner=?1),0)",
        Some(owner),
    )?;
    let page_count = query_u64("PRAGMA page_count", None)?;
    let page_size = query_u64("PRAGMA page_size", None)?;
    let mut physical_database_bytes = 0u64;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = database.as_os_str().to_os_string();
        name.push(suffix);
        if let Ok(metadata) = fs::metadata(Path::new(&name)) {
            physical_database_bytes = physical_database_bytes.saturating_add(metadata.len());
        }
    }
    let database_bytes = page_count
        .saturating_mul(page_size)
        .max(physical_database_bytes);
    if item_count_total >= SCM_OZMAFS_ITEM_CAPACITY
        || item_count_owner >= SCM_OZMAFS_ITEM_CAPACITY
        || revision_count_total >= SCM_OZMAFS_REVISION_CAPACITY
        || revision_count_owner >= SCM_OZMAFS_REVISION_CAPACITY
        || stored_payload_bytes_total.saturating_add(overflow_payload_bytes) >= 64 * 1024 * 1024
        || stored_payload_bytes_owner.saturating_add(overflow_payload_bytes) >= 64 * 1024 * 1024
        || database_bytes
            .saturating_add(overflow_payload_bytes)
            .saturating_add(page_size.saturating_mul(4))
            > 64 * 1024 * 1024
    {
        return Err(format!(
            "OzmaFS receipt-cap fixture crosses another quota: items={item_count_total}/{item_count_owner}, revisions={revision_count_total}/{revision_count_owner}, receipts={receipt_count_total}/{receipt_count_owner}, payload={stored_payload_bytes_total}/{stored_payload_bytes_owner}, database_bytes={database_bytes}, page_size={page_size}"
        ));
    }
    Ok(json!({
        "item_count_total":item_count_total,
        "item_count_owner":item_count_owner,
        "revision_count_total":revision_count_total,
        "revision_count_owner":revision_count_owner,
        "receipt_count_total":receipt_count_total,
        "receipt_count_owner":receipt_count_owner,
        "stored_payload_bytes_total":stored_payload_bytes_total,
        "stored_payload_bytes_owner":stored_payload_bytes_owner,
        "database_bytes":database_bytes,
        "page_size":page_size,
        "overflow_payload_bytes":overflow_payload_bytes
    }))
}

fn ozmafs_receipt_capacity_state_after_commit(
    baseline: &serde_json::Value,
    item: &str,
    payload: &serde_json::Value,
    revision: u64,
) -> serde_json::Value {
    let bytes: Vec<u8> = payload["bytes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .map(|byte| byte as u8)
        .collect();
    let digest = hex(&Sha256::digest(&bytes));
    let mut expected = baseline.clone();
    for field in [
        "item_count_total",
        "item_count_owner",
        "revision_count_total",
        "revision_count_owner",
        "max_revision",
        "payload_bytes_total",
        "payload_bytes_owner",
        "receipt_count_total",
        "receipt_count_owner",
        "receipt_payload_bytes_total",
        "receipt_payload_bytes_owner",
    ] {
        expected[field] = json!(baseline[field].as_u64().unwrap_or(0) + 1);
    }
    expected["max_revision"] = json!(revision);
    expected["payload_bytes_total"] =
        json!(baseline["payload_bytes_total"].as_u64().unwrap_or(0) + bytes.len() as u64);
    expected["payload_bytes_owner"] =
        json!(baseline["payload_bytes_owner"].as_u64().unwrap_or(0) + bytes.len() as u64);
    expected["receipt_payload_bytes_total"] = json!(
        baseline["receipt_payload_bytes_total"]
            .as_u64()
            .unwrap_or(0)
            + bytes.len() as u64
    );
    expected["receipt_payload_bytes_owner"] = json!(
        baseline["receipt_payload_bytes_owner"]
            .as_u64()
            .unwrap_or(0)
            + bytes.len() as u64
    );
    expected["overflow_item_head"] = json!({
        "item":item,
        "revision":revision,
        "digest_sha256":digest,
        "bytes_sha256":digest,
        "bytes_length":bytes.len()
    });
    expected["overflow_receipt_present"] = json!(true);
    // This digest is computed from all persisted non-seed receipts after the
    // write. The caller separately requires it to be valid and changed from
    // baseline; it cannot be derived from the baseline snapshot.
    expected
        .as_object_mut()
        .expect("receipt-cap state is an object")
        .remove("non_seed_receipts_sha256");
    expected
}

#[derive(Debug, PartialEq, Eq)]
struct WorkloadReceiptCapacitySnapshot {
    store_revision: u64,
    record_count: u64,
    receipt_count: u64,
    target_record: Option<(String, String, String, u64, String, String)>,
    original_receipt: Option<(String, Vec<u8>, u64, u64)>,
    stop_receipt: Option<(String, Vec<u8>, u64, u64)>,
    overflow_record_present: bool,
    overflow_receipt_present: bool,
}

const WORKLOAD_RECEIPT_SEED_PREFIX: &str = "scm-stop-reserve-seed-";

fn seed_workload_receipts_to_capacity(
    database: &Path,
    owner: &str,
    app_instance: &str,
    session: &str,
    workload_id: &str,
    artifact_digest: &str,
    original_submit_request_id: &str,
) -> Result<WorkloadReceiptCapacitySeed, String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open workload journal while SCM is stopped: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin stopped-service workload receipt seed: {error}"))?;
    let integrity: String = transaction
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|error| format!("check workload journal before receipt seed: {error}"))?;
    if integrity != "ok" {
        return Err(format!(
            "workload journal integrity failed before receipt seed: {integrity}"
        ));
    }
    let (store_revision, record_count, receipt_count): (i64, i64, i64) = transaction
        .query_row(
            "SELECT store_revision, (SELECT count(*) FROM workload_records), (SELECT count(*) FROM workload_receipts) FROM workload_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| format!("read workload journal head before receipt seed: {error}"))?;
    if store_revision <= 0
        || record_count < 0
        || receipt_count < 0
        || receipt_count as u64 >= WORKLOAD_RECEIPT_CAPACITY
    {
        return Err(format!(
            "workload receipt table is not seedable: store_revision={store_revision}, records={record_count}, receipts={receipt_count}"
        ));
    }
    let target_record: Option<(String, String, String, i64, String, String, String)> = transaction
        .query_row(
            "SELECT owner,app_instance,session_id,workload_revision,desired_phase,observation,artifact_digest FROM workload_records WHERE workload_id=?1",
            [workload_id],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?)),
        )
        .optional()
        .map_err(|error| format!("read lifecycle-ping record before receipt seed: {error}"))?;
    let record = target_record
        .as_ref()
        .ok_or("committed lifecycle-ping record is missing before cap seed")?;
    if record.0 != owner
        || record.1 != app_instance
        || record.2 != session
        || record.3 != 2
        || record.4 != "stopped"
        || !matches!(record.5.as_str(), "stopped" | "lost")
        || record.6 != artifact_digest
    {
        return Err(format!(
            "committed lifecycle-ping record changed before cap seed: {target_record:?}"
        ));
    }
    let original_record_observation = record.5.clone();
    let original_receipt: Option<(String, Vec<u8>, i64, i64)> = transaction
        .query_row(
            "SELECT operation,request_hash,store_revision,workload_revision FROM workload_receipts WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND request_id=?4",
            params![owner, app_instance, session, original_submit_request_id],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        )
        .optional()
        .map_err(|error| format!("read original lifecycle-ping Submit receipt before seed: {error}"))?;
    let (original_operation, original_hash, original_store, original_workload) =
        original_receipt
            .ok_or("committed lifecycle-ping Submit receipt is missing before cap seed")?;
    if original_operation != "submit"
        || original_hash.len() != 32
        || original_store != 1
        || original_workload != 1
    {
        return Err(format!(
            "original lifecycle-ping Submit receipt has unexpected contents: operation={original_operation}, hash_len={}, store={original_store}, workload={original_workload}",
            original_hash.len()
        ));
    }

    let mut receipt_count_added = 0_u64;
    let missing = WORKLOAD_RECEIPT_CAPACITY - receipt_count as u64;
    for index in 0..missing {
        let request_id = format!("{WORKLOAD_RECEIPT_SEED_PREFIX}{index:04}");
        let seed_material =
            format!("ozmaos-scm-workload-stop-reserve-v1:{owner}:{app_instance}:{session}:{index}");
        let hash = Sha256::digest(seed_material.as_bytes());
        let inserted = transaction
            .execute(
                "INSERT INTO workload_receipts(owner,app_instance,session_id,request_id,operation,request_hash,store_revision,workload_revision) VALUES(?1,?2,?3,?4,'submit',?5,?6,1)",
                params![owner, app_instance, session, request_id, hash.as_slice(), store_revision],
            )
            .map_err(|error| format!("insert same-scope workload receipt seed row: {error}"))?;
        receipt_count_added += inserted as u64;
    }
    let receipt_count_at_capacity: i64 = transaction
        .query_row("SELECT count(*) FROM workload_receipts", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("count workload receipts after seed: {error}"))?;
    let record_count_after: i64 = transaction
        .query_row("SELECT count(*) FROM workload_records", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("count workload records after seed: {error}"))?;
    let original_after: (String, Vec<u8>, i64, i64) = transaction
        .query_row(
            "SELECT operation,request_hash,store_revision,workload_revision FROM workload_receipts WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND request_id=?4",
            params![owner, app_instance, session, original_submit_request_id],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        )
        .map_err(|error| format!("verify original Submit receipt after cap seed: {error}"))?;
    if receipt_count_at_capacity != WORKLOAD_RECEIPT_CAPACITY as i64
        || receipt_count_added != missing
        || record_count_after != record_count
        || original_after
            != (
                original_operation,
                original_hash.clone(),
                original_store,
                original_workload,
            )
    {
        return Err(format!(
            "workload cap seed failed its preservation checks: receipts={receipt_count_at_capacity}, added={receipt_count_added}, records={record_count}->{record_count_after}"
        ));
    }
    transaction
        .commit()
        .map_err(|error| format!("commit workload receipt cap seed: {error}"))?;
    drop(connection);
    Ok(WorkloadReceiptCapacitySeed {
        receipt_count_before: receipt_count as u64,
        receipt_count_added,
        receipt_count_at_capacity: receipt_count_at_capacity as u64,
        record_count_before: record_count as u64,
        store_revision: store_revision as u64,
        original_submit_store_revision: original_store as u64,
        original_submit_workload_revision: original_workload as u64,
        original_submit_hash_sha256: hex(&original_hash),
        original_record_observation,
    })
}

fn query_workload_capacity_snapshot(
    database: &Path,
    owner: &str,
    app_instance: &str,
    session: &str,
    workload_id: &str,
    original_submit_request_id: &str,
    stop_request_id: &str,
    overflow_request_id: &str,
) -> Result<WorkloadReceiptCapacitySnapshot, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open workload database for receipt-cap readback: {error}"))?;
    let (store_revision, record_count, receipt_count): (u64, u64, u64) = connection
        .query_row(
            "SELECT store_revision, (SELECT count(*) FROM workload_records), (SELECT count(*) FROM workload_receipts) FROM workload_meta WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        )
        .map_err(|error| format!("read workload capacity snapshot: {error}"))?;
    let target_record = connection
        .query_row(
            "SELECT owner,app_instance,session_id,workload_revision,desired_phase,observation FROM workload_records WHERE workload_id=?1",
            [workload_id],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get::<_, i64>(3)? as u64,row.get(4)?,row.get(5)?)),
        )
        .optional()
        .map_err(|error| format!("read stopped workload record at receipt capacity: {error}"))?;
    let read_receipt = |request_id: &str| -> Result<Option<(String, Vec<u8>, u64, u64)>, String> {
        connection
            .query_row(
                "SELECT operation,request_hash,store_revision,workload_revision FROM workload_receipts WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND request_id=?4",
                params![owner, app_instance, session, request_id],
                |row| Ok((row.get(0)?,row.get(1)?,row.get::<_, i64>(2)? as u64,row.get::<_, i64>(3)? as u64)),
            )
            .optional()
            .map_err(|error| format!("read workload receipt at capacity: {error}"))
    };
    let overflow_record_present = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM workload_records WHERE workload_id='lifecycle-stop-cap-overflow')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("check rejected workload record presence: {error}"))?;
    let overflow_receipt_present = if overflow_request_id.is_empty() {
        false
    } else {
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM workload_receipts WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND request_id=?4)",
                params![owner, app_instance, session, overflow_request_id],
                |row| row.get(0),
            )
            .map_err(|error| format!("check rejected workload receipt presence: {error}"))?
    };
    Ok(WorkloadReceiptCapacitySnapshot {
        store_revision,
        record_count,
        receipt_count,
        target_record,
        original_receipt: read_receipt(original_submit_request_id)?,
        stop_receipt: read_receipt(stop_request_id)?,
        overflow_record_present,
        overflow_receipt_present,
    })
}

fn remove_workload_receipt_seeds(
    database: &Path,
    owner: &str,
    app_instance: &str,
    session: &str,
) -> Result<u64, String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open workload journal to remove receipt seed rows: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin workload receipt seed cleanup: {error}"))?;
    let removed = transaction
        .execute(
            "DELETE FROM workload_receipts WHERE owner=?1 AND app_instance=?2 AND session_id=?3 AND request_id LIKE ?4",
            params![owner, app_instance, session, format!("{WORKLOAD_RECEIPT_SEED_PREFIX}%")],
        )
        .map_err(|error| format!("remove temporary workload receipt seeds: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("commit workload receipt seed cleanup: {error}"))?;
    drop(connection);
    Ok(removed as u64)
}

fn count_trace_marker(path: &Path, marker: &str) -> Result<u64, String> {
    let trace = fs::read_to_string(path)
        .map_err(|error| format!("read workload trace marker count: {error}"))?;
    Ok(trace.lines().filter(|line| *line == marker).count() as u64)
}

fn seed_settings_receipts_to_capacity(
    database: &Path,
    app_id: &str,
    namespace: &str,
    app_instance: &str,
    original_request_id: &str,
    pid_before_seed: u32,
) -> Result<SettingsReceiptCapacitySeed, String> {
    let mut connection = Connection::open(database)
        .map_err(|error| format!("open Settings database to seed receipt cap: {error}"))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin Settings receipt-cap seed transaction: {error}"))?;
    let receipt_count_before: u64 = transaction
        .query_row(
            "SELECT count(*) FROM private_settings_receipts",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("count Settings receipts before cap seed: {error}"))?;
    if receipt_count_before >= SETTINGS_RECEIPT_CAPACITY {
        return Err(format!(
            "Settings receipt table already at/over cap before seed: {receipt_count_before}"
        ));
    }

    let original_receipt: Option<(String, String, String, i64, i64)> = transaction
        .query_row(
            "SELECT app_instance,key,value_json,expected_revision,revision \
             FROM private_settings_receipts \
             WHERE app_id=?1 AND namespace=?2 AND request_id=?3",
            params![app_id, namespace, original_request_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()
        .map_err(|error| format!("read original Settings receipt before cap seed: {error}"))?;
    if original_receipt.as_ref()
        != Some(&(
            app_instance.to_owned(),
            "lifecycle/theme".to_owned(),
            "\"blue\"".to_owned(),
            0,
            1,
        ))
    {
        return Err(format!(
            "original Settings receipt was not intact before cap seed: {original_receipt:?}"
        ));
    }

    let mut receipt_count_added = 0_u64;
    for index in 0..(SETTINGS_RECEIPT_CAPACITY * 4) {
        if receipt_count_before + receipt_count_added >= SETTINGS_RECEIPT_CAPACITY {
            break;
        }
        let seed_material = format!("ozmaos-scm-settings-receipt-cap-v1:{index}");
        let request_id = hex(&Sha256::digest(seed_material.as_bytes()));
        let inserted = transaction
            .execute(
                "INSERT OR IGNORE INTO private_settings_receipts( \
                   app_id,namespace,request_id,app_instance,key,value_json,expected_revision,revision \
                 ) VALUES(?1,?2,?3,?4,'scm-cap-fixture','null',0,1)",
                params![app_id, namespace, request_id, app_instance],
            )
            .map_err(|error| format!("seed Settings receipt at capacity: {error}"))?;
        receipt_count_added += inserted as u64;
    }
    let receipt_count_at_capacity: u64 = transaction
        .query_row(
            "SELECT count(*) FROM private_settings_receipts",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("count Settings receipts after cap seed: {error}"))?;
    if receipt_count_at_capacity != SETTINGS_RECEIPT_CAPACITY {
        return Err(format!(
            "Settings receipt-cap seed reached {receipt_count_at_capacity}, expected {SETTINGS_RECEIPT_CAPACITY}"
        ));
    }
    transaction
        .commit()
        .map_err(|error| format!("commit Settings receipt-cap seed: {error}"))?;
    drop(connection);
    Ok(SettingsReceiptCapacitySeed {
        receipt_count_before,
        receipt_count_added,
        receipt_count_at_capacity,
        pid_before_seed,
    })
}

fn read_settings_receipt_capacity_state(
    database: &Path,
    app_id: &str,
    namespace: &str,
    setting_key: &str,
    original_request_id: &str,
    overflow_request_id: &str,
) -> Result<SettingsReceiptCapacityState, String> {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("open Settings database for cap readback: {error}"))?;
    let (setting_revision, setting_value): (u64, String) = connection
        .query_row(
            "SELECT revision,value_json FROM private_settings \
             WHERE app_id=?1 AND namespace=?2 AND key=?3",
            params![app_id, namespace, setting_key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| format!("read Settings value after cap denial: {error}"))?;
    let receipt_count: u64 = connection
        .query_row(
            "SELECT count(*) FROM private_settings_receipts",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("count Settings receipts after cap denial: {error}"))?;
    let receipt_present = |request_id: &str| -> Result<bool, String> {
        connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM private_settings_receipts \
                 WHERE app_id=?1 AND namespace=?2 AND request_id=?3)",
                params![app_id, namespace, request_id],
                |row| row.get(0),
            )
            .map_err(|error| format!("read Settings receipt presence after cap denial: {error}"))
    };
    Ok(SettingsReceiptCapacityState {
        setting_revision,
        setting_value,
        receipt_count,
        original_receipt_present: receipt_present(original_request_id)?,
        overflow_receipt_present: receipt_present(overflow_request_id)?,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct OzmafsEffectSnapshot {
    item_revision: Option<u64>,
    receipt_present: bool,
    global_revision_count: u64,
    global_revision_max: u64,
}

fn query_ozmafs_effects(
    connection: &Connection,
    owner: &str,
    item: &str,
    request_id: &str,
) -> Result<OzmafsEffectSnapshot, String> {
    let item_revision = connection
        .query_row(
            "SELECT revision FROM heads WHERE owner=?1 AND item=?2",
            rusqlite::params![owner, item],
            |row| row.get::<_, u64>(0),
        )
        .optional()
        .map_err(|error| format!("query OzmaFS head revision: {error}"))?;
    let receipt_present = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM receipts WHERE owner=?1 AND request_id=?2)",
            rusqlite::params![owner, request_id],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|error| format!("query OzmaFS receipt: {error}"))?;
    let (global_revision_count, global_revision_max) = connection
        .query_row(
            "SELECT count(*), coalesce(max(revision),0) FROM revisions",
            [],
            |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
        )
        .map_err(|error| format!("query OzmaFS global revision count and maximum: {error}"))?;
    Ok(OzmafsEffectSnapshot {
        item_revision,
        receipt_present,
        global_revision_count,
        global_revision_max,
    })
}

fn is_peer_authorization_transport_denial(error: &str) -> bool {
    error.contains("request write failed:") || error.contains("response header read failed:")
}

fn seed_log_schema_v1(database_path: &Path) -> Result<(i64, i64, u64, u64), String> {
    let mut connection = Connection::open(database_path)
        .map_err(|error| format!("open log database for v1 migration fixture: {error}"))?;
    let version_before: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| format!("read log database schema before v1 fixture: {error}"))?;
    let legacy_receipts_before: u64 = connection
        .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
        .map_err(|error| format!("count log receipts before v1 fixture: {error}"))?;
    let sequenced_table_exists: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='log_sequenced_receipts')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("check v2 log table before v1 fixture: {error}"))?;
    let sequenced_receipts: u64 = connection
        .query_row("SELECT count(*) FROM log_sequenced_receipts", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("count sequenced log receipts before v1 fixture: {error}"))?;
    if version_before != 2
        || legacy_receipts_before == 0
        || !sequenced_table_exists
        || sequenced_receipts != 0
    {
        return Err(format!(
            "log database is not a v2 migration fixture: version={version_before}, legacy_receipts={legacy_receipts_before}, sequenced_table={sequenced_table_exists}, sequenced_receipts={sequenced_receipts}"
        ));
    }

    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("begin log schema v1 fixture transaction: {error}"))?;
    transaction
        .execute_batch("DROP TABLE log_sequenced_receipts")
        .map_err(|error| format!("drop v2 sequenced log table for v1 fixture: {error}"))?;
    transaction
        .pragma_update(None, "user_version", 1)
        .map_err(|error| format!("set legacy log schema version: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("commit legacy log schema fixture: {error}"))?;

    let version_seeded: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| format!("read seeded legacy log schema version: {error}"))?;
    let legacy_receipts_after: u64 = connection
        .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
        .map_err(|error| format!("count log receipts after v1 fixture: {error}"))?;
    let sequenced_table_absent: bool = connection
        .query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='log_sequenced_receipts')",
            [],
            |row| row.get(0),
        )
        .map_err(|error| format!("verify v1 log schema fixture: {error}"))?;
    if version_seeded != 1
        || legacy_receipts_after != legacy_receipts_before
        || !sequenced_table_absent
    {
        return Err(format!(
            "legacy log schema fixture did not preserve receipt rows: version={version_seeded}, receipts_before={legacy_receipts_before}, receipts_after={legacy_receipts_after}, sequenced_table_absent={sequenced_table_absent}"
        ));
    }
    Ok((
        version_before,
        version_seeded,
        legacy_receipts_before,
        legacy_receipts_after,
    ))
}

fn query_log_schema_version(database_path: &Path) -> Result<i64, String> {
    let connection =
        Connection::open_with_flags(database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open log database to read schema version: {error}"))?;
    connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| format!("read log database schema version: {error}"))
}

fn seed_legacy_log_receipt_cap(
    database_path: &Path,
    owner: &str,
    app_instance: &str,
) -> Result<(u64, u64), String> {
    const HISTORY_STREAM: &str = "legacy-cap-history";
    const DEFAULT_RETENTION: i64 = 256;

    let mut connection = Connection::open(database_path)
        .map_err(|error| format!("open logs database to seed legacy cap: {error}"))?;
    let before: u64 = connection
        .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
        .map_err(|error| format!("count legacy log receipts before cap seed: {error}"))?;
    if before == 0 || before >= LEGACY_LOG_RECEIPT_CAP as u64 {
        return Err(format!(
            "unexpected legacy receipt count before cap seed: {before}"
        ));
    }
    let fill_count = LEGACY_LOG_RECEIPT_CAP as u64 - before;
    let first_retained = fill_count.saturating_sub(DEFAULT_RETENTION as u64 - 1);
    let last_sequence = i64::try_from(fill_count)
        .map_err(|_| "legacy cap seed count does not fit SQLite INTEGER")?;
    let first_retained_sql = i64::try_from(first_retained)
        .map_err(|_| "first retained log sequence does not fit SQLite INTEGER")?;
    let transaction = connection
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|error| format!("begin legacy log cap seed transaction: {error}"))?;
    transaction
        .execute(
            "INSERT INTO log_streams(owner,app_instance,stream,next_sequence,first_available_sequence) VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![owner, app_instance, HISTORY_STREAM, last_sequence + 1, first_retained_sql],
        )
        .map_err(|error| format!("insert history stream for legacy log cap: {error}"))?;
    for sequence in 1..=fill_count {
        let request_id = format!("legacy-cap-{sequence:04}");
        let payload = [(sequence % 251) as u8];
        let digest = hex(&Sha256::digest(payload));
        let fingerprint = legacy_log_append_fingerprint(
            owner,
            app_instance,
            HISTORY_STREAM,
            &request_id,
            &payload,
        );
        transaction
            .execute(
                "INSERT INTO log_receipts(owner,app_instance,stream,request_id,fingerprint,sequence,digest) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![owner, app_instance, HISTORY_STREAM, request_id, fingerprint.as_slice(), sequence, digest],
            )
            .map_err(|error| format!("insert legacy log cap receipt {sequence}: {error}"))?;
        if sequence >= first_retained {
            transaction
                .execute(
                    "INSERT INTO log_records(owner,app_instance,stream,sequence,digest,payload) VALUES(?1,?2,?3,?4,?5,?6)",
                    rusqlite::params![owner, app_instance, HISTORY_STREAM, sequence, digest, payload.as_slice()],
                )
                .map_err(|error| format!("insert retained legacy log record {sequence}: {error}"))?;
        }
    }
    transaction
        .execute(
            "DELETE FROM log_rate_events WHERE owner=?1 AND app_instance=?2",
            rusqlite::params![owner, app_instance],
        )
        .map_err(|error| format!("expire log rate window for cap transition: {error}"))?;
    transaction
        .commit()
        .map_err(|error| format!("commit legacy log cap seed: {error}"))?;
    drop(connection);

    let after = query_log_receipt_counts(database_path)?.0;
    if after != LEGACY_LOG_RECEIPT_CAP as u64 {
        return Err(format!(
            "legacy receipt cap seed produced {after} rows, expected {LEGACY_LOG_RECEIPT_CAP}"
        ));
    }
    Ok((before, after))
}

fn query_log_receipt_counts(database_path: &Path) -> Result<(u64, u64), String> {
    let connection =
        Connection::open_with_flags(database_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| format!("open logs database to read receipt counts: {error}"))?;
    let legacy: u64 = connection
        .query_row("SELECT count(*) FROM log_receipts", [], |row| row.get(0))
        .map_err(|error| format!("count legacy log receipts: {error}"))?;
    let sequenced: u64 = connection
        .query_row("SELECT count(*) FROM log_sequenced_receipts", [], |row| {
            row.get(0)
        })
        .map_err(|error| format!("count sequenced log receipts: {error}"))?;
    Ok((legacy, sequenced))
}

fn legacy_log_append_fingerprint(
    owner: &str,
    app_instance: &str,
    stream: &str,
    request_id: &str,
    payload: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"ozmaos-windows-log-append-v1\0");
    for part in [owner, app_instance, stream, request_id] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.update((payload.len() as u64).to_be_bytes());
    digest.update(payload);
    digest.finalize().into()
}

fn pipe_request_with_workload_trace(
    fixture: &Fixture,
    stage: &str,
    operation_name: &str,
    payload: Value,
) -> Result<Value, String> {
    pipe_request(&fixture.pipe_name, operation_name, payload).map_err(|error| {
        let get_trace = read_trace_tail(fixture.root.join("state/workload.get-trace"));
        let submit_trace = read_trace_tail(fixture.root.join("state/workload.submit-trace"));
        let startup_trace = read_trace_tail(fixture.root.join("state/workload.startup-trace"));
        let status = query_status(&fixture.service_name)
            .map(|status| format!("{status:?}"))
            .unwrap_or_else(|status_error| format!("unavailable: {status_error}"));
        format!(
            "stage={stage}: {error}; workload get trace tail: {get_trace:?}; workload submit trace tail: {submit_trace:?}; service startup trace tail: {startup_trace:?}; SCM status: {status}"
        )
    })
}

fn retry_idempotent_pipe_request(
    pipe_name: &str,
    operation_name: &str,
    payload: Value,
    timeout: Duration,
) -> Result<Value, String> {
    retry_idempotent_pipe_request_with_attempts(pipe_name, operation_name, payload, timeout)
        .map(|(response, _attempts)| response)
}

fn retry_idempotent_pipe_request_with_attempts(
    pipe_name: &str,
    operation_name: &str,
    payload: Value,
    timeout: Duration,
) -> Result<(Value, usize), String> {
    retry_idempotent_pipe_exchange(timeout, || {
        pipe_request(pipe_name, operation_name, payload.clone())
    })
}

fn retry_idempotent_pipe_exchange<F>(
    timeout: Duration,
    mut exchange: F,
) -> Result<(Value, usize), String>
where
    F: FnMut() -> Result<Value, String>,
{
    let deadline = Instant::now() + timeout;
    let mut last_error = "no pipe attempt completed".to_owned();
    let mut attempts = 0usize;
    while Instant::now() < deadline {
        attempts += 1;
        match exchange() {
            Ok(response) => return Ok((response, attempts)),
            Err(error) if is_retryable_pipe_transport_error(&error) => last_error = error,
            Err(error) => return Err(error),
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "idempotent pipe exchange did not receive a successful response within {timeout:?} after {attempts} attempts: {last_error}"
    ))
}

fn is_retryable_pipe_transport_error(error: &str) -> bool {
    [
        "open service named pipe:",
        "timed out waiting for service named pipe",
        "request write failed:",
        "response header read failed:",
        "response body read failed:",
    ]
    .iter()
    .any(|marker| error.contains(marker))
}

#[test]
fn idempotent_pipe_retry_counts_transport_retries_and_stops_on_broker_errors() {
    let request_id = request_id_for(
        "settings_put",
        &json!({"key":"lifecycle/theme","value":"blue","expected_revision":0}),
    )
    .unwrap();
    let mut calls = 0usize;
    let (receipt, attempts) = retry_idempotent_pipe_exchange(Duration::from_secs(2), || {
        calls += 1;
        if calls == 1 {
            Err("settings_put response header read failed: No process is on the other end".into())
        } else {
            Ok(json!({"request_id":request_id,"revision":1}))
        }
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(calls, 2);
    assert_eq!(receipt["request_id"], request_id);

    let mut calls = 0usize;
    let error = retry_idempotent_pipe_exchange(Duration::from_secs(2), || {
        calls += 1;
        Err("pipe operation settings_put failed: {\"Err\":\"conflict\"}".into())
    })
    .unwrap_err();
    assert_eq!(calls, 1, "broker errors must not be retried");
    assert!(error.contains("conflict"));
}

fn wait_for_setting_value(
    pipe_name: &str,
    key: &str,
    expected_value: &str,
    timeout: Duration,
) -> Result<Value, String> {
    let deadline = Instant::now() + timeout;
    let mut last = "no SettingsGet response".to_owned();
    while Instant::now() < deadline {
        match pipe_request(pipe_name, "settings_get", json!({"key":key})) {
            Ok(response) if response["value"] == expected_value && response["revision"] == 1 => {
                return Ok(response);
            }
            Ok(response) => last = format!("unexpected SettingsGet response: {response}"),
            Err(error) => last = error,
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "service pipe did not return the persisted readiness setting within {timeout:?}: {last}"
    ))
}

fn read_trace_tail(path: impl AsRef<Path>) -> String {
    const MAX_TRACE_TAIL_BYTES: usize = 16 * 1024;
    match fs::read(path) {
        Ok(bytes) => {
            let start = bytes.len().saturating_sub(MAX_TRACE_TAIL_BYTES);
            let prefix = if start == 0 {
                ""
            } else {
                "[earlier trace omitted] "
            };
            format!("{prefix}{}", String::from_utf8_lossy(&bytes[start..]))
        }
        Err(error) => format!("unavailable: {error}"),
    }
}

fn relevant_ace_trace_lines(trace: &str) -> Vec<String> {
    trace
        .lines()
        .filter(|line| {
            line.contains("ace-journal")
                || line.contains("ace-readback")
                || line.contains("window-station=")
        })
        .map(str::to_owned)
        .collect()
}

fn trace_object_after_marker(trace: &str, marker: &str) -> Option<String> {
    trace
        .lines()
        .find(|line| line.contains(marker))?
        .split_once(":object=")
        .map(|(_, name)| name.to_owned())
}

fn wait_workload_phase(
    pipe_name: &str,
    workload_id: &str,
    desired_phase: &str,
    observed_phase: &str,
    timeout: Duration,
) -> Result<Value, String> {
    let deadline = Instant::now() + timeout;
    let mut last = Value::Null;
    let mut last_error = None;
    while Instant::now() < deadline {
        match pipe_request(
            pipe_name,
            "workload_get",
            json!({"workload_id":workload_id}),
        ) {
            Ok(response) => {
                if response["desired"]["phase"] == desired_phase
                    && response["observed"]["phase"] == observed_phase
                {
                    return Ok(response);
                }
                last = response;
            }
            Err(error) => last_error = Some(error),
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!(
        "workload did not reach desired={desired_phase}, observed={observed_phase}: last_response={last}, last_error={last_error:?}"
    ))
}

fn wait_workload_descendant(parent_pid: u32, timeout: Duration) -> Result<(u32, Handle), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            let snapshot_error = format!(
                "CreateToolhelp32Snapshot failed: {}",
                last_error("snapshot workload descendant processes")
            );
            thread::sleep(Duration::from_millis(100));
            if Instant::now() >= deadline {
                return Err(format!("{snapshot_error}; parent PID {parent_pid}"));
            }
            continue;
        }
        let _snapshot = Handle(snapshot);
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        let mut matches = Vec::new();
        let snapshot_status = if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
            loop {
                let name_end = entry
                    .szExeFile
                    .iter()
                    .position(|unit| *unit == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);
                if name.eq_ignore_ascii_case("workload-fixture.exe") {
                    let direct_child = entry.th32ParentProcessID == parent_pid;
                    if !direct_child {
                        matches.push(format!(
                            "candidate pid={} parent={} expected_parent={parent_pid} name={name} direct_child=false",
                            entry.th32ProcessID, entry.th32ParentProcessID
                        ));
                    } else {
                        // Waiting is the only operation needed after discovery.
                        // PROCESS_QUERY_LIMITED_INFORMATION can be denied by the
                        // restricted workload token's process DACL even when the
                        // caller is allowed to wait on the process object.
                        let process = unsafe { OpenProcess(SYNCHRONIZE, 0, entry.th32ProcessID) };
                        if !process.is_null() {
                            matches.push(format!(
                                "pid={} parent={} name={name} OpenProcess(SYNCHRONIZE)=ok",
                                entry.th32ProcessID, entry.th32ParentProcessID
                            ));
                            found = Some((entry.th32ProcessID, Handle(process)));
                            break;
                        } else {
                            matches.push(format!(
                                "pid={} parent={} name={name} OpenProcess(SYNCHRONIZE) failed: {}",
                                entry.th32ProcessID,
                                entry.th32ParentProcessID,
                                last_error("open workload descendant for wait")
                            ));
                        }
                    }
                }
                if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                    break;
                }
            }
            "process snapshot enumerated successfully".to_owned()
        } else {
            format!(
                "Process32FirstW failed: {}",
                last_error("enumerate workload descendant processes")
            )
        };
        if let Some(found) = found {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            let exit_code = process_exit_code(parent_pid)
                .map(|code| format!("0x{code:08x}"))
                .unwrap_or_else(|| "unavailable".to_owned());
            return Err(format!(
                "workload PID {parent_pid} did not expose a waitable live fixture descendant within {timeout:?}; root exit code={exit_code}; last_snapshot={snapshot_status}; matching_children={matches:?}"
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn process_exit_code(pid: u32) -> Option<u32> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let mut exit_code = 0;
    (unsafe { GetExitCodeProcess(process.0, &mut exit_code) } != 0).then_some(exit_code)
}

fn request_id_for(operation_name: &str, payload: &Value) -> Result<String, String> {
    Ok(hex(&Sha256::digest(
        serde_json::to_vec(&(operation_name, payload)).map_err(|error| error.to_string())?,
    )))
}

fn connect_pipe(pipe_name: &str, timeout: Duration) -> Result<HANDLE, String> {
    let wide = pipe_name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    let deadline = Instant::now() + timeout;
    loop {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0x8000_0000 | 0x4000_0000,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(handle);
        }
        let error = unsafe { GetLastError() };
        if error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY {
            return Err(last_error("open service named pipe"));
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for service named pipe".into());
        }
        unsafe { WaitNamedPipeW(wide.as_ptr(), 100) };
        thread::sleep(Duration::from_millis(25));
    }
}

fn write_all(pipe: HANDLE, mut bytes: &[u8]) -> Result<(), String> {
    while !bytes.is_empty() {
        let mut written = 0;
        if unsafe {
            WriteFile(
                pipe,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                null_mut(),
            )
        } == 0
        {
            return Err(last_error("write named pipe frame"));
        }
        if written == 0 {
            return Err("named pipe write made no progress".into());
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

fn read_exact(pipe: HANDLE, bytes: &mut [u8]) -> Result<(), String> {
    let mut offset = 0;
    while offset < bytes.len() {
        let mut read = 0;
        if unsafe {
            ReadFile(
                pipe,
                bytes[offset..].as_mut_ptr(),
                (bytes.len() - offset) as u32,
                &mut read,
                null_mut(),
            )
        } == 0
        {
            return Err(last_error("read named pipe frame"));
        }
        if read == 0 {
            return Err("named pipe closed before frame completed".into());
        }
        offset += read as usize;
    }
    Ok(())
}

struct ClientIdentity {
    pid: u32,
    created: u64,
    sid: Vec<u8>,
    image: String,
}

fn current_peer() -> Result<ClientIdentity, String> {
    let process = unsafe { GetCurrentProcess() };
    let pid = unsafe { GetCurrentProcessId() };
    let mut creation = unsafe { std::mem::zeroed() };
    let mut exit = unsafe { std::mem::zeroed() };
    let mut kernel = unsafe { std::mem::zeroed() };
    let mut user = unsafe { std::mem::zeroed() };
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(last_error("query client process creation time"));
    }
    let created = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    let mut token = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("open client process token"));
    }
    let _token_guard = Handle(token);
    let mut needed = 0;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(last_error("size client token user SID"));
    }
    let mut storage = vec![0u64; needed.div_ceil(8) as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error("read client token user SID"));
    }
    let token_user = unsafe { &*(storage.as_ptr().cast::<TOKEN_USER>()) };
    let sid_len = unsafe { GetLengthSid(token_user.User.Sid) } as usize;
    if sid_len == 0 {
        return Err("client token user SID was empty".into());
    }
    let sid =
        unsafe { std::slice::from_raw_parts(token_user.User.Sid.cast::<u8>(), sid_len) }.to_vec();
    let image = process_image(process)?;
    Ok(ClientIdentity {
        pid,
        created,
        sid,
        image,
    })
}

fn process_image(process: HANDLE) -> Result<String, String> {
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) } == 0 {
        return Err(last_error("query process image path"));
    }
    Ok(String::from_utf16_lossy(&buffer[..length as usize]))
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn last_error(operation: &str) -> String {
    format!(
        "{operation}: {}",
        io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
    )
}

fn sid_to_sddl(sid: &[u8]) -> Result<String, String> {
    let _ = sid;
    // PowerShell resolves the current user SID only after the service starts;
    // a compact SDDL SID encoder is used here to bind the client ACE exactly.
    sid_string(sid)
}

fn sid_string(sid: &[u8]) -> Result<String, String> {
    if sid.len() < 8 || sid[0] != 1 {
        return Err("invalid client SID".into());
    }
    let count = sid[1] as usize;
    if sid.len() != 8 + count * 4 {
        return Err("invalid client SID size".into());
    }
    let authority = sid[2..8]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut result = format!("S-{}-{}", sid[0], authority);
    for index in 0..count {
        let start = 8 + index * 4;
        let value = u32::from_le_bytes(sid[start..start + 4].try_into().unwrap());
        result.push_str(&format!("-{value}"));
    }
    Ok(result)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 15) as usize] as char);
    }
    result
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    Ok(hex(&Sha256::digest(bytes)))
}

fn sha256_normalized_text(bytes: &[u8]) -> String {
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' {
            normalized.push(b'\n');
            index += usize::from(bytes.get(index + 1) == Some(&b'\n')) + 1;
        } else {
            normalized.push(bytes[index]);
            index += 1;
        }
    }
    hex(&Sha256::digest(normalized))
}

fn expect_revision(value: &Value, revision: u64, operation: &str) -> Result<(), String> {
    if value["revision"] == revision || value["revision"].is_null() && revision == 0 {
        Ok(())
    } else {
        Err(format!(
            "{operation} returned an unexpected receipt: {value}"
        ))
    }
}

fn expect_request_id(value: &Value, operation: &str, payload: &Value) -> Result<(), String> {
    let expected = request_id_for(operation, payload)?;
    if value["request_id"] == expected {
        Ok(())
    } else {
        Err(format!(
            "{operation} receipt request id did not match: {value}"
        ))
    }
}

fn expect_item_outcome(value: &Value) -> Result<(), String> {
    if value["outcome"] == "committed" {
        Ok(())
    } else {
        Err(format!(
            "OzmaFsPut did not report committed outcome: {value}"
        ))
    }
}

fn windows_os_build() -> Result<String, String> {
    let mut command = Command::new("pwsh");
    command.args(["-NoProfile", "-Command", "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture | ConvertTo-Json -Compress"]);
    let output = output_bounded(
        command,
        "PowerShell OS metadata query",
        Duration::from_secs(30),
    )?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn write_report(evidence: &Evidence, failure: Option<&String>) -> Result<(), String> {
    let report_path = std::env::var_os("OZMA_WINDOWS_SERVICE_REPORT")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("RUNNER_TEMP")
                .map(|dir| PathBuf::from(dir).join("ozmaos-windows-service-scm.json"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("ozmaos-windows-service-scm.json"));
    if let Some(parent) = report_path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let report = json!({
        "schema_version":2,
        "evidence_level":"native-windows-scm-integration",
        "qualified":false,
        "qualification":"none",
        "commit_sha":std::env::var("GITHUB_SHA").ok(),
        "run_id":std::env::var("GITHUB_RUN_ID").ok(),
        "run_attempt":std::env::var("GITHUB_RUN_ATTEMPT").ok(),
        "os_build":evidence.os_build,
        "command":"cargo test -p ozmaos-windows-host --features scm-test-failpoints --test windows_service_scm_lifecycle -- --nocapture",
        "service_name":evidence.service_name,
        "fixture_root":evidence.fixture_root,
        "service_binary_sha256":evidence.service_binary_sha256,
        "job_keeper_binary_sha256":evidence.job_keeper_binary_sha256,
        "launch_artifact_sha256":evidence.launch_artifact_sha256,
        "catalog_sha256":evidence.catalog_sha256,
        "config_sha256":evidence.config_sha256,
        "cases":evidence.cases,
        "current_stage":evidence.current_stage,
        "failure_stage":evidence.failure_stage,
        "stages":evidence.stages,
        "deferred":evidence.deferred,
        "cleanup":evidence.cleanup,
        "failure":failure,
    });
    fs::write(
        &report_path,
        serde_json::to_vec_pretty(&report).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("write report {}: {error}", report_path.display()))
}
