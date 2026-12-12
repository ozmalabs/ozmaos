//! Windows native-process provider for the 2C workload lifecycle.
//!
//! This is a development host adapter. Its immutable launch registry is
//! supplied by host policy and is deliberately separate from signed pipe
//! client catalogs. Requests select only a digest already present there.

use super::WindowsWorkloadLifecycleProviderFactory;

use ozmaos_broker_contracts::BrokerFault;
use ozmaos_core_runtime_services::{
    WorkloadBackend, WorkloadDesiredPhase, WorkloadFailureCode, WorkloadGetDesired,
    WorkloadGetObserved, WorkloadGetProvider, WorkloadGetResponse, WorkloadMutationDisposition,
    WorkloadMutationExecution, WorkloadMutationResponse, WorkloadObservedPhase,
    WorkloadRequirements, WorkloadStopProvider, WorkloadStopRequest, WorkloadSubmitProvider,
    WorkloadSubmitRequest,
};
use ozmaos_session_contracts::AppSessionContext;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess, WaitForSingleObject,
    CREATE_SUSPENDED, INFINITE, PROCESS_INFORMATION, STARTUPINFOW,
};

/// Fixed host-selected invocation for an exact artifact digest. No request
/// field can alter its image, arguments, or working directory.
#[derive(Debug, Clone)]
pub struct NativeProcessLaunch {
    pub image: PathBuf,
    pub arguments: Vec<OsString>,
    pub working_directory: Option<PathBuf>,
}

/// Host-owned exact digest -> invocation mapping. Keep this registry separate
/// from catalogs used to authenticate pipe clients.
#[derive(Debug, Clone, Default)]
pub struct NativeProcessLaunchRegistry {
    entries: BTreeMap<String, NativeProcessLaunch>,
    ambiguous_digests: BTreeSet<String>,
}

impl NativeProcessLaunchRegistry {
    pub fn new(entries: impl IntoIterator<Item = (String, NativeProcessLaunch)>) -> Self {
        let mut registry = Self::default();
        for (digest, launch) in entries {
            registry.insert(digest, launch);
        }
        registry
    }

    pub fn insert(&mut self, artifact_digest: String, launch: NativeProcessLaunch) {
        if self.ambiguous_digests.contains(&artifact_digest) {
            return;
        }
        if self.entries.remove(&artifact_digest).is_some() {
            // A duplicate trusted mapping is ambiguous, so deny this digest
            // regardless of insertion order instead of silently replacing it.
            self.ambiguous_digests.insert(artifact_digest);
        } else {
            self.entries.insert(artifact_digest, launch);
        }
    }
}

#[derive(Clone)]
pub struct WindowsWorkloadProcessManager {
    registry: Arc<NativeProcessLaunchRegistry>,
    state: Arc<Mutex<State>>,
}

impl WindowsWorkloadProcessManager {
    pub fn new(registry: NativeProcessLaunchRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            state: Arc::new(Mutex::new(State::default())),
        }
    }
}

impl WindowsWorkloadLifecycleProviderFactory for WindowsWorkloadProcessManager {
    fn get_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadGetProvider> {
        Box::new(self.clone())
    }

    fn submit_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadSubmitProvider> {
        Box::new(self.clone())
    }

    fn stop_provider_for_authorized_session(
        &self,
        _session: &super::AuthorizedWindowsSession,
    ) -> Box<dyn WorkloadStopProvider> {
        Box::new(self.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Binding {
    owner: String,
    app_instance: String,
    session: String,
}

impl TryFrom<&AppSessionContext> for Binding {
    type Error = BrokerFault;

    fn try_from(value: &AppSessionContext) -> Result<Self, Self::Error> {
        value.validate_contract().map_err(|_| BrokerFault::Denied)?;
        Ok(Self {
            owner: value.owner.clone(),
            app_instance: value.app_instance.clone(),
            session: value.session.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReplayKey {
    binding: Binding,
    request_id: String,
}

#[derive(Clone)]
struct ReplayReceipt {
    request_hash: [u8; 32],
    response: WorkloadMutationResponse,
}

#[derive(Default)]
struct State {
    store_revision: u64,
    records: BTreeMap<String, Record>,
    replay: BTreeMap<ReplayKey, ReplayReceipt>,
}

struct Record {
    binding: Binding,
    desired: WorkloadGetDesired,
    process: OwnedHandle,
    job: OwnedHandle,
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

// Windows HANDLE values are process-global kernel object handles and are safe
// to move between threads as long as ownership remains unique.
unsafe impl Send for OwnedHandle {}

impl WorkloadGetProvider for WindowsWorkloadProcessManager {
    fn get(
        &mut self,
        session: &AppSessionContext,
        workload_id: &str,
    ) -> Result<WorkloadGetResponse, BrokerFault> {
        let binding = Binding::try_from(session)?;
        let state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        let record = state
            .records
            .get(workload_id)
            .ok_or(BrokerFault::NotFound)?;
        if record.binding != binding {
            return Err(BrokerFault::NotFound);
        }
        let (phase, failure) = observe(record)?;
        Ok(WorkloadGetResponse {
            store_revision: state.store_revision,
            desired: record.desired.clone(),
            observed: WorkloadGetObserved {
                phase,
                applied_revision: (phase == WorkloadObservedPhase::Running
                    && record.desired.phase == WorkloadDesiredPhase::Running)
                    .then_some(record.desired.revision),
                failure,
            },
        })
    }
}

impl WorkloadSubmitProvider for WindowsWorkloadProcessManager {
    fn submit(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadSubmitRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault> {
        if request.backend != WorkloadBackend::NativeProcess {
            return Err(BrokerFault::Unsupported);
        }
        let binding = Binding::try_from(session)?;
        let key = replay_key(binding.clone(), request_id)?;
        let hash = request_hash("submit", request)?;
        let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        if let Some(replay) = state.replay.get(&key) {
            return replay_result(replay, hash);
        }
        if request.expected_store_revision != state.store_revision {
            return Err(BrokerFault::Conflict);
        }
        if let Some(existing) = state.records.get(&request.workload_id) {
            return Err(if existing.binding == binding {
                BrokerFault::Conflict
            } else {
                BrokerFault::NotFound
            });
        }
        let store_revision = state
            .store_revision
            .checked_add(1)
            .ok_or(BrokerFault::Unavailable)?;
        let launch = self
            .registry
            .entries
            .get(&request.artifact_digest)
            .ok_or(BrokerFault::Denied)?;
        // Keep a read handle open with write/delete sharing denied through
        // CreateProcessW to reduce path replacement races. CreateProcessW
        // accepts a path, not this file handle, so Windows does not provide a
        // cryptographic guarantee that it loads these exact hashed bytes.
        let _verified_image = verify_image_digest(launch, &request.artifact_digest)?;
        let (process, thread, job) = launch_contained(launch)?;
        // The child is now running in the configured job. Commit the record
        // only after the complete launch sequence succeeded.
        let workload_revision = 1;
        let response = mutation_response(store_revision, workload_revision, false);
        state.records.insert(
            request.workload_id.clone(),
            Record {
                binding,
                desired: WorkloadGetDesired {
                    id: request.workload_id.clone(),
                    revision: workload_revision,
                    backend: WorkloadBackend::NativeProcess,
                    phase: WorkloadDesiredPhase::Running,
                    artifact_digest: request.artifact_digest.clone(),
                    requirements: WorkloadRequirements::default(),
                    admission_reservation_id: None,
                },
                process,
                job,
            },
        );
        drop(thread);
        state.store_revision = store_revision;
        state.replay.insert(
            key,
            ReplayReceipt {
                request_hash: hash,
                response: response.clone(),
            },
        );
        Ok(response)
    }
}

impl WorkloadStopProvider for WindowsWorkloadProcessManager {
    fn stop(
        &mut self,
        session: &AppSessionContext,
        request_id: &str,
        request: &WorkloadStopRequest,
    ) -> Result<WorkloadMutationResponse, BrokerFault> {
        let binding = Binding::try_from(session)?;
        let key = replay_key(binding.clone(), request_id)?;
        let hash = request_hash("stop", request)?;
        let mut state = self.state.lock().map_err(|_| BrokerFault::Unavailable)?;
        if let Some(replay) = state.replay.get(&key) {
            return replay_result(replay, hash);
        }
        let next_store_revision = state
            .store_revision
            .checked_add(1)
            .ok_or(BrokerFault::Unavailable)?;
        let current = state
            .records
            .get(&request.workload_id)
            .ok_or(BrokerFault::NotFound)?;
        if current.binding != binding {
            return Err(BrokerFault::NotFound);
        }
        if current.desired.revision != request.expected_workload_revision {
            return Err(BrokerFault::Conflict);
        }
        let next_workload_revision = current
            .desired
            .revision
            .checked_add(1)
            .ok_or(BrokerFault::Unavailable)?;
        let record = state
            .records
            .get_mut(&request.workload_id)
            .ok_or(BrokerFault::NotFound)?;
        unsafe {
            if TerminateJobObject(record.job.0, 1) == 0 {
                return Err(BrokerFault::Unavailable);
            }
            if WaitForSingleObject(record.process.0, INFINITE) != WAIT_OBJECT_0 {
                return Err(BrokerFault::Uncertain);
            }
        }
        wait_for_job_empty(record.job.0, std::time::Duration::from_secs(30))?;
        record.desired.revision = next_workload_revision;
        record.desired.phase = WorkloadDesiredPhase::Stopped;
        let response = mutation_response(next_store_revision, next_workload_revision, false);
        state.store_revision = next_store_revision;
        state.replay.insert(
            key,
            ReplayReceipt {
                request_hash: hash,
                response: response.clone(),
            },
        );
        Ok(response)
    }
}

fn observe(
    record: &Record,
) -> Result<(WorkloadObservedPhase, Option<WorkloadFailureCode>), BrokerFault> {
    if record.desired.phase == WorkloadDesiredPhase::Stopped {
        return Ok((WorkloadObservedPhase::Stopped, None));
    }
    // A workload is observed stopped only after its entire job tree exits;
    // the leader can exit while descendants remain active. Query the job's
    // active-process count instead of relying on the Job Object wait signal,
    // which is inconsistently implemented by some Windows-compatible hosts.
    if job_active_processes(record.job.0)? == 0 {
        let mut exit_code = 0;
        if unsafe { GetExitCodeProcess(record.process.0, &mut exit_code) } == 0 {
            return Err(BrokerFault::Unavailable);
        }
        return Ok((
            WorkloadObservedPhase::Stopped,
            Some(WorkloadFailureCode::ProcessExited),
        ));
    }
    Ok((WorkloadObservedPhase::Running, None))
}

fn job_active_processes(job: HANDLE) -> Result<u32, BrokerFault> {
    let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
    let queried = unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            &mut accounting as *mut _ as *mut _,
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            null_mut(),
        )
    };
    if queried == 0 {
        Err(last_error())
    } else {
        Ok(accounting.ActiveProcesses)
    }
}

fn wait_for_job_empty(job: HANDLE, timeout: std::time::Duration) -> Result<(), BrokerFault> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if job_active_processes(job)? == 0 {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(BrokerFault::Uncertain);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn launch_contained(
    launch: &NativeProcessLaunch,
) -> Result<(OwnedHandle, OwnedHandle, OwnedHandle), BrokerFault> {
    let mut job_attributes: SECURITY_ATTRIBUTES = unsafe { zeroed() };
    job_attributes.nLength = size_of::<SECURITY_ATTRIBUTES>() as u32;
    job_attributes.bInheritHandle = 0;
    let job_handle = unsafe { CreateJobObjectW(&job_attributes, null()) };
    if job_handle.is_null() {
        return Err(last_error());
    }
    let job = OwnedHandle(job_handle);
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(last_error());
    }

    let image: Vec<u16> = launch
        .image
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut command = make_command_line(&launch.image, &launch.arguments);
    let directory: Option<Vec<u16>> = launch
        .working_directory
        .as_ref()
        .map(|path| path.as_os_str().encode_wide().chain(Some(0)).collect());
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    let created = unsafe {
        CreateProcessW(
            image.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED,
            null(),
            directory.as_ref().map_or(null(), |value| value.as_ptr()),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(last_error());
    }
    let process = OwnedHandle(info.hProcess);
    let thread = OwnedHandle(info.hThread);
    if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
        let error = unsafe { GetLastError() };
        unsafe {
            TerminateProcess(process.0, 1);
            WaitForSingleObject(process.0, INFINITE);
        }
        return Err(map_win32_error(error));
    }
    let previous_suspend_count = unsafe { ResumeThread(thread.0) };
    if previous_suspend_count != 1 {
        let result = if previous_suspend_count == u32::MAX {
            map_win32_error(unsafe { GetLastError() })
        } else {
            BrokerFault::Unavailable
        };
        if unsafe { TerminateJobObject(job.0, 1) } != 0 {
            let _ = wait_for_job_empty(job.0, std::time::Duration::from_secs(30));
        } else {
            unsafe {
                TerminateProcess(process.0, 1);
                WaitForSingleObject(process.0, INFINITE);
            }
        }
        return Err(result);
    }
    Ok((process, thread, job))
}

fn verify_image_digest(
    launch: &NativeProcessLaunch,
    expected_digest: &str,
) -> Result<std::fs::File, BrokerFault> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&launch.image)
        .map_err(|_| BrokerFault::Denied)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|_| BrokerFault::Denied)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let actual = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if actual != expected_digest {
        return Err(BrokerFault::Denied);
    }
    Ok(file)
}

fn make_command_line(image: &PathBuf, args: &[OsString]) -> Vec<u16> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(image.as_os_str());
    argv.extend(args.iter().map(OsString::as_os_str));
    let mut result = Vec::new();
    for (index, arg) in argv.iter().enumerate() {
        if index != 0 {
            result.push(b' ' as u16);
        }
        quote_arg(arg, &mut result);
    }
    result.push(0);
    result
}

fn quote_arg(arg: &OsStr, out: &mut Vec<u16>) {
    let input: Vec<u16> = arg.encode_wide().collect();
    out.push(b'"' as u16);
    let mut slashes = 0usize;
    for unit in input {
        if unit == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        if unit == b'"' as u16 {
            out.extend(std::iter::repeat(b'\\' as u16).take(slashes * 2 + 1));
            out.push(unit);
        } else {
            out.extend(std::iter::repeat(b'\\' as u16).take(slashes));
            out.push(unit);
        }
        slashes = 0;
    }
    out.extend(std::iter::repeat(b'\\' as u16).take(slashes * 2));
    out.push(b'"' as u16);
}

fn replay_key(binding: Binding, request_id: &str) -> Result<ReplayKey, BrokerFault> {
    if request_id.is_empty()
        || request_id.len() > 128
        || request_id.bytes().any(|b| b.is_ascii_control())
    {
        return Err(BrokerFault::InvalidRequest);
    }
    Ok(ReplayKey {
        binding,
        request_id: request_id.to_owned(),
    })
}

fn request_hash<T: Serialize>(operation: &str, request: &T) -> Result<[u8; 32], BrokerFault> {
    let request = serde_json::to_vec(request).map_err(|_| BrokerFault::InvalidRequest)?;
    let mut hash = Sha256::new();
    hash.update(operation.as_bytes());
    hash.update([0]);
    hash.update(request);
    Ok(hash.finalize().into())
}

fn replay_result(
    replay: &ReplayReceipt,
    hash: [u8; 32],
) -> Result<WorkloadMutationResponse, BrokerFault> {
    if replay.request_hash != hash {
        return Err(BrokerFault::InvalidRequest);
    }
    let mut response = replay.response.clone();
    response.replayed = true;
    Ok(response)
}

fn mutation_response(
    store_revision: u64,
    workload_revision: u64,
    replayed: bool,
) -> WorkloadMutationResponse {
    WorkloadMutationResponse {
        disposition: WorkloadMutationDisposition::DesiredCommitted,
        execution: WorkloadMutationExecution::Pending,
        store_revision,
        workload_revision,
        replayed,
    }
}

fn last_error() -> BrokerFault {
    map_win32_error(unsafe { GetLastError() })
}

fn map_win32_error(error: u32) -> BrokerFault {
    if error == 5 {
        BrokerFault::Denied
    } else {
        BrokerFault::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session(owner: &str, app: &str, session: &str) -> AppSessionContext {
        AppSessionContext {
            app_instance: app.to_owned(),
            session: session.to_owned(),
            owner: owner.to_owned(),
            artifact_sha256: None,
            settings: None,
        }
    }

    fn long_running_launch() -> NativeProcessLaunch {
        fixture_launch("launch_tree_child_fixture")
    }

    fn fixture_launch(test_name: &str) -> NativeProcessLaunch {
        NativeProcessLaunch {
            image: std::env::current_exe().unwrap(),
            arguments: vec![
                OsString::from("--exact"),
                OsString::from(format!("workload_process::tests::{test_name}")),
                OsString::from("--ignored"),
            ],
            working_directory: None,
        }
    }

    fn digest_path(path: &std::path::Path) -> String {
        let digest = Sha256::digest(std::fs::read(path).unwrap());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn launch_is_bound_replay_safe_and_stopped_before_commit() {
        let launch = long_running_launch();
        let digest = digest_path(&launch.image);
        let registry = NativeProcessLaunchRegistry::new([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-a", "app-a", "session-a");
        let submit = WorkloadSubmitRequest {
            workload_id: "workload-a".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: digest,
        };
        let response = manager.submit(&session, "submit-1", &submit).unwrap();
        assert_eq!(response.store_revision, 1);
        assert_eq!(response.workload_revision, 1);
        assert!(
            manager
                .submit(&session, "submit-1", &submit)
                .unwrap()
                .replayed
        );
        let mut changed_request = submit.clone();
        changed_request.expected_store_revision = 9;
        assert_eq!(
            manager.submit(&session, "submit-1", &changed_request),
            Err(BrokerFault::InvalidRequest)
        );
        assert_eq!(
            manager.submit(&session, "stale-store", &submit),
            Err(BrokerFault::Conflict)
        );
        assert_eq!(
            manager.get(&session, "workload-a").unwrap().observed.phase,
            WorkloadObservedPhase::Running
        );

        assert_eq!(
            manager.get(&test_session("owner-b", "app-a", "session-a"), "workload-a"),
            Err(BrokerFault::NotFound)
        );
        assert_eq!(
            manager.get(&test_session("owner-a", "app-b", "session-a"), "workload-a"),
            Err(BrokerFault::NotFound)
        );
        assert_eq!(
            manager.get(&test_session("owner-a", "app-a", "session-b"), "workload-a"),
            Err(BrokerFault::NotFound)
        );
        let stop = WorkloadStopRequest {
            workload_id: "workload-a".to_owned(),
            expected_workload_revision: 1,
        };
        assert_eq!(
            manager.stop(
                &test_session("owner-a", "app-b", "session-a"),
                "foreign-stop",
                &stop
            ),
            Err(BrokerFault::NotFound)
        );
        let stopped = manager.stop(&session, "stop-1", &stop).unwrap();
        assert_eq!(stopped.store_revision, 2);
        assert_eq!(stopped.workload_revision, 2);
        assert_eq!(
            manager.get(&session, "workload-a").unwrap().observed.phase,
            WorkloadObservedPhase::Stopped
        );
        assert!(manager.stop(&session, "stop-1", &stop).unwrap().replayed);
    }

    #[test]
    fn wrong_registry_digest_is_denied_before_process_recording() {
        let launch = long_running_launch();
        let registry = NativeProcessLaunchRegistry::new([("0".repeat(64), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-a", "app-a", "session-a");
        let request = WorkloadSubmitRequest {
            workload_id: "wrong-digest".to_owned(),
            expected_store_revision: 0,
            backend: WorkloadBackend::NativeProcess,
            artifact_digest: "0".repeat(64),
        };
        assert_eq!(
            manager.submit(&session, "bad-image", &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            manager.get(&session, "wrong-digest"),
            Err(BrokerFault::NotFound)
        );
    }

    #[test]
    fn natural_process_tree_exit_is_observed() {
        // Wine currently fails to signal Job Object handles after the final
        // process exits. Native Windows CI runs this assertion without this
        // environment variable; Wine runs use it to skip only this assertion.
        if std::env::var_os("OZMAOS_SKIP_WINE_JOB_EXIT_TEST").is_some() {
            eprintln!("skipping Job Object natural-exit assertion under Wine");
            return;
        }
        let launch = fixture_launch("natural_exit_child_fixture");
        let digest = digest_path(&launch.image);
        let registry = NativeProcessLaunchRegistry::new([(digest.clone(), launch)]);
        let mut manager = WindowsWorkloadProcessManager::new(registry);
        let session = test_session("owner-a", "app-a", "session-a");
        manager
            .submit(
                &session,
                "exit-submit",
                &WorkloadSubmitRequest {
                    workload_id: "exits".to_owned(),
                    expected_store_revision: 0,
                    backend: WorkloadBackend::NativeProcess,
                    artifact_digest: digest,
                },
            )
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let observed = manager.get(&session, "exits").unwrap().observed;
            if observed.phase == WorkloadObservedPhase::Stopped {
                assert_eq!(observed.failure, Some(WorkloadFailureCode::ProcessExited));
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "process exit was not observed"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn command_line_quotes_windows_arguments() {
        let line = make_command_line(
            &PathBuf::from(r"C:\Program Files\worker.exe"),
            &[
                OsString::from(r#"arg with spaces"#),
                OsString::from(r#"quote\"inside"#),
            ],
        );
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\Program Files\worker.exe" "arg with spaces" "quote\\\"inside""#
        );
    }

    #[test]
    fn duplicate_registry_digests_are_denied() {
        let launch = long_running_launch();
        let duplicate = NativeProcessLaunchRegistry::new([
            ("a".repeat(64), launch.clone()),
            ("a".repeat(64), launch),
        ]);
        assert!(!duplicate.entries.contains_key(&"a".repeat(64)));
        assert!(duplicate.ambiguous_digests.contains(&"a".repeat(64)));
    }

    #[test]
    #[ignore = "launched as a contained child by process-manager tests"]
    fn launch_tree_child_fixture() {
        let system_root = std::env::var_os("SystemRoot").expect("Windows SystemRoot");
        let status = std::process::Command::new(
            PathBuf::from(system_root).join("System32").join("ping.exe"),
        )
        .args(["-n", "30", "127.0.0.1"])
        .status()
        .expect("start fixture child process");
        assert!(status.success());
    }

    #[test]
    #[ignore = "launched as a contained child by process-manager tests"]
    fn natural_exit_child_fixture() {}
}
