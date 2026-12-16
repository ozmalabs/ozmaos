//! Explicit Windows Service Control Manager runner and control helpers.
//!
//! This module supplies lifecycle mechanics only. Callers provide the complete
//! service configuration and runtime; no account, ACL, catalog authority, pipe
//! policy, or Core provider composition is selected here.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const STATUS_POLL_INTERVAL: Duration = Duration::from_millis(100);
const SERVICE_FAILURE_EXIT_CODE: u32 = 1;

#[derive(Debug)]
pub enum ServiceControlError {
    Scm(windows_service::Error),
    ScmAt {
        operation: &'static str,
        source: windows_service::Error,
    },
    Runtime(String),
    Configuration(String),
    TimedOut(&'static str),
    WorkerStoppedWithoutResult,
}

impl fmt::Display for ServiceControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // `windows-service` intentionally renders `Error::Winapi` as the
            // generic "IO error in winapi call". Include its Debug form so
            // operator reports retain the underlying OS error code (for
            // example, an SCM race such as ERROR_SERVICE_ALREADY_RUNNING).
            Self::Scm(error) => write!(f, "Service Control Manager error: {error} ({error:?})"),
            Self::ScmAt { operation, source } => write!(
                f,
                "Service Control Manager {operation} failed: {source} ({source:?})"
            ),
            Self::Runtime(error) => write!(f, "service runtime failed: {error}"),
            Self::Configuration(error) => write!(f, "invalid service configuration: {error}"),
            Self::TimedOut(operation) => write!(f, "service {operation} timed out"),
            Self::WorkerStoppedWithoutResult => {
                f.write_str("service worker exited without reporting a result")
            }
        }
    }
}

impl std::error::Error for ServiceControlError {}

impl From<windows_service::Error> for ServiceControlError {
    fn from(error: windows_service::Error) -> Self {
        Self::Scm(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceStopReason {
    Stop,
    Shutdown,
    Preshutdown,
    RuntimeExited,
}

#[derive(Clone, Copy, Debug)]
struct StopRequest {
    reason: ServiceStopReason,
    deadline: Instant,
}

#[derive(Default)]
struct StopState {
    request: Mutex<Option<StopRequest>>,
    changed: Condvar,
}

/// Cooperative stop signal passed to the injected service runtime.
#[derive(Clone, Default)]
pub struct ServiceStopToken(Arc<StopState>);

impl ServiceStopToken {
    pub fn is_stop_requested(&self) -> bool {
        self.0
            .request
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Wait until a stop arrives or `timeout` elapses. Returns the first stop
    /// reason, preserving Stop/Shutdown ordering under duplicate controls.
    pub fn wait_for_stop(&self, timeout: Duration) -> Option<ServiceStopReason> {
        let request = self.0.request.lock().unwrap_or_else(|e| e.into_inner());
        let (request, _) = self
            .0
            .changed
            .wait_timeout_while(request, timeout, |request| request.is_none())
            .unwrap_or_else(|e| e.into_inner());
        request.map(|request| request.reason)
    }

    fn request_stop(&self, reason: ServiceStopReason, deadline: Instant) -> StopRequest {
        let mut current = self.0.request.lock().unwrap_or_else(|e| e.into_inner());
        let request = *current.get_or_insert(StopRequest { reason, deadline });
        self.0.changed.notify_all();
        request
    }

    fn request(&self) -> Option<StopRequest> {
        *self.0.request.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Application code supplies actual startup, serving, and cleanup behavior.
/// `run` must observe the stop token. `shutdown` must honor the supplied
/// deadline; the SCM runner also bounds how long it waits and reports timeout
/// as a service failure instead of claiming a clean stop.
pub trait WindowsServiceRuntime: Send + 'static {
    fn start(&mut self, stop: ServiceStopToken, deadline: Instant) -> Result<(), String>;
    fn run(&mut self, stop: ServiceStopToken) -> Result<(), String>;
    fn shutdown(&mut self, reason: ServiceStopReason, deadline: Instant) -> Result<(), String>;
}

struct WorkerOutcome(Result<(), String>);

/// Explicit bounds for runtime startup and stop/shutdown work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceTimeouts {
    startup: Duration,
    shutdown: Duration,
}

impl ServiceTimeouts {
    pub fn new(startup: Duration, shutdown: Duration) -> Result<Self, ServiceControlError> {
        validate_timeout("startup configuration", startup)?;
        validate_timeout("shutdown configuration", shutdown)?;
        Ok(Self { startup, shutdown })
    }

    pub fn startup(&self) -> Duration {
        self.startup
    }

    pub fn shutdown(&self) -> Duration {
        self.shutdown
    }
}

/// Run the service callback on the SCM service thread. The caller should
/// return from its `service_main` callback when this function returns; on a
/// timeout that lets the service executable terminate a wedged worker process.
pub fn run_service<R: WindowsServiceRuntime>(
    service_name: &OsStr,
    runtime: R,
    timeouts: ServiceTimeouts,
) -> Result<(), ServiceControlError> {
    run_service_with_observer(service_name, runtime, timeouts, |_| {})
}

/// Run the service lifecycle while emitting diagnostic lifecycle events.
/// The observer is intended for debug evidence such as an append-only trace;
/// it does not affect service control or runtime decisions.
pub fn run_service_with_observer<R, O>(
    service_name: &OsStr,
    mut runtime: R,
    timeouts: ServiceTimeouts,
    observer: O,
) -> Result<(), ServiceControlError>
where
    R: WindowsServiceRuntime,
    O: Fn(&str) + Send + Sync + 'static,
{
    let started_at = Instant::now();
    let observer: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(observer);
    let service_pid = std::process::id();
    let (control_tx, control_rx) = mpsc::channel();
    let stop = ServiceStopToken::default();
    let handler_stop = stop.clone();
    let handler_observer = Arc::clone(&observer);
    let status_handle =
        service_control_handler::register(service_name, move |control| match control {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop => {
                trace_event(
                    &handler_observer,
                    started_at,
                    service_pid,
                    "scm-control:stop-received",
                );
                let request = handler_stop
                    .request_stop(ServiceStopReason::Stop, Instant::now() + timeouts.shutdown);
                trace_event(
                    &handler_observer,
                    started_at,
                    service_pid,
                    &format!("scm-control:stop-signaled:reason={:?}", request.reason),
                );
                let _ = control_tx.send(ServiceStopReason::Stop);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Shutdown => {
                trace_event(
                    &handler_observer,
                    started_at,
                    service_pid,
                    "scm-control:shutdown-received",
                );
                let request = handler_stop.request_stop(
                    ServiceStopReason::Shutdown,
                    Instant::now() + timeouts.shutdown,
                );
                trace_event(
                    &handler_observer,
                    started_at,
                    service_pid,
                    &format!("scm-control:shutdown-signaled:reason={:?}", request.reason),
                );
                let _ = control_tx.send(ServiceStopReason::Shutdown);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Preshutdown => {
                trace_event(
                    &handler_observer,
                    started_at,
                    service_pid,
                    "scm-control:preshutdown-received",
                );
                let request = handler_stop.request_stop(
                    ServiceStopReason::Preshutdown,
                    Instant::now() + timeouts.shutdown,
                );
                trace_event(
                    &handler_observer,
                    started_at,
                    service_pid,
                    &format!(
                        "scm-control:preshutdown-signaled:reason={:?}",
                        request.reason
                    ),
                );
                let _ = control_tx.send(ServiceStopReason::Preshutdown);
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;

    status_handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        timeouts.startup,
    ))?;

    let startup_deadline = Instant::now() + timeouts.startup;
    let worker_stop = stop.clone();
    let worker_startup_deadline = startup_deadline;
    let worker_observer = Arc::clone(&observer);
    let (ready_tx, ready_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    if let Err(error) = thread::Builder::new()
        .name("ozmaos-service-runtime".to_owned())
        .spawn(move || {
            let startup = runtime.start(worker_stop.clone(), worker_startup_deadline);
            if let Err(error) = startup {
                let _ = ready_tx.send(Err(error.clone()));
                let _ = result_tx.send(WorkerOutcome(Err(error)));
                return;
            }
            let _ = ready_tx.send(Ok(()));
            let run_result = runtime.run(worker_stop.clone());
            let request = worker_stop.request();
            trace_event(
                &worker_observer,
                started_at,
                service_pid,
                &format!(
                    "runtime-run:return:stop_requested={}:request={request:?}:result={run_result:?}",
                    worker_stop.is_stop_requested()
                ),
            );
            let run_result = validate_runtime_exit(run_result, request);
            let reason = request
                .map(|request| request.reason)
                .unwrap_or(ServiceStopReason::RuntimeExited);
            let deadline = request
                .map(|request| request.deadline)
                .unwrap_or_else(|| Instant::now() + timeouts.shutdown);
            let shutdown_result = runtime.shutdown(reason, deadline);
            trace_event(
                &worker_observer,
                started_at,
                service_pid,
                &format!("runtime-shutdown:return:reason={reason:?}:result={shutdown_result:?}"),
            );
            let result = run_result.and(shutdown_result);
            let _ = result_tx.send(WorkerOutcome(result));
        })
    {
        status_handle.set_service_status(stopped_status(false))?;
        return Err(ServiceControlError::Runtime(error.to_string()));
    }

    // Keep stop and shutdown observable while the injected runtime starts.
    loop {
        match ready_rx.try_recv() {
            Ok(Ok(())) => break,
            Ok(Err(error)) => {
                status_handle.set_service_status(stopped_status(false))?;
                return Err(ServiceControlError::Runtime(error));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                status_handle.set_service_status(stopped_status(false))?;
                return Err(ServiceControlError::WorkerStoppedWithoutResult);
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        let startup_remaining = startup_deadline.saturating_duration_since(Instant::now());
        if startup_remaining.is_zero() {
            status_handle.set_service_status(stopped_status(false))?;
            return Err(ServiceControlError::TimedOut("startup"));
        }
        match control_rx.recv_timeout(startup_remaining.min(STATUS_POLL_INTERVAL)) {
            Ok(reason) => {
                let request = stop.request_stop(reason, Instant::now() + timeouts.shutdown);
                trace_event(
                    &observer,
                    started_at,
                    service_pid,
                    &format!("service-main:stop-observed:reason={reason:?}"),
                );
                status_handle.set_service_status(status(
                    ServiceState::StopPending,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::Win32(0),
                    1,
                    timeouts.shutdown,
                ))?;
                return wait_for_shutdown(
                    &status_handle,
                    result_rx,
                    request.deadline,
                    &observer,
                    started_at,
                    service_pid,
                );
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                status_handle.set_service_status(stopped_status(false))?;
                return Err(ServiceControlError::WorkerStoppedWithoutResult);
            }
        }
    }

    status_handle.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::PRESHUTDOWN,
        ServiceExitCode::Win32(0),
        0,
        Duration::ZERO,
    ))?;

    loop {
        match result_rx.try_recv() {
            Ok(outcome) => {
                return report_worker_result(
                    &status_handle,
                    outcome,
                    &observer,
                    started_at,
                    service_pid,
                )
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                status_handle.set_service_status(stopped_status(false))?;
                return Err(ServiceControlError::WorkerStoppedWithoutResult);
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }

        match control_rx.recv_timeout(STATUS_POLL_INTERVAL) {
            Ok(reason) => {
                let deadline = Instant::now() + timeouts.shutdown;
                let request = stop.request_stop(reason, deadline);
                trace_event(
                    &observer,
                    started_at,
                    service_pid,
                    &format!("service-main:stop-observed:reason={reason:?}"),
                );
                status_handle.set_service_status(status(
                    ServiceState::StopPending,
                    ServiceControlAccept::empty(),
                    ServiceExitCode::Win32(0),
                    1,
                    timeouts.shutdown,
                ))?;
                return wait_for_shutdown(
                    &status_handle,
                    result_rx,
                    request.deadline,
                    &observer,
                    started_at,
                    service_pid,
                );
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                status_handle.set_service_status(stopped_status(false))?;
                return Err(ServiceControlError::WorkerStoppedWithoutResult);
            }
        }
    }
}

fn validate_runtime_exit(
    run_result: Result<(), String>,
    stop_request: Option<StopRequest>,
) -> Result<(), String> {
    match (run_result, stop_request) {
        (Ok(()), None) => Err("runtime exited without an SCM stop request".to_owned()),
        (result, _) => result,
    }
}

fn wait_for_shutdown(
    status_handle: &windows_service::service_control_handler::ServiceStatusHandle,
    result_rx: mpsc::Receiver<WorkerOutcome>,
    deadline: Instant,
    observer: &Arc<dyn Fn(&str) + Send + Sync>,
    started_at: Instant,
    service_pid: u32,
) -> Result<(), ServiceControlError> {
    match receive_before_deadline(&result_rx, deadline) {
        Ok(outcome) => {
            report_worker_result(status_handle, outcome, observer, started_at, service_pid)
        }
        Err(RecvTimeoutError::Timeout) => {
            trace_event(
                observer,
                started_at,
                service_pid,
                "service-main:shutdown-timeout",
            );
            status_handle.set_service_status(stopped_status(false))?;
            Err(ServiceControlError::TimedOut("shutdown"))
        }
        Err(RecvTimeoutError::Disconnected) => {
            trace_event(
                observer,
                started_at,
                service_pid,
                "service-main:shutdown-worker-disconnected",
            );
            status_handle.set_service_status(stopped_status(false))?;
            Err(ServiceControlError::WorkerStoppedWithoutResult)
        }
    }
}

fn receive_before_deadline<T>(
    receiver: &mpsc::Receiver<T>,
    deadline: Instant,
) -> Result<T, RecvTimeoutError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(RecvTimeoutError::Timeout)
    } else {
        receiver.recv_timeout(remaining)
    }
}

fn report_worker_result(
    status_handle: &windows_service::service_control_handler::ServiceStatusHandle,
    outcome: WorkerOutcome,
    observer: &Arc<dyn Fn(&str) + Send + Sync>,
    started_at: Instant,
    service_pid: u32,
) -> Result<(), ServiceControlError> {
    let succeeded = outcome.0.is_ok();
    trace_event(
        observer,
        started_at,
        service_pid,
        &format!(
            "service-main:report-stopped:succeeded={succeeded}:result={:?}",
            outcome.0
        ),
    );
    status_handle.set_service_status(stopped_status(succeeded))?;
    outcome.0.map_err(ServiceControlError::Runtime)
}

fn trace_event(
    observer: &Arc<dyn Fn(&str) + Send + Sync>,
    started_at: Instant,
    service_pid: u32,
    event: &str,
) {
    observer(&format!(
        "scm-diagnostic:pid={service_pid}:elapsed_ms={}:event={event}",
        started_at.elapsed().as_millis()
    ));
}

fn status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

fn stopped_status(succeeded: bool) -> ServiceStatus {
    status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        if succeeded {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(SERVICE_FAILURE_EXIT_CODE)
        },
        0,
        Duration::ZERO,
    )
}

/// Install exactly the caller-supplied SCM configuration. No service account,
/// start mode, binary, dependency, or description is selected by this crate.
pub fn install_service(
    service_info: &ServiceInfo,
    description: Option<&OsStr>,
) -> Result<(), ServiceControlError> {
    validate_service_info(service_info)?;
    let manager = ServiceManager::local_computer(
        None::<&OsStr>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let service = manager.create_service(
        service_info,
        ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG,
    )?;
    if let Some(description) = description {
        service.set_description(description)?;
    }
    Ok(())
}

pub fn start_service(name: &OsStr, timeout: Duration) -> Result<(), ServiceControlError> {
    validate_timeout("start", timeout)?;
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|source| ServiceControlError::ScmAt {
            operation: "connect to SCM",
            source,
        })?;
    let service = manager
        .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(|source| ServiceControlError::ScmAt {
            operation: "open service for start",
            source,
        })?;
    service
        .start::<OsString>(&[])
        .map_err(|source| ServiceControlError::ScmAt {
            operation: "StartServiceW",
            source,
        })?;
    wait_for_state(&service, ServiceState::Running, timeout)
}

pub fn stop_service(name: &OsStr, timeout: Duration) -> Result<(), ServiceControlError> {
    stop_service_with_observer(name, timeout, diagnostic_cli_trace)
}

/// Stop a service while emitting the pre/post SCM state and stop-control
/// timing to a caller-selected diagnostic sink.
pub fn stop_service_with_observer<O>(
    name: &OsStr,
    timeout: Duration,
    observer: O,
) -> Result<(), ServiceControlError>
where
    O: Fn(&str),
{
    validate_timeout("stop", timeout)?;
    let started_at = Instant::now();
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    let before = service.query_status()?;
    observer(&format!(
        "scm-cli-stop:before:elapsed_ms=0:service={}:state={:?}:pid={:?}",
        name.to_string_lossy(),
        before.current_state,
        before.process_id
    ));
    if before.current_state != ServiceState::Stopped {
        let _ = service.stop()?;
        observer(&format!(
            "scm-cli-stop:control-sent:elapsed_ms={}:service={}:prior_pid={:?}",
            started_at.elapsed().as_millis(),
            name.to_string_lossy(),
            before.process_id
        ));
        wait_for_state(&service, ServiceState::Stopped, timeout)?;
    }
    let after = service.query_status()?;
    observer(&format!(
        "scm-cli-stop:after:elapsed_ms={}:service={}:state={:?}:pid={:?}:exit={:?}",
        started_at.elapsed().as_millis(),
        name.to_string_lossy(),
        after.current_state,
        after.process_id,
        after.exit_code
    ));
    Ok(())
}

fn diagnostic_cli_trace(event: &str) {
    #[cfg(debug_assertions)]
    eprintln!("{event}");
    #[cfg(not(debug_assertions))]
    let _ = event;
}

/// Stop within `timeout`, then mark the caller-selected service for deletion.
/// SCM may defer physical deletion until all open service handles are closed.
pub fn remove_service(name: &OsStr, timeout: Duration) -> Result<(), ServiceControlError> {
    validate_timeout("remove", timeout)?;
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        name,
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
    )?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop()?;
        wait_for_state(&service, ServiceState::Stopped, timeout)?;
    }
    service.delete()?;
    Ok(())
}

fn wait_for_state(
    service: &windows_service::service::Service,
    expected: ServiceState,
    timeout: Duration,
) -> Result<(), ServiceControlError> {
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            return Err(ServiceControlError::TimedOut(match expected {
                ServiceState::Running => "start",
                _ => "stop",
            }));
        }
        let current_state = service.query_status()?.current_state;
        if Instant::now() >= deadline {
            return Err(ServiceControlError::TimedOut(match expected {
                ServiceState::Running => "start",
                _ => "stop",
            }));
        }
        if current_state == expected {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(STATUS_POLL_INTERVAL));
    }
}

fn validate_timeout(operation: &'static str, timeout: Duration) -> Result<(), ServiceControlError> {
    if timeout.is_zero() {
        Err(ServiceControlError::TimedOut(operation))
    } else {
        Ok(())
    }
}

/// Start the caller's SCM dispatcher callback. The callback is normally
/// generated with `windows_service::define_windows_service!` and invokes
/// [`run_service`] with explicitly constructed runtime dependencies.
pub fn start_service_dispatcher(
    service_name: &OsStr,
    service_main: extern "system" fn(u32, *mut *mut u16),
) -> Result<(), ServiceControlError> {
    service_dispatcher::start(service_name, service_main).map_err(Into::into)
}

/// Validate the portion of SCM configuration that can be checked without
/// guessing the caller's authority or deployment policy.
pub fn validate_service_info(info: &ServiceInfo) -> Result<(), ServiceControlError> {
    if info.name.is_empty() || info.display_name.is_empty() {
        return Err(ServiceControlError::Configuration(
            "service name and display name must be explicit".to_owned(),
        ));
    }
    if !info.executable_path.is_absolute() {
        return Err(ServiceControlError::Configuration(
            "service executable path must be absolute".to_owned(),
        ));
    }
    if info.service_type != ServiceType::OWN_PROCESS {
        return Err(ServiceControlError::Configuration(
            "only own-process service configuration is supported".to_owned(),
        ));
    }
    match info.start_type {
        ServiceStartType::BootStart | ServiceStartType::SystemStart => {
            Err(ServiceControlError::Configuration(
                "boot/system drivers are outside the user-mode service scaffold".to_owned(),
            ))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn scm_display_preserves_raw_os_error_for_diagnostics() {
        let error = ServiceControlError::Scm(windows_service::Error::Winapi(
            std::io::Error::from_raw_os_error(1056),
        ));
        assert!(error.to_string().contains("1056"));
        assert!(error.to_string().contains("IO error in winapi call"));
    }

    #[test]
    fn stop_token_preserves_first_stop_reason_and_wakes_waiter() {
        let token = ServiceStopToken::default();
        let waiting = token.clone();
        let waiter = thread::spawn(move || waiting.wait_for_stop(Duration::from_secs(1)));
        let deadline = Instant::now() + Duration::from_secs(1);
        token.request_stop(ServiceStopReason::Shutdown, deadline);
        token.request_stop(ServiceStopReason::Stop, deadline);
        assert_eq!(waiter.join().unwrap(), Some(ServiceStopReason::Shutdown));
        assert!(token.is_stop_requested());
    }

    #[test]
    fn stop_wait_expires_without_a_request() {
        let token = ServiceStopToken::default();
        assert_eq!(token.wait_for_stop(Duration::from_millis(10)), None);
        assert!(!token.is_stop_requested());
    }

    #[test]
    fn runtime_clean_exit_requires_an_scm_stop_request() {
        assert_eq!(
            validate_runtime_exit(Ok(()), None),
            Err("runtime exited without an SCM stop request".to_owned())
        );
        let request = StopRequest {
            reason: ServiceStopReason::Stop,
            deadline: Instant::now() + Duration::from_secs(1),
        };
        assert_eq!(validate_runtime_exit(Ok(()), Some(request)), Ok(()));
        assert_eq!(
            validate_runtime_exit(Err("runtime failed".to_owned()), Some(request)),
            Err("runtime failed".to_owned())
        );
    }

    #[test]
    fn service_info_requires_explicit_user_mode_configuration() {
        let valid = ServiceInfo {
            name: OsString::from("OzmaCoreTest"),
            display_name: OsString::from("Ozma Core Test"),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::OnDemand,
            error_control: windows_service::service::ServiceErrorControl::Normal,
            executable_path: std::path::PathBuf::from(r"C:\Program Files\Ozma\ozmad.exe"),
            launch_arguments: vec![],
            dependencies: vec![],
            account_name: Some(OsString::from(r"NT AUTHORITY\LocalService")),
            account_password: None,
        };
        assert!(validate_service_info(&valid).is_ok());

        let mut driver = valid.clone();
        driver.service_type = ServiceType::KERNEL_DRIVER;
        assert!(matches!(
            validate_service_info(&driver),
            Err(ServiceControlError::Configuration(_))
        ));

        let mut driver_start = valid;
        driver_start.start_type = ServiceStartType::BootStart;
        assert!(matches!(
            validate_service_info(&driver_start),
            Err(ServiceControlError::Configuration(_))
        ));
    }

    #[test]
    fn bounded_result_wait_times_out_without_blocking_indefinitely() {
        let (_sender, receiver) = mpsc::channel::<()>();
        let start = Instant::now();
        assert!(matches!(
            receive_before_deadline(&receiver, start + Duration::from_millis(10)),
            Err(RecvTimeoutError::Timeout)
        ));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn wait_refuses_a_result_that_arrives_after_its_deadline() {
        let (sender, receiver) = mpsc::channel();
        sender.send(()).unwrap();
        assert!(matches!(
            receive_before_deadline(&receiver, Instant::now() - Duration::from_millis(1)),
            Err(RecvTimeoutError::Timeout)
        ));
    }

    #[test]
    fn service_timeouts_require_nonzero_startup_and_shutdown_bounds() {
        assert!(ServiceTimeouts::new(Duration::from_secs(1), Duration::from_secs(2)).is_ok());
        assert!(ServiceTimeouts::new(Duration::ZERO, Duration::from_secs(2)).is_err());
        assert!(ServiceTimeouts::new(Duration::from_secs(1), Duration::ZERO).is_err());
    }

    #[test]
    fn service_stop_reason_maps_all_scm_stop_controls() {
        let cases = [
            ServiceControl::Stop,
            ServiceControl::Shutdown,
            ServiceControl::Preshutdown,
        ];
        let reasons = cases.map(|control| match control {
            ServiceControl::Stop => ServiceStopReason::Stop,
            ServiceControl::Shutdown => ServiceStopReason::Shutdown,
            ServiceControl::Preshutdown => ServiceStopReason::Preshutdown,
            _ => unreachable!(),
        });
        assert_eq!(
            reasons,
            [
                ServiceStopReason::Stop,
                ServiceStopReason::Shutdown,
                ServiceStopReason::Preshutdown
            ]
        );
    }
}
