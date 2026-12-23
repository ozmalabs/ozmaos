//! Credential-gated, serial Linux Unix-domain listener for the local broker.
//!
//! This module only manages transport and resource bounds. The injected
//! authorizer must establish the peer-to-app/session binding; peer UID/PID by
//! itself is not app identity. Requests are handled one at a time and client
//! protocol/timeout errors do not terminate the listener.

use crate::broker::{self, RequestAuthorizer, RequestHandler};
use std::fs;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(test, feature = "qemu-smoke", target_os = "linux", target_os = "macos"))]
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MAX_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const LINUX_SUN_PATH_MAX: usize = 108;

pub struct BrokerListener {
    listener: UnixListener,
    _lock_file: Option<File>,
    socket_path: PathBuf,
    socket_device: u64,
    socket_inode: u64,
    client_timeout: Duration,
}

/// Components for routing O1 through the local broker's serialized runtime
/// loop. The transport pieces are distinct from the owner-side policy and
/// handler, which remain exclusively on the broker thread.
pub struct ForwardedCapabilityControlOwner<A, H> {
    pub listener: BrokerListener,
    pub forwarder: crate::capability_control_protocol::CapabilityControlRequestSender,
    pub request_owner: crate::capability_control_protocol::CapabilityControlRequestOwner,
    pub authorizer: A,
    pub handler: H,
}

/// Optional grant issuance transport and queue, polled by the same serialized
/// owner as capability control requests.
pub struct ForwardedO1GrantIssueOwner {
    pub listener: BrokerListener,
    pub forwarder: crate::o1_grant_issue_protocol::O1ControlGrantIssueSender,
    pub request_owner: crate::o1_grant_issue_protocol::O1ControlGrantIssueOwner,
}

/// Root-peer-only transport for signed membership revocation snapshots. The
/// sender forwards bytes to the same serialized owner that holds the pinned
/// verifier and durable revocation journal.
pub struct ForwardedO1RevocationUpdateOwner {
    pub listener: BrokerListener,
    pub sender: crate::o1_revocation_update::O1RevocationUpdateSender,
    pub expected_uid: u32,
}

pub struct ForwardedRuntimeO1Owner<A, H> {
    pub control: ForwardedCapabilityControlOwner<A, H>,
    pub grant_issue: ForwardedO1GrantIssueOwner,
    pub revocation_update: Option<ForwardedO1RevocationUpdateOwner>,
}

impl BrokerListener {
    /// Bind a listener in an owned directory that other users can traverse
    /// but cannot modify. The socket is connectable by local peers; the
    /// injected authorizer must use kernel peer credentials before dispatch.
    ///
    /// The parent must be a real directory owned by this effective UID.
    /// Group/other traversal is permitted, but read and write access are not.
    /// A stale owned socket is removed; all other existing path types and
    /// foreign-owned sockets are refused.
    pub fn bind(path: impl AsRef<Path>, client_timeout: Duration) -> io::Result<Self> {
        Self::bind_inner(path.as_ref(), client_timeout, true)
    }

    /// Atomic bind only. Refuse existing paths, including stale sockets, on
    /// input guests where the kernel has no file locking support.
    pub(crate) fn bind_fresh(path: &Path) -> io::Result<Self> {
        Self::bind_inner(path, Duration::from_secs(1), false)
    }

    fn bind_inner(
        requested_path: &Path,
        client_timeout: Duration,
        recover: bool,
    ) -> io::Result<Self> {
        if client_timeout.is_zero() || client_timeout > MAX_CLIENT_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "client timeout must be between 1ns and 30s",
            ));
        }
        let file_name = requested_path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "socket path has no filename")
        })?;
        let requested_parent = requested_path.parent().unwrap_or_else(|| Path::new("."));
        let parent = fs::canonicalize(requested_parent)?;
        let parent_metadata = fs::metadata(&parent)?;
        validate_private_parent(&parent_metadata)?;
        let socket_path = parent.join(file_name);
        if socket_path.as_os_str().as_encoded_bytes().len() >= LINUX_SUN_PATH_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unix socket path exceeds Linux sun_path limit",
            ));
        }

        let lock_file = if recover {
            let lock = acquire_listener_lock(&socket_path)?;
            remove_stale_owned_socket(&socket_path)?;
            Some(lock)
        } else {
            None
        };
        let listener = UnixListener::bind(&socket_path)?;
        let identity = match socket_identity(&socket_path) {
            Ok(identity) => identity,
            Err(error) => {
                drop(listener);
                return Err(error);
            }
        };
        if let Err(error) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666)) {
            drop(listener);
            remove_socket_if_identity(&socket_path, identity).ok();
            return Err(error);
        }
        if let Err(error) = listener.set_nonblocking(true) {
            drop(listener);
            remove_socket_if_identity(&socket_path, identity).ok();
            return Err(error);
        }
        Ok(Self {
            listener,
            _lock_file: lock_file,
            socket_path,
            socket_device: identity.device,
            socket_inode: identity.inode,
            client_timeout,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub(crate) fn accept_local(&self) -> io::Result<UnixStream> {
        self.listener.accept().map(|(stream, _)| stream)
    }

    /// Serve serially until `shutdown` is set. At most one accepted client is
    /// read at a time; receiving and sending its complete frame share one
    /// absolute deadline. The injected authorization and operation
    /// implementations are reused for each accepted connection.
    pub fn run<A, H>(
        &self,
        shutdown: &AtomicBool,
        authorizer: &mut A,
        handler: &mut H,
    ) -> io::Result<()>
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
    {
        self.run_with_ready(shutdown, authorizer, handler, || Ok(()))
    }

    /// Serve the independent O1 capability-control protocol on this socket.
    /// Bind this listener to its own socket path; it does not dispatch through
    /// the global broker-v1 authorizer or handler.
    pub fn run_capability_control<A, H>(
        &self,
        shutdown: &AtomicBool,
        authorizer: &mut A,
        handler: &mut H,
    ) -> io::Result<()>
    where
        A: crate::capability_control_protocol::CapabilityControlAuthorizer,
        H: crate::capability_control_protocol::CapabilityControlHandler<A::Context>,
    {
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = crate::capability_control_protocol::serve_one_with_timeout(
                        &mut stream,
                        self.client_timeout,
                        authorizer,
                        handler,
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// QEMU/test-only O1 listener that can drop selected responses after the
    /// handler returns. Use it only with a durable receipt handler to exercise
    /// exact retry after a lost reply; production listeners use the ordinary
    /// response path.
    #[cfg(feature = "qemu-smoke")]
    pub fn run_capability_control_with_reply_filter<A, H, F>(
        &self,
        shutdown: &AtomicBool,
        authorizer: &mut A,
        handler: &mut H,
        mut drop_response: F,
    ) -> io::Result<()>
    where
        A: crate::capability_control_protocol::CapabilityControlAuthorizer,
        H: crate::capability_control_protocol::CapabilityControlHandler<A::Context>,
        F: FnMut(
            &crate::capability_control_protocol::CapabilityControlRequest,
            &Result<crate::broker::StrictJson, crate::broker::BrokerFault>,
        ) -> bool,
    {
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ =
                        crate::capability_control_protocol::serve_one_with_timeout_and_reply_filter(
                            &mut stream,
                            self.client_timeout,
                            authorizer,
                            handler,
                            &mut drop_response,
                        );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Transport-only O1 listener. It captures kernel peer credentials and
    /// forwards a complete request to the runtime-owner queue; no authorization
    /// or lifecycle handler runs on this listener thread. The owner must poll
    /// the matching `CapabilityControlRequestOwner` in its existing serialized
    /// runtime loop.
    pub fn run_capability_control_forwarded(
        &self,
        shutdown: &AtomicBool,
        forwarder: &crate::capability_control_protocol::CapabilityControlRequestSender,
    ) -> io::Result<()> {
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = crate::capability_control_protocol::serve_one_forwarded_with_timeout(
                        &mut stream,
                        self.client_timeout,
                        forwarder,
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Serve the O1 request and token-issuance sockets on independent
    /// transport threads. Both only frame requests and capture peer
    /// credentials; the single runtime-owner thread performs authorization
    /// and grant issuance. A slow client on either socket must not delay the
    /// other socket's forwarding path.
    pub fn run_o1_control_and_grant_issue_forwarded(
        &self,
        shutdown: &AtomicBool,
        control_forwarder: &crate::capability_control_protocol::CapabilityControlRequestSender,
        issue_listener: &BrokerListener,
        issue_forwarder: &crate::o1_grant_issue_protocol::O1ControlGrantIssueSender,
        revocation_update: Option<&ForwardedO1RevocationUpdateOwner>,
    ) -> io::Result<()> {
        thread::scope(|scope| {
            let control_thread = scope.spawn(|| {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.run_capability_control_forwarded(shutdown, control_forwarder)
                }))
                .unwrap_or_else(|_| Err(io::Error::other("O1 control transport panicked")));
                if result.is_err() {
                    shutdown.store(true, Ordering::Release);
                }
                result
            });
            let issue_thread = scope.spawn(|| {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    issue_listener.run_grant_issue_forwarded(shutdown, issue_forwarder)
                }))
                .unwrap_or_else(|_| Err(io::Error::other("O1 grant transport panicked")));
                if result.is_err() {
                    shutdown.store(true, Ordering::Release);
                }
                result
            });
            let revocation_thread = revocation_update.map(|owner| {
                scope.spawn(move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        owner.listener.run_o1_revocation_update_forwarded(
                            shutdown,
                            owner.expected_uid,
                            &owner.sender,
                        )
                    }))
                    .unwrap_or_else(|_| Err(io::Error::other("O1 revocation transport panicked")));
                    if result.is_err() {
                        shutdown.store(true, Ordering::Release);
                    }
                    result
                })
            });

            let control_result = control_thread
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("O1 control transport panicked")));
            let issue_result = issue_thread
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("O1 grant transport panicked")));
            let revocation_result = revocation_thread
                .map(|thread| {
                    thread.join().unwrap_or_else(|_| {
                        Err(io::Error::other("O1 revocation transport panicked"))
                    })
                })
                .unwrap_or(Ok(()));
            control_result.and(issue_result).and(revocation_result)
        })
    }

    pub fn run_o1_revocation_update_forwarded(
        &self,
        shutdown: &AtomicBool,
        expected_uid: u32,
        sender: &crate::o1_revocation_update::O1RevocationUpdateSender,
    ) -> io::Result<()> {
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = crate::o1_revocation_update::serve_one_forwarded_with_timeout(
                        &mut stream,
                        self.client_timeout,
                        expected_uid,
                        sender,
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn run_grant_issue_forwarded(
        &self,
        shutdown: &AtomicBool,
        forwarder: &crate::o1_grant_issue_protocol::O1ControlGrantIssueSender,
    ) -> io::Result<()> {
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = crate::o1_grant_issue_protocol::serve_one_forwarded_with_timeout(
                        &mut stream,
                        self.client_timeout,
                        forwarder,
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Serve persistent worker channels with a hard bound on active tasks.
    /// This is separate from both broker-v1 and the O1 controller-control
    /// listener. The caller supplies the launch registry shared with revoke,
    /// a fresh peer policy per connection, and a handler that checks session
    /// liveness before each request and serializes effects against revoke.
    #[cfg(any(test, feature = "qemu-smoke", target_os = "linux", target_os = "macos"))]
    pub fn run_capability_workers<P, F, H>(
        &self,
        shutdown: Arc<AtomicBool>,
        registry: Arc<Mutex<crate::capability_launch::CapabilityLaunchRegistry>>,
        policy_factory: Arc<F>,
        handler: Arc<H>,
        handshake_timeout: Duration,
        max_workers: usize,
    ) -> io::Result<()>
    where
        P: crate::capability_launch::CapabilityWorkerPeerPolicy + Send + 'static,
        F: Fn() -> P + Send + Sync + 'static,
        H: crate::capability_worker_channel::CapabilityWorkerChannelHandler,
    {
        self.run_capability_workers_with_reconnect(
            shutdown,
            registry,
            policy_factory,
            handler,
            handshake_timeout,
            max_workers,
            None,
        )
    }

    /// Worker listener variant with an explicit trusted adoption owner.
    /// Reconnect frames are denied when `reconnect_owner` is absent; the
    /// ordinary listener therefore remains fail-closed.
    #[cfg(any(test, feature = "qemu-smoke", target_os = "linux", target_os = "macos"))]
    #[allow(clippy::too_many_arguments)]
    pub fn run_capability_workers_with_reconnect<P, F, H>(
        &self,
        shutdown: Arc<AtomicBool>,
        registry: Arc<Mutex<crate::capability_launch::CapabilityLaunchRegistry>>,
        policy_factory: Arc<F>,
        handler: Arc<H>,
        handshake_timeout: Duration,
        max_workers: usize,
        reconnect_owner: Option<
            Arc<dyn crate::capability_worker_channel::CapabilityWorkerReconnectAdoption>,
        >,
    ) -> io::Result<()>
    where
        P: crate::capability_launch::CapabilityWorkerPeerPolicy + Send + 'static,
        F: Fn() -> P + Send + Sync + 'static,
        H: crate::capability_worker_channel::CapabilityWorkerChannelHandler,
    {
        if max_workers == 0 || max_workers > 128 || handshake_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker limit must be 1..=128 and handshake timeout must be positive",
            ));
        }

        let mut workers: Vec<(thread::JoinHandle<()>, UnixStream)> = Vec::new();
        let result = loop {
            let mut index = 0;
            while index < workers.len() {
                if workers[index].0.is_finished() {
                    let (task, _) = workers.swap_remove(index);
                    let _ = task.join();
                } else {
                    index += 1;
                }
            }
            if shutdown.load(Ordering::Acquire) {
                break Ok(());
            }
            if workers.len() >= max_workers {
                thread::sleep(ACCEPT_POLL_INTERVAL);
                continue;
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let interrupt_stream = match stream.try_clone() {
                        Ok(stream) => stream,
                        Err(_) => {
                            let _ = stream.shutdown(std::net::Shutdown::Both);
                            continue;
                        }
                    };
                    let worker_registry = Arc::clone(&registry);
                    let worker_policy_factory = Arc::clone(&policy_factory);
                    let worker_handler = Arc::clone(&handler);
                    let worker_shutdown = Arc::clone(&shutdown);
                    let worker_reconnect_owner = reconnect_owner.clone();
                    let task = match thread::Builder::new()
                        .name("ozmad-capability-worker".into())
                        .spawn(move || {
                            let mut policy = worker_policy_factory();
                            let session = crate::capability_worker_channel::serve_worker_hello_shared_with_reconnect(
                                    &mut stream,
                                    handshake_timeout,
                                    &worker_registry,
                                    &mut policy,
                                    worker_reconnect_owner.as_deref(),
                                );
                            if let Ok(session) = session {
                                let guard =
                                    crate::capability_worker_channel::WorkerSessionGuard::new(
                                        Arc::clone(&worker_registry),
                                        session,
                                    );
                                worker_handler.serve(
                                    &mut stream,
                                    guard.session(),
                                    Arc::clone(&worker_registry),
                                    worker_shutdown,
                                );
                            }
                        }) {
                        Ok(task) => task,
                        Err(error) => {
                            let _ = interrupt_stream.shutdown(std::net::Shutdown::Both);
                            break Err(error);
                        }
                    };
                    workers.push((task, interrupt_stream));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };

        for (_, stream) in &workers {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        for (task, _) in workers {
            let _ = task.join();
        }
        result
    }

    /// Serve requests after invoking `ready` on the request-handling thread.
    /// The socket is already bound, authorization and handler state are ready,
    /// and the accept loop begins immediately after the callback returns.
    pub fn run_with_ready<A, H, F>(
        &self,
        shutdown: &AtomicBool,
        authorizer: &mut A,
        handler: &mut H,
        ready: F,
    ) -> io::Result<()>
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
        F: FnOnce() -> io::Result<()>,
    {
        self.run_with_ready_and_owner_work(shutdown, authorizer, handler, ready, |_, _| Ok(()))
    }

    /// Serve broker-v1 requests while polling bounded work owned by this same
    /// serialized runtime thread. `owner_work` runs once per loop iteration,
    /// before accepting the next broker client, and must be nonblocking and
    /// bounded (for example, one `CapabilityControlRequestOwner` item with a
    /// zero timeout). It receives the exact authorizer and handler instances
    /// used for broker-v1, allowing a combined handler to share mutable state
    /// without creating a second runtime/backend owner. It is not called after
    /// shutdown has been observed.
    pub fn run_with_ready_and_owner_work<A, H, F, W>(
        &self,
        shutdown: &AtomicBool,
        authorizer: &mut A,
        handler: &mut H,
        ready: F,
        mut owner_work: W,
    ) -> io::Result<()>
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
        F: FnOnce() -> io::Result<()>,
        W: FnMut(&mut A, &mut H) -> io::Result<()>,
    {
        ready()?;
        while !shutdown.load(Ordering::Acquire) {
            owner_work(authorizer, handler)?;
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    self.serve_client(&mut stream, authorizer, handler);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Serve broker-v1 and the forwarded O1 listener with one serialized
    /// request owner. The O1 listener only frames requests and captures peer
    /// credentials; authorization and effects run on this thread through
    /// `request_owner`. Callers must supply deny-by-default authority until
    /// trusted issuer, dispatch, grant, and receipt state are installed.
    pub fn run_with_forwarded_capability_control<A, H, F, OA, OH>(
        &self,
        shutdown: &AtomicBool,
        broker_authorizer: &mut A,
        broker_handler: &mut H,
        ready: F,
        control_owner: ForwardedCapabilityControlOwner<OA, OH>,
    ) -> io::Result<()>
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
        F: FnOnce() -> io::Result<()>,
        OA: crate::capability_control_protocol::CapabilityControlAuthorizer,
        OH: crate::capability_control_protocol::CapabilityControlHandler<OA::Context>,
    {
        let ForwardedCapabilityControlOwner {
            listener: control_listener,
            forwarder,
            mut request_owner,
            authorizer: mut o1_authorizer,
            handler: mut o1_handler,
        } = control_owner;
        thread::scope(|scope| {
            let transport = thread::Builder::new()
                .name("ozmad-o1-transport".into())
                .spawn_scoped(scope, move || {
                    control_listener.run_capability_control_forwarded(shutdown, &forwarder)
                })?;
            let owner_result = self.run_with_ready_and_owner_work(
                shutdown,
                broker_authorizer,
                broker_handler,
                ready,
                |_, _| match request_owner.handle_next(
                    Duration::ZERO,
                    &mut o1_authorizer,
                    &mut o1_handler,
                ) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(()),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "O1 request owner queue disconnected",
                    )),
                },
            );
            // `run_with_ready_and_owner_work` has ended, so the transport
            // thread must be told to stop even when the broker exits on error.
            shutdown.store(true, Ordering::Release);
            let transport_result = transport
                .join()
                .map_err(|_| io::Error::other("O1 transport thread panicked"))?;
            owner_result.and(transport_result)
        })
    }

    /// Variant of the forwarded O1 loop whose operation callback can borrow
    /// the exact broker handler while the runtime owner is serialized. Use
    /// this when O1 lifecycle composition needs the broker's existing
    /// `RuntimeHandler` workload store; the transport still never authorizes
    /// or performs effects.
    pub fn run_with_forwarded_capability_control_and_runtime<A, H, F, OA, OH, P>(
        &self,
        shutdown: &AtomicBool,
        broker_authorizer: &mut A,
        broker_handler: &mut H,
        ready: F,
        control_owner: ForwardedCapabilityControlOwner<OA, OH>,
        mut process_o1: P,
    ) -> io::Result<()>
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
        F: FnOnce() -> io::Result<()>,
        OA: crate::capability_control_protocol::CapabilityControlAuthorizer,
        P: FnMut(
            &mut OA,
            &mut OH,
            &mut H,
            &OA::Context,
            &crate::capability_control_protocol::CapabilityControlRequest,
        ) -> Result<crate::broker::StrictJson, crate::broker::BrokerFault>,
    {
        let ForwardedCapabilityControlOwner {
            listener: control_listener,
            forwarder,
            mut request_owner,
            authorizer: mut o1_authorizer,
            handler: mut o1_handler,
        } = control_owner;
        thread::scope(|scope| {
            let transport = thread::Builder::new()
                .name("ozmad-o1-transport".into())
                .spawn_scoped(scope, move || {
                    control_listener.run_capability_control_forwarded(shutdown, &forwarder)
                })?;
            let owner_result = self.run_with_ready_and_owner_work(
                shutdown,
                broker_authorizer,
                broker_handler,
                ready,
                |_, runtime_handler| match request_owner.handle_next_with(
                    Duration::ZERO,
                    &mut o1_authorizer,
                    |authorizer, context, request| {
                        process_o1(
                            authorizer,
                            &mut o1_handler,
                            runtime_handler,
                            context,
                            request,
                        )
                    },
                ) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(()),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "O1 request owner queue disconnected",
                    )),
                },
            );
            shutdown.store(true, Ordering::Release);
            let transport_result = transport
                .join()
                .map_err(|_| io::Error::other("O1 transport thread panicked"))?;
            owner_result.and(transport_result)
        })
    }

    /// Runtime-owner loop with both O1 operation requests and pre-token grant
    /// issuance. Both queues are polled on this thread and share the exact
    /// same membership-gated authorizer and runtime handler.
    pub fn run_with_forwarded_capability_control_and_runtime_and_grant_issue<A, H, F, OA, OH, P>(
        &self,
        shutdown: &AtomicBool,
        broker_authorizer: &mut A,
        broker_handler: &mut H,
        ready: F,
        owner: ForwardedRuntimeO1Owner<OA, OH>,
        mut process_o1: P,
    ) -> io::Result<()>
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
        F: FnOnce() -> io::Result<()>,
        OA: crate::capability_control_protocol::CapabilityControlAuthorizer
            + crate::o1_grant_issue_protocol::O1ControlGrantIssuer,
        P: FnMut(
            &mut OA,
            &mut OH,
            &mut H,
            &OA::Context,
            &crate::capability_control_protocol::CapabilityControlRequest,
        ) -> Result<crate::broker::StrictJson, crate::broker::BrokerFault>,
    {
        let ForwardedRuntimeO1Owner {
            control:
                ForwardedCapabilityControlOwner {
                    listener: control_listener,
                    forwarder,
                    mut request_owner,
                    authorizer: mut o1_authorizer,
                    handler: mut o1_handler,
                },
            grant_issue:
                ForwardedO1GrantIssueOwner {
                    listener: issue_listener,
                    forwarder: issue_forwarder,
                    request_owner: mut issue_request_owner,
                },
            revocation_update,
        } = owner;
        thread::scope(|scope| {
            let transport = thread::Builder::new()
                .name("ozmad-o1-transport".into())
                .spawn_scoped(scope, move || {
                    control_listener.run_o1_control_and_grant_issue_forwarded(
                        shutdown,
                        &forwarder,
                        &issue_listener,
                        &issue_forwarder,
                        revocation_update.as_ref(),
                    )
                })?;
            let owner_result = self.run_with_ready_and_owner_work(
                shutdown,
                broker_authorizer,
                broker_handler,
                ready,
                |_, runtime_handler| {
                    match request_owner.handle_next_with(
                        Duration::ZERO,
                        &mut o1_authorizer,
                        |authorizer, context, request| {
                            process_o1(
                                authorizer,
                                &mut o1_handler,
                                runtime_handler,
                                context,
                                request,
                            )
                        },
                    ) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "O1 request owner queue disconnected",
                            ));
                        }
                    }
                    match issue_request_owner.handle_next(Duration::ZERO, &mut o1_authorizer) {
                        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(()),
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "O1 grant issue owner queue disconnected",
                            ))
                        }
                    }?;
                    o1_authorizer.process_pending_owner_updates().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "O1 owner update processing failed",
                        )
                    })
                },
            );
            shutdown.store(true, Ordering::Release);
            let transport_result = transport
                .join()
                .map_err(|_| io::Error::other("O1 transport thread panicked"))?;
            owner_result.and(transport_result)
        })
    }

    fn serve_client<A, H>(&self, stream: &mut UnixStream, authorizer: &mut A, handler: &mut H)
    where
        A: RequestAuthorizer,
        H: RequestHandler<A::Context>,
    {
        // Protocol errors and absolute client I/O deadlines are scoped to this connection.
        // They must not let an unauthenticated peer stop the listener.
        let _ = broker::serve_one_with_timeout(stream, self.client_timeout, authorizer, handler);
    }
}

impl Drop for BrokerListener {
    fn drop(&mut self) {
        remove_socket_if_identity(
            &self.socket_path,
            SocketIdentity {
                device: self.socket_device,
                inode: self.socket_inode,
            },
        )
        .ok();
    }
}

fn validate_private_parent(metadata: &fs::Metadata) -> io::Result<()> {
    let mode = metadata.mode();
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || mode & 0o700 != 0o700
        || mode & 0o066 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "broker socket parent must be owned and owner-writable; non-owners may only traverse it",
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

fn socket_identity(path: &Path) -> io::Result<SocketIdentity> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "broker path is not a socket owned by this effective UID",
        ));
    }
    Ok(SocketIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn acquire_listener_lock(socket_path: &Path) -> io::Result<File> {
    let mut lock_name = socket_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no filename"))?
        .to_os_string();
    lock_name.push(".lock");
    let lock_path = socket_path.with_file_name(lock_name);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "broker lock must be an owned private regular file",
        ));
    }
    // SAFETY: `file` owns a valid descriptor; flock does not retain pointers.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK)
            || error.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another broker listener holds the socket lock",
            ));
        }
        return Err(error);
    }
    Ok(file)
}

fn remove_stale_owned_socket(path: &Path) -> io::Result<()> {
    let identity = match socket_identity(path) {
        Ok(identity) => identity,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };

    match UnixStream::connect(path) {
        Ok(stream) => {
            drop(stream);
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "broker socket already has a live listener",
            ));
        }
        Err(error) if error.raw_os_error() == Some(libc::ECONNREFUSED) => {}
        Err(error) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("broker socket liveness is unknown; refusing to unlink: {error}"),
            ));
        }
    }

    let current = socket_identity(path).map_err(|error| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("broker socket changed during stale check: {error}"),
        )
    })?;
    if current != identity {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "broker socket changed during stale check",
        ));
    }
    remove_socket_if_identity(path, identity)
}

fn remove_socket_if_identity(path: &Path, identity: SocketIdentity) -> io::Result<()> {
    let current = match socket_identity(path) {
        Ok(identity) => identity,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if current != identity {
        return Ok(());
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{BrokerFault, BrokerRequest, Operation, PeerCredentials};
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Instant;

    struct Deny;

    impl RequestAuthorizer for Deny {
        type Context = ();

        fn authorize(
            &mut self,
            _: PeerCredentials,
            _: &BrokerRequest,
        ) -> Result<Self::Context, BrokerFault> {
            Err(BrokerFault::Denied)
        }
    }

    struct MustNotRun;

    impl RequestHandler<()> for MustNotRun {
        fn handle(&mut self, _: &(), _: &BrokerRequest) -> Result<Value, BrokerFault> {
            panic!("denied request reached handler")
        }
    }

    struct AllowCurrentUid;

    impl RequestAuthorizer for AllowCurrentUid {
        type Context = PeerCredentials;

        fn authorize(
            &mut self,
            peer: PeerCredentials,
            _: &BrokerRequest,
        ) -> Result<Self::Context, BrokerFault> {
            if peer.uid == unsafe { libc::geteuid() } {
                Ok(peer)
            } else {
                Err(BrokerFault::Denied)
            }
        }
    }

    struct SharedRuntimeHandler(Arc<std::sync::Mutex<Vec<String>>>);

    impl RequestHandler<PeerCredentials> for SharedRuntimeHandler {
        fn handle(
            &mut self,
            _: &PeerCredentials,
            request: &BrokerRequest,
        ) -> Result<Value, BrokerFault> {
            self.0
                .lock()
                .unwrap()
                .push(format!("broker:{}", request.request_id));
            Ok(json!({"accepted": true}))
        }
    }

    impl crate::capability_control_protocol::CapabilityControlHandler<PeerCredentials>
        for SharedRuntimeHandler
    {
        fn handle(
            &mut self,
            _: &PeerCredentials,
            request: &crate::capability_control_protocol::CapabilityControlRequest,
        ) -> Result<crate::broker::StrictJson, BrokerFault> {
            self.0
                .lock()
                .unwrap()
                .push(format!("o1:{}", request.request_id));
            Ok(crate::broker::StrictJson(json!({"accepted": true})))
        }
    }

    struct AllowO1CurrentUid;

    impl crate::capability_control_protocol::CapabilityControlAuthorizer for AllowO1CurrentUid {
        type Context = PeerCredentials;

        fn preflight(
            &mut self,
            peer: crate::broker::AuthenticatedPeerCredentials,
        ) -> Result<(), BrokerFault> {
            if peer.credentials().uid == unsafe { libc::geteuid() } {
                Ok(())
            } else {
                Err(BrokerFault::Denied)
            }
        }

        fn authorize(
            &mut self,
            peer: crate::broker::AuthenticatedPeerCredentials,
            _: &crate::capability_control_protocol::CapabilityControlRequest,
        ) -> Result<Self::Context, BrokerFault> {
            self.preflight(peer)?;
            Ok(peer.credentials())
        }
    }

    struct CurrentWorker;

    impl crate::capability_launch::CapabilityWorkerPeerPolicy for CurrentWorker {
        fn authorize_peer(
            &mut self,
            peer: PeerCredentials,
            binding: &crate::capability_launch::CapabilityLaunchBinding,
        ) -> bool {
            peer.uid == unsafe { libc::geteuid() }
                && peer.pid == std::process::id()
                && binding.dispatch_id == "listener-dispatch"
        }
    }

    struct WaitForWorkerClose;

    impl crate::capability_worker_channel::CapabilityWorkerChannelHandler for WaitForWorkerClose {
        fn serve(
            &self,
            stream: &mut UnixStream,
            session: &crate::capability_launch::CapabilityWorkerSession,
            registry: Arc<Mutex<crate::capability_launch::CapabilityLaunchRegistry>>,
            shutdown: Arc<AtomicBool>,
        ) {
            use std::io::Read;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(25)));
            let mut byte = [0; 1];
            while !shutdown.load(Ordering::Acquire) {
                let live = registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if crate::capability_worker_channel::require_active_worker_session(
                    stream, &live, session,
                )
                .is_err()
                {
                    return;
                }
                drop(live);
                match stream.read(&mut byte) {
                    Ok(0) => return,
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => return,
                }
            }
        }
    }

    fn private_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ozma-broker-listener-{label}-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    fn root_pinned_membership_fixture(
        dir: &Path,
    ) -> (
        crate::node_identity::NodeIdentityStore,
        crate::mesh_runtime_policy::RootPinnedMeshRuntime,
        ed25519_dalek::SigningKey,
    ) {
        use crate::enrollment_revocation::{RevokedIdentity, SignedRevocationSnapshot};
        use crate::membership_credential::SignedMembershipCredential;
        use ed25519_dalek::{Signer, SigningKey};
        use std::collections::BTreeSet;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect()
        }

        let uid = unsafe { libc::geteuid() };
        let node = crate::node_identity::NodeIdentityStore::open_or_create(
            dir.join("node.key"),
            "node-a",
            uid,
        )
        .unwrap();
        let now = SystemTime::now();
        let now_unix = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let membership_key = SigningKey::from_bytes(&[131; 32]);
        let revocation_key = SigningKey::from_bytes(&[132; 32]);
        let mut credential = SignedMembershipCredential {
            credential_id: "listener-test-membership".into(),
            identity: node.identity().clone(),
            issued_at_unix: now_unix.saturating_sub(1),
            expires_at_unix: now_unix + 3600,
            scopes: ["mesh.lease.start".to_owned(), "mesh.lease.stop".to_owned()]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            signature: [0; 64],
        };
        credential.signature = membership_key
            .sign(&credential.canonical_signing_bytes().unwrap())
            .to_bytes();
        let mut revocations = SignedRevocationSnapshot {
            sequence: 1,
            issued_at_unix: now_unix.saturating_sub(1),
            expires_at_unix: now_unix + 3600,
            revoked: Vec::<RevokedIdentity>::new(),
            signature: [0; 64],
        };
        revocations.signature = revocation_key
            .sign(&revocations.canonical_signing_bytes().unwrap())
            .to_bytes();
        let config = dir.join("mesh-runtime.json");
        fs::write(
            &config,
            serde_json::to_vec(&json!({
                "format": 1,
                "membership_authority_key_hex": hex(&membership_key.verifying_key().to_bytes()),
                "revocation_authority_key_hex": hex(&revocation_key.verifying_key().to_bytes()),
                "credential": {
                    "credential_id": credential.credential_id,
                    "node_id": credential.identity.node_id.0,
                    "public_key_fingerprint": credential.identity.public_key_fingerprint.0,
                    "issued_at_unix": credential.issued_at_unix,
                    "expires_at_unix": credential.expires_at_unix,
                    "scopes": credential.scopes,
                    "signature_hex": hex(&credential.signature),
                },
                "revocations": {
                    "sequence": revocations.sequence,
                    "issued_at_unix": revocations.issued_at_unix,
                    "expires_at_unix": revocations.expires_at_unix,
                    "revoked": revocations.revoked.iter().map(|entry| json!({
                        "node_id": entry.node_id.0,
                        "public_key_fingerprint": entry.public_key_fingerprint.0,
                    })).collect::<Vec<_>>(),
                    "signature_hex": hex(&revocations.signature),
                },
                "selected_node_id": node.identity().node_id.0,
                "allowed_owners": ["tenant.app"],
                "policy_digest": "ab".repeat(32),
                "claim": {"cpu_millis": 250, "memory_bytes": 4096, "process_count": 1},
                "backend": "native_process",
                "lease_ttl_ms": 30000,
                "max_observation_age_ms": 5000,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let membership = crate::mesh_runtime_policy::RootPinnedMeshRuntime::load(
            &config,
            &dir.join("revocations.journal"),
            uid,
            &node,
            now,
        )
        .unwrap();
        (node, membership, revocation_key)
    }

    fn send_request(stream: &mut UnixStream) {
        let request = BrokerRequest {
            protocol_version: broker::PROTOCOL_VERSION,
            request_id: "request-1".into(),
            operation: Operation::SettingsPut,
            payload: broker::StrictJson(json!({"key": "theme", "value": "x"})),
        };
        let body = serde_json::to_vec(&request).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
    }

    #[test]
    fn worker_listener_closes_session_when_peer_disconnects() {
        let dir = private_dir("worker-channel");
        let path = dir.join("worker.sock");
        let listener = BrokerListener::bind(&path, Duration::from_secs(1)).unwrap();
        let binding = crate::capability_launch::CapabilityLaunchBinding {
            dispatch_id: "listener-dispatch".into(),
            generation: 1,
            workload_id: "worker-1".into(),
            manifest_digest: "a".repeat(64),
            sdk_leases: vec![crate::capability_dispatch::SdkServiceDispatchLease {
                resource_id: "pty".into(),
                lease_id: "sdk-lease-1".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: crate::capability_dispatch::SdkLeaseScopeKind::Session,
                scope: crate::capability_dispatch::SdkLeaseScope::Qualified(
                    crate::capability_dispatch::QualifiedRef {
                        mesh: "mesh-a".into(),
                        id: "session-1".into(),
                    },
                ),
            }],
            resource_lease_id: "resource-lease-1".into(),
            resource_fencing_epoch: 1,
        };
        let registry = Arc::new(Mutex::new(
            crate::capability_launch::CapabilityLaunchRegistry::new(path.to_string_lossy().into())
                .unwrap(),
        ));
        let secret = registry.lock().unwrap().mint(binding).unwrap();
        let handle = secret
            .environment()
            .into_iter()
            .find(|(key, _)| *key == crate::workload::LaunchSecret::HANDLE_ENV)
            .unwrap()
            .1
            .to_owned();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let server_registry = Arc::clone(&registry);
        let server = std::thread::spawn(move || {
            listener.run_capability_workers(
                server_shutdown,
                server_registry,
                Arc::new(|| CurrentWorker),
                Arc::new(WaitForWorkerClose),
                Duration::from_secs(1),
                2,
            )
        });

        let mut client = UnixStream::connect(&path).unwrap();
        let hello = format!(
            "{{\"schema_version\":{},\"launch_handle\":\"{handle}\"}}",
            crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION
        );
        client
            .write_all(&(hello.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(hello.as_bytes()).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response).unwrap()["accepted"],
            true
        );
        assert_eq!(registry.lock().unwrap().active_sessions(), 1);

        drop(client);
        let deadline = Instant::now() + Duration::from_secs(1);
        while registry.lock().unwrap().active_sessions() != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(registry.lock().unwrap().active_sessions(), 0);

        // The production-shaped listener has no trusted restart-adoption
        // authority installed. A reconnect credential therefore receives a
        // generic denial and never creates a worker session.
        let mut reconnect = UnixStream::connect(&path).unwrap();
        let hello = serde_json::json!({
            "schema_version": crate::capability_worker_channel::CAPABILITY_WORKER_HANDSHAKE_VERSION,
            "reconnect_handle": "untrusted-reconnect-handle"
        });
        let hello = serde_json::to_vec(&hello).unwrap();
        reconnect
            .write_all(&(hello.len() as u32).to_be_bytes())
            .unwrap();
        reconnect.write_all(&hello).unwrap();
        let mut prefix = [0; 4];
        reconnect.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        reconnect.read_exact(&mut response).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response).unwrap()["accepted"],
            false
        );
        assert_eq!(registry.lock().unwrap().active_sessions(), 0);

        shutdown.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        drop(registry);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn binds_peer_connectable_socket_in_nonwritable_parent_and_removes_it_on_drop() {
        let dir = private_dir("permissions");
        let path = dir.join("broker.sock");
        let listener = BrokerListener::bind(&path, Duration::from_millis(100)).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.mode() & 0o777, 0o666);
        drop(listener);
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn accepts_execute_only_parent_for_credential_gated_app_peers() {
        let dir = private_dir("execute-parent");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o711)).unwrap();
        let listener =
            BrokerListener::bind(dir.join("broker.sock"), Duration::from_millis(100)).unwrap();
        assert_eq!(
            fs::symlink_metadata(listener.socket_path()).unwrap().mode() & 0o777,
            0o666
        );
        drop(listener);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_writable_parent() {
        let dir = private_dir("public-parent");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o733)).unwrap();
        assert_eq!(
            BrokerListener::bind(dir.join("broker.sock"), Duration::from_millis(100))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_to_unlink_regular_file_at_socket_path() {
        let dir = private_dir("regular-path");
        let path = dir.join("broker.sock");
        fs::write(&path, b"keep me").unwrap();
        assert_eq!(
            BrokerListener::bind(&path, Duration::from_millis(100))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read(&path).unwrap(), b"keep me");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn removes_a_stale_socket_owned_by_current_user() {
        let dir = private_dir("stale-socket");
        let path = dir.join("broker.sock");
        let stale = UnixListener::bind(&path).unwrap();
        drop(stale);
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());

        let listener = BrokerListener::bind(&path, Duration::from_millis(100)).unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        drop(listener);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_second_bind_while_first_listener_is_active() {
        let dir = private_dir("active-socket");
        let path = dir.join("broker.sock");
        let first = BrokerListener::bind(&path, Duration::from_millis(100)).unwrap();
        let identity_before = socket_identity(&path).unwrap();
        assert_eq!(
            remove_stale_owned_socket(&path).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );

        let error = BrokerListener::bind(&path, Duration::from_millis(100))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(socket_identity(&path).unwrap(), identity_before);

        drop(first);
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn serial_listener_survives_idle_timeout_denies_request_and_shuts_down() {
        let dir = private_dir("serve");
        let path = dir.join("broker.sock");
        let listener = Arc::new(BrokerListener::bind(&path, Duration::from_millis(60)).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let run_listener = Arc::clone(&listener);
        let run_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            run_listener
                .run(&run_shutdown, &mut Deny, &mut MustNotRun)
                .unwrap();
        });

        let mut idle = UnixStream::connect(&path).unwrap();
        idle.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut probe = [0_u8; 1];
        assert!(matches!(idle.read(&mut probe), Ok(0) | Err(_)));
        drop(idle);

        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        send_request(&mut client);
        let mut prefix = [0_u8; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(response["result"]["Err"], "denied");

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        drop(client);
        drop(listener);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ready_callback_runs_on_request_thread_before_client_requests_are_served() {
        let dir = private_dir("ready-callback");
        let path = dir.join("broker.sock");
        let listener = Arc::new(BrokerListener::bind(&path, Duration::from_millis(500)).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let listener_ready = Arc::new(AtomicBool::new(false));
        let launch_started = Arc::new(AtomicBool::new(false));
        let run_listener = Arc::clone(&listener);
        let run_shutdown = Arc::clone(&shutdown);
        let run_ready = Arc::clone(&listener_ready);
        let server = thread::spawn(move || {
            run_listener
                .run_with_ready(&run_shutdown, &mut Deny, &mut MustNotRun, || {
                    run_ready.store(true, Ordering::Release);
                    ready_tx.send(()).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "readiness receiver closed")
                    })
                })
                .unwrap();
        });

        let launch_ready = Arc::clone(&listener_ready);
        let launch_started_flag = Arc::clone(&launch_started);
        let app_host = thread::spawn(move || {
            ready_rx.recv().unwrap();
            assert!(launch_ready.load(Ordering::Acquire));
            let mut client = UnixStream::connect(&path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
            send_request(&mut client);
            let mut prefix = [0_u8; 4];
            client.read_exact(&mut prefix).unwrap();
            let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
            client.read_exact(&mut response).unwrap();
            let response: serde_json::Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(response["result"]["Err"], "denied");
            launch_started_flag.store(true, Ordering::Release);
        });
        app_host.join().unwrap();
        assert!(launch_started.load(Ordering::Acquire));

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        drop(listener);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn owner_work_and_broker_requests_share_one_serial_handler_instance() {
        use crate::capability_control_protocol::{
            bounded_runtime_forwarder, CapabilityControlOperation, CapabilityControlRequest,
            CapabilityDispatchTarget,
        };

        let dir = private_dir("owner-work");
        let path = dir.join("broker.sock");
        let listener = Arc::new(BrokerListener::bind(&path, Duration::from_secs(1)).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (forwarder, mut owner) = bounded_runtime_forwarder(2).unwrap();
        let peer = PeerCredentials {
            pid: std::process::id(),
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let o1_reply = forwarder
            .try_submit(
                crate::broker::test_authenticated_peer_credentials(peer),
                CapabilityControlRequest {
                    context: crate::capability_control_protocol::CapabilityControlContext {
                        ozmad_control_authorization: crate::capability_control_protocol::OzmadControlAuthorizationContext::test_context(),
                    },
                    schema_version:
                        crate::capability_control_protocol::CAPABILITY_CONTROL_SCHEMA_VERSION,
                    request_id: "owner-work-o1".into(),
                    operation: CapabilityControlOperation::Observe,
                    payload: CapabilityDispatchTarget {
                        dispatch_id: "dispatch-1".into(),
                    },
                },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();

        let records = Arc::new(std::sync::Mutex::new(Vec::new()));
        let run_listener = Arc::clone(&listener);
        let run_shutdown = Arc::clone(&shutdown);
        let run_records = Arc::clone(&records);
        let server = thread::spawn(move || {
            let mut broker_authorizer = AllowCurrentUid;
            let mut o1_authorizer = AllowO1CurrentUid;
            let mut handler = SharedRuntimeHandler(run_records);
            run_listener
                .run_with_ready_and_owner_work(
                    &run_shutdown,
                    &mut broker_authorizer,
                    &mut handler,
                    || {
                        ready_tx.send(()).map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "ready receiver closed")
                        })
                    },
                    |_, handler| {
                        match owner.handle_next(Duration::ZERO, &mut o1_authorizer, handler) {
                            Ok(()) => {}
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "O1 owner queue disconnected",
                                ));
                            }
                        }
                        let saw_both = {
                            let records = handler.0.lock().unwrap();
                            records.iter().any(|entry| entry == "o1:owner-work-o1")
                                && records.iter().any(|entry| entry == "broker:request-1")
                        };
                        if saw_both {
                            run_shutdown.store(true, Ordering::Release);
                        }
                        Ok(())
                    },
                )
                .unwrap();
        });

        ready_rx.recv().unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        send_request(&mut client);
        let mut prefix = [0_u8; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(response["result"]["Ok"]["accepted"], true);

        let o1_response = o1_reply.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(o1_response.request_id, "owner-work-o1");
        assert_eq!(
            o1_response.result,
            Ok(crate::broker::StrictJson(json!({"accepted": true})))
        );
        server.join().unwrap();
        assert_eq!(
            &*records.lock().unwrap(),
            &["o1:owner-work-o1", "broker:request-1"]
        );

        drop(client);
        drop(listener);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forwarded_o1_endpoint_uses_runtime_owner_and_deny_all_authority() {
        use crate::capability_control_protocol::{
            bounded_runtime_forwarder, CapabilityControlContext, CapabilityControlOperation,
            CapabilityControlRequest, CapabilityControlResponse, CapabilityDispatchTarget,
            OzmadControlAuthorizationContext, CAPABILITY_CONTROL_SCHEMA_VERSION,
        };

        let dir = private_dir("forwarded-o1-deny-all");
        let broker = BrokerListener::bind(dir.join("broker.sock"), Duration::from_secs(1)).unwrap();
        let control =
            BrokerListener::bind(dir.join("control.sock"), Duration::from_secs(1)).unwrap();
        let control_path = dir.join("control.sock");
        let shutdown = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (forwarder, owner) = bounded_runtime_forwarder(2).unwrap();
        let run_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let mut broker_authorizer = Deny;
            let mut broker_handler = MustNotRun;
            broker
                .run_with_forwarded_capability_control_and_runtime(
                    &run_shutdown,
                    &mut broker_authorizer,
                    &mut broker_handler,
                    || {
                        ready_tx.send(()).map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "ready receiver closed")
                        })
                    },
                    ForwardedCapabilityControlOwner {
                        listener: control,
                        forwarder,
                        request_owner: owner,
                        authorizer:
                            crate::capability_control_authority::DenyAllCapabilityControlAuthorizer,
                        handler:
                            crate::capability_control_authority::DenyAllCapabilityControlHandler,
                    },
                    |_authorizer, o1_handler, _runtime_handler, context, request| {
                        crate::capability_control_protocol::CapabilityControlHandler::handle(
                            o1_handler, context, request,
                        )
                    },
                )
                .unwrap();
        });
        ready_rx.recv().unwrap();

        let request = CapabilityControlRequest {
            schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
            request_id: "deny-default-1".into(),
            operation: CapabilityControlOperation::Start,
            context: CapabilityControlContext {
                ozmad_control_authorization: OzmadControlAuthorizationContext::test_context(),
            },
            payload: CapabilityDispatchTarget {
                dispatch_id: "dispatch-1".into(),
            },
        };
        let body = serde_json::to_vec(&request).unwrap();
        let mut client = UnixStream::connect(control_path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: CapabilityControlResponse = serde_json::from_slice(&response).unwrap();
        assert_eq!(response.request_id, request.request_id);
        assert_eq!(response.result, Err(BrokerFault::Denied));

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forwarded_grant_issue_socket_uses_same_owner_and_denies_without_trust() {
        use crate::capability_control_protocol::{
            bounded_runtime_forwarder, O1ControlGrantIssueRequest, O1ControlGrantIssueResponse,
        };
        use crate::o1_grant_issue_protocol::bounded_o1_grant_issue_forwarder;

        let dir = private_dir("forwarded-o1-grant-issue-deny-all");
        let broker = BrokerListener::bind(dir.join("broker.sock"), Duration::from_secs(1)).unwrap();
        let control =
            BrokerListener::bind(dir.join("control.sock"), Duration::from_secs(2)).unwrap();
        let issue = BrokerListener::bind(dir.join("issue.sock"), Duration::from_secs(2)).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (control_forwarder, control_owner) = bounded_runtime_forwarder(2).unwrap();
        let (issue_forwarder, issue_owner) = bounded_o1_grant_issue_forwarder(2).unwrap();
        let run_shutdown = Arc::clone(&shutdown);
        let server = thread::spawn(move || {
            let mut broker_authorizer = Deny;
            let mut broker_handler = MustNotRun;
            broker
                .run_with_forwarded_capability_control_and_runtime_and_grant_issue(
                    &run_shutdown,
                    &mut broker_authorizer,
                    &mut broker_handler,
                    || {
                        ready_tx.send(()).map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "ready receiver closed")
                        })
                    },
                    ForwardedRuntimeO1Owner {
                        control: ForwardedCapabilityControlOwner {
                            listener: control,
                            forwarder: control_forwarder,
                            request_owner: control_owner,
                            authorizer: crate::capability_control_authority::DenyAllCapabilityControlAuthorizer,
                            handler: crate::capability_control_authority::DenyAllCapabilityControlHandler,
                        },
                        grant_issue: ForwardedO1GrantIssueOwner {
                            listener: issue,
                            forwarder: issue_forwarder,
                            request_owner: issue_owner,
                        },
                        revocation_update: None,
                    },
                    |_authorizer, o1_handler, _runtime_handler, context, request| {
                        crate::capability_control_protocol::CapabilityControlHandler::handle(
                            o1_handler, context, request,
                        )
                    },
                )
                .unwrap();
        });
        ready_rx.recv().unwrap();

        // Leave an incomplete control frame open. Its transport must wait for
        // the control deadline without blocking grant issuance on the other
        // socket.
        let mut stalled_control = UnixStream::connect(dir.join("control.sock")).unwrap();
        stalled_control.write_all(&64_u32.to_be_bytes()).unwrap();
        thread::sleep(Duration::from_millis(50));

        let request = O1ControlGrantIssueRequest {
            schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
            request_id: "grant-deny-default".into(),
            operation: crate::capability_control_protocol::CapabilityControlOperation::Start,
            dispatch_id: "dispatch-1".into(),
            ttl_ms: 5000,
        };
        let body = serde_json::to_vec(&request).unwrap();
        let mut client = UnixStream::connect(dir.join("issue.sock")).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(750)))
            .unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response_body = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response_body).unwrap();
        let response: O1ControlGrantIssueResponse = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(response.request_id, request.request_id);
        assert_eq!(response.result, Err(BrokerFault::Denied));

        drop(stalled_control);
        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forwarded_grant_issue_retry_after_lost_reply_reuses_owner_token() {
        use crate::capability_control_protocol::{
            bounded_runtime_forwarder, CapabilityControlAuthorizer, O1ControlGrantIssueRequest,
            O1ControlGrantIssueResponse,
        };
        use crate::o1_control_grants::O1ControlGrantToken;
        use crate::o1_grant_issue_protocol::{
            bounded_o1_grant_issue_forwarder, O1ControlGrantIssuer,
        };
        use std::sync::atomic::AtomicUsize;

        const TOKEN: &str = "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        struct RetryIssuer {
            shutdown: Arc<AtomicBool>,
            calls: Arc<AtomicUsize>,
            issued: Option<(O1ControlGrantIssueRequest, String)>,
        }

        impl O1ControlGrantIssuer for RetryIssuer {
            fn issue(
                &mut self,
                _: crate::broker::AuthenticatedPeerCredentials,
                request: &O1ControlGrantIssueRequest,
            ) -> Result<O1ControlGrantToken, BrokerFault> {
                let token = match &self.issued {
                    Some((prior, token)) if prior == request => token.clone(),
                    Some(_) => return Err(BrokerFault::Denied),
                    None => {
                        self.issued = Some((request.clone(), TOKEN.to_owned()));
                        TOKEN.to_owned()
                    }
                };
                if self.calls.fetch_add(1, Ordering::AcqRel) + 1 == 2 {
                    self.shutdown.store(true, Ordering::Release);
                }
                Ok(O1ControlGrantToken::test_token(token))
            }
        }

        impl CapabilityControlAuthorizer for RetryIssuer {
            type Context = ();

            fn preflight(
                &mut self,
                _: crate::broker::AuthenticatedPeerCredentials,
            ) -> Result<(), BrokerFault> {
                Err(BrokerFault::Denied)
            }

            fn authorize(
                &mut self,
                _: crate::broker::AuthenticatedPeerCredentials,
                _: &crate::capability_control_protocol::CapabilityControlRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Err(BrokerFault::Denied)
            }
        }

        let dir = private_dir("forwarded-o1-grant-issue-retry");
        let broker = BrokerListener::bind(dir.join("broker.sock"), Duration::from_secs(1)).unwrap();
        let control =
            BrokerListener::bind(dir.join("control.sock"), Duration::from_secs(1)).unwrap();
        let issue = BrokerListener::bind(dir.join("issue.sock"), Duration::from_secs(1)).unwrap();
        let issue_path = dir.join("issue.sock");
        let shutdown = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (control_forwarder, control_owner) = bounded_runtime_forwarder(2).unwrap();
        let (issue_forwarder, issue_owner) = bounded_o1_grant_issue_forwarder(2).unwrap();
        let run_shutdown = Arc::clone(&shutdown);
        let issuer_shutdown = Arc::clone(&shutdown);
        let issuer_calls = Arc::clone(&calls);
        let server = thread::spawn(move || {
            let mut broker_authorizer = Deny;
            let mut broker_handler = MustNotRun;
            broker
                .run_with_forwarded_capability_control_and_runtime_and_grant_issue(
                    &run_shutdown,
                    &mut broker_authorizer,
                    &mut broker_handler,
                    || {
                        ready_tx.send(()).map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "ready receiver closed")
                        })
                    },
                    ForwardedRuntimeO1Owner {
                        control: ForwardedCapabilityControlOwner {
                            listener: control,
                            forwarder: control_forwarder,
                            request_owner: control_owner,
                            authorizer: RetryIssuer {
                                shutdown: issuer_shutdown,
                                calls: issuer_calls,
                                issued: None,
                            },
                            handler:
                                crate::capability_control_authority::DenyAllCapabilityControlHandler,
                        },
                        grant_issue: ForwardedO1GrantIssueOwner {
                            listener: issue,
                            forwarder: issue_forwarder,
                            request_owner: issue_owner,
                        },
                        revocation_update: None,
                    },
                    |_authorizer, o1_handler, _runtime_handler, context, request| {
                        crate::capability_control_protocol::CapabilityControlHandler::handle(
                            o1_handler, context, request,
                        )
                    },
                )
                .unwrap();
        });
        ready_rx.recv().unwrap();

        let request = O1ControlGrantIssueRequest {
            schema_version: crate::capability_control_protocol::O1_GRANT_ISSUE_SCHEMA_VERSION,
            request_id: "grant-lost-reply-exact-retry".into(),
            operation: crate::capability_control_protocol::CapabilityControlOperation::Start,
            dispatch_id: "dispatch-1".into(),
            ttl_ms: 5000,
        };
        let body = serde_json::to_vec(&request).unwrap();
        let mut first = UnixStream::connect(&issue_path).unwrap();
        first
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        first.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
        first.write_all(&body).unwrap();
        drop(first);

        let mut retry = UnixStream::connect(&issue_path).unwrap();
        retry
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        retry.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
        retry.write_all(&body).unwrap();
        let mut prefix = [0; 4];
        retry.read_exact(&mut prefix).unwrap();
        let mut response_body = vec![0; u32::from_be_bytes(prefix) as usize];
        retry.read_exact(&mut response_body).unwrap();
        let response: O1ControlGrantIssueResponse = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(response.request_id, request.request_id);
        assert_eq!(response.result, Ok(TOKEN.to_owned()));
        server.join().unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forwarded_o1_authorized_fixture_uses_one_owner_for_membership_peer_dispatch_grant_and_receipt(
    ) {
        use crate::capability_control_authority::{
            O1ControlGrantVerifier, ResolvedCapabilityDispatch, TrustedCapabilityControlAuthorizer,
        };
        use crate::capability_control_protocol::{
            bounded_runtime_forwarder, CapabilityControlAuthorizer, CapabilityControlContext,
            CapabilityControlHandler, CapabilityControlOperation, CapabilityControlRequest,
            CapabilityControlResponse, CapabilityDispatchTarget, OzmadControlAuthorizationContext,
            OzmadControlAuthorizationEntry, CAPABILITY_CONTROL_SCHEMA_VERSION,
        };
        use crate::capability_control_receipts::{
            O1EndpointReceiptHandler, O1EndpointReceiptJournal,
        };
        use crate::capability_dispatch::{
            CapabilityDispatchRecord, CapabilityDispatchStore, QualifiedRef, SdkLeaseScope,
            SdkLeaseScopeKind, SdkServiceDispatchLease,
        };
        use crate::controller_peer_policy::{ControllerPeerContext, ControllerPeerPolicy};
        use crate::enrollment_revocation::{RevokedIdentity, SignedRevocationSnapshot};
        use ed25519_dalek::Signer;
        use std::sync::atomic::AtomicUsize;

        const PROVIDER_MESH: &str = "dev-ozma";
        const PROVIDER_ID: &str = "owner-loop-fixture";
        const TOKEN: &str = "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const DISPATCH: &str = "owner-loop-dispatch";

        struct GrantVerifier(Arc<AtomicUsize>);

        impl O1ControlGrantVerifier for GrantVerifier {
            fn verify(
                &mut self,
                provider: &QualifiedRef,
                token: &str,
                controller: &ControllerPeerContext,
                dispatch: &ResolvedCapabilityDispatch,
                request: &CapabilityControlRequest,
            ) -> Result<(), BrokerFault> {
                self.0.fetch_add(1, Ordering::AcqRel);
                if provider.mesh == PROVIDER_MESH
                    && provider.id == PROVIDER_ID
                    && token == TOKEN
                    && controller.controller_id == dispatch.record.controller_id
                    && controller.dispatch_id == dispatch.record.dispatch_id
                    && request.operation == CapabilityControlOperation::Start
                {
                    Ok(())
                } else {
                    Err(BrokerFault::Denied)
                }
            }
        }

        struct Effect(Arc<AtomicUsize>);

        impl
            CapabilityControlHandler<
                crate::capability_control_authority::AuthorizedCapabilityControl,
            > for Effect
        {
            fn handle(
                &mut self,
                _context: &crate::capability_control_authority::AuthorizedCapabilityControl,
                _request: &CapabilityControlRequest,
            ) -> Result<crate::broker::StrictJson, BrokerFault> {
                self.0.fetch_add(1, Ordering::AcqRel);
                Ok(crate::broker::StrictJson(json!({"effect": "started"})))
            }
        }

        struct ReceiptEffect {
            journal: Arc<std::sync::Mutex<O1EndpointReceiptJournal>>,
            effect: Effect,
        }

        impl
            CapabilityControlHandler<
                crate::capability_control_authority::AuthorizedCapabilityControl,
            > for ReceiptEffect
        {
            fn handle(
                &mut self,
                context: &crate::capability_control_authority::AuthorizedCapabilityControl,
                request: &CapabilityControlRequest,
            ) -> Result<crate::broker::StrictJson, BrokerFault> {
                let mut journal = self.journal.lock().unwrap();
                O1EndpointReceiptHandler::new(&mut self.effect, &mut journal)
                    .handle(context, request)
            }
        }

        fn request(
            dispatch_id: &str,
            token: &str,
            provider_id: &str,
            request_id: &str,
        ) -> CapabilityControlRequest {
            CapabilityControlRequest {
                schema_version: CAPABILITY_CONTROL_SCHEMA_VERSION,
                request_id: request_id.into(),
                operation: CapabilityControlOperation::Start,
                context: CapabilityControlContext {
                    ozmad_control_authorization: OzmadControlAuthorizationContext {
                        version: 1,
                        grants: vec![OzmadControlAuthorizationEntry {
                            provider: QualifiedRef {
                                mesh: PROVIDER_MESH.into(),
                                id: provider_id.into(),
                            },
                            token: token.into(),
                        }],
                    },
                },
                payload: CapabilityDispatchTarget {
                    dispatch_id: dispatch_id.into(),
                },
            }
        }

        fn transact(path: &Path, request: &CapabilityControlRequest) -> CapabilityControlResponse {
            let body = serde_json::to_vec(request).unwrap();
            let mut client = UnixStream::connect(path).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            client.write_all(&body).unwrap();
            let mut prefix = [0; 4];
            client.read_exact(&mut prefix).unwrap();
            let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
            client.read_exact(&mut response).unwrap();
            serde_json::from_slice(&response).unwrap()
        }

        let dir = private_dir("forwarded-o1-authorized-dev");
        let (node_identity, membership, revocation_key) = root_pinned_membership_fixture(&dir);
        let broker = BrokerListener::bind(dir.join("broker.sock"), Duration::from_secs(1)).unwrap();
        let control =
            BrokerListener::bind(dir.join("control.sock"), Duration::from_secs(1)).unwrap();
        let control_path = dir.join("control.sock");
        let state_dir = dir.join("owner-state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut dispatch_store =
            CapabilityDispatchStore::open(state_dir.join("dispatch.json")).unwrap();
        let session = QualifiedRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        };
        let dispatch_record = CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: "controller-east".into(),
            dispatch_id: DISPATCH.into(),
            manifest_digest: "a".repeat(64),
            template_id: "grid.read".into(),
            principal: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "principal-1".into(),
            },
            instance: QualifiedRef {
                mesh: "mesh-a".into(),
                id: "instance-1".into(),
            },
            session: session.clone(),
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk-grid-lease".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(1),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(session),
            }],
            ozma_workload_id: "mesh-workload-1".into(),
            ozma_resource_lease_id: "resource-lease-1".into(),
            ozma_resource_fencing_epoch: 1,
        };
        dispatch_store
            .prepare("prepare-owner-loop", dispatch_record)
            .unwrap();

        // The wrong-peer denial is checked against the same peer policy used
        // below by the actual listener. Kernel credentials on the socket are
        // immutable, so a test-only forged peer exercises the negative case.
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let mut wrong_peer_policy = ControllerPeerPolicy::test_policy_for_peer(uid, gid);
        assert_eq!(
            wrong_peer_policy.preflight(crate::broker::test_authenticated_peer_credentials(
                PeerCredentials {
                    pid: 1,
                    uid: uid.saturating_add(1),
                    gid
                },
            )),
            Err(BrokerFault::Denied)
        );

        let receipt_journal = Arc::new(std::sync::Mutex::new(
            O1EndpointReceiptJournal::open(state_dir.join("receipts.json")).unwrap(),
        ));
        let effect_calls = Arc::new(AtomicUsize::new(0));
        let grant_checks = Arc::new(AtomicUsize::new(0));
        let policy = ControllerPeerPolicy::test_policy_for_peer(uid, gid);
        let authorizer = TrustedCapabilityControlAuthorizer {
            peer_policy: policy,
            dispatches: dispatch_store,
            grant_verifier: GrantVerifier(Arc::clone(&grant_checks)),
            authorization_provider: QualifiedRef {
                mesh: PROVIDER_MESH.into(),
                id: PROVIDER_ID.into(),
            },
        };
        let (revocation_update_sender, revocation_update_owner) =
            crate::o1_revocation_update::bounded_o1_revocation_update_queue(8).unwrap();
        let authorizer =
            crate::o1_runtime_authority::MembershipGatedO1Authorizer::with_revocation_updates(
                authorizer,
                Some(membership),
                revocation_update_owner,
            );
        let handler = ReceiptEffect {
            journal: Arc::clone(&receipt_journal),
            effect: Effect(Arc::clone(&effect_calls)),
        };

        assert_eq!(receipt_journal.lock().unwrap().record_count(), 0);
        assert_eq!(effect_calls.load(Ordering::Acquire), 0);
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (forwarder, owner) = bounded_runtime_forwarder(8).unwrap();
        let server = thread::spawn(move || {
            let mut broker_authorizer = Deny;
            let mut broker_handler = MustNotRun;
            broker.run_with_forwarded_capability_control(
                &server_shutdown,
                &mut broker_authorizer,
                &mut broker_handler,
                || {
                    ready_tx
                        .send(())
                        .map_err(|_| io::Error::other("ready receiver closed"))
                },
                ForwardedCapabilityControlOwner {
                    listener: control,
                    forwarder,
                    request_owner: owner,
                    authorizer,
                    handler,
                },
            )
        });
        ready_rx.recv().unwrap();

        let bad_dispatch = request("missing-dispatch", TOKEN, PROVIDER_ID, "bad-dispatch");
        assert_eq!(
            transact(&control_path, &bad_dispatch).result,
            Err(BrokerFault::Denied)
        );
        assert_eq!(receipt_journal.lock().unwrap().record_count(), 0);
        assert_eq!(effect_calls.load(Ordering::Acquire), 0);

        let bad_grant = request(
            DISPATCH,
            "ozc1_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            PROVIDER_ID,
            "bad-grant",
        );
        assert_eq!(
            transact(&control_path, &bad_grant).result,
            Err(BrokerFault::Denied)
        );
        assert_eq!(receipt_journal.lock().unwrap().record_count(), 0);
        assert_eq!(effect_calls.load(Ordering::Acquire), 0);

        let accepted = request(DISPATCH, TOKEN, PROVIDER_ID, "authorized-start");
        let response = transact(&control_path, &accepted);
        assert_eq!(response.request_id, accepted.request_id);
        assert_eq!(
            response.result,
            Ok(crate::broker::StrictJson(json!({"effect": "started"})))
        );
        assert_eq!(receipt_journal.lock().unwrap().record_count(), 1);
        assert_eq!(effect_calls.load(Ordering::Acquire), 1);
        assert_eq!(grant_checks.load(Ordering::Acquire), 2);

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let identity = node_identity.identity();
        let mut revocation = SignedRevocationSnapshot {
            sequence: 2,
            issued_at_unix: now_unix.saturating_sub(1),
            expires_at_unix: now_unix + 3600,
            revoked: vec![RevokedIdentity {
                node_id: identity.node_id.clone(),
                public_key_fingerprint: identity.public_key_fingerprint.clone(),
            }],
            signature: [0; 64],
        };
        revocation.signature = revocation_key
            .sign(&revocation.canonical_signing_bytes().unwrap())
            .to_bytes();
        let signature_hex: String = revocation
            .signature
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let revocation_bytes = serde_json::to_vec(&json!({
            "format": 1,
            "sequence": revocation.sequence,
            "issued_at_unix": revocation.issued_at_unix,
            "expires_at_unix": revocation.expires_at_unix,
            "revoked": revocation.revoked.iter().map(|entry| json!({
                "node_id": entry.node_id.0,
                "public_key_fingerprint": entry.public_key_fingerprint.0,
            })).collect::<Vec<_>>(),
            "signature_hex": signature_hex,
        }))
        .unwrap();
        let revocation_reply = revocation_update_sender
            .try_submit_signed_snapshot(revocation_bytes)
            .unwrap();
        let revoked_request = request(DISPATCH, TOKEN, PROVIDER_ID, "start-after-revocation");
        let revoked_response = transact(&control_path, &revoked_request);
        assert_eq!(revoked_response.request_id, revoked_request.request_id);
        assert_eq!(revoked_response.result, Err(BrokerFault::Denied));
        assert_eq!(
            revocation_reply
                .recv_timeout(Duration::from_secs(1))
                .unwrap(),
            crate::o1_revocation_update::O1RevocationUpdateResult::Accepted
        );
        assert_eq!(grant_checks.load(Ordering::Acquire), 2);
        assert_eq!(receipt_journal.lock().unwrap().record_count(), 1);
        assert_eq!(effect_calls.load(Ordering::Acquire), 1);

        shutdown.store(true, Ordering::Release);
        server.join().unwrap().unwrap();
        drop(receipt_journal);
        drop(node_identity);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn forwarded_revocation_feed_is_polled_by_the_serialized_o1_owner() {
        use crate::capability_control_authority::DenyAllCapabilityControlHandler;
        use crate::capability_control_protocol::O1ControlGrantIssueRequest;
        use crate::capability_control_protocol::{
            CapabilityControlAuthorizer, CapabilityControlRequest,
        };
        use crate::o1_control_grants::O1ControlGrantToken;
        use crate::o1_grant_issue_protocol::{
            bounded_o1_grant_issue_forwarder, O1ControlGrantIssuer,
        };
        use crate::o1_revocation_update::{
            bounded_o1_revocation_update_queue, O1RevocationUpdateOwner, O1RevocationUpdateResult,
            O1RevocationUpdateStatus,
        };

        struct FeedOwner(O1RevocationUpdateOwner);

        impl CapabilityControlAuthorizer for FeedOwner {
            type Context = ();

            fn preflight(
                &mut self,
                _peer: crate::broker::AuthenticatedPeerCredentials,
            ) -> Result<(), BrokerFault> {
                Err(BrokerFault::Denied)
            }

            fn authorize(
                &mut self,
                _peer: crate::broker::AuthenticatedPeerCredentials,
                _request: &CapabilityControlRequest,
            ) -> Result<Self::Context, BrokerFault> {
                Err(BrokerFault::Denied)
            }

            fn process_pending_owner_updates(&mut self) -> Result<(), BrokerFault> {
                match self.0.try_recv() {
                    Ok(pending) => {
                        let result = if pending.decode().is_ok() {
                            O1RevocationUpdateResult::Accepted
                        } else {
                            O1RevocationUpdateResult::Denied
                        };
                        pending.respond(result);
                        Ok(())
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => Ok(()),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(BrokerFault::Denied),
                }
            }
        }

        impl O1ControlGrantIssuer for FeedOwner {
            fn issue(
                &mut self,
                _peer: crate::broker::AuthenticatedPeerCredentials,
                _request: &O1ControlGrantIssueRequest,
            ) -> Result<O1ControlGrantToken, BrokerFault> {
                Err(BrokerFault::Denied)
            }
        }

        let dir = private_dir("forwarded-o1-revocation-feed");
        let broker = BrokerListener::bind(dir.join("broker.sock"), Duration::from_secs(1)).unwrap();
        let control =
            BrokerListener::bind(dir.join("control.sock"), Duration::from_secs(1)).unwrap();
        let issue = BrokerListener::bind(dir.join("issue.sock"), Duration::from_secs(1)).unwrap();
        let feed_path = dir.join("revocation.sock");
        let feed = BrokerListener::bind(&feed_path, Duration::from_secs(1)).unwrap();
        let (control_forwarder, control_owner) =
            crate::capability_control_protocol::bounded_runtime_forwarder(2).unwrap();
        let (issue_forwarder, issue_owner) = bounded_o1_grant_issue_forwarder(2).unwrap();
        let (update_sender, update_owner) = bounded_o1_revocation_update_queue(2).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            let mut broker_authorizer = Deny;
            let mut broker_handler = MustNotRun;
            broker
                .run_with_forwarded_capability_control_and_runtime_and_grant_issue(
                    &server_shutdown,
                    &mut broker_authorizer,
                    &mut broker_handler,
                    || {
                        ready_tx.send(()).map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "ready receiver closed")
                        })
                    },
                    ForwardedRuntimeO1Owner {
                        control: ForwardedCapabilityControlOwner {
                            listener: control,
                            forwarder: control_forwarder,
                            request_owner: control_owner,
                            authorizer: FeedOwner(update_owner),
                            handler: DenyAllCapabilityControlHandler,
                        },
                        grant_issue: ForwardedO1GrantIssueOwner {
                            listener: issue,
                            forwarder: issue_forwarder,
                            request_owner: issue_owner,
                        },
                        revocation_update: Some(ForwardedO1RevocationUpdateOwner {
                            listener: feed,
                            sender: update_sender,
                            expected_uid: unsafe { libc::geteuid() },
                        }),
                    },
                    |_authorizer, handler, _runtime, context, request| {
                        crate::capability_control_protocol::CapabilityControlHandler::handle(
                            handler, context, request,
                        )
                    },
                )
                .unwrap();
        });
        ready_rx.recv().unwrap();

        let snapshot = serde_json::json!({
            "format": 1,
            "sequence": 2,
            "issued_at_unix": 10,
            "expires_at_unix": 20,
            "revoked": [],
            "signature_hex": "00".repeat(64),
        });
        let status = crate::o1_revocation_update::submit_signed_snapshot(
            &feed_path,
            &serde_json::to_vec(&snapshot).unwrap(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(status, O1RevocationUpdateStatus::Accepted);

        shutdown.store(true, Ordering::Release);
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
