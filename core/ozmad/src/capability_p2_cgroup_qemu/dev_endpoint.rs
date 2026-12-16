//! Standalone qemu-smoke O1 endpoint for the controller adapter integration.
//!
//! This endpoint uses a synthetic, in-memory owner backend. It exercises the
//! real O1 Unix transport, authorization, lifecycle handler and durable receipt
//! journal, but does not spawn a worker or prove readiness/containment.

use super::*;
use crate::broker::AuthenticatedPeerCredentials;
use crate::capability_control_protocol::{
    CapabilityControlHandler, CapabilityControlOperation, CapabilityControlRequest,
};
use crate::local_lease_coordinator::LocalLeaseBackend;
use crate::workload::{BackendCapabilities, LaunchSecret, WorkloadCapability};
use serde::Serialize;
use std::env;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;

const DISPATCH_ID: &str = "dispatch-p2-grid";
const CONTROLLER_ID: &str = "controller-p2-fixture";
const WORKLOAD_ID: &str = "p2.grid.7";
const CONTROL_PROVIDER_MESH: &str = "ozma-dev";
const CONTROL_PROVIDER_ID: &str = "p2-fixture";
const CONTROL_TOKEN: &str = "ozc1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Debug, Clone)]
struct Options {
    socket: PathBuf,
    state_dir: PathBuf,
    expected_uid: u32,
    expected_gid: u32,
}

struct FixtureAuthorizer {
    expected_uid: u32,
    expected_gid: u32,
    credential: SignedMembershipCredential,
    trusted: TrustedMeshLeaseContext,
    prepare: CapabilityPrepareRequest,
    time: LocalAdmissionTime,
}

impl crate::capability_control_protocol::CapabilityControlAuthorizer for FixtureAuthorizer {
    type Context = AuthorizedCapabilityLifecycle;

    fn preflight(&mut self, peer: AuthenticatedPeerCredentials) -> Result<(), BrokerFault> {
        let peer = peer.credentials();
        if peer.uid == self.expected_uid && peer.gid == self.expected_gid {
            Ok(())
        } else {
            Err(BrokerFault::Denied)
        }
    }

    fn authorize(
        &mut self,
        peer: AuthenticatedPeerCredentials,
        request: &CapabilityControlRequest,
    ) -> Result<Self::Context, BrokerFault> {
        self.preflight(peer)?;
        let operation_allowed = matches!(
            request.operation,
            CapabilityControlOperation::Capabilities
                | CapabilityControlOperation::Prepare
                | CapabilityControlOperation::Start
                | CapabilityControlOperation::Observe
                | CapabilityControlOperation::Stop
                | CapabilityControlOperation::Cancel
                | CapabilityControlOperation::Reconcile
                | CapabilityControlOperation::Revoke
        );
        let provider = QualifiedRef {
            mesh: CONTROL_PROVIDER_MESH.into(),
            id: CONTROL_PROVIDER_ID.into(),
        };
        if !operation_allowed
            || request.payload.dispatch_id != DISPATCH_ID
            || request
                .context
                .ozmad_control_authorization
                .token_for_provider(&provider)?
                != CONTROL_TOKEN
        {
            return Err(BrokerFault::Denied);
        }

        let mut trusted = self.trusted.clone();
        trusted.request_id.clone_from(&request.request_id);
        let context = AuthorizedCapabilityLifecycle::from_verified_policy(
            VerifiedCapabilityLifecycleContext {
                operation: request.operation,
                controller_id: CONTROLLER_ID.into(),
                dispatch_id: DISPATCH_ID.into(),
                request_id: request.request_id.clone(),
                generation: 7,
                credential: self.credential.clone(),
                trusted,
                time: self.time,
            },
        )?;
        if request.operation == CapabilityControlOperation::Prepare {
            let mut prepare = self.prepare.clone();
            prepare.dispatch_request_id.clone_from(&request.request_id);
            context.with_trusted_prepare_request(prepare)
        } else {
            Ok(context)
        }
    }
}

struct FixtureEffectHandler<'a> {
    control: &'a mut CapabilityWorkerControl,
    service: &'a mut MeshWorkloadService<'static>,
    backend: &'a mut FixtureOwnerBackend,
    launches: &'a mut CapabilityLaunchRegistry,
    authority: &'a TestAuthority,
    revoked: &'a mut bool,
}

impl CapabilityControlHandler<AuthorizedCapabilityLifecycle> for FixtureEffectHandler<'_> {
    fn handle(
        &mut self,
        context: &AuthorizedCapabilityLifecycle,
        request: &CapabilityControlRequest,
    ) -> Result<crate::broker::StrictJson, BrokerFault> {
        if request.operation == CapabilityControlOperation::Revoke && !*self.revoked {
            let verifier = PinnedRevocationVerifier::new(
                self.authority.revocation_key.verifying_key().to_bytes(),
            )
            .map_err(|_| BrokerFault::BackendUnavailable)?;
            let snapshot = signed_revocations(
                &self.authority.revocation_key,
                2,
                vec![RevokedIdentity {
                    node_id: self.authority.identity.node_id.clone(),
                    public_key_fingerprint: self.authority.identity.public_key_fingerprint.clone(),
                }],
            );
            self.service
                .accept_fixture_revocation_snapshot(&verifier, &snapshot, self.authority.now)
                .map_err(|_| BrokerFault::BackendUnavailable)?;
            *self.revoked = true;
        }
        let mut handler = CapabilityLifecycleHandler::new(
            self.control,
            self.service,
            self.backend,
            self.launches,
        );
        handler.handle(context, request)
    }
}

#[derive(Default)]
struct FixtureOwnerBackend {
    live_owners: BTreeSet<String>,
    committed_start_effects: u64,
    fences: u64,
    launch_deliveries: u64,
}

impl FixtureOwnerBackend {
    fn capabilities(&self) -> BackendCapabilities {
        let mut capabilities = BackendCapabilities::default();
        // This endpoint binds a synthetic digest but never loads or verifies an
        // artifact. Keep the capability observed-only so the fixture does not
        // inflate production artifact-verification claims.
        capabilities.declare(
            WorkloadCapability::TrustedArtifactVerification,
            EnforcementLevel::ObservedOnly,
        );
        capabilities
    }
}

impl LocalLeaseBackend for FixtureOwnerBackend {
    fn capabilities(&self) -> BackendCapabilities {
        FixtureOwnerBackend::capabilities(self)
    }

    fn prepare_launch(&mut self, _id: &WorkloadId, secret: LaunchSecret) -> Result<(), String> {
        drop(secret);
        self.launch_deliveries = self.launch_deliveries.saturating_add(1);
        Ok(())
    }

    fn cancel_launch(&mut self, _id: &WorkloadId) -> Result<(), String> {
        Ok(())
    }

    fn start(&mut self, lease: &ResourceLease) -> Result<(), String> {
        if self.live_owners.insert(lease.lease_id.clone()) {
            self.committed_start_effects = self.committed_start_effects.saturating_add(1);
        }
        if self.live_owners.len() > 1 {
            return Err("fixture backend observed more than one live owner".into());
        }
        Ok(())
    }

    fn fence_and_drain(
        &mut self,
        lease: &ResourceLease,
        command: &FenceCommand,
    ) -> Result<Option<FenceAcknowledgement>, String> {
        if command.lease_id != lease.lease_id
            || command.node_id != lease.node_id
            || command.previous_token != lease.fencing_token
            || command.required_token <= command.previous_token
        {
            return Err("fixture fence did not match the held resource lease".into());
        }
        if self.live_owners.remove(&lease.lease_id) {
            self.fences = self.fences.saturating_add(1);
        }
        Ok(Some(FenceAcknowledgement {
            node_id: command.node_id.clone(),
            accepted_token: command.required_token,
            outstanding_effects_drained: true,
        }))
    }
}

#[derive(Serialize)]
struct Audit<'a> {
    version: u32,
    mode: &'static str,
    receipt_executed: u64,
    receipt_replayed: u64,
    dropped_prepare_replies: u64,
    committed_start_effects: u64,
    live_owner_count: usize,
    fence_effects: u64,
    launch_deliveries: u64,
    latest_request_id: Option<&'a str>,
    latest_operation: Option<CapabilityControlOperation>,
    limitations: [&'static str; 5],
}

pub fn run_from_env() -> io::Result<()> {
    let options = parse_args(env::args().skip(1))?;
    run(options)
}

fn run(options: Options) -> io::Result<()> {
    if !options.socket.is_absolute() || !options.state_dir.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket and state directory must be absolute paths",
        ));
    }
    fs::create_dir_all(&options.state_dir)?;
    fs::set_permissions(&options.state_dir, fs::Permissions::from_mode(0o700))?;
    let metadata = fs::metadata(&options.state_dir)?;
    if metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || fs::read_dir(&options.state_dir)?.next().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state directory must be empty and owned by this user with mode 0700",
        ));
    }
    if options.socket.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "fixture socket path already exists",
        ));
    }
    let parent = options
        .socket
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    fs::create_dir_all(parent)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

    let directory = options.state_dir.clone();
    let authority = create_authority(directory.clone());
    let credential = signed_credential(&authority.membership_key, &authority.identity);
    let artifact_digest = "b".repeat(64);
    let workload = WorkloadId::parse(WORKLOAD_ID).map_err(io::Error::other)?;
    let mut trusted = trusted_context(authority.identity.clone(), &artifact_digest);
    trusted.owner = WorkloadOwnerId::parse("p2.grid").map_err(io::Error::other)?;
    let time = LocalAdmissionTime {
        now: authority.now,
        now_ms: authority.now_ms,
        max_observation_age_ms: 10_000,
    };
    let intent = CapabilityDispatchIntent {
        controller_id: CONTROLLER_ID.into(),
        dispatch_id: DISPATCH_ID.into(),
        manifest_digest: "a".repeat(64),
        template_id: "grid.read".into(),
        principal: QualifiedRef {
            mesh: "mesh-a".into(),
            id: "user-1".into(),
        },
        instance: QualifiedRef {
            mesh: "mesh-a".into(),
            id: "instance-1".into(),
        },
        session: QualifiedRef {
            mesh: "mesh-a".into(),
            id: "session-1".into(),
        },
        sdk_leases: vec![SdkServiceDispatchLease {
            resource_id: "grid".into(),
            lease_id: "sdk-lease-p2-grid".into(),
            scope_kind: SdkLeaseScopeKind::Session,
            scope: crate::capability_dispatch::SdkLeaseScope::Qualified(QualifiedRef {
                mesh: "mesh-a".into(),
                id: "session-1".into(),
            }),
        }],
    };
    let prepare = CapabilityPrepareRequest {
        dispatch_request_id: "fixture-pending-prepare".into(),
        intent,
        workload: MeshWorkloadSubmit {
            selected_node_id: "node-local".into(),
            request_id: "workload-submit-p2-grid".into(),
            expected_store_revision: 0,
            workload_id: workload.clone(),
            backend: BackendKind::VirtualMachine,
            artifact_digest: artifact_digest.clone(),
        },
    };
    let authorizer = FixtureAuthorizer {
        expected_uid: options.expected_uid,
        expected_gid: options.expected_gid,
        credential,
        trusted,
        prepare,
        time,
    };

    let service = workload_service(&authority, false);
    let control =
        CapabilityWorkerControl::open(directory.join("dispatch.json")).map_err(io::Error::other)?;
    let backend = FixtureOwnerBackend::default();
    let launch_socket = directory.join("worker.sock");
    let launches = Arc::new(Mutex::new(
        CapabilityLaunchRegistry::new(launch_socket.to_string_lossy().into_owned())
            .map_err(io::Error::other)?,
    ));
    let receipt_path = directory.join("o1-receipts.json");
    let mut receipt_journal =
        O1EndpointReceiptJournal::open(&receipt_path).map_err(io::Error::other)?;
    let listener = UnixListener::bind(&options.socket)?;
    fs::set_permissions(&options.socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let mut authorizer = authorizer;
    let mut service = service;
    let mut control = control;
    let mut backend = backend;
    let mut receipt_executed = 0;
    let mut receipt_replayed = 0;
    let mut dropped_prepare_replies = 0;
    let mut latest_request_id: Option<String> = None;
    let mut latest_operation: Option<CapabilityControlOperation> = None;
    let mut synthetic_revocation_applied = false;
    write_audit(
        &directory,
        &Audit {
            version: 1,
            mode: "qemu-smoke-synthetic-owner",
            receipt_executed,
            receipt_replayed,
            dropped_prepare_replies,
            committed_start_effects: backend.committed_start_effects,
            live_owner_count: backend.live_owners.len(),
            fence_effects: backend.fences,
            launch_deliveries: backend.launch_deliveries,
            latest_request_id: latest_request_id.as_deref(),
            latest_operation,
            limitations: [
                "fixture digest binding does not verify a production artifact",
                "no worker process is spawned",
                "worker readiness is unsupported",
                "same-owner endpoint restart adoption is unsupported",
                "A4 provider-effect grants are outside this fixture",
            ],
        },
    )?;
    println!("OZMA_O1_DEV_READY {}", options.socket.display());
    io::stdout().flush()?;

    let mut drop_first_prepare_reply = true;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let mut launch_registry = launches
                    .lock()
                    .map_err(|_| io::Error::other("launch lock"))?;
                let mut handler = FixtureEffectHandler {
                    control: &mut control,
                    service: &mut service,
                    backend: &mut backend,
                    launches: &mut launch_registry,
                    authority: &authority,
                    revoked: &mut synthetic_revocation_applied,
                };
                let mut receipt_handler =
                    O1EndpointReceiptHandler::new(&mut handler, &mut receipt_journal);
                let mut this_was_dropped = false;
                let result = capability_control_protocol::serve_one_with_timeout_and_reply_filter(
                    &mut stream,
                    Duration::from_secs(5),
                    &mut authorizer,
                    &mut receipt_handler,
                    |request, result| {
                        latest_request_id = Some(request.request_id.clone());
                        latest_operation = Some(request.operation);
                        if request.operation == CapabilityControlOperation::Prepare
                            && result.is_ok()
                            && drop_first_prepare_reply
                        {
                            drop_first_prepare_reply = false;
                            this_was_dropped = true;
                            true
                        } else {
                            false
                        }
                    },
                );
                let disposition = receipt_handler.disposition;
                drop(receipt_handler);
                if result.is_ok() {
                    match disposition {
                        O1ReceiptDisposition::Executed => receipt_executed += 1,
                        O1ReceiptDisposition::Replayed => receipt_replayed += 1,
                        _ => {}
                    }
                    if this_was_dropped {
                        dropped_prepare_replies += 1;
                    }
                }
                write_audit(
                    &directory,
                    &Audit {
                        version: 1,
                        mode: "qemu-smoke-synthetic-owner",
                        receipt_executed,
                        receipt_replayed,
                        dropped_prepare_replies,
                        committed_start_effects: backend.committed_start_effects,
                        live_owner_count: backend.live_owners.len(),
                        fence_effects: backend.fences,
                        launch_deliveries: backend.launch_deliveries,
                        latest_request_id: latest_request_id.as_deref(),
                        latest_operation,
                        limitations: [
                            "fixture digest binding does not verify a production artifact",
                            "no worker process is spawned",
                            "worker readiness is unsupported",
                            "same-owner endpoint restart adoption is unsupported",
                            "A4 provider-effect grants are outside this fixture",
                        ],
                    },
                )?;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn parse_args(args: impl Iterator<Item = String>) -> io::Result<Options> {
    let mut args = args;
    let mut socket = None;
    let mut state_dir = None;
    let mut expected_uid = unsafe { libc::geteuid() };
    let mut expected_gid = unsafe { libc::getegid() };
    while let Some(arg) = args.next() {
        let value = args.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("missing value for {arg}"),
            )
        })?;
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(value)),
            "--state-dir" => state_dir = Some(PathBuf::from(value)),
            "--expected-peer-uid" => {
                expected_uid = value.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid expected peer UID")
                })?
            }
            "--expected-peer-gid" => {
                expected_gid = value.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid expected peer GID")
                })?
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown argument: {arg}"),
                ))
            }
        }
    }
    Ok(Options {
        socket: socket
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--socket is required"))?,
        state_dir: state_dir.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "--state-dir is required")
        })?,
        expected_uid,
        expected_gid,
    })
}

fn write_audit(directory: &Path, audit: &Audit<'_>) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(audit).map_err(io::Error::other)?;
    let temporary = directory.join("endpoint-audit.json.tmp");
    let path = directory.join("endpoint-audit.json");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, &path)?;
    fs::File::open(directory)?.sync_all()
}
