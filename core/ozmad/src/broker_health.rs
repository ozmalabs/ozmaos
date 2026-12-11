//! Read-only health endpoint for local supervisor diagnostics.
//!
//! This endpoint is owner-UID scoped and reports only coarse runtime state. It
//! does not bind the caller to an Ozma app or authorize workload/settings
//! operations.

use crate::broker::{
    BrokerFault, BrokerRequest, Operation, PeerCredentials, RequestAuthorizer, RequestHandler,
};
use crate::broker_listener::BrokerListener;
use ozmaos_core_runtime_services::{health_snapshot_payload, HealthSnapshot};
use serde_json::Value;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const RUNTIME_DIR: &str = "/run/ozma";
const SOCKET_PATH: &str = "/run/ozma/broker.sock";
const RUN_DIR: &str = "/run";

pub fn run_local_health_listener(
    shutdown: &AtomicBool,
    generation: u64,
    desired_workloads: usize,
    workload_backend: &'static str,
) -> io::Result<()> {
    ensure_run_dir(Path::new(RUN_DIR))?;
    ensure_private_runtime_dir(Path::new(RUNTIME_DIR))?;
    let listener = BrokerListener::bind(SOCKET_PATH, Duration::from_secs(2))?;
    eprintln!("ozmad-broker: owner-UID read-only health socket ready");
    listener.run(
        shutdown,
        &mut HealthAuthorizer {
            owner_uid: unsafe { libc::geteuid() },
        },
        &mut HealthHandler {
            generation,
            desired_workloads,
            workload_backend,
        },
    )
}

fn ensure_run_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o755);
            match builder.create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime base must be an owned real directory not writable by other users",
        ));
    }
    Ok(())
}

/// Prepare the standard runtime path and credential-gated broker directory.
pub fn ensure_runtime_directories(runtime_dir: &str) -> io::Result<()> {
    ensure_run_dir(Path::new(RUN_DIR))?;
    ensure_private_runtime_dir(Path::new(runtime_dir))
}

fn ensure_private_runtime_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            // Apps use per-process UIDs and need to connect to the broker
            // socket below. Execute-only access traverses this directory by
            // its known socket path without granting directory listing.
            builder.mode(0o711);
            match builder.create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o700 != 0o700
        || metadata.mode() & 0o066 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory must be owned, owner-readable/writable/executable, and non-owner-readable/writable",
        ));
    }
    // Normalize a previously owner-only directory after validating it. Apps
    // receive execute-only traversal; they cannot list or modify its entries.
    fs::set_permissions(path, fs::Permissions::from_mode(0o711))?;
    Ok(())
}

struct HealthAuthorizer {
    owner_uid: u32,
}

impl RequestAuthorizer for HealthAuthorizer {
    type Context = ();

    fn preflight(&mut self, peer: PeerCredentials) -> Result<(), BrokerFault> {
        if peer.uid == self.owner_uid {
            Ok(())
        } else {
            Err(BrokerFault::Denied)
        }
    }

    fn authorize(
        &mut self,
        peer: PeerCredentials,
        request: &BrokerRequest,
    ) -> Result<Self::Context, BrokerFault> {
        if peer.uid != self.owner_uid
            || request.operation != Operation::Health
            || request.payload.0 != Value::Null
        {
            return Err(BrokerFault::Denied);
        }
        Ok(())
    }
}

struct HealthHandler {
    generation: u64,
    desired_workloads: usize,
    workload_backend: &'static str,
}

impl RequestHandler<()> for HealthHandler {
    fn handle(&mut self, _: &(), _: &BrokerRequest) -> Result<Value, BrokerFault> {
        Ok(health_snapshot_payload(&HealthSnapshot {
            supervisor_generation: self.generation,
            desired_workloads: self.desired_workloads,
            workload_backend: self.workload_backend.to_owned(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{BrokerRequest, Operation, StrictJson, PROTOCOL_VERSION};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    fn request(operation: Operation) -> BrokerRequest {
        BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: "health-1".into(),
            operation,
            payload: crate::broker::StrictJson(Value::Null),
        }
    }

    #[test]
    fn health_is_read_only_and_owner_uid_scoped() {
        let mut authorizer = HealthAuthorizer { owner_uid: 42 };
        let peer = PeerCredentials {
            pid: 123,
            uid: 42,
            gid: 42,
        };
        assert!(authorizer
            .authorize(peer, &request(Operation::Health))
            .is_ok());
        assert_eq!(
            authorizer.authorize(peer, &request(Operation::SettingsPut)),
            Err(BrokerFault::Denied)
        );
        let wrong_uid = PeerCredentials { uid: 7, ..peer };
        assert_eq!(
            authorizer.authorize(wrong_uid, &request(Operation::Health)),
            Err(BrokerFault::Denied)
        );
    }

    #[test]
    fn runtime_directory_validation_rejects_symlinks_and_public_modes() {
        let root = std::env::temp_dir().join(format!(
            "ozma-health-dir-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let public_dir = root.join("public");
        fs::create_dir(&public_dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&public_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            ensure_private_runtime_dir(&public_dir).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let private_dir = root.join("private");
        fs::create_dir(&private_dir).unwrap();
        fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&private_dir, &link).unwrap();
        assert_eq!(
            ensure_private_runtime_dir(&link).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_directory_grants_execute_only_traversal_to_app_uids() {
        let root = std::env::temp_dir().join(format!(
            "ozma-health-traverse-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_private_runtime_dir(&root).unwrap();
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o711);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_listener_serves_read_only_health_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "ozma-health-listener-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.join("broker.sock");
        let listener = Arc::new(BrokerListener::bind(&socket, Duration::from_secs(1)).unwrap());
        let shutdown = Arc::new(AtomicBool::new(false));
        let listener_task = Arc::clone(&listener);
        let shutdown_task = Arc::clone(&shutdown);
        let server = std::thread::spawn(move || {
            listener_task
                .run(
                    &shutdown_task,
                    &mut HealthAuthorizer {
                        owner_uid: unsafe { libc::geteuid() },
                    },
                    &mut HealthHandler {
                        generation: 7,
                        desired_workloads: 2,
                        workload_backend: "unconfigured",
                    },
                )
                .unwrap();
        });
        let mut client = UnixStream::connect(&socket).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: "health-check".into(),
            operation: Operation::Health,
            payload: StrictJson(Value::Null),
        };
        let body = serde_json::to_vec(&request).unwrap();
        client
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&body).unwrap();
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix).unwrap();
        let mut response = vec![0; u32::from_be_bytes(prefix) as usize];
        client.read_exact(&mut response).unwrap();
        let response: Value = serde_json::from_slice(&response).unwrap();
        assert_eq!(response["request_id"], "health-check");
        assert_eq!(response["result"]["Ok"]["status"], "ok");
        assert_eq!(response["result"]["Ok"]["supervisor_generation"], 7);
        assert_eq!(response["result"]["Ok"]["desired_workloads"], 2);
        assert_eq!(response["result"]["Ok"]["workload_backend"], "unconfigured");

        shutdown.store(true, std::sync::atomic::Ordering::Release);
        server.join().unwrap();
        drop(client);
        drop(listener);
        fs::remove_dir_all(dir).unwrap();
    }
}
