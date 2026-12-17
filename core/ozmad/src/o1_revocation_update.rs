//! Bounded owner queue for signed O1 membership revocation snapshots.
//!
//! The queue transports bytes only. Parsing, signature checks, freshness,
//! anti-rollback anchoring and journal persistence happen in the serialized
//! MembershipGatedO1Authorizer that owns the pinned verifier and journals.
//! Capacity is limited to 32 snapshots of at most 256 KiB each (8 MiB max).

use crate::enrollment_revocation::{RevokedIdentity, SignedRevocationSnapshot};
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_SIGNED_REVOCATION_UPDATE_BYTES: usize = 256 * 1024;
pub const MAX_O1_REVOCATION_UPDATE_QUEUE_CAPACITY: usize = 32;
pub const O1_REVOCATION_UPDATE_SCHEMA_VERSION: u16 = 1;

struct PendingUpdate {
    bytes: Vec<u8>,
    reply: SyncSender<O1RevocationUpdateResult>,
}

#[derive(Clone, Debug)]
pub struct O1RevocationUpdateSender {
    tx: SyncSender<PendingUpdate>,
    ordering: Arc<Mutex<()>>,
}

#[derive(Debug)]
pub struct O1RevocationUpdateOwner {
    rx: Receiver<PendingUpdate>,
    ordering: Arc<Mutex<()>>,
}

#[derive(Debug)]
pub struct O1RevocationUpdateReply(Receiver<O1RevocationUpdateResult>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O1RevocationUpdateResult {
    Accepted,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O1RevocationUpdateSubmitError {
    TooLarge,
    Full,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum O1RevocationUpdateQueueBuildError {
    ZeroCapacity,
    CapacityTooLarge,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedRevocationSnapshotWire {
    format: u32,
    sequence: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    revoked: Vec<RevokedIdentityWire>,
    signature_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RevokedIdentityWire {
    node_id: String,
    public_key_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum O1RevocationUpdateStatus {
    Accepted,
    Denied,
    Unavailable,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct O1RevocationUpdateResponse {
    schema_version: u16,
    status: O1RevocationUpdateStatus,
}

impl SignedRevocationSnapshotWire {
    fn decode(bytes: &[u8]) -> Result<SignedRevocationSnapshot, ()> {
        let wire: Self = serde_json::from_slice(bytes).map_err(|_| ())?;
        if wire.format != 1 || wire.signature_hex.len() != 128 {
            return Err(());
        }
        let signature = decode_hex::<64>(&wire.signature_hex)?;
        Ok(SignedRevocationSnapshot {
            sequence: wire.sequence,
            issued_at_unix: wire.issued_at_unix,
            expires_at_unix: wire.expires_at_unix,
            revoked: wire
                .revoked
                .into_iter()
                .map(|entry| RevokedIdentity {
                    node_id: crate::enrollment::NodeId(entry.node_id),
                    public_key_fingerprint: crate::enrollment::PublicKeyFingerprint(
                        entry.public_key_fingerprint,
                    ),
                })
                .collect(),
            signature,
        })
    }
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    if value.len() != N * 2 {
        return Err(());
    }
    let mut decoded = [0; N];
    for (index, byte) in decoded.iter_mut().enumerate() {
        let offset = index * 2;
        *byte = u8::from_str_radix(&value[offset..offset + 2], 16).map_err(|_| ())?;
    }
    Ok(decoded)
}

pub fn bounded_o1_revocation_update_queue(
    capacity: usize,
) -> Result<(O1RevocationUpdateSender, O1RevocationUpdateOwner), O1RevocationUpdateQueueBuildError>
{
    if capacity == 0 {
        return Err(O1RevocationUpdateQueueBuildError::ZeroCapacity);
    }
    if capacity > MAX_O1_REVOCATION_UPDATE_QUEUE_CAPACITY {
        return Err(O1RevocationUpdateQueueBuildError::CapacityTooLarge);
    }
    let (tx, rx) = mpsc::sync_channel(capacity);
    let ordering = Arc::new(Mutex::new(()));
    Ok((
        O1RevocationUpdateSender {
            tx,
            ordering: Arc::clone(&ordering),
        },
        O1RevocationUpdateOwner { rx, ordering },
    ))
}

impl O1RevocationUpdateSender {
    /// Queue signed snapshot bytes. The owner parses and validates them using
    /// its already pinned verifier; this API accepts no trust key or policy.
    pub fn try_submit_signed_snapshot(
        &self,
        bytes: Vec<u8>,
    ) -> Result<O1RevocationUpdateReply, O1RevocationUpdateSubmitError> {
        if bytes.len() > MAX_SIGNED_REVOCATION_UPDATE_BYTES {
            return Err(O1RevocationUpdateSubmitError::TooLarge);
        }
        let _order = self
            .ordering
            .lock()
            .map_err(|_| O1RevocationUpdateSubmitError::Closed)?;
        let (reply, response) = mpsc::sync_channel(1);
        match self.tx.try_send(PendingUpdate { bytes, reply }) {
            Ok(()) => Ok(O1RevocationUpdateReply(response)),
            Err(TrySendError::Full(_)) => Err(O1RevocationUpdateSubmitError::Full),
            Err(TrySendError::Disconnected(_)) => Err(O1RevocationUpdateSubmitError::Closed),
        }
    }
}

impl O1RevocationUpdateReply {
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<O1RevocationUpdateResult, mpsc::RecvTimeoutError> {
        self.0.recv_timeout(timeout)
    }
}

impl O1RevocationUpdateOwner {
    pub(crate) fn ordering_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.ordering)
    }

    pub(crate) fn try_recv(&mut self) -> Result<PendingO1RevocationUpdate, TryRecvError> {
        self.rx.try_recv().map(|pending| PendingO1RevocationUpdate {
            bytes: pending.bytes,
            reply: pending.reply,
        })
    }
}

/// Forward one signed snapshot over the root-owned local feed socket. Kernel
/// peer credentials are checked before the bytes enter the serialized owner
/// queue; the pinned verifier and durable revocation journal remain on that
/// owner. The caller receives Accepted only after verification and persistence.
#[cfg(unix)]
pub(crate) fn serve_one_forwarded_with_timeout(
    stream: &mut UnixStream,
    timeout: Duration,
    expected_uid: u32,
    sender: &O1RevocationUpdateSender,
) -> io::Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout must be positive",
        ));
    }
    let peer = crate::broker::authenticated_peer_credentials(stream.as_raw_fd())?;
    if peer.credentials().uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "O1 revocation feed peer UID denied",
        ));
    }
    let wire: SignedRevocationSnapshotWire =
        crate::broker::read_json_frame_until(stream, deadline, MAX_SIGNED_REVOCATION_UPDATE_BYTES)?;
    let bytes = serde_json::to_vec(&wire)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid signed snapshot"))?;
    let status = match sender.try_submit_signed_snapshot(bytes) {
        Ok(reply) => match reply.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(O1RevocationUpdateResult::Accepted) => O1RevocationUpdateStatus::Accepted,
            Ok(O1RevocationUpdateResult::Denied) => O1RevocationUpdateStatus::Denied,
            Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                O1RevocationUpdateStatus::Unavailable
            }
        },
        Err(
            O1RevocationUpdateSubmitError::Full
            | O1RevocationUpdateSubmitError::Closed
            | O1RevocationUpdateSubmitError::TooLarge,
        ) => O1RevocationUpdateStatus::Unavailable,
    };
    crate::broker::write_json_frame_until(
        stream,
        &O1RevocationUpdateResponse {
            schema_version: O1_REVOCATION_UPDATE_SCHEMA_VERSION,
            status,
        },
        deadline,
        1024,
    )
}

/// Submit a signed snapshot to the root-owned local feed socket. This helper
/// validates only the bounded wire shape; acceptance means the owner verified
/// the signature and durably advanced its pinned revocation journal.
#[cfg(unix)]
pub fn submit_signed_snapshot(
    socket_path: impl AsRef<Path>,
    snapshot_json: &[u8],
    timeout: Duration,
) -> io::Result<O1RevocationUpdateStatus> {
    if snapshot_json.len() > MAX_SIGNED_REVOCATION_UPDATE_BYTES || timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "revocation snapshot size or timeout is invalid",
        ));
    }
    let wire: SignedRevocationSnapshotWire = serde_json::from_slice(snapshot_json)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid signed snapshot"))?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timeout is too large"))?;
    let mut stream = UnixStream::connect(socket_path)?;
    crate::broker::write_json_frame_until(
        &mut stream,
        &wire,
        deadline,
        MAX_SIGNED_REVOCATION_UPDATE_BYTES,
    )?;
    let response: O1RevocationUpdateResponse =
        crate::broker::read_json_frame_until(&mut stream, deadline, 1024)?;
    if response.schema_version != O1_REVOCATION_UPDATE_SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported O1 revocation update response version",
        ));
    }
    Ok(response.status)
}

pub(crate) struct PendingO1RevocationUpdate {
    pub bytes: Vec<u8>,
    reply: SyncSender<O1RevocationUpdateResult>,
}

impl PendingO1RevocationUpdate {
    pub fn decode(&self) -> Result<SignedRevocationSnapshot, ()> {
        SignedRevocationSnapshotWire::decode(&self.bytes)
    }

    pub fn respond(self, result: O1RevocationUpdateResult) {
        let _ = self.reply.send(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_queue_reports_full_closed_and_oversized_submissions() {
        assert_eq!(
            bounded_o1_revocation_update_queue(0).unwrap_err(),
            O1RevocationUpdateQueueBuildError::ZeroCapacity
        );
        assert_eq!(
            bounded_o1_revocation_update_queue(MAX_O1_REVOCATION_UPDATE_QUEUE_CAPACITY + 1)
                .unwrap_err(),
            O1RevocationUpdateQueueBuildError::CapacityTooLarge
        );
        let (sender, owner) = bounded_o1_revocation_update_queue(1).unwrap();
        let reply = sender.try_submit_signed_snapshot(vec![1]).unwrap();
        assert_eq!(
            sender.try_submit_signed_snapshot(vec![2]).unwrap_err(),
            O1RevocationUpdateSubmitError::Full
        );
        assert_eq!(
            sender
                .try_submit_signed_snapshot(vec![0; MAX_SIGNED_REVOCATION_UPDATE_BYTES + 1])
                .unwrap_err(),
            O1RevocationUpdateSubmitError::TooLarge
        );
        drop(owner);
        assert_eq!(
            sender.try_submit_signed_snapshot(vec![3]).unwrap_err(),
            O1RevocationUpdateSubmitError::Closed
        );
        assert_eq!(
            reply.recv_timeout(Duration::from_millis(1)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[cfg(unix)]
    #[test]
    fn forwarded_feed_ack_waits_for_serialized_owner_result() {
        use std::os::unix::net::UnixStream;
        use std::thread;

        let (sender, mut owner) = bounded_o1_revocation_update_queue(1).unwrap();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let expected_uid = unsafe { libc::geteuid() };
        let server_task = thread::spawn(move || {
            serve_one_forwarded_with_timeout(
                &mut server,
                Duration::from_secs(1),
                expected_uid,
                &sender,
            )
        });

        let wire = SignedRevocationSnapshotWire {
            format: 1,
            sequence: 2,
            issued_at_unix: 10,
            expires_at_unix: 20,
            revoked: Vec::new(),
            signature_hex: "00".repeat(64),
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        crate::broker::write_json_frame_until(
            &mut client,
            &wire,
            deadline,
            MAX_SIGNED_REVOCATION_UPDATE_BYTES,
        )
        .unwrap();

        let pending = loop {
            if let Ok(pending) = owner.try_recv() {
                break pending;
            }
            assert!(Instant::now() < deadline, "feed was not forwarded");
            thread::yield_now();
        };
        assert!(pending.decode().is_ok());
        pending.respond(O1RevocationUpdateResult::Accepted);
        let response: O1RevocationUpdateResponse =
            crate::broker::read_json_frame_until(&mut client, deadline, 1024).unwrap();
        assert_eq!(response.schema_version, O1_REVOCATION_UPDATE_SCHEMA_VERSION);
        assert_eq!(response.status, O1RevocationUpdateStatus::Accepted);
        server_task.join().unwrap().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn forwarded_feed_rejects_unexpected_peer_uid_before_queueing() {
        use std::os::unix::net::UnixStream;

        let (sender, mut owner) = bounded_o1_revocation_update_queue(1).unwrap();
        let (_client, mut server) = UnixStream::pair().unwrap();
        let expected_uid = (unsafe { libc::geteuid() }).saturating_add(1);
        let error = serve_one_forwarded_with_timeout(
            &mut server,
            Duration::from_secs(1),
            expected_uid,
            &sender,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(matches!(owner.try_recv(), Err(TryRecvError::Empty)));
    }
}
