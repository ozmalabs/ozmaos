//! Bounded owner queue for signed O1 membership revocation snapshots.
//!
//! The queue transports bytes only. Parsing, signature checks, freshness,
//! anti-rollback anchoring and journal persistence happen in the serialized
//! MembershipGatedO1Authorizer that owns the pinned verifier and journals.
//! Capacity is limited to 32 snapshots of at most 256 KiB each (8 MiB max).

use crate::enrollment_revocation::{RevokedIdentity, SignedRevocationSnapshot};
use serde::Deserialize;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_SIGNED_REVOCATION_UPDATE_BYTES: usize = 256 * 1024;
pub const MAX_O1_REVOCATION_UPDATE_QUEUE_CAPACITY: usize = 32;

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedRevocationSnapshotWire {
    format: u32,
    sequence: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    revoked: Vec<RevokedIdentityWire>,
    signature_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokedIdentityWire {
    node_id: String,
    public_key_fingerprint: String,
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
}
