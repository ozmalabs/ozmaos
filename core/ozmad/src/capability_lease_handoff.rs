//! Durable `overlap: forbid` handoff barrier for capability dispatches.
//!
//! The handoff journal is deliberately independent of both the dispatch
//! journal and the Ozma resource-lease journal. It records the ordering
//! barrier; callers must reconcile it against those journals before acting.
//! SDK lease epochs and OS resource fencing tokens are separate values.

use crate::capability_dispatch::{CapabilityDispatchRecord, DispatchLifecycle, DispatchPhase};
use crate::resource_graph_lease::{LeasePhase, ResourceLease};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const FORMAT_VERSION: u32 = 2;
const MAX_BYTES: u64 = 4 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandoffPhase {
    RouteWithdrawalIntent,
    RouteWithdrawn,
    FenceIntent {
        required_resource_fencing_epoch: u64,
    },
    OldOwnerFencedAndDrained {
        accepted_resource_fencing_epoch: u64,
    },
    SuccessorGranted {
        accepted_resource_fencing_epoch: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffRecord {
    pub handoff_id: String,
    pub old_dispatch_id: String,
    pub old_sdk_lease_id: String,
    pub old_sdk_lease_epoch: u64,
    pub old_sdk_resource_id: String,
    pub old_resource_lease_id: String,
    pub old_resource_fencing_epoch: u64,
    pub successor_dispatch_id: String,
    pub successor_sdk_lease_id: String,
    pub successor_sdk_lease_epoch: u64,
    pub successor_sdk_resource_id: String,
    pub phase: HandoffPhase,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffRecovery {
    SuccessorBlocked,
    OldOwnerReleased,
    SuccessorGranted,
}

/// Cross-checks the handoff journal against the independently durable
/// dispatch and OS lease journals. An absent/mismatched journal is never
/// interpreted as permission to grant the successor.
pub fn reconcile_handoff(
    handoff: &HandoffRecord,
    old_dispatch: &CapabilityDispatchRecord,
    successor_dispatch: Option<&CapabilityDispatchRecord>,
    old_lifecycle: &DispatchLifecycle,
    old_resource_lease: &ResourceLease,
) -> Result<HandoffRecovery, HandoffError> {
    if old_dispatch.validate().is_err()
        || handoff.old_dispatch_id != old_dispatch.dispatch_id
        || !dispatch_contains_lease(
            old_dispatch,
            &handoff.old_sdk_resource_id,
            &handoff.old_sdk_lease_id,
            handoff.old_sdk_lease_epoch,
        )
        || handoff.old_resource_lease_id != old_dispatch.ozma_resource_lease_id
        || handoff.old_resource_fencing_epoch != old_dispatch.ozma_resource_fencing_epoch
        || handoff.old_resource_lease_id != old_resource_lease.lease_id
        || old_resource_lease.fencing_token != handoff.old_resource_fencing_epoch
    {
        return Err(HandoffError::WrongOwner);
    }
    match (
        matches!(handoff.phase, HandoffPhase::SuccessorGranted { .. }),
        successor_dispatch,
    ) {
        (true, Some(dispatch))
            if dispatch.validate().is_ok()
                && dispatch.dispatch_id == handoff.successor_dispatch_id
                && dispatch_contains_lease(
                    dispatch,
                    &handoff.successor_sdk_resource_id,
                    &handoff.successor_sdk_lease_id,
                    handoff.successor_sdk_lease_epoch,
                ) => {}
        (false, None) => {}
        _ => return Err(HandoffError::WrongOwner),
    }
    let Some(accepted) = (match handoff.phase {
        HandoffPhase::OldOwnerFencedAndDrained {
            accepted_resource_fencing_epoch,
        } => Some(accepted_resource_fencing_epoch),
        HandoffPhase::SuccessorGranted {
            accepted_resource_fencing_epoch,
        } => Some(accepted_resource_fencing_epoch),
        _ => None,
    }) else {
        return Ok(HandoffRecovery::SuccessorBlocked);
    };
    let dispatch_fenced = matches!(old_lifecycle.phase,
        DispatchPhase::Fenced { accepted_epoch, .. } | DispatchPhase::Stopped { accepted_epoch } | DispatchPhase::Revoked { accepted_epoch }
            if accepted_epoch == accepted);
    let lease_released = matches!(old_resource_lease.phase, LeasePhase::Released { fenced_at_token } if fenced_at_token == accepted);
    if accepted <= handoff.old_resource_fencing_epoch {
        return Err(HandoffError::WrongOwner);
    }
    if !dispatch_fenced || !lease_released {
        return if matches!(handoff.phase, HandoffPhase::SuccessorGranted { .. }) {
            Err(HandoffError::WrongOwner)
        } else {
            Ok(HandoffRecovery::SuccessorBlocked)
        };
    }
    Ok(
        if matches!(handoff.phase, HandoffPhase::SuccessorGranted { .. }) {
            HandoffRecovery::SuccessorGranted
        } else {
            HandoffRecovery::OldOwnerReleased
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    format_version: u32,
    revision: u64,
    handoffs: Vec<HandoffRecord>,
}

#[derive(Debug)]
pub enum HandoffError {
    Io(io::Error),
    DurabilityUncertain(io::Error),
    Corrupt,
    Conflict,
    Unknown,
    InvalidTransition,
    EpochNotAdvanced,
    WrongOwner,
    NotDrained,
    RevisionExhausted,
}

impl std::fmt::Display for HandoffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Io(_) => "capability lease handoff journal I/O failed",
            Self::DurabilityUncertain(_) => {
                "handoff snapshot was renamed but directory sync failed"
            }
            Self::Corrupt => "capability lease handoff journal is corrupt",
            Self::Conflict => "capability lease handoff conflicts with existing state",
            Self::Unknown => "capability lease handoff was not found",
            Self::InvalidTransition => "invalid capability lease handoff transition",
            Self::EpochNotAdvanced => "successor SDK lease epoch must advance",
            Self::WrongOwner => "fence acknowledgement does not match old owner",
            Self::NotDrained => "old owner effects are not drained",
            Self::RevisionExhausted => "capability lease handoff revision exhausted",
        })
    }
}

impl std::error::Error for HandoffError {}
impl From<io::Error> for HandoffError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Single-writer atomic snapshot journal. Each transition is synced before it
/// returns, so reopen always yields either the prior gate or the next gate.
pub struct CapabilityLeaseHandoffStore {
    path: PathBuf,
    revision: u64,
    handoffs: BTreeMap<String, HandoffRecord>,
    #[cfg(unix)]
    _lock: File,
}

impl CapabilityLeaseHandoffStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HandoffError> {
        let path = path.as_ref().to_path_buf();
        #[cfg(unix)]
        let lock = open_lock(&path)?;
        let snapshot = match open_snapshot(&path) {
            Ok(file) => {
                #[cfg(unix)]
                validate_file(&file)?;
                if file.metadata()?.len() > MAX_BYTES {
                    return Err(HandoffError::Corrupt);
                }
                let mut bytes = Vec::new();
                file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
                let snapshot: Snapshot =
                    serde_json::from_slice(&bytes).map_err(|_| HandoffError::Corrupt)?;
                if snapshot.format_version != FORMAT_VERSION || snapshot.handoffs.len() > 4096 {
                    return Err(HandoffError::Corrupt);
                }
                snapshot
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Snapshot {
                format_version: FORMAT_VERSION,
                revision: 0,
                handoffs: Vec::new(),
            },
            Err(error) => return Err(error.into()),
        };
        let mut handoffs = BTreeMap::new();
        for handoff in snapshot.handoffs {
            if handoff.revision > snapshot.revision {
                return Err(HandoffError::Corrupt);
            }
            validate(&handoff).map_err(|_| HandoffError::Corrupt)?;
            if handoffs
                .insert(handoff.handoff_id.clone(), handoff)
                .is_some()
            {
                return Err(HandoffError::Corrupt);
            }
        }
        Ok(Self {
            path,
            revision: snapshot.revision,
            handoffs,
            #[cfg(unix)]
            _lock: lock,
        })
    }

    pub fn get(&self, id: &str) -> Option<&HandoffRecord> {
        self.handoffs.get(id)
    }

    /// Commits withdrawal intent before the caller removes the route. The
    /// successor is described but is not granted at this point.
    #[allow(clippy::too_many_arguments)]
    pub fn begin(
        &mut self,
        handoff_id: &str,
        old_dispatch_id: &str,
        old_sdk_lease_id: &str,
        old_sdk_lease_epoch: u64,
        old_sdk_resource_id: &str,
        old_resource_lease_id: &str,
        old_resource_fencing_epoch: u64,
        successor_dispatch_id: &str,
        successor_sdk_lease_id: &str,
        successor_sdk_lease_epoch: u64,
        successor_sdk_resource_id: &str,
    ) -> Result<&HandoffRecord, HandoffError> {
        if successor_sdk_lease_epoch <= old_sdk_lease_epoch {
            return Err(HandoffError::EpochNotAdvanced);
        }
        let mut record = HandoffRecord {
            handoff_id: handoff_id.into(),
            old_dispatch_id: old_dispatch_id.into(),
            old_sdk_lease_id: old_sdk_lease_id.into(),
            old_sdk_lease_epoch,
            old_sdk_resource_id: old_sdk_resource_id.into(),
            old_resource_lease_id: old_resource_lease_id.into(),
            old_resource_fencing_epoch,
            successor_dispatch_id: successor_dispatch_id.into(),
            successor_sdk_lease_id: successor_sdk_lease_id.into(),
            successor_sdk_lease_epoch,
            successor_sdk_resource_id: successor_sdk_resource_id.into(),
            phase: HandoffPhase::RouteWithdrawalIntent,
            revision: 1,
        };
        validate(&record)?;
        if self.handoffs.contains_key(handoff_id) {
            let matches = same_handoff_identity(
                self.handoffs.get(handoff_id).ok_or(HandoffError::Corrupt)?,
                &record,
            );
            return if matches {
                self.handoffs.get(handoff_id).ok_or(HandoffError::Corrupt)
            } else {
                Err(HandoffError::Conflict)
            };
        }
        self.commit(record.clone())?;
        record = self
            .handoffs
            .get(handoff_id)
            .cloned()
            .ok_or(HandoffError::Corrupt)?;
        let _ = record;
        self.handoffs.get(handoff_id).ok_or(HandoffError::Corrupt)
    }

    pub fn route_withdrawn(&mut self, id: &str) -> Result<(), HandoffError> {
        if self
            .handoffs
            .get(id)
            .is_some_and(|r| !matches!(r.phase, HandoffPhase::RouteWithdrawalIntent))
        {
            return Ok(());
        }
        self.transition(id, |r| {
            if r.phase != HandoffPhase::RouteWithdrawalIntent {
                return Err(HandoffError::InvalidTransition);
            }
            r.phase = HandoffPhase::RouteWithdrawn;
            Ok(())
        })
    }

    /// Records the requested OS fencing token; it is not an SDK lease epoch.
    pub fn fence_intent(
        &mut self,
        id: &str,
        required_resource_fencing_epoch: u64,
    ) -> Result<(), HandoffError> {
        if let Some(r) = self.handoffs.get(id) {
            if matches!(r.phase, HandoffPhase::FenceIntent { required_resource_fencing_epoch: e } if e == required_resource_fencing_epoch)
                || matches!(r.phase, HandoffPhase::OldOwnerFencedAndDrained { accepted_resource_fencing_epoch: e } | HandoffPhase::SuccessorGranted { accepted_resource_fencing_epoch: e } if e == required_resource_fencing_epoch)
            {
                return Ok(());
            }
        }
        self.transition(id, |r| {
            if r.phase != HandoffPhase::RouteWithdrawn
                || required_resource_fencing_epoch <= r.old_resource_fencing_epoch
            {
                return Err(HandoffError::InvalidTransition);
            }
            r.phase = HandoffPhase::FenceIntent {
                required_resource_fencing_epoch,
            };
            Ok(())
        })
    }

    /// Only an exact old resource lease acknowledgement with a newer OS
    /// fencing token and completed drain crosses the ownership barrier.
    pub fn acknowledge_old_owner(
        &mut self,
        id: &str,
        resource_lease_id: &str,
        accepted_resource_fencing_epoch: u64,
        effects_drained: bool,
    ) -> Result<(), HandoffError> {
        if let Some(r) = self.handoffs.get(id) {
            if resource_lease_id == r.old_resource_lease_id
                && effects_drained
                && matches!(r.phase, HandoffPhase::OldOwnerFencedAndDrained { accepted_resource_fencing_epoch: e } | HandoffPhase::SuccessorGranted { accepted_resource_fencing_epoch: e } if e == accepted_resource_fencing_epoch)
            {
                return Ok(());
            }
        }
        self.transition(id, |r| {
            let required = match r.phase {
                HandoffPhase::FenceIntent {
                    required_resource_fencing_epoch,
                } => required_resource_fencing_epoch,
                _ => return Err(HandoffError::InvalidTransition),
            };
            if resource_lease_id != r.old_resource_lease_id
                || accepted_resource_fencing_epoch != required
            {
                return Err(HandoffError::WrongOwner);
            }
            if accepted_resource_fencing_epoch <= r.old_resource_fencing_epoch {
                return Err(HandoffError::WrongOwner);
            }
            if !effects_drained {
                return Err(HandoffError::NotDrained);
            }
            r.phase = HandoffPhase::OldOwnerFencedAndDrained {
                accepted_resource_fencing_epoch,
            };
            Ok(())
        })
    }

    /// Commit the successor SDK authority only after the exact old owner is
    /// fenced and drained. SDK epoch comparison is independent of OS fencing.
    pub fn grant_successor(
        &mut self,
        id: &str,
        dispatch_id: &str,
        sdk_lease_id: &str,
        sdk_lease_epoch: u64,
    ) -> Result<(), HandoffError> {
        if let Some(r) = self.handoffs.get(id) {
            if matches!(r.phase, HandoffPhase::SuccessorGranted { .. })
                && r.successor_dispatch_id == dispatch_id
                && r.successor_sdk_lease_id == sdk_lease_id
                && r.successor_sdk_lease_epoch == sdk_lease_epoch
            {
                return Ok(());
            }
        }
        self.transition(id, |r| {
            if !matches!(r.phase, HandoffPhase::OldOwnerFencedAndDrained { .. }) {
                return Err(HandoffError::InvalidTransition);
            }
            if dispatch_id != r.successor_dispatch_id || sdk_lease_id != r.successor_sdk_lease_id {
                return Err(HandoffError::WrongOwner);
            }
            if sdk_lease_epoch != r.successor_sdk_lease_epoch
                || sdk_lease_epoch <= r.old_sdk_lease_epoch
            {
                return Err(HandoffError::EpochNotAdvanced);
            }
            let accepted_resource_fencing_epoch = match r.phase {
                HandoffPhase::OldOwnerFencedAndDrained {
                    accepted_resource_fencing_epoch,
                } => accepted_resource_fencing_epoch,
                _ => return Err(HandoffError::InvalidTransition),
            };
            r.phase = HandoffPhase::SuccessorGranted {
                accepted_resource_fencing_epoch,
            };
            Ok(())
        })
    }

    fn transition<F>(&mut self, id: &str, apply: F) -> Result<(), HandoffError>
    where
        F: FnOnce(&mut HandoffRecord) -> Result<(), HandoffError>,
    {
        let mut candidate = self
            .handoffs
            .get(id)
            .cloned()
            .ok_or(HandoffError::Unknown)?;
        apply(&mut candidate)?;
        candidate.revision = candidate
            .revision
            .checked_add(1)
            .ok_or(HandoffError::RevisionExhausted)?;
        self.commit(candidate)
    }

    fn commit(&mut self, record: HandoffRecord) -> Result<(), HandoffError> {
        let mut map = self.handoffs.clone();
        map.insert(record.handoff_id.clone(), record);
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(HandoffError::RevisionExhausted)?;
        let snapshot = Snapshot {
            format_version: FORMAT_VERSION,
            revision,
            handoffs: map.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&snapshot).map_err(|_| HandoffError::Corrupt)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(HandoffError::Corrupt);
        }
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(
            ".handoff-{}-{revision}-{sequence}.tmp",
            std::process::id()
        ));
        let result = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            let mut file = options.open(&temp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &self.path)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(temp);
            return Err(error.into());
        }
        self.revision = revision;
        self.handoffs = map;
        if let Err(error) = File::open(parent).and_then(|directory| directory.sync_all()) {
            return Err(HandoffError::DurabilityUncertain(error));
        }
        Ok(())
    }
}

fn validate(r: &HandoffRecord) -> Result<(), HandoffError> {
    if [
        &r.handoff_id,
        &r.old_dispatch_id,
        &r.old_sdk_lease_id,
        &r.old_sdk_resource_id,
        &r.old_resource_lease_id,
        &r.successor_dispatch_id,
        &r.successor_sdk_lease_id,
        &r.successor_sdk_resource_id,
    ]
    .iter()
    .any(|s| s.is_empty() || s.len() > 128)
        || r.old_sdk_lease_epoch == 0
        || r.successor_sdk_lease_epoch <= r.old_sdk_lease_epoch
        || r.old_resource_fencing_epoch == 0
        || r.revision == 0
    {
        return Err(HandoffError::Corrupt);
    }
    match r.phase {
        HandoffPhase::RouteWithdrawalIntent | HandoffPhase::RouteWithdrawn => {}
        HandoffPhase::FenceIntent {
            required_resource_fencing_epoch,
        } if required_resource_fencing_epoch > r.old_resource_fencing_epoch => {}
        HandoffPhase::OldOwnerFencedAndDrained {
            accepted_resource_fencing_epoch,
        } if accepted_resource_fencing_epoch > r.old_resource_fencing_epoch => {}
        HandoffPhase::SuccessorGranted {
            accepted_resource_fencing_epoch,
        } if accepted_resource_fencing_epoch > r.old_resource_fencing_epoch => {}
        _ => return Err(HandoffError::Corrupt),
    }
    Ok(())
}

fn same_handoff_identity(a: &HandoffRecord, b: &HandoffRecord) -> bool {
    a.handoff_id == b.handoff_id
        && a.old_dispatch_id == b.old_dispatch_id
        && a.old_sdk_lease_id == b.old_sdk_lease_id
        && a.old_sdk_lease_epoch == b.old_sdk_lease_epoch
        && a.old_sdk_resource_id == b.old_sdk_resource_id
        && a.old_resource_lease_id == b.old_resource_lease_id
        && a.old_resource_fencing_epoch == b.old_resource_fencing_epoch
        && a.successor_dispatch_id == b.successor_dispatch_id
        && a.successor_sdk_lease_id == b.successor_sdk_lease_id
        && a.successor_sdk_lease_epoch == b.successor_sdk_lease_epoch
        && a.successor_sdk_resource_id == b.successor_sdk_resource_id
}

fn dispatch_contains_lease(
    dispatch: &CapabilityDispatchRecord,
    resource_id: &str,
    lease_id: &str,
    epoch: u64,
) -> bool {
    dispatch.sdk_leases.iter().any(|lease| {
        lease.use_kind == crate::capability_dispatch::SdkLeaseUse::Exclusive
            && lease.resource_id == resource_id
            && lease.lease_id == lease_id
            && lease.epoch == Some(epoch)
    })
}

#[cfg(unix)]
fn open_lock(path: &Path) -> Result<File, HandoffError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir()
        || parent_meta.file_type().is_symlink()
        || parent_meta.uid() != unsafe { libc::geteuid() }
        || parent_meta.mode() & 0o022 != 0
    {
        return Err(HandoffError::Corrupt);
    }
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(name)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(HandoffError::Corrupt);
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(HandoffError::Conflict);
    }
    Ok(lock)
}

#[cfg(unix)]
fn validate_file(file: &File) -> Result<(), HandoffError> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(HandoffError::Corrupt);
    }
    Ok(())
}

#[cfg(unix)]
fn open_snapshot(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_snapshot(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_dispatch::{
        QualifiedRef, SdkLeaseScope, SdkLeaseScopeKind, SdkServiceDispatchLease,
    };
    use crate::placement_model::ResourceVector;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path() -> PathBuf {
        let dir = std::env::current_dir().unwrap().join(format!(
            ".ozma-handoff-test-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        dir.join("handoff.json")
    }
    fn begin(s: &mut CapabilityLeaseHandoffStore) {
        s.begin(
            "h1", "d1", "sdk1", 8, "grid", "os1", 40, "d2", "sdk2", 9, "grid",
        )
        .unwrap();
    }
    fn cleanup(path: &Path) {
        let _ = fs::remove_file(path);
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        let _ = fs::remove_file(lock);
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }

    #[test]
    fn handoff_crash_cuts_never_grant_before_fence_and_drain() {
        let p = path();
        let mut s = CapabilityLeaseHandoffStore::open(&p).unwrap();
        begin(&mut s);
        drop(s);
        let mut s = CapabilityLeaseHandoffStore::open(&p).unwrap();
        assert_eq!(
            s.get("h1").unwrap().phase,
            HandoffPhase::RouteWithdrawalIntent
        );
        begin(&mut s);
        assert!(s.grant_successor("h1", "d2", "sdk2", 9).is_err());
        s.route_withdrawn("h1").unwrap();
        s.fence_intent("h1", 41).unwrap();
        drop(s);
        let mut s = CapabilityLeaseHandoffStore::open(&p).unwrap();
        assert!(s.acknowledge_old_owner("h1", "other", 41, true).is_err());
        assert!(s.acknowledge_old_owner("h1", "os1", 41, false).is_err());
        s.acknowledge_old_owner("h1", "os1", 41, true).unwrap();
        s.acknowledge_old_owner("h1", "os1", 41, true).unwrap();
        drop(s);
        let mut s = CapabilityLeaseHandoffStore::open(&p).unwrap();
        assert!(s.grant_successor("h1", "d2", "sdk2", 8).is_err());
        s.grant_successor("h1", "d2", "sdk2", 9).unwrap();
        assert_eq!(
            s.get("h1").unwrap().phase,
            HandoffPhase::SuccessorGranted {
                accepted_resource_fencing_epoch: 41
            }
        );
        drop(s);
        cleanup(&p);
    }

    #[test]
    fn sdk_epoch_and_resource_fencing_epoch_are_independent() {
        let p = path();
        let mut s = CapabilityLeaseHandoffStore::open(&p).unwrap();
        begin(&mut s);
        s.route_withdrawn("h1").unwrap();
        assert!(s.fence_intent("h1", 8).is_err());
        s.fence_intent("h1", 41).unwrap();
        s.acknowledge_old_owner("h1", "os1", 41, true).unwrap();
        assert!(s.grant_successor("h1", "d2", "sdk2", 8).is_err());
        assert!(s.grant_successor("h1", "d2", "sdk2", 9).is_ok());
        drop(s);
        cleanup(&p);
    }

    #[test]
    fn recovery_requires_both_dispatch_and_resource_lease_journals() {
        let p = path();
        let mut store = CapabilityLeaseHandoffStore::open(&p).unwrap();
        begin(&mut store);
        store.route_withdrawn("h1").unwrap();
        store.fence_intent("h1", 41).unwrap();
        store.acknowledge_old_owner("h1", "os1", 41, true).unwrap();
        let handoff = store.get("h1").unwrap();
        let dispatch = CapabilityDispatchRecord {
            schema_version: 6,
            controller_id: "controller".into(),
            dispatch_id: "d1".into(),
            manifest_digest: "a".repeat(64),
            template_id: "svc".into(),
            principal: QualifiedRef {
                mesh: "m".into(),
                id: "p".into(),
            },
            instance: QualifiedRef {
                mesh: "m".into(),
                id: "i".into(),
            },
            session: QualifiedRef {
                mesh: "m".into(),
                id: "s".into(),
            },
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk1".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(8),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(QualifiedRef {
                    mesh: "m".into(),
                    id: "s".into(),
                }),
            }],
            ozma_workload_id: "workload1".into(),
            ozma_resource_lease_id: "os1".into(),
            ozma_resource_fencing_epoch: 40,
        };
        let resource_lease = ResourceLease {
            lease_id: "os1".into(),
            request_id: "req".into(),
            owner: "owner".into(),
            workload_digest: "a".repeat(64),
            policy_digest: "b".repeat(64),
            issuer: "issuer".into(),
            node_id: "node".into(),
            claim: ResourceVector {
                cpu_millis: 1,
                memory_bytes: 1,
                process_count: 1,
            },
            permitted_operations: BTreeSet::new(),
            issued_at_ms: 1,
            expires_at_ms: 2,
            fencing_token: 40,
            lease_epoch: 1,
            boot_epoch: None,
            phase: LeasePhase::Fencing { required_token: 41 },
        };
        let lifecycle = DispatchLifecycle {
            revision: 1,
            phase: DispatchPhase::FenceIntent {
                previous_epoch: 40,
                required_epoch: 41,
                purpose: crate::capability_dispatch::FencePurpose::Stop,
            },
            readiness: None,
        };
        let mut mismatched_old = dispatch.clone();
        mismatched_old.sdk_leases[0].epoch = Some(7);
        assert!(
            reconcile_handoff(handoff, &mismatched_old, None, &lifecycle, &resource_lease,)
                .is_err()
        );
        assert_eq!(
            reconcile_handoff(handoff, &dispatch, None, &lifecycle, &resource_lease).unwrap(),
            HandoffRecovery::SuccessorBlocked
        );
        let released = ResourceLease {
            phase: LeasePhase::Released {
                fenced_at_token: 41,
            },
            ..resource_lease
        };
        let stopped = DispatchLifecycle {
            phase: DispatchPhase::Stopped { accepted_epoch: 41 },
            ..lifecycle
        };
        assert_eq!(
            reconcile_handoff(handoff, &dispatch, None, &stopped, &released).unwrap(),
            HandoffRecovery::OldOwnerReleased
        );
        store.grant_successor("h1", "d2", "sdk2", 9).unwrap();
        let successor = CapabilityDispatchRecord {
            dispatch_id: "d2".into(),
            sdk_leases: vec![SdkServiceDispatchLease {
                resource_id: "grid".into(),
                lease_id: "sdk2".into(),
                use_kind: crate::capability_dispatch::SdkLeaseUse::Exclusive,
                epoch: Some(9),
                scope_kind: SdkLeaseScopeKind::Session,
                scope: SdkLeaseScope::Qualified(QualifiedRef {
                    mesh: "m".into(),
                    id: "s".into(),
                }),
            }],
            ..dispatch.clone()
        };
        let mut mismatched_successor = successor.clone();
        mismatched_successor.sdk_leases[0].epoch = Some(8);
        assert!(reconcile_handoff(
            store.get("h1").unwrap(),
            &dispatch,
            Some(&mismatched_successor),
            &stopped,
            &released,
        )
        .is_err());
        assert_eq!(
            reconcile_handoff(
                store.get("h1").unwrap(),
                &dispatch,
                Some(&successor),
                &stopped,
                &released,
            )
            .unwrap(),
            HandoffRecovery::SuccessorGranted
        );
        drop(store);
        cleanup(&p);
    }
}
