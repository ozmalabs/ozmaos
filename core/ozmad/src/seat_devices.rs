//! Trusted compositor integration. A host provides a fresh set of descriptors
//! for each activation. Never give an application the DRM lessor descriptor.
use crate::{account_lease::Requirement, app_session::AppSessionContext};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

pub enum Device {
    Evdev(OwnedFd),
    Drm {
        lessor: OwnedFd,
        lease: OwnedFd,
        lessee_id: u32,
    },
}

impl Device {
    fn client(&self) -> &OwnedFd {
        match self {
            Self::Evdev(fd) => fd,
            Self::Drm { lease, .. } => lease,
        }
    }
    fn revoke(&self) -> io::Result<()> {
        // Linux x86-64 UAPI: EVIOCREVOKE requires a null argument. DRM
        // REVOKE_LEASE takes a pointer to a single u32 on the lessor.
        let rc = match self {
            Self::Evdev(fd) => unsafe { libc::ioctl(fd.as_raw_fd(), 0x40044591, 0usize) },
            Self::Drm {
                lessor, lessee_id, ..
            } => {
                let mut id = *lessee_id;
                unsafe { libc::ioctl(lessor.as_raw_fd(), 0xc00464c9u32 as _, &mut id) }
            }
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

struct Held {
    account: String,
    session: String,
    requirement: Requirement,
    devices: Vec<Device>,
    retiring: bool,
}

/// Only the inventory owner can provision or refresh devices. Session and
/// focus facts must come from the host, never from a broker request body.
pub struct SeatDevices {
    ready: BTreeMap<String, Vec<Device>>,
    held: BTreeMap<String, Held>,
    revoke: fn(&Device) -> io::Result<()>,
}
impl Default for SeatDevices {
    fn default() -> Self {
        Self {
            ready: BTreeMap::new(),
            held: BTreeMap::new(),
            revoke: Device::revoke,
        }
    }
}
impl SeatDevices {
    pub(crate) fn discard_unused(&mut self, resource: &str) {
        self.ready.remove(resource);
    }
    pub fn provision(&mut self, resource: &str, devices: Vec<Device>) -> io::Result<()> {
        if !resource.starts_with("seat:")
            || resource.len() <= 5
            || devices.is_empty()
            || self.ready.contains_key(resource)
            || self.held.contains_key(resource)
            || devices
                .iter()
                .any(|d| matches!(d, Device::Drm { lessee_id: 0, .. }))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.ready.insert(resource.into(), devices);
        Ok(())
    }
    pub fn grant(
        &mut self,
        context: &AppSessionContext,
        required: &Requirement,
    ) -> io::Result<Vec<OwnedFd>> {
        if required.role != "occupant"
            || context.session.is_empty()
            || self.held.values().any(|h| h.session == context.session)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let devices = self
            .ready
            .get(&required.resource)
            .ok_or(io::ErrorKind::NotFound)?;
        let copies = devices
            .iter()
            .map(|d| d.client().try_clone())
            .collect::<io::Result<Vec<_>>>()?;
        crate::runtime_app_host::check_account_lease(&context.owner, required, "use")
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let devices = self.ready.remove(&required.resource).unwrap();
        self.held.insert(
            required.resource.clone(),
            Held {
                account: context.owner.clone(),
                session: context.session.clone(),
                requirement: required.clone(),
                devices,
                retiring: false,
            },
        );
        Ok(copies)
    }
    /// Revoked descriptors are spent. Quarantine failures and retry on each
    /// reconciliation even if the session has regained focus in the meantime.
    pub fn reconcile(&mut self, focused: &BTreeSet<String>) -> io::Result<()> {
        let mut result = Ok(());
        self.held.retain(|_, held| {
            if !held.retiring
                && focused.contains(&held.session)
                && crate::runtime_app_host::check_account_lease(
                    &held.account,
                    &held.requirement,
                    "use",
                )
                .is_ok()
            {
                return true;
            }
            held.retiring = true;
            held.devices.retain(|device| match (self.revoke)(device) {
                Ok(()) => false,
                Err(err) => {
                    result = Err(err);
                    true
                }
            });
            !held.devices.is_empty()
        });
        result
    }
    #[cfg(test)]
    pub(crate) fn with_revoke(revoke: fn(&Device) -> io::Result<()>) -> Self {
        let mut value = Self::default();
        value.revoke = revoke;
        value
    }
}
impl Drop for SeatDevices {
    fn drop(&mut self) {
        let _ = self.reconcile(&BTreeSet::new());
    }
}
