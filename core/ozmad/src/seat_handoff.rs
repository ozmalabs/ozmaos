//! Authenticated Linux compositor-to-seat descriptor handoff.

use crate::broker;
use crate::broker::PeerCredentials;
use crate::runtime_app_host::{CatalogLaunchPolicy, RuntimeAppHost};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;

const MAX_SEAT_FDS: usize = 32;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InputSeat {
    resource: String,
    events: Vec<u16>,
}

fn inventory(bytes: &[u8]) -> io::Result<BTreeMap<String, Vec<u16>>> {
    let entries: Vec<InputSeat> = serde_json::from_slice(bytes)?;
    let mut seats = BTreeMap::new();
    let mut events = BTreeSet::new();
    if !(1..=32).contains(&entries.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for entry in entries {
        if !entry.resource.starts_with("seat:")
            || !(6..=128).contains(&entry.resource.len())
            || !(1..=MAX_SEAT_FDS).contains(&entry.events.len())
            || entry.events.iter().any(|&n| n > 31 || !events.insert(n))
            || seats.insert(entry.resource, entry.events).is_some()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(seats)
}

/// Fixed, host-owned inventory for the local x86-64 evdev adapter. Apps
/// cannot select paths. A connection must stay open for the full focus lease.
pub struct InputListener {
    socket: crate::broker_listener::BrokerListener,
    inventory: BTreeMap<String, Vec<u16>>,
    active: BTreeMap<String, (PeerCredentials, UnixStream)>,
}

impl InputListener {
    pub fn configured() -> io::Result<Option<Self>> {
        let Some(bytes) = crate::runtime_app_host::read_private_policy(
            std::path::Path::new("/etc/ozma/input-seats-v1.json"),
            0,
        )?
        else {
            return Ok(None);
        };
        let inventory = inventory(&bytes)?;
        let socket = crate::broker_listener::BrokerListener::bind_fresh(std::path::Path::new(
            "/run/ozma/input-seats.sock",
        ))?;
        Ok(Some(Self {
            socket,
            inventory,
            active: BTreeMap::new(),
        }))
    }

    fn admit(
        &mut self,
        stream: UnixStream,
        host: &mut RuntimeAppHost<CatalogLaunchPolicy>,
    ) -> io::Result<()> {
        let peer = broker::peer_credentials(stream.as_raw_fd())?;
        let (_, lease) = host
            .session_authority()
            .seat_binding(peer)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        if self.active.contains_key(&lease.resource) || lease.role != "occupant" {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let indices = self
            .inventory
            .get(&lease.resource)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let mut devices = Vec::new();
        for &index in indices {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(format!("/dev/input/event{index}"))?;
            let meta = file.metadata()?;
            if !meta.file_type().is_char_device()
                || libc::major(meta.rdev()) != 13
                || libc::minor(meta.rdev()) != 64 + u32::from(index)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            devices.push(crate::seat_devices::Device::Evdev(file.into()));
        }
        host.provision_seat(&lease.resource, devices)?;
        if let Err(error) = handoff(&stream, host) {
            host.discard_unused_seat(&lease.resource);
            return Err(error);
        }
        self.active.insert(lease.resource, (peer, stream));
        Ok(())
    }

    pub fn tick(&mut self, host: &mut RuntimeAppHost<CatalogLaunchPolicy>) -> io::Result<()> {
        self.active.retain(|_, (peer, stream)| {
            let mut p = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN | libc::POLLRDHUP,
                revents: 0,
            };
            if unsafe { libc::poll(&mut p, 1, 0) } == 0 && host.has_seat_focus(*peer) {
                return true;
            }
            let _ = host.withdraw_peer_seat(*peer);
            false
        });
        match self.socket.accept_local() {
            Ok(stream) => {
                let _ = self.admit(stream, host);
                Ok(())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// Authorize the connected peer and transfer its current seat devices.
///
/// No identity is accepted from the wire: credentials are taken from the
/// connected socket. The single-byte payload is the descriptor count.
pub fn handoff(
    stream: &UnixStream,
    host: &mut RuntimeAppHost<CatalogLaunchPolicy>,
) -> io::Result<()> {
    let peer = broker::peer_credentials(stream.as_raw_fd())?;
    let fds = host.focus_seat(peer)?;
    let result = send_fds(stream, &fds);
    if result.is_err() {
        host.withdraw_peer_seat(peer)?;
    }
    result
}

fn send_fds(stream: &UnixStream, fds: &[OwnedFd]) -> io::Result<()> {
    if !(1..=MAX_SEAT_FDS).contains(&fds.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid seat descriptor count",
        ));
    }
    let payload = [fds.len() as u8];
    let space = unsafe {
        libc::CMSG_SPACE((fds.len() * mem::size_of::<libc::c_int>()) as libc::c_uint) as usize
    };
    let mut control = vec![0_usize; space.div_ceil(mem::size_of::<usize>())];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other(
                "failed to construct descriptor control message",
            ));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len =
            libc::CMSG_LEN((fds.len() * mem::size_of::<libc::c_int>()) as libc::c_uint) as _;
        let data = libc::CMSG_DATA(cmsg) as *mut libc::c_int;
        for (index, fd) in fds.iter().enumerate() {
            *data.add(index) = fd.as_raw_fd();
        }
        let sent = libc::sendmsg(
            stream.as_raw_fd(),
            &msg,
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        );
        if sent == payload.len() as isize {
            Ok(())
        } else if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial seat handoff",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    #[test]
    fn seat_inventory_is_exclusive() {
        assert!(inventory(br#"[{"resource":"seat:0","events":[0,1]}]"#).is_ok());
        for bad in [
            r#"[{"resource":"seat:0","events":[0]},{"resource":"seat:1","events":[0]}]"#,
            r#"[{"resource":"seat:0","events":[32]}]"#,
            r#"[{"resource":"seat:0","events":[]}]"#,
        ] {
            assert!(inventory(bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn descriptor_count_bounds_are_enforced() {
        let (a, b) = UnixStream::pair().unwrap();
        assert!(send_fds(&a, &[]).is_err());
        let file = std::fs::File::open("/dev/null").unwrap();
        let fds: Vec<OwnedFd> = (0..33).map(|_| file.try_clone().unwrap().into()).collect();
        assert!(send_fds(&a, &fds).is_err());
        drop(b);
        assert!(send_fds(&a, &fds[..1]).is_err());
    }

    #[test]
    fn rights_received_with_cloexec() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(
            broker::peer_credentials(a.as_raw_fd()).unwrap().pid,
            std::process::id()
        );
        let fds = [std::fs::File::open("/dev/null").unwrap().into()];
        send_fds(&a, &fds).unwrap();
        let mut count = 0u8;
        let mut ancillary = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: std::ptr::addr_of_mut!(count).cast(),
            iov_len: 1,
        };
        unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ancillary.as_mut_ptr().cast();
            msg.msg_controllen = mem::size_of_val(&ancillary) as _;
            assert_eq!(
                libc::recvmsg(b.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC),
                1
            );
            assert_eq!(count, 1);
            let header = libc::CMSG_FIRSTHDR(&msg);
            assert!(!header.is_null());
            assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
            let received = OwnedFd::from_raw_fd(*libc::CMSG_DATA(header).cast::<i32>());
            assert_eq!(
                libc::fcntl(received.as_raw_fd(), libc::F_GETFD),
                libc::FD_CLOEXEC
            );
        }
    }
}
