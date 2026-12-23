//! Run only inside the disposable evdev guest (virtual input hardware).
use ozmad::{
    account_lease::Requirement,
    app_session::AppSessionContext,
    seat_devices::{Device, SeatDevices},
};
use std::{fs::File, os::fd::AsRawFd};

#[cfg(feature = "qemu-smoke")]
fn receive_seat_fd(client: &std::os::unix::net::UnixStream) -> std::os::fd::OwnedFd {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut count = 0u8;
    let mut control = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: std::ptr::addr_of_mut!(count).cast(),
        iov_len: 1,
    };
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        assert_eq!(
            libc::recvmsg(
                client.as_raw_fd(),
                &mut msg,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT
            ),
            1
        );
        assert_eq!(count, 1);
        let header = libc::CMSG_FIRSTHDR(&msg);
        assert!(!header.is_null());
        assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
        OwnedFd::from_raw_fd(*libc::CMSG_DATA(header).cast::<i32>())
    }
}

fn main() {
    assert!(std::path::Path::new("/guest-seat-fixture").exists());
    let input = File::open("/dev/input/event0").unwrap();
    let mut seats = SeatDevices::default();
    seats
        .provision("seat:0", vec![Device::Evdev(input.into())])
        .unwrap();
    let req = Requirement {
        scope: "host".into(),
        resource: "seat:0".into(),
        role: "occupant".into(),
        generation: 2,
    };
    let mut ctx = AppSessionContext {
        owner: "Y".into(),
        session: "guest".into(),
        app_instance: "compositor".into(),
        artifact_sha256: None,
        settings: None,
        session_log_limits: None,
    };
    assert!(seats.grant(&ctx, &req).is_err());
    ctx.owner = "X".into();
    #[cfg(feature = "qemu-smoke")]
    let (mut listener, mut host, mut client, mut fds) = {
        use ozmad::{runtime_app_host::RuntimeAppHost, seat_handoff::InputListener};
        use std::os::unix::net::UnixStream;
        drop(seats);
        let mut listener = InputListener::configured().unwrap().unwrap();
        let mut host = RuntimeAppHost::input_guest(ctx.clone(), req.clone()).unwrap();
        let client = UnixStream::connect("/run/ozma/input-seats.sock").unwrap();
        listener.tick(&mut host).unwrap();
        let fd = receive_seat_fd(&client);
        (listener, host, client, [fd])
    };
    #[cfg(not(feature = "qemu-smoke"))]
    let fds = seats.grant(&ctx, &req).unwrap();
    let mut version = 0i32;
    // EVIOCGVERSION is a non-consuming query on the client's duplicate.
    let mut query = |fd: &std::os::fd::OwnedFd| unsafe {
        libc::ioctl(fd.as_raw_fd(), 0x80044501u32 as _, &mut version)
    };
    assert_eq!(query(&fds[0]), 0);
    #[cfg(feature = "qemu-smoke")]
    {
        use std::os::unix::net::UnixStream;
        // Dropping only the Unix client leaves its evdev duplicate open;
        // the next listener tick must withdraw and revoke that duplicate.
        drop(client);
        listener.tick(&mut host).unwrap();
        assert_eq!(query(&fds[0]), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENODEV)
        );
        println!("seat descriptor revoked on client disconnect");
        // A fresh connection provisions a new evdev device and handoff.
        client = UnixStream::connect("/run/ozma/input-seats.sock").unwrap();
        listener.tick(&mut host).unwrap();
        let fresh = receive_seat_fd(&client);
        assert_eq!(query(&fresh), 0);
        fds = [fresh];
        println!("seat descriptor reissued on reconnect");
    }
    std::fs::rename("/renewed.json", "/etc/ozma/account-leases-v1.json").unwrap();
    #[cfg(not(feature = "qemu-smoke"))]
    let focused = std::collections::BTreeSet::from([ctx.session.clone()]);
    #[cfg(not(feature = "qemu-smoke"))]
    seats.reconcile(&focused).unwrap();
    #[cfg(feature = "qemu-smoke")]
    {
        host.reconcile_account_leases(std::time::Duration::from_secs(1))
            .unwrap();
        listener.tick(&mut host).unwrap();
    }
    assert_eq!(query(&fds[0]), 0);
    println!("seat descriptor survived renewal");
    std::fs::rename("/revoked.json", "/etc/ozma/account-leases-v1.json").unwrap();
    #[cfg(feature = "qemu-smoke")]
    {
        host.reconcile_account_leases(std::time::Duration::from_secs(1))
            .unwrap();
        listener.tick(&mut host).unwrap();
        drop(client);
        println!("credential-bound seat handoff passed");
    }
    #[cfg(not(feature = "qemu-smoke"))]
    seats.reconcile(&focused).unwrap();
    assert_eq!(query(&fds[0]), -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENODEV)
    );
    println!("evdev duplicate revoked after account lease withdrawal");
}
