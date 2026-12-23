//! Run only inside the disposable evdev guest (virtual input hardware).
use ozmad::{
    account_lease::Requirement,
    app_session::AppSessionContext,
    seat_devices::{Device, SeatDevices},
};
use std::{collections::BTreeSet, fs::File, os::fd::AsRawFd};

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
    let fds = seats.grant(&ctx, &req).unwrap();
    let mut version = 0i32;
    // EVIOCGVERSION is a non-consuming query on the client's duplicate.
    let mut query = || unsafe { libc::ioctl(fds[0].as_raw_fd(), 0x80044501u32 as _, &mut version) };
    assert_eq!(query(), 0);
    let focused = BTreeSet::from([ctx.session.clone()]);
    seats.reconcile(&focused).unwrap();
    assert_eq!(query(), 0);
    std::fs::rename("/revoked.json", "/etc/ozma/account-leases-v1.json").unwrap();
    seats.reconcile(&focused).unwrap();
    assert_eq!(query(), -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ENODEV)
    );
    println!("evdev duplicate revoked after account lease withdrawal");
}
