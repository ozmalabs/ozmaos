use ozma_mesh_vault::contract::Secret;
use rustix::{
    fs::{FileType, OFlags, fcntl_getfl, fcntl_setfl, fstat},
    io::{Errno, read},
    process::geteuid,
};
use std::{
    fs, io, thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub fn read_factor() -> io::Result<Secret> {
    let stdin = io::stdin();
    let stat = fstat(&stdin)?;
    // Linux reports both named and anonymous pipes as FIFOs.
    if FileType::from_raw_mode(stat.st_mode) != FileType::Fifo
        || stat.st_uid != geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
        || fs::read_link("/proc/self/fd/0")?
            != std::path::Path::new(&format!("pipe:[{}]", stat.st_ino))
    {
        return Err(io::Error::other("private stdin pipe required"));
    }
    fcntl_setfl(&stdin, fcntl_getfl(&stdin)? | OFlags::NONBLOCK)?;
    let end = Instant::now() + Duration::from_secs(2);
    // Bypass buffered stdin. One extra byte detects trailing data before EOF.
    let mut bytes = Zeroizing::new([0u8; 33]);
    let mut used = 0;
    loop {
        let left = super::remaining(end)?;
        match read(&stdin, &mut bytes[used..]) {
            Ok(0) if used == 32 => {
                super::remaining(end)?;
                return Secret::new(bytes[..used].to_vec()).map_err(io::Error::other);
            }
            Ok(0) => return Err(super::invalid()),
            Ok(n) if used + n < bytes.len() => used += n,
            Ok(_) => return Err(super::invalid()),
            Err(Errno::AGAIN) => thread::sleep(left.min(Duration::from_millis(5))),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
}
