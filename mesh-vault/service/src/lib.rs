#![forbid(unsafe_code)]

mod backend;
mod identity;
mod unlock;

#[cfg(not(target_os = "linux"))]
compile_error!("Linux required");

use rustix::{
    fs::{Mode, OFlags},
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType},
    process,
};
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const LIMIT: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(1);

fn invalid() -> io::Error {
    io::Error::other("invalid synthetic broker frame")
}

struct Runtime(File);
impl Runtime {
    fn open(server: bool) -> io::Result<Self> {
        let uid = process::geteuid();
        if uid.is_root() || uid != process::getuid() || process::getgid() != process::getegid() {
            return Err(io::Error::other("ordinary user required"));
        }
        let base = PathBuf::from(
            env::var_os("XDG_RUNTIME_DIR")
                .ok_or_else(|| io::Error::other("XDG_RUNTIME_DIR required"))?,
        );
        if !base.is_absolute() {
            return Err(io::Error::other("absolute runtime path required"));
        }
        let parent = private(&base)?;
        let dir = pinned(&parent).join("mesh-vault-synthetic");
        if server {
            process::umask(Mode::from_raw_mode(0o077));
            if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir)
                && e.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(e);
            }
            process::umask(Mode::from_raw_mode(0o177));
        }
        let file = private(&dir)?;
        if server {
            file.try_lock().map_err(io::Error::from)?;
        }
        Ok(Self(file))
    }
    fn path(&self) -> PathBuf {
        pinned(&self.0).join("broker.sock")
    }
}

fn pinned(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}
fn private(dir: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags((OFlags::DIRECTORY | OFlags::NOFOLLOW).bits() as i32)
        .open(dir)?;
    let m = file.metadata()?;
    if m.uid() != process::geteuid().as_raw() || m.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other(
            "runtime directory must be owned by caller and mode 0700",
        ));
    }
    Ok(file)
}

fn socket_id(path: &Path) -> io::Result<(u64, u64)> {
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_socket()
        || m.uid() != process::geteuid().as_raw()
        || m.mode() & 0o7777 != 0o600
    {
        return Err(io::Error::other("unexpected socket entry"));
    }
    Ok((m.dev(), m.ino()))
}

fn peer(stream: &UnixStream) -> io::Result<process::Pid> {
    let cred = net::sockopt::socket_peercred(stream)?;
    if cred.uid != process::geteuid() {
        return Err(io::Error::other("unexpected peer"));
    }
    Ok(cred.pid)
}

fn connect(path: &Path) -> io::Result<UnixStream> {
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    peer(&stream)?;
    Ok(stream)
}

fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

fn receive(mut stream: &UnixStream, end: Instant) -> io::Result<String> {
    let mut buf = [0; LIMIT + 1];
    let mut n = 0;
    loop {
        stream.set_read_timeout(Some(remaining(end)?))?;
        let count = stream.read(&mut buf[n..])?;
        remaining(end)?;
        if count == 0 {
            break;
        }
        n += count;
        if n > LIMIT {
            return Err(invalid());
        }
    }
    let line = buf[..n].strip_suffix(b"\n").ok_or_else(invalid)?;
    if !line.iter().all(u8::is_ascii_lowercase) {
        return Err(invalid());
    }
    String::from_utf8(line.to_vec()).map_err(|_| invalid())
}

fn send(mut stream: &UnixStream, msg: &str, end: Instant) -> io::Result<()> {
    let frame = format!("{msg}\n");
    stream.set_write_timeout(Some(remaining(end)?))?;
    if stream.write(frame.as_bytes())? != frame.len() {
        return Err(invalid());
    }
    stream.shutdown(Shutdown::Write)
}

fn replies(command: &str) -> io::Result<&'static [&'static str]> {
    Ok(match command {
        "health" => &["ok", "denied"],
        "status" => &["ready", "locked", "denied"],
        "lock" => &["locked", "denied"],
        "shutdown" => &["stopping", "denied"],
        _ => return item_replies(command),
    })
}

fn item_replies(command: &str) -> io::Result<&'static [&'static str]> {
    Ok(match command {
        "savealpha" | "savebeta" => &["saved", "denied"],
        "updatealpha" | "updatebeta" => &["updated", "denied"],
        "verifyalpha" | "verifybeta" | "verifysecondalpha" | "verifysecondbeta" => {
            &["verified", "denied"]
        }
        "deletealpha" | "deletebeta" | "deletesecondalpha" | "deletesecondbeta" => {
            &["deleted", "denied"]
        }
        _ => return Err(invalid()),
    })
}

pub fn client(command: &str) -> io::Result<String> {
    let replies = replies(command)?;
    let runtime = Runtime::open(false)?;
    let path = runtime.path();
    socket_id(&path)?;
    let end = Instant::now() + TIMEOUT;
    let stream = connect(&path)?;
    send(&stream, command, end)?;
    let reply = receive(&stream, end)?;
    if !replies.contains(&reply.as_str()) {
        return Err(invalid());
    }
    Ok(reply)
}

struct Endpoint(PathBuf, (u64, u64));
impl Drop for Endpoint {
    fn drop(&mut self) {
        if socket_id(&self.0).ok() == Some(self.1) {
            let _ = fs::remove_file(&self.0);
        }
    }
}

pub fn serve() -> io::Result<()> {
    serve_with_admission(|_, _, _| true)
}

/// An embedding host may impose a further per-request session check. This
/// hook can only restrict a command already approved by the fixture policy.
pub fn serve_with_admission(
    mut admitted: impl FnMut(u32, [u8; 32], &str) -> bool,
) -> io::Result<()> {
    let policy = identity::Policy::load()?;
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    let runtime = Runtime::open(true)?;
    let path = runtime.path();
    match socket_id(&path) {
        Ok(id) => match connect(&path) {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && socket_id(&path)? == id => {
                fs::remove_file(&path)?
            }
            _ => return Err(io::Error::other("socket in use")),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    // This switch is only set by the disposable integration harness. Resolve
    // the retained directory descriptor and verify it before using SQLite.
    let mut backend = match &policy {
        None => None,
        Some(_) => {
            let store = fs::canonicalize(pinned(&runtime.0))?;
            let actual = private(&store)?.metadata()?;
            let expected = runtime.0.metadata()?;
            if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                return Err(invalid());
            }
            Some(backend::Backend::open(&store, unlock::read_factor()?)?)
        }
    };
    let listener = UnixListener::bind(&path)?;
    let _cleanup = Endpoint(path.clone(), socket_id(&path)?);
    listener.set_nonblocking(true)?;
    let mut locked = false;
    while !stop.load(Ordering::Relaxed) {
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let end = Instant::now() + TIMEOUT;
        let Ok(pid) = peer(&stream) else {
            continue;
        };
        let caller = policy
            .as_ref()
            .and_then(|_| identity::Caller::open(pid).ok());
        let Ok(command) = receive(&stream, end) else {
            continue;
        };
        if replies(&command).is_err() {
            continue;
        }
        let digest = match &policy {
            None => None,
            Some(policy) => {
                let Some(digest) = caller.and_then(|c| policy.authorize(c, &command, end)) else {
                    let _ = send(&stream, "denied", end);
                    continue;
                };
                if !admitted(pid.as_raw_pid() as u32, digest, &command) {
                    let _ = send(&stream, "denied", end);
                    continue;
                }
                if stop.load(Ordering::Relaxed) || remaining(end).is_err() {
                    continue;
                }
                Some(digest)
            }
        };
        let reply = match command.as_str() {
            "health" => "ok",
            "status" if !locked => "ready",
            "status" | "lock" => {
                if let Some(store) = &mut backend {
                    store.lock();
                }
                locked = true;
                "locked"
            }
            "shutdown" => {
                stop.store(true, Ordering::Relaxed);
                "stopping"
            }
            item => match (backend.as_mut(), digest) {
                (Some(store), Some(d)) if !locked => store.apply_as(item, d),
                _ => "denied",
            },
        };
        locked |= backend.as_ref().is_some_and(backend::Backend::locked);
        let _ = send(&stream, reply, end);
    }
    Ok(())
}
