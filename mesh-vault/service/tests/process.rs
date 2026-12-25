use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

struct Fixture(tempfile::TempDir, Option<Child>);
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.1 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        Self(dir, None)
    }
    fn socket(&self) -> PathBuf {
        self.0.path().join("mesh-vault-synthetic/broker.sock")
    }
    fn server(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mesh-vault-broker"));
        c.env("XDG_RUNTIME_DIR", self.0.path());
        c
    }
    fn ctl(&self, arg: &str) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_mesh-vault-ctl"))
            .env("XDG_RUNTIME_DIR", self.0.path())
            .arg(arg)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }
    fn start(&mut self) {
        self.1 = Some(self.server().spawn().unwrap());
        let start = Instant::now();
        while UnixStream::connect(self.socket()).is_err() {
            assert!(start.elapsed() < Duration::from_secs(3));
            sleep(Duration::from_millis(10));
        }
        assert_eq!(self.ctl("health"), "ok");
    }
    fn stopped(&mut self) {
        let start = Instant::now();
        while self.1.as_mut().unwrap().try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(3));
            sleep(Duration::from_millis(10));
        }
        assert!(self.1.take().unwrap().wait().unwrap().success());
        assert!(!self.socket().exists());
    }
    fn rejects_start(&self) {
        assert!(
            !self
                .server()
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
    }
}

#[test]
fn process_lifecycle() {
    let mut f = Fixture::new();
    f.start();
    assert_eq!(
        fs::metadata(f.socket()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(f.socket().parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    f.rejects_start();
    assert_eq!(f.ctl("status"), "ready");
    assert_eq!(f.ctl("savealpha"), "denied");
    assert_eq!(f.ctl("verifybeta"), "denied");
    for cmd in ["lock", "lock", "status"] {
        assert_eq!(f.ctl(cmd), "locked");
    }
    let mut child = f.1.take().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(f.socket().exists());
    f.start();
    assert_eq!(f.ctl("status"), "ready");
    assert_eq!(f.ctl("shutdown"), "stopping");
    f.stopped();
    f.start();
    assert!(
        Command::new("kill")
            .args(["-TERM", &f.1.as_ref().unwrap().id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    f.stopped();
}

#[test]
fn rejects_bad_frames_and_expires_idle_connection() {
    let mut f = Fixture::new();
    f.start();
    for frame in [
        b"shutdown\nhealth\n".as_slice(),
        b"lock",
        b"lock\0\n",
        b"unlock\n",
        &[b'a'; 33],
    ] {
        let mut s = UnixStream::connect(f.socket()).unwrap();
        s.write_all(frame).unwrap();
        let _ = s.shutdown(Shutdown::Write);
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
    }
    let mut idle = UnixStream::connect(f.socket()).unwrap();
    idle.write_all(b"lock\n").unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert_eq!(idle.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(f.ctl("status"), "ready");
}

#[test]
fn unsafe_paths_fail_closed() {
    let f = Fixture::new();
    let dir = f.socket().parent().unwrap().to_owned();
    fs::set_permissions(f.0.path(), fs::Permissions::from_mode(0o755)).unwrap();
    f.rejects_start();
    fs::set_permissions(f.0.path(), fs::Permissions::from_mode(0o700)).unwrap();
    symlink(f.0.path(), &dir).unwrap();
    f.rejects_start();
    fs::remove_file(&dir).unwrap();
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(f.socket(), "keep").unwrap();
    f.rejects_start();
    assert_eq!(fs::read(f.socket()).unwrap(), b"keep");
}
