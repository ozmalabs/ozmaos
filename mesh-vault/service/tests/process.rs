use sha2::{Digest, Sha256};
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

use zeroize::Zeroizing;

fn random_factor() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *bytes).unwrap();
    bytes
}

struct Fixture(tempfile::TempDir, Option<Child>, Zeroizing<[u8; 32]>);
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
        Self(dir, None, random_factor())
    }
    fn socket(&self) -> PathBuf {
        self.0.path().join("mesh-vault-synthetic/broker.sock")
    }
    fn server(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mesh-vault-broker"));
        c.env("XDG_RUNTIME_DIR", self.0.path())
            .env_remove("OZMA_SYNTHETIC_STORE")
            .env_remove("OZMA_SYNTHETIC_ALLOWLIST");
        c
    }
    fn ctl(&self, arg: &str) -> String {
        self.run(env!("CARGO_BIN_EXE_mesh-vault-ctl").as_ref(), arg)
    }
    fn run(&self, exe: &std::path::Path, arg: &str) -> String {
        let out = Command::new(exe)
            .env("XDG_RUNTIME_DIR", self.0.path())
            .arg(arg)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }
    fn start(&mut self) {
        self.1 = Some(self.server().stdin(Stdio::null()).spawn().unwrap());
        self.ready();
    }
    fn launch(&mut self, mut server: Command) {
        self.1 = Some(server.stdin(Stdio::piped()).spawn().unwrap());
        self.1
            .as_mut()
            .unwrap()
            .stdin
            .take()
            .unwrap()
            .write_all(&*self.2)
            .unwrap();
        self.ready();
    }
    fn ready(&mut self) {
        let start = Instant::now();
        while UnixStream::connect(self.socket()).is_err() {
            assert!(start.elapsed() < Duration::from_secs(30));
            assert!(self.1.as_mut().unwrap().try_wait().unwrap().is_none());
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
fn fixture_requires_exact_pipe_and_same_factor_on_restart() {
    let mut f = Fixture::new();
    let digest = Sha256::digest(fs::read(env!("CARGO_BIN_EXE_mesh-vault-ctl")).unwrap());
    let server = |f: &Fixture| {
        let mut command = f.server();
        command.env("OZMA_SYNTHETIC_STORE", "fixture").env(
            "OZMA_SYNTHETIC_ALLOWLIST",
            format!("cli:{digest:x}:health,shutdown,savealpha,verifyalpha"),
        );
        command
    };
    let reject = |f: &mut Fixture, input: Option<&[u8]>, hold: bool| {
        let stdin = if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        };
        f.1 = Some(
            server(f)
                .stdin(stdin)
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let child = f.1.as_mut().unwrap();
        if let Some(data) = input {
            child.stdin.as_mut().unwrap().write_all(data).unwrap();
            if !hold {
                drop(child.stdin.take());
            }
        }
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(20));
            sleep(Duration::from_millis(10));
        }
        assert!(!f.1.take().unwrap().wait().unwrap().success());
        assert!(!f.socket().exists());
    };
    reject(&mut f, None, false);
    reject(&mut f, Some(&[]), false);
    reject(&mut f, Some(&[0; 31]), false);
    reject(&mut f, Some(&[0; 33]), false);
    reject(&mut f, Some(&*random_factor()), true);
    assert!(!f.socket().with_file_name("store").exists());
    f.launch(server(&f));
    assert_eq!(f.ctl("savealpha"), "saved");
    assert_eq!(f.ctl("shutdown"), "stopping");
    f.stopped();
    reject(&mut f, Some(&*random_factor()), false);
    reject(&mut f, Some(&[]), false);
    f.launch(server(&f));
    assert_eq!(f.ctl("verifyalpha"), "verified");
    assert_eq!(f.ctl("shutdown"), "stopping");
    f.stopped();
}

#[test]
fn executable_profiles_guard_all_fixture_commands() {
    let mut f = Fixture::new();
    let cli = env!("CARGO_BIN_EXE_mesh-vault-ctl");
    let browser = f.0.path().join("browser-fixture");
    fs::copy(cli, &browser).unwrap();
    // A distinct runnable ELF stands in for the browser's socket client.
    let change = || {
        fs::OpenOptions::new()
            .append(true)
            .open(&browser)
            .unwrap()
            .write_all(b"fixture")
            .unwrap()
    };
    change();
    let a = Sha256::digest(fs::read(cli).unwrap());
    let b = Sha256::digest(fs::read(&browser).unwrap());
    let mut server = f.server();
    server.env("OZMA_SYNTHETIC_STORE", "fixture").env(
        "OZMA_SYNTHETIC_ALLOWLIST",
        format!("cli:{a:x}:health,status,lock,shutdown,savealpha,verifyalpha;browser:{b:x}:verifyalpha,deletealpha"),
    );
    f.launch(server);
    for command in ["health", "status", "lock", "shutdown", "savealpha"] {
        let mut raw = UnixStream::connect(f.socket()).unwrap();
        writeln!(raw, "{command}").unwrap();
        raw.shutdown(Shutdown::Write).unwrap();
        let mut receipt = String::new();
        raw.read_to_string(&mut receipt).unwrap();
        assert_eq!(receipt, "denied\n");
        assert_eq!(f.run(&browser, command), "denied");
    }
    assert_eq!(f.ctl("status"), "ready");
    assert_eq!(f.ctl("savealpha"), "saved");
    assert_eq!(f.ctl("deletealpha"), "denied");
    assert_eq!(f.run(&browser, "verifyalpha"), "verified");
    change();
    assert_eq!(f.run(&browser, "verifyalpha"), "denied");
    assert_eq!(f.run(&browser, "deletealpha"), "denied");
    assert_eq!(f.ctl("verifyalpha"), "verified");
    assert_eq!(f.ctl("lock"), "locked");
    assert_eq!(f.run(&browser, "status"), "denied");
    assert_eq!(f.run(&browser, "shutdown"), "denied");
    assert_eq!(f.ctl("status"), "locked");
    assert_eq!(f.ctl("shutdown"), "stopping");
    f.stopped();
}

#[test]
fn cli_controls_require_individual_grants() {
    let mut f = Fixture::new();
    let digest = Sha256::digest(fs::read(env!("CARGO_BIN_EXE_mesh-vault-ctl")).unwrap());
    let mut server = f.server();
    server.env("OZMA_SYNTHETIC_STORE", "fixture").env(
        "OZMA_SYNTHETIC_ALLOWLIST",
        format!("cli:{digest:x}:health,shutdown,savealpha"),
    );
    f.launch(server);
    assert_eq!(f.ctl("status"), "denied");
    assert_eq!(f.ctl("lock"), "denied");
    assert_eq!(f.ctl("savealpha"), "saved");
    assert_eq!(f.ctl("shutdown"), "stopping");
    f.stopped();
}

#[test]
fn malformed_policy_never_falls_back() {
    let mut f = Fixture::new();
    let missing = f
        .server()
        .env("OZMA_SYNTHETIC_STORE", "fixture")
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!missing.success());
    assert!(!f.socket().parent().unwrap().exists());
    let d = "ab".repeat(32);
    for value in [
        String::new(),
        "cli:bad:savealpha".into(),
        format!("cli:{d}:lock,lock"),
        format!("browser:{d}:health"),
        format!("browser:{d}:verifyalpha,status"),
        format!("browser:{d}:lock"),
        format!("browser:{d}:shutdown"),
        format!("other:{d}:verifyalpha"),
        format!("cli:{d}:savealpha;browser:{d}:verifyalpha"),
        format!("cli:{d}:savealpha;cli:{d}:verifyalpha"),
        format!("cli:{d}:savealpha,savealpha"),
    ] {
        let mut server = f.server();
        server
            .env("OZMA_SYNTHETIC_STORE", "fixture")
            .env("OZMA_SYNTHETIC_ALLOWLIST", value)
            .stderr(Stdio::null());
        f.1 = Some(server.spawn().unwrap());
        let start = Instant::now();
        loop {
            if let Some(status) = f.1.as_mut().unwrap().try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(3));
            sleep(Duration::from_millis(10));
        }
        assert!(!f.socket().parent().unwrap().exists());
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
