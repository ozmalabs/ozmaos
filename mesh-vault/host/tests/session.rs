use std::process::Command;

#[test]
fn signed_clients_across_native_restart() {
    use std::{io::Write, os::unix::fs::MetadataExt, process::Stdio};
    let root = tempfile::tempdir().unwrap();
    let fixture = root.path().join("synthetic-restart");
    let store = fixture.join("store");
    let audit = fixture.join("trial.audit");
    let mut broker = Command::new(env!("CARGO_BIN_EXE_broker"));
    broker.env_clear().current_dir(root.path());
    let seed = broker
        .env("OZMA_SYNTHETIC_RESTART", "seed")
        .output()
        .unwrap();
    assert!(
        seed.status.success(),
        "{}",
        String::from_utf8_lossy(&seed.stderr)
    );
    assert_eq!(seed.stdout.len(), 32);
    assert!(seed.stdout.iter().all(u8::is_ascii_hexdigit));
    let identity = || {
        [&store, &audit].map(|path| {
            let meta = path.metadata().unwrap();
            (meta.dev(), meta.ino())
        })
    };
    let files = identity();
    let encrypted = std::fs::read(&store).unwrap();
    let tag = "e9062e1dee930afc83f0195d887842689ce654e311a55872f9c1b0eca5cf3aef";
    let history = format!("v2\ncreate reserved {tag}\ncreate ok {tag}\ncreate denied\n");
    assert_eq!(std::fs::read_to_string(&audit).unwrap(), history);
    let check_files = || {
        for entry in fixture.read_dir().unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            for marker in [
                b"fixture-only".as_slice(),
                b"public-synthetic-restart-only",
                &seed.stdout,
            ] {
                assert!(!bytes.windows(marker.len()).any(|w| w == marker));
            }
        }
    };
    check_files();
    let mut resume = broker
        .env("OZMA_SYNTHETIC_RESTART", "resume")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    resume
        .stdin
        .take()
        .unwrap()
        .write_all(&seed.stdout)
        .unwrap();
    let result = resume.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        result.stdout,
        b"PASS ungranted\nPASS fresh\nPASS logout\nPASS lock\n"
    );
    assert_eq!(identity(), files);
    assert_eq!(std::fs::read(&store).unwrap(), encrypted);
    assert_eq!(std::fs::read_to_string(&audit).unwrap(),
        format!("{history}create denied\nread denied\nread denied\nread ok\nread denied\nread denied\nread denied\n"));
    check_files();
    root.close().unwrap();
}

#[test]
fn independent_peers() {
    let run = Command::new(env!("CARGO_BIN_EXE_broker"))
        .env_remove("OZMA_TRIAL_JOURNAL_DIR")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8(run.stdout).unwrap(),
        concat!(
            "PASS create\nPASS unbound\nPASS ungranted\nPASS logout\nPASS read\n",
            "PASS workload\nPASS ai\nPASS cleanup; 7 processes, 2 dispatches\n"
        )
    );
}

#[test]
fn durable_audit_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trial.audit");
    let mut broker = Command::new(env!("CARGO_BIN_EXE_broker"));
    broker.env("OZMA_TRIAL_JOURNAL_DIR", dir.path());
    assert!(broker.output().unwrap().status.success());
    let tag = "e9062e1dee930afc83f0195d887842689ce654e311a55872f9c1b0eca5cf3aef";
    let expected = format!(
        concat!(
            "v2\ncreate reserved {0}\ncreate ok {0}\ncreate denied\n",
            "read denied\nread denied\nread denied\nread ok\nread denied\n",
            "status denied\nstatus denied\nstatus ok\nstatus denied\nstatus denied\n",
            "status denied\nstatus denied\nstatus ok\nstatus denied\nstatus denied\n"
        ),
        tag
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
    for history in [
        expected.clone(),
        format!("v2\ncreate reserved {tag}\n"),
        format!("v2\ncreate reserved {tag}\ncreate unknown {tag}\n"),
        format!("v2\nreplace reserved {tag}\nreplace ok {tag}\n"),
    ] {
        if history != expected {
            std::fs::write(&path, &history).unwrap();
        }
        let retry = broker.output().unwrap();
        assert!(!retry.status.success());
        assert!(retry.stdout.is_empty());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{history}create denied\n")
        );
    }
}
