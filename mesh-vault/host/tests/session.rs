use std::process::Command;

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
