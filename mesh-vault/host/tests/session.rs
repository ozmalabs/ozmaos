use std::process::Command;

#[test]
fn independent_peers() {
    let run = Command::new(env!("CARGO_BIN_EXE_broker")).output().unwrap();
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
