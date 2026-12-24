use std::process::Command;

#[test]
fn independent_peers() {
    let run = Command::new(env!("CARGO_BIN_EXE_broker")).output().unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8(run.stdout).unwrap(),"PASS create\nPASS unbound\nPASS ungranted\nPASS logout\nPASS read\nPASS cleanup; 5 processes, 2 dispatches\n");
}
