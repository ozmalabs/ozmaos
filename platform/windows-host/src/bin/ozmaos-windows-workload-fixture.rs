//! Minimal native workload used by the SCM lifecycle integration test.
//!
//! The fixture stays alive until its Job Object is terminated, so the test
//! exercises observation and containment without depending on network or
//! interactive-session behavior from a Windows system utility.

#[cfg(windows)]
fn main() {
    use std::time::Duration;

    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(not(windows))]
fn main() {}
