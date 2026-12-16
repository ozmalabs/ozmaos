#[cfg(not(feature = "qemu-smoke"))]
compile_error!("o1-p2-dev-endpoint requires the qemu-smoke feature");

#[cfg(feature = "qemu-smoke")]
fn main() {
    let result = if std::env::args().nth(1).as_deref() == Some("--worker") {
        ozmad::capability_p2_cgroup_qemu::worker_entrypoint()
    } else {
        ozmad::capability_p2_cgroup_qemu::dev_endpoint::run_from_env()
    };
    if let Err(error) = result {
        eprintln!("o1-p2-dev-endpoint-error={error}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "qemu-smoke"))]
fn main() {}
