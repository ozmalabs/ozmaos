#[cfg(not(feature = "qemu-smoke"))]
compile_error!("o1-p2-dev-endpoint requires the qemu-smoke feature");

#[cfg(feature = "qemu-smoke")]
fn main() {
    if let Err(error) = ozmad::capability_p2_cgroup_qemu::dev_endpoint::run_from_env() {
        eprintln!("o1-p2-dev-endpoint-error={error}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "qemu-smoke"))]
fn main() {}
