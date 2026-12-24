//! Linux-only research transport for a fixed, synthetic test scenario.
use ozma_mesh_vault::contract::MAX_CONTROL;
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

// Exact wire literals: no payload, parameters or alternative encodings.
pub const WORKLOAD_CHECK: &[u8] = b"v1 check-status demo/workload";
pub const AI_CHECK: &[u8] = b"v1 check-status demo/ai";
pub const STATUS: &[u8] = b"fixture-ready";

pub fn bounded(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))
}
pub fn send(stream: &mut UnixStream, data: &[u8]) -> io::Result<()> {
    if data.is_empty() || data.len() > MAX_CONTROL {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(data)
}
pub fn recv(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let n = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_CONTROL).contains(&n) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; n];
    stream.read_exact(&mut data)?;
    Ok(data)
}

#[test]
fn bounds_before_allocation() {
    let (mut tx, mut rx) = UnixStream::pair().unwrap();
    for size in [0u32, MAX_CONTROL as u32 + 1, u32::MAX] {
        tx.write_all(&size.to_be_bytes()).unwrap();
        assert_eq!(
            recv(&mut rx).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    send(&mut tx, b"ok").unwrap();
    assert_eq!(recv(&mut rx).unwrap(), b"ok");
}
