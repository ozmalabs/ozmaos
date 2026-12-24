//! Connection-local synthetic approval. This handler has no vault or channel.
use super::admission::{AI, WORKLOAD};
use super::journal::{Event, Journal};
use ozma_vault_host_trial::{recv, send, AI_CHECK, STATUS, WORKLOAD_CHECK};
use std::{io, os::unix::net::UnixStream, time::Instant};

struct Approval {
    request: &'static [u8],
    deadline: Instant,
}

fn check(approval: &mut Option<Approval>, frame: &[u8], live: bool) -> &'static [u8] {
    if live
        && approval
            .as_ref()
            .is_some_and(|a| Instant::now() < a.deadline && frame == a.request)
    {
        *approval = None;
        STATUS
    } else {
        b"denied"
    }
}

pub(super) fn run(
    stream: &mut UnixStream,
    app_id: &str,
    deadline: Instant,
    journal: &mut Journal,
    mut live: impl FnMut(&UnixStream) -> io::Result<bool>,
) -> io::Result<()> {
    let request = match app_id {
        WORKLOAD => WORKLOAD_CHECK,
        AI => AI_CHECK,
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    };
    let approve = || Some(Approval { request, deadline });
    let mut approval = approve();
    // Unrestricted read, other scope, approved operation, replay, revoked.
    for i in 0..5 {
        if i == 4 {
            approval = approve();
        }
        let frame = recv(stream)?;
        if i == 4 {
            assert!(approval.take().is_some());
        }
        let receipt = check(&mut approval, &frame, live(stream)?);
        journal.record(if receipt == STATUS {
            Event::StatusOk
        } else {
            Event::StatusDenied
        })?;
        send(stream, receipt)?;
    }
    Ok(())
}
