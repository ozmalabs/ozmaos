//! Bounded TLS stream adapter for ozmad's mapping-bootstrap-v1 state machines.
use ozmad::mapping_bootstrap::{BootstrapError, ChannelContext, Initiator, ProfileKey, Responder};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

fn invalid(error: BootstrapError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}"))
}

fn receive(stream: &mut impl Read, transcript: &mut Sha256) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let len = u16::from_be_bytes([header[6], header[7]]) as usize;
    if &header[..5] != b"OZMB\x01" || len > 513 {
        return Err(invalid(BootstrapError::MalformedRecord));
    }
    let mut wire = header.to_vec();
    wire.resize(8 + len, 0);
    stream.read_exact(&mut wire[8..])?;
    transcript.update(&wire);
    Ok(wire)
}
fn send(stream: &mut impl Write, transcript: &mut Sha256, record: &[u8]) -> io::Result<()> {
    stream.write_all(record)?;
    stream.flush()?;
    transcript.update(record);
    if record.get(5) == Some(&5) {
        return Err(invalid(BootstrapError::NoCommonProfile));
    }
    Ok(())
}

pub fn negotiate<S: Read + Write>(
    stream: &mut S,
    initiator: bool,
    admitted: &[[u8; 32]],
    context: ChannelContext,
    mut recheck: impl FnMut() -> io::Result<()>,
) -> io::Result<([u8; 32], [u8; 32])> {
    let mut transcript = Sha256::new();
    transcript.update(b"ozma.mapping-bootstrap.tls-transcript.v1\0");
    transcript.update(context.binding_key().map_err(invalid)?.0);
    let keys = admitted.iter().copied().map(ProfileKey).collect::<Vec<_>>();
    let selected = if initiator {
        let (mut state, offer) = Initiator::start(context, keys.clone(), keys).map_err(invalid)?;
        send(stream, &mut transcript, &offer)?;
        let select = receive(stream, &mut transcript)?;
        recheck()?;
        send(
            stream,
            &mut transcript,
            &state.receive(&select).map_err(invalid)?,
        )?;
        state
            .receive(&receive(stream, &mut transcript)?)
            .map_err(invalid)?;
        state.selected_profile()
    } else {
        let mut state = Responder::new(context, keys).map_err(invalid)?;
        for _ in 0..2 {
            let request = receive(stream, &mut transcript)?;
            recheck()?;
            send(
                stream,
                &mut transcript,
                &state.receive(&request).map_err(invalid)?,
            )?;
        }
        state.ready_sent().map_err(invalid)?;
        state.selected_profile()
    };
    Ok((
        selected
            .ok_or_else(|| invalid(BootstrapError::NoCommonProfile))?
            .0,
        transcript.finalize().into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    fn context() -> ChannelContext {
        ChannelContext {
            fresh: true,
            authenticated: true,
            ordered: true,
            reliable: true,
            bidirectional: true,
            attachment: "test".into(),
            service_instance: "peer".into(),
            caller_scope: "local".into(),
        }
    }
    #[test]
    fn preference_and_rejection() {
        for common in [true, false] {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            let peer = std::thread::spawn(move || {
                negotiate(
                    &mut b,
                    false,
                    &[[if common { 2 } else { 3 }; 32]],
                    context(),
                    || Ok(()),
                )
            });
            let local = negotiate(&mut a, true, &[[1; 32], [2; 32]], context(), || Ok(()));
            drop(a);
            let remote = peer.join().unwrap();
            if common {
                let result = local.unwrap();
                assert_eq!(result.0, [2; 32]);
                assert_eq!(result, remote.unwrap());
            } else {
                assert!(local.is_err() && remote.is_err());
            }
        }
    }
    #[test]
    fn duplicate_offers_wrong_ready_and_policy_loss() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        assert!(negotiate(&mut a, true, &[[1; 32]; 2], context(), || Ok(())).is_err());
        for deny in [false, true] {
            b.write_all(b"OZMB\x01\x02\x00\x01\x00").unwrap();
            if !deny {
                b.write_all(b"OZMB\x01\x04\x00\x01\x01").unwrap();
            }
            let err = negotiate(&mut a, true, &[[1; 32], [2; 32]], context(), || {
                if deny {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(
                err.kind(),
                if deny {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::InvalidData
                }
            );
        }
    }
    #[test]
    fn silent_peer_times_out() {
        let (mut a, _b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(std::time::Duration::from_millis(50)))
            .unwrap();
        let error = negotiate(&mut a, true, &[[1; 32]], context(), || Ok(())).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
    }
    #[test]
    fn bounded_input() {
        for record in [
            b"OZMB\x01\x01\x02\x02".as_slice(),
            b"OZMB\x01\x01\x00\x01",
            b"bad",
        ] {
            assert!(receive(&mut &record[..], &mut Sha256::new()).is_err());
        }
    }
}
