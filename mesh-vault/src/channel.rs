//! One outstanding operation per host-owned connection. Handles stay server-side.
use crate::{
    broker::{Action, Binding, Broker, Handle, Outcome},
    contract::{Error, Provider, Secret},
    wire::{self, Operation},
};
use rand::{rngs::OsRng, RngCore};

#[derive(Default)]
pub struct Channel {
    pending: Option<(String, Handle)>,
}

impl Channel {
    /// `observed` and `approved` come from the trusted host, never the frame.
    pub fn begin<P: Provider>(
        &mut self,
        broker: &mut Broker<P>,
        observed: &Binding,
        approved: bool,
        raw: &[u8],
    ) -> Result<String, Error> {
        if self.pending.is_some() {
            return Err(Error::Conflict);
        }
        let request = wire::decode_request(raw)?;
        let ttl = match request.operation {
            Operation::Authorize {
                reference,
                revision,
                action,
                purpose,
                audience,
                destination_id,
                destination_generation,
                ttl_seconds,
            } => {
                let action = match action {
                    wire::Action::DeliverOnce => Action::Deliver(revision),
                    wire::Action::Sign => Action::Sign(revision),
                    wire::Action::Delegate => Action::Delegate(revision),
                };
                if reference != observed.item
                    || purpose != observed.purpose
                    || audience != observed.audience
                    || destination_generation != observed.destination_generation
                    || destination_id
                        != format!("{:032x}", u128::from_be_bytes(observed.destination_id))
                    || action != observed.action
                {
                    return Err(Error::Denied);
                }
                ttl_seconds
            }
            Operation::Create {
                reference,
                kind: wire::Kind::Password,
            } if reference == observed.item && observed.action == Action::Create => 30,
            Operation::Replace {
                reference,
                kind: wire::Kind::Password,
                expected_revision,
            } if reference == observed.item
                && observed.action == Action::Replace(expected_revision) =>
            {
                30
            }
            Operation::Delete {
                reference,
                expected_revision,
            } if reference == observed.item
                && observed.action == Action::Delete(expected_revision) =>
            {
                30
            }
            _ => return Err(Error::Unsupported),
        };
        let mut nonce = [0; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Unavailable)?;
        let id = format!("{:032x}", u128::from_be_bytes(nonce));
        self.pending = Some((id.clone(), broker.authorize_for(observed, approved, ttl)?));
        Ok(id)
    }
    pub fn finish<P: Provider>(
        &mut self,
        broker: &mut Broker<P>,
        observed: &Binding,
        approved: bool,
        raw: &[u8],
        input: Option<Secret>,
    ) -> Result<Outcome, Error> {
        let Operation::Consume { handle_id } = wire::decode_request(raw)?.operation else {
            return Err(Error::Unsupported);
        };
        let h = self.take(&handle_id)?;
        broker.consume(&h, observed, approved, input)
    }

    /// Cancel this connection's pending alias without granting or dispatching
    /// any operation. A different connection cannot release another's handle.
    pub fn release<P: Provider>(
        &mut self,
        broker: &mut Broker<P>,
        raw: &[u8],
    ) -> Result<(), Error> {
        let Operation::Release { handle_id } = wire::decode_request(raw)?.operation else {
            return Err(Error::Unsupported);
        };
        broker.release(&self.take(&handle_id)?);
        Ok(())
    }

    fn take(&mut self, handle_id: &str) -> Result<Handle, Error> {
        if !self.pending.as_ref().is_some_and(|(id, _)| id == handle_id) {
            return Err(Error::Denied);
        }
        let (_, h) = self.pending.take().ok_or(Error::Denied)?;
        Ok(h)
    }
    pub fn close<P: Provider>(&mut self, broker: &mut Broker<P>) {
        if let Some((_, h)) = self.pending.take() {
            broker.release(&h);
        }
    }
}
