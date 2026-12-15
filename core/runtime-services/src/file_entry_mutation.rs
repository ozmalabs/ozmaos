//! Target-neutral, owner-scoped file-entry mutations.
//!
//! The provider owns durable request-ID replay and conflict semantics. The
//! handler supplies only the owner and request ID bound by host authorization.

use crate::{file_entry_broker::FileEntry, item_store::ITEM_PUT_CAPABILITY};
use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
    MAX_FRAME_BYTES,
};
use ozmaos_session_contracts::AppSessionContext;
use serde::Deserialize;
use serde_json::Value;

const MAX_RESPONSE_BYTES: usize = MAX_FRAME_BYTES / 2;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryCreateRequest {
    pub item: String,
    pub path: String,
    pub replace: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryMoveRequest {
    pub from: String,
    pub to: String,
    pub replace: bool,
}

/// Mutations are idempotent by `(owner, request_id)`; durable replay and
/// request-ID conflict behavior are the provider's responsibility.
pub trait FileEntryMutationProvider {
    fn create(
        &mut self,
        owner: &str,
        request_id: &str,
        body: &FileEntryCreateRequest,
    ) -> Result<FileEntry, BrokerFault>;

    fn move_entry(
        &mut self,
        owner: &str,
        request_id: &str,
        body: &FileEntryMoveRequest,
    ) -> Result<FileEntry, BrokerFault>;
}

pub struct CoreFileEntryMutationHandler<P> {
    provider: P,
}

impl<P: FileEntryMutationProvider> CoreFileEntryMutationHandler<P> {
    pub fn new(provider: P) -> Self {
        Self { provider }
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    pub fn provider_mut(&mut self) -> &mut P {
        &mut self.provider
    }
}

impl<P: FileEntryMutationProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreFileEntryMutationHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if !context
            .capability_grants()
            .iter()
            .any(|grant| grant == ITEM_PUT_CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }
        let owner = &context.session().owner;
        let response = match request.operation {
            Operation::OzmaFsEntryCreate => {
                let body: FileEntryCreateRequest = parse_payload(request)?;
                self.provider.create(owner, &request.request_id, &body)?
            }
            Operation::OzmaFsEntryMove => {
                let body: FileEntryMoveRequest = parse_payload(request)?;
                self.provider
                    .move_entry(owner, &request.request_id, &body)?
            }
            _ => return Err(BrokerFault::Unsupported),
        };
        let encoded = serde_json::to_vec(&response).map_err(|_| BrokerFault::Unavailable)?;
        if encoded.len() > MAX_RESPONSE_BYTES {
            return Err(BrokerFault::ResourceExhausted);
        }
        serde_json::from_slice(&encoded).map_err(|_| BrokerFault::Unavailable)
    }
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmaos_session_contracts::{ManifestSettingsLimits, SessionSettingsScope};
    use serde_json::json;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default, Clone)]
    struct Provider(Rc<RefCell<Vec<(String, String, String)>>>);

    impl FileEntryMutationProvider for Provider {
        fn create(
            &mut self,
            owner: &str,
            request_id: &str,
            body: &FileEntryCreateRequest,
        ) -> Result<FileEntry, BrokerFault> {
            self.0
                .borrow_mut()
                .push((owner.into(), request_id.into(), "create".into()));
            Ok(FileEntry {
                entry_id: 1,
                path: body.path.clone(),
                item: body.item.clone(),
                item_revision: 2,
            })
        }

        fn move_entry(
            &mut self,
            owner: &str,
            request_id: &str,
            body: &FileEntryMoveRequest,
        ) -> Result<FileEntry, BrokerFault> {
            self.0
                .borrow_mut()
                .push((owner.into(), request_id.into(), "move".into()));
            Ok(FileEntry {
                entry_id: 1,
                path: body.to.clone(),
                item: "item-a".into(),
                item_revision: 2,
            })
        }
    }

    fn session() -> AppSessionContext {
        AppSessionContext {
            app_instance: "instance-a".into(),
            session: "session-a".into(),
            owner: "owner-a".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: Some(SessionSettingsScope {
                app_id: "org.example.app".into(),
                namespace: "private".into(),
                limits: ManifestSettingsLimits {
                    max_value_bytes: 256,
                    max_total_bytes: Some(1024),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn request(operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: ozmaos_broker_contracts::PROTOCOL_VERSION,
            request_id: "mutation-1".into(),
            operation,
            payload: ozmaos_broker_contracts::StrictJson(payload),
        }
    }

    fn context(
        request: &BrokerRequest,
        operation: Operation,
        write: bool,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            session(),
            request,
            [operation],
            write.then(|| ITEM_PUT_CAPABILITY.to_owned()),
        )
        .unwrap()
    }

    #[test]
    fn create_and_move_use_authorized_owner_and_bound_request_id() {
        let provider = Provider::default();
        let calls = provider.0.clone();
        let mut handler = CoreFileEntryMutationHandler::new(provider);
        let create = request(
            Operation::OzmaFsEntryCreate,
            json!({"item":"item-a","path":"/a","replace":false}),
        );
        let result = handler
            .handle(&context(&create, create.operation, true), &create)
            .unwrap();
        assert_eq!(result["path"], "/a");
        let move_request = request(
            Operation::OzmaFsEntryMove,
            json!({"from":"/a","to":"/b","replace":true}),
        );
        handler
            .handle(
                &context(&move_request, move_request.operation, true),
                &move_request,
            )
            .unwrap();
        assert_eq!(
            &*calls.borrow(),
            &[
                ("owner-a".into(), "mutation-1".into(), "create".into()),
                ("owner-a".into(), "mutation-1".into(), "move".into())
            ]
        );
    }

    #[test]
    fn mutation_requires_write_grant_and_strict_payload() {
        let mut handler = CoreFileEntryMutationHandler::new(Provider::default());
        let request = request(
            Operation::OzmaFsEntryCreate,
            json!({"item":"i","path":"/a","replace":false,"extra":1}),
        );
        assert_eq!(
            handler.handle(&context(&request, request.operation, false), &request),
            Err(BrokerFault::Denied)
        );
        assert_eq!(
            handler.handle(&context(&request, request.operation, true), &request),
            Err(BrokerFault::InvalidRequest)
        );
    }

    #[test]
    fn mismatched_request_context_is_denied() {
        let mut handler = CoreFileEntryMutationHandler::new(Provider::default());
        let bound = request(
            Operation::OzmaFsEntryCreate,
            json!({"item":"i","path":"/a","replace":false}),
        );
        let context = context(&bound, bound.operation, true);
        let changed = request(
            Operation::OzmaFsEntryMove,
            json!({"from":"/a","to":"/b","replace":false}),
        );
        assert_eq!(handler.handle(&context, &changed), Err(BrokerFault::Denied));
    }
}
