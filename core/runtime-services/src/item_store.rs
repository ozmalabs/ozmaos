//! Target-neutral OzmaFS item Get and Put routes.

use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
    MAX_FRAME_BYTES,
};
use ozmaos_session_contracts::AppSessionContext;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ITEM_GET_CAPABILITY: &str = "org.ozma.fs.read";
pub const ITEM_PUT_CAPABILITY: &str = "org.ozma.fs.write";
pub const MAX_BROKER_ITEM_BYTES: usize = 8 * 1024;
const MAX_RESPONSE_BYTES: usize = MAX_FRAME_BYTES / 2;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ItemGetRequest {
    pub item: String,
    pub revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPutRequest {
    pub item: String,
    pub bytes: Vec<u8>,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemGetResponse {
    pub revision: u64,
    pub digest: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPutReceipt {
    pub request_id: String,
    pub revision: Option<u64>,
    pub outcome: ItemPutOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemPutOutcome {
    Committed,
    Conflict { current_revision: u64 },
    QuotaExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredItem {
    pub revision: u64,
    pub digest: String,
    pub bytes: Vec<u8>,
}

/// One owner-local committed content revision. Sequence numbers are compacted
/// per owner so callers cannot infer writes by other owners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemCommittedFeedEntry {
    pub sequence: u64,
    pub item: String,
    pub revision: u64,
    pub digest: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemCommittedFeedPage {
    pub entries: Vec<ItemCommittedFeedEntry>,
    pub next_sequence: u64,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ItemCommittedFeedRequest {
    pub after_sequence: u64,
    pub limit: usize,
}

/// Separate capability boundary for committed-feed reads. Implementations
/// must scope `owner` exactly and must not reveal global sequence gaps.
pub trait ItemCommittedFeedProvider {
    fn committed_feed(
        &mut self,
        owner: &str,
        after_sequence: u64,
        limit: usize,
    ) -> Result<ItemCommittedFeedPage, BrokerFault>;
}

pub struct CoreItemCommittedFeedHandler<P> {
    provider: P,
}

impl<P: ItemCommittedFeedProvider> CoreItemCommittedFeedHandler<P> {
    pub fn new(provider: P) -> Self {
        Self { provider }
    }
}

impl<P: ItemCommittedFeedProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreItemCommittedFeedHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if request.operation != Operation::OzmaFsCommittedFeed {
            return Err(BrokerFault::Unsupported);
        }
        if !context
            .capability_grants()
            .iter()
            .any(|grant| grant == ITEM_GET_CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }
        let body: ItemCommittedFeedRequest = serde_json::from_value(request.payload.0.clone())
            .map_err(|_| BrokerFault::InvalidRequest)?;
        if !(1..=128).contains(&body.limit) {
            return Err(BrokerFault::InvalidRequest);
        }
        let page = self.provider.committed_feed(
            &context.session().owner,
            body.after_sequence,
            body.limit,
        )?;
        let encoded = serde_json::to_vec(&page).map_err(|_| BrokerFault::Unavailable)?;
        if encoded.len() > MAX_RESPONSE_BYTES {
            return Err(BrokerFault::ResourceExhausted);
        }
        serde_json::from_slice(&encoded).map_err(|_| BrokerFault::Unavailable)
    }
}

/// Host-selected owner-scoped storage implementation for OzmaFS items.
pub trait ItemStoreProvider {
    fn get(
        &mut self,
        owner: &str,
        item: &str,
        revision: Option<u64>,
    ) -> Result<StoredItem, BrokerFault>;

    fn put(
        &mut self,
        owner: &str,
        item: &str,
        request_id: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<ItemPutReceipt, BrokerFault>;
}

pub struct CoreItemStoreHandler<P> {
    provider: P,
}

impl<P: ItemStoreProvider> CoreItemStoreHandler<P> {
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

impl<P: ItemStoreProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreItemStoreHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        let capability = match request.operation {
            Operation::OzmaFsGet => ITEM_GET_CAPABILITY,
            Operation::OzmaFsPut => ITEM_PUT_CAPABILITY,
            _ => return Err(BrokerFault::InvalidRequest),
        };
        if !context
            .capability_grants()
            .iter()
            .any(|grant| grant == capability)
        {
            return Err(BrokerFault::Denied);
        }
        match request.operation {
            Operation::OzmaFsGet => {
                let body: ItemGetRequest = serde_json::from_value(request.payload.0.clone())
                    .map_err(|_| BrokerFault::InvalidRequest)?;
                let value =
                    self.provider
                        .get(&context.session().owner, &body.item, body.revision)?;
                if value.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                encode_response(ItemGetResponse {
                    revision: value.revision,
                    digest: value.digest,
                    bytes: value.bytes,
                })
            }
            Operation::OzmaFsPut => {
                let body: ItemPutRequest = serde_json::from_value(request.payload.0.clone())
                    .map_err(|_| BrokerFault::InvalidRequest)?;
                if body.bytes.len() > MAX_BROKER_ITEM_BYTES {
                    return Err(BrokerFault::ResourceExhausted);
                }
                let receipt = self.provider.put(
                    &context.session().owner,
                    &body.item,
                    &request.request_id,
                    body.expected_revision,
                    &body.bytes,
                )?;
                encode_response(receipt)
            }
            _ => unreachable!(),
        }
    }
}

fn encode_response<T: Serialize>(response: T) -> Result<Value, BrokerFault> {
    let encoded = serde_json::to_vec(&response).map_err(|_| BrokerFault::Unavailable)?;
    if encoded.len() > MAX_RESPONSE_BYTES {
        return Err(BrokerFault::ResourceExhausted);
    }
    serde_json::from_slice(&encoded).map_err(|_| BrokerFault::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmaos_broker_contracts::{StrictJson, PROTOCOL_VERSION};
    use serde_json::json;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct FeedCalls(Vec<(String, u64, usize)>);

    struct FeedProvider(Rc<RefCell<FeedCalls>>);

    impl ItemCommittedFeedProvider for FeedProvider {
        fn committed_feed(
            &mut self,
            owner: &str,
            after_sequence: u64,
            limit: usize,
        ) -> Result<ItemCommittedFeedPage, BrokerFault> {
            self.0
                .borrow_mut()
                .0
                .push((owner.to_owned(), after_sequence, limit));
            Ok(ItemCommittedFeedPage {
                entries: vec![ItemCommittedFeedEntry {
                    sequence: after_sequence + 1,
                    item: "item-a".into(),
                    revision: 4,
                    digest: "d".repeat(64),
                    bytes: 17,
                }],
                next_sequence: after_sequence + 1,
                has_more: false,
            })
        }
    }

    #[derive(Default)]
    struct Calls {
        get: usize,
        put: Vec<(String, String, String, u64, Vec<u8>)>,
    }
    struct Provider(Rc<RefCell<Calls>>);
    impl ItemStoreProvider for Provider {
        fn get(
            &mut self,
            owner: &str,
            _item: &str,
            _revision: Option<u64>,
        ) -> Result<StoredItem, BrokerFault> {
            self.0.borrow_mut().get += 1;
            assert_eq!(owner, "owner-a");
            Ok(StoredItem {
                revision: 7,
                digest: "d".repeat(64),
                bytes: vec![1, 2],
            })
        }
        fn put(
            &mut self,
            owner: &str,
            item: &str,
            request_id: &str,
            expected_revision: u64,
            bytes: &[u8],
        ) -> Result<ItemPutReceipt, BrokerFault> {
            assert_eq!(owner, "owner-a");
            self.0.borrow_mut().put.push((
                owner.into(),
                item.into(),
                request_id.into(),
                expected_revision,
                bytes.to_vec(),
            ));
            Ok(ItemPutReceipt {
                request_id: request_id.into(),
                revision: Some(8),
                outcome: ItemPutOutcome::Committed,
            })
        }
    }
    fn request(op: Operation, id: &str, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            operation: op,
            payload: StrictJson(payload),
        }
    }
    fn context(req: &BrokerRequest, granted: bool) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            AppSessionContext {
                app_instance: "app-a".into(),
                session: "session-a".into(),
                owner: "owner-a".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: None,
            },
            req,
            [req.operation],
            granted.then(|| {
                if req.operation == Operation::OzmaFsGet {
                    ITEM_GET_CAPABILITY
                } else {
                    ITEM_PUT_CAPABILITY
                }
                .to_owned()
            }),
        )
        .unwrap()
    }

    #[test]
    fn get_scopes_to_session_owner_and_preserves_wire_shape() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let req = request(Operation::OzmaFsGet, "g1", json!({"item":"a","revision":3}));
        let mut handler = CoreItemStoreHandler::new(Provider(calls.clone()));
        let value = handler.handle(&context(&req, true), &req).unwrap();
        assert_eq!(
            value,
            json!({"revision":7,"digest":"d".repeat(64),"bytes":[1,2]})
        );
        assert_eq!(calls.borrow().get, 1);
    }

    #[test]
    fn put_passes_request_id_scope_and_bytes_and_serializes_receipt() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let req = request(
            Operation::OzmaFsPut,
            "put-9",
            json!({"item":"a","bytes":[4,5],"expected_revision":7}),
        );
        let mut handler = CoreItemStoreHandler::new(Provider(calls.clone()));
        assert_eq!(
            handler.handle(&context(&req, true), &req).unwrap(),
            json!({"request_id":"put-9","revision":8,"outcome":"committed"})
        );
        assert_eq!(
            calls.borrow().put,
            vec![("owner-a".into(), "a".into(), "put-9".into(), 7, vec![4, 5])]
        );
    }

    #[test]
    fn authorization_and_invalid_or_oversized_requests_do_not_call_provider() {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let mut handler = CoreItemStoreHandler::new(Provider(calls.clone()));
        let denied = request(Operation::OzmaFsGet, "g", json!({"item":"a"}));
        assert_eq!(
            handler.handle(&context(&denied, false), &denied),
            Err(BrokerFault::Denied)
        );
        let invalid = request(
            Operation::OzmaFsPut,
            "p",
            json!({"item":"a","bytes":[],"expected_revision":0,"extra":true}),
        );
        assert_eq!(
            handler.handle(&context(&invalid, true), &invalid),
            Err(BrokerFault::InvalidRequest)
        );
        let oversized = request(
            Operation::OzmaFsPut,
            "p2",
            json!({"item":"a","bytes":vec![0; MAX_BROKER_ITEM_BYTES + 1],"expected_revision":0}),
        );
        assert_eq!(
            handler.handle(&context(&oversized, true), &oversized),
            Err(BrokerFault::ResourceExhausted)
        );
        assert!(calls.borrow().put.is_empty());
        assert_eq!(calls.borrow().get, 0);
    }

    #[test]
    fn committed_feed_uses_session_owner_and_requires_read_grant() {
        let calls = Rc::new(RefCell::new(FeedCalls::default()));
        let req = request(
            Operation::OzmaFsCommittedFeed,
            "feed-1",
            json!({"after_sequence":2,"limit":8}),
        );
        let make_context = |granted: bool| {
            AuthorizedRequestContext::authorize(
                AppSessionContext {
                    app_instance: "app-a".into(),
                    session: "session-a".into(),
                    owner: "owner-a".into(),
                    artifact_sha256: None,
                    session_log_limits: None,
                    settings: None,
                },
                &req,
                [Operation::OzmaFsCommittedFeed],
                granted.then(|| ITEM_GET_CAPABILITY.to_owned()),
            )
            .unwrap()
        };
        let mut handler = CoreItemCommittedFeedHandler::new(FeedProvider(calls.clone()));
        assert_eq!(
            handler.handle(&make_context(false), &req),
            Err(BrokerFault::Denied)
        );
        assert!(calls.borrow().0.is_empty());
        assert_eq!(
            handler.handle(&make_context(true), &req).unwrap(),
            json!({
                "entries":[{"sequence":3,"item":"item-a","revision":4,"digest":"d".repeat(64),"bytes":17}],
                "next_sequence":3,
                "has_more":false
            })
        );
        assert_eq!(calls.borrow().0, vec![("owner-a".into(), 2, 8)]);
    }
}
