//! Target-neutral, owner-scoped Core file-entry read operations.
//!
//! Providers supply metadata only. The handler binds each query to the
//! authenticated session owner and requires the exact operation and
//! `org.ozma.fs.read` grants before provider access.

use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
    MAX_FRAME_BYTES,
};
use ozmaos_session_contracts::AppSessionContext;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FILE_ENTRY_READ_CAPABILITY: &str = "org.ozma.fs.read";
pub const MAX_FILE_ENTRY_PAGE: usize = 128;
const MAX_RESPONSE_BYTES: usize = MAX_FRAME_BYTES / 2;

/// Provider-local identity for one owner/path edge. It is not portable across
/// providers; portable clients should identify entries by owner/path/item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub entry_id: u64,
    pub path: String,
    pub item: String,
    pub item_revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEntryChangeKind {
    Created,
    Moved,
    Replaced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryChange {
    pub sequence: u64,
    pub kind: FileEntryChangeKind,
    pub entry_id: u64,
    pub old_path: Option<String>,
    pub path: String,
    pub item: String,
    pub item_revision: u64,
    pub replaced_entry_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryFeedCursor {
    pub owner: String,
    pub watermark: u64,
    pub after_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryFeedPage {
    pub watermark: u64,
    pub entries: Vec<FileEntryChange>,
    pub next: Option<FileEntryFeedCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntrySnapshotCursor {
    pub owner: String,
    pub entry_sequence: u64,
    pub content_sequence: u64,
    pub after_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntrySnapshotPage {
    pub entry_sequence: u64,
    pub content_sequence: u64,
    pub entries: Vec<FileEntry>,
    pub next: Option<FileEntrySnapshotCursor>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryLookupRequest {
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryFeedRequest {
    pub cursor: Option<FileEntryFeedCursor>,
    pub limit: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntrySnapshotRequest {
    pub cursor: Option<FileEntrySnapshotCursor>,
    pub limit: usize,
}

/// Read-only provider boundary for file-entry metadata. The owner is always
/// supplied from the authorized app session by `CoreFileEntryReadHandler`.
pub trait FileEntryReadProvider {
    fn lookup(&mut self, owner: &str, path: &str) -> Result<FileEntry, BrokerFault>;

    fn feed(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntryFeedCursor>,
        limit: usize,
    ) -> Result<FileEntryFeedPage, BrokerFault>;

    fn snapshot(
        &mut self,
        owner: &str,
        cursor: Option<&FileEntrySnapshotCursor>,
        limit: usize,
    ) -> Result<FileEntrySnapshotPage, BrokerFault>;
}

pub struct CoreFileEntryReadHandler<P> {
    provider: P,
}

impl<P: FileEntryReadProvider> CoreFileEntryReadHandler<P> {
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

impl<P: FileEntryReadProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreFileEntryReadHandler<P>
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
            .any(|grant| grant == FILE_ENTRY_READ_CAPABILITY)
        {
            return Err(BrokerFault::Denied);
        }

        let owner = &context.session().owner;
        let response = match request.operation {
            Operation::OzmaFsEntryLookup => {
                let body: FileEntryLookupRequest = parse_payload(request)?;
                let entry = self.provider.lookup(owner, &body.path)?;
                bounded_json(&entry)?
            }
            Operation::OzmaFsEntryFeed => {
                let body: FileEntryFeedRequest = parse_payload(request)?;
                validate_page(body.limit)?;
                if body
                    .cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.owner != *owner)
                {
                    return Err(BrokerFault::InvalidRequest);
                }
                let mut limit = body.limit;
                loop {
                    let page = self.provider.feed(owner, body.cursor.as_ref(), limit)?;
                    match bounded_json(&page) {
                        Ok(value) => break value,
                        Err(BrokerFault::ResourceExhausted) if limit > 1 => limit -= 1,
                        Err(error) => return Err(error),
                    }
                }
            }
            Operation::OzmaFsEntrySnapshot => {
                let body: FileEntrySnapshotRequest = parse_payload(request)?;
                validate_page(body.limit)?;
                if body
                    .cursor
                    .as_ref()
                    .is_some_and(|cursor| cursor.owner != *owner)
                {
                    return Err(BrokerFault::InvalidRequest);
                }
                let mut limit = body.limit;
                loop {
                    let page = self.provider.snapshot(owner, body.cursor.as_ref(), limit)?;
                    match bounded_json(&page) {
                        Ok(value) => break value,
                        Err(BrokerFault::ResourceExhausted) if limit > 1 => limit -= 1,
                        Err(error) => return Err(error),
                    }
                }
            }
            _ => return Err(BrokerFault::Unsupported),
        };
        Ok(response)
    }
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

fn validate_page(limit: usize) -> Result<(), BrokerFault> {
    if (1..=MAX_FILE_ENTRY_PAGE).contains(&limit) {
        Ok(())
    } else {
        Err(BrokerFault::InvalidRequest)
    }
}

fn bounded_json<T: Serialize>(value: &T) -> Result<Value, BrokerFault> {
    let encoded = serde_json::to_vec(value).map_err(|_| BrokerFault::Unavailable)?;
    if encoded.len() > MAX_RESPONSE_BYTES {
        return Err(BrokerFault::ResourceExhausted);
    }
    serde_json::from_slice(&encoded).map_err(|_| BrokerFault::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    struct Provider {
        calls: Rc<RefCell<Vec<(String, usize)>>>,
        oversized_at_or_above: Option<usize>,
    }

    impl FileEntryReadProvider for Provider {
        fn lookup(&mut self, owner: &str, _path: &str) -> Result<FileEntry, BrokerFault> {
            self.calls.borrow_mut().push((owner.to_owned(), 0));
            Ok(FileEntry {
                entry_id: 3,
                path: "/a".into(),
                item: "i".into(),
                item_revision: 4,
            })
        }
        fn feed(
            &mut self,
            owner: &str,
            cursor: Option<&FileEntryFeedCursor>,
            limit: usize,
        ) -> Result<FileEntryFeedPage, BrokerFault> {
            self.calls.borrow_mut().push((owner.to_owned(), limit));
            let entries = if self
                .oversized_at_or_above
                .is_some_and(|threshold| limit >= threshold)
            {
                vec![FileEntryChange {
                    sequence: 1,
                    kind: FileEntryChangeKind::Created,
                    entry_id: 3,
                    old_path: None,
                    path: "x".repeat(MAX_RESPONSE_BYTES),
                    item: "i".into(),
                    item_revision: 4,
                    replaced_entry_id: None,
                }]
            } else if self.oversized_at_or_above.is_some() {
                vec![FileEntryChange {
                    sequence: 1,
                    kind: FileEntryChangeKind::Created,
                    entry_id: 3,
                    old_path: None,
                    path: "x".into(),
                    item: "i".into(),
                    item_revision: 4,
                    replaced_entry_id: None,
                }]
            } else {
                vec![]
            };
            Ok(FileEntryFeedPage {
                watermark: 1,
                entries,
                next: cursor.cloned(),
            })
        }
        fn snapshot(
            &mut self,
            owner: &str,
            cursor: Option<&FileEntrySnapshotCursor>,
            limit: usize,
        ) -> Result<FileEntrySnapshotPage, BrokerFault> {
            self.calls.borrow_mut().push((owner.to_owned(), limit));
            Ok(FileEntrySnapshotPage {
                entry_sequence: 2,
                content_sequence: 4,
                entries: vec![],
                next: cursor.cloned(),
            })
        }
    }

    fn request(operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: ozmaos_broker_contracts::PROTOCOL_VERSION,
            request_id: "r1".into(),
            operation,
            payload: ozmaos_broker_contracts::StrictJson(payload),
        }
    }

    fn context(
        request: &BrokerRequest,
        operations: &[Operation],
        capability: bool,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            AppSessionContext {
                app_instance: "a".into(),
                session: "s".into(),
                owner: "owner-1".into(),
                artifact_sha256: None,
                session_log_limits: None,
                settings: None,
            },
            request,
            operations.iter().copied(),
            capability.then(|| FILE_ENTRY_READ_CAPABILITY.to_owned()),
        )
        .unwrap()
    }

    #[test]
    fn authorization_and_cursor_validation_precede_provider_calls() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut handler = CoreFileEntryReadHandler::new(Provider {
            calls: calls.clone(),
            oversized_at_or_above: None,
        });
        let req = request(
            Operation::OzmaFsEntryLookup,
            serde_json::json!({"path":"/a"}),
        );
        assert_eq!(
            handler.handle(&context(&req, &[Operation::OzmaFsEntryLookup], false), &req),
            Err(BrokerFault::Denied)
        );
        let other_request = request(
            Operation::OzmaFsEntryFeed,
            serde_json::json!({"limit":1,"cursor":null}),
        );
        let wrong_op = context(&other_request, &[Operation::OzmaFsEntryFeed], true);
        assert_eq!(handler.handle(&wrong_op, &req), Err(BrokerFault::Denied));
        let foreign = request(
            Operation::OzmaFsEntryFeed,
            serde_json::json!({"limit":4,"cursor":{"owner":"other","watermark":1,"after_sequence":0}}),
        );
        assert_eq!(
            handler.handle(
                &context(&foreign, &[Operation::OzmaFsEntryFeed], true),
                &foreign
            ),
            Err(BrokerFault::InvalidRequest)
        );
        let foreign_snapshot = request(
            Operation::OzmaFsEntrySnapshot,
            serde_json::json!({"limit":4,"cursor":{"owner":"other","entry_sequence":2,"content_sequence":4,"after_path":"/a"}}),
        );
        assert_eq!(
            handler.handle(
                &context(&foreign_snapshot, &[Operation::OzmaFsEntrySnapshot], true),
                &foreign_snapshot
            ),
            Err(BrokerFault::InvalidRequest)
        );
        for limit in [0, 129] {
            let req = request(
                Operation::OzmaFsEntrySnapshot,
                serde_json::json!({"limit":limit,"cursor":null}),
            );
            assert_eq!(
                handler.handle(
                    &context(&req, &[Operation::OzmaFsEntrySnapshot], true),
                    &req
                ),
                Err(BrokerFault::InvalidRequest)
            );
        }
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn responses_keep_wire_names_owner_binding_and_page_limits_shrink() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut handler = CoreFileEntryReadHandler::new(Provider {
            calls: calls.clone(),
            oversized_at_or_above: None,
        });
        let lookup = request(
            Operation::OzmaFsEntryLookup,
            serde_json::json!({"path":"/a"}),
        );
        assert_eq!(
            handler
                .handle(
                    &context(&lookup, &[Operation::OzmaFsEntryLookup], true),
                    &lookup
                )
                .unwrap(),
            serde_json::json!({"entry_id":3,"path":"/a","item":"i","item_revision":4})
        );
        let feed = request(
            Operation::OzmaFsEntryFeed,
            serde_json::json!({"limit":8,"cursor":{"owner":"owner-1","watermark":1,"after_sequence":0}}),
        );
        assert_eq!(
            handler
                .handle(&context(&feed, &[Operation::OzmaFsEntryFeed], true), &feed)
                .unwrap(),
            serde_json::json!({"watermark":1,"entries":[],"next":{"owner":"owner-1","watermark":1,"after_sequence":0}})
        );
        assert_eq!(
            calls.borrow().as_slice(),
            &[("owner-1".into(), 0), ("owner-1".into(), 8)]
        );
    }

    #[test]
    fn oversized_page_shrinks_until_bounded_and_single_entry_oversize_fails() {
        let calls = Rc::new(RefCell::new(Vec::new()));
        let mut handler = CoreFileEntryReadHandler::new(Provider {
            calls: calls.clone(),
            oversized_at_or_above: Some(2),
        });
        let req = request(
            Operation::OzmaFsEntryFeed,
            serde_json::json!({"limit":2,"cursor":null}),
        );
        let response = handler
            .handle(&context(&req, &[Operation::OzmaFsEntryFeed], true), &req)
            .unwrap();
        assert_eq!(response["entries"][0]["path"], "x");
        assert_eq!(
            calls
                .borrow()
                .iter()
                .map(|(_, limit)| *limit)
                .collect::<Vec<_>>(),
            vec![2, 1]
        );

        calls.borrow_mut().clear();
        let mut handler = CoreFileEntryReadHandler::new(Provider {
            calls: calls.clone(),
            oversized_at_or_above: Some(1),
        });
        let single = request(
            Operation::OzmaFsEntryFeed,
            serde_json::json!({"limit":1,"cursor":null}),
        );
        assert_eq!(
            handler.handle(
                &context(&single, &[Operation::OzmaFsEntryFeed], true),
                &single
            ),
            Err(BrokerFault::ResourceExhausted)
        );
    }
}
