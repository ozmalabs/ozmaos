//! Bounded reference model for an owner-scoped collaborative edit session.
//!
//! The session accepts edit proposals for coordination and observation only.
//! It has no OzmaFS write handle and cannot publish a durable revision. The
//! embedding broker must authenticate every owner and participant identifier.

use crate::ozmafs::{LocalItemStore, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::Read;

const MAX_SESSIONS: usize = 1024;
const MAX_PARTICIPANTS: usize = 32;
const MAX_EVENTS: usize = 256;
const MAX_EVENT_BYTES: usize = 16 * 1024;
const MAX_SESSION_RETAINED_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_OBSERVE_RESPONSE_BYTES: usize = 48 * 1024;
const MAX_TTL_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollaborationError {
    Store(StoreError),
    Invalid(&'static str),
    ClockRegression,
    SessionCapacity,
    ParticipantCapacity,
    SessionNotFound,
    SessionExpired,
    ParticipantDenied,
    EditDenied,
    EventCapacity,
    RandomUnavailable,
}

impl From<StoreError> for CollaborationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollaborationToken {
    id: String,
    incarnation: String,
}

impl CollaborationToken {
    pub fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinationMode {
    Direct,
    Arbitrated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantRole {
    Editor,
    Observer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDescriptor {
    pub owner: String,
    pub item: String,
    pub initial_revision: u64,
    /// Owner-local committed-feed sequence captured when the session opens.
    pub observation_position: u64,
    pub expires_at_ms: u64,
    pub coordination: CoordinationMode,
}

/// Trusted host inputs for opening a session from one item snapshot.
pub struct CollaborationOpenRequest<'a> {
    pub owner: &'a str,
    pub item: &'a str,
    pub host: &'a str,
    pub mode: CoordinationMode,
    pub now_ms: u64,
    pub ttl_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedEdit {
    pub sequence: u64,
    pub participant: String,
    pub digest: String,
    pub bytes: usize,
    /// Additive opt-in field, present only on payload-observe responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
    /// Accepted by the live session only; it is not a durable item revision.
    pub session_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollaborationEventKind {
    ParticipantJoined {
        participant: String,
        role: ParticipantRole,
    },
    ParticipantRevoked {
        participant: String,
    },
    EditAccepted {
        edit: AcceptedEdit,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollaborationEvent {
    pub sequence: u64,
    pub kind: CollaborationEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollaborationBatch {
    pub events: Vec<CollaborationEvent>,
    pub next_sequence: u64,
    pub has_more: bool,
    /// The requested cursor predates retained history; the caller must
    /// reconcile from a fresh document snapshot before claiming continuity.
    pub has_gap: bool,
    pub first_available_sequence: u64,
}

#[derive(Debug, Clone)]
struct Participant {
    role: ParticipantRole,
    /// Earliest event sequence visible to this membership instance.
    joined_at_sequence: u64,
}

#[derive(Clone, Copy)]
struct ObservationWindow {
    after_sequence: u64,
    limit: usize,
    now_ms: u64,
}

#[derive(Debug, Clone)]
struct Session {
    descriptor: SessionDescriptor,
    host: String,
    participants: BTreeMap<String, Participant>,
    next_sequence: u64,
    events: VecDeque<CollaborationEvent>,
    retained_payload_bytes: usize,
    closed: bool,
}

/// Process-local session coordinator. Callers and owners are trusted scope
/// inputs from the embedding authority, not values authenticated here.
pub struct CollaborationSessions {
    incarnation: String,
    next_session: u64,
    max_sessions: usize,
    sessions: BTreeMap<String, Session>,
    last_now_ms: Option<u64>,
}

impl CollaborationSessions {
    pub fn new(max_sessions: usize) -> Result<Self, CollaborationError> {
        if max_sessions == 0 || max_sessions > MAX_SESSIONS {
            return Err(CollaborationError::Invalid("session capacity"));
        }
        let mut random = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| CollaborationError::RandomUnavailable)?;
        Ok(Self {
            incarnation: random.iter().map(|byte| format!("{byte:02x}")).collect(),
            next_session: 1,
            max_sessions,
            sessions: BTreeMap::new(),
            last_now_ms: None,
        })
    }

    /// Create a session from the current item revision and owner-local feed
    /// watermark. The `LocalItemStore` remains authoritative for publication.
    pub fn open(
        &mut self,
        store: &LocalItemStore,
        request: CollaborationOpenRequest<'_>,
    ) -> Result<(CollaborationToken, SessionDescriptor), CollaborationError> {
        let CollaborationOpenRequest {
            owner,
            item,
            host,
            mode,
            now_ms,
            ttl_ms,
        } = request;
        self.advance_time(now_ms)?;
        self.expire_due(now_ms);
        self.purge_closed_if_full();
        validate_id(owner, "owner")?;
        validate_id(item, "item")?;
        validate_id(host, "host")?;
        validate_ttl(ttl_ms)?;
        if self.active_sessions() >= self.max_sessions {
            return Err(CollaborationError::SessionCapacity);
        }
        let value = store.get(owner, item, None)?;
        let observation_position = store.snapshot(owner, None, 1)?.sequence;
        let expires_at_ms = now_ms
            .checked_add(ttl_ms)
            .ok_or(CollaborationError::Invalid("session deadline overflow"))?;
        let descriptor = SessionDescriptor {
            owner: owner.to_owned(),
            item: item.to_owned(),
            initial_revision: value.revision,
            observation_position,
            expires_at_ms,
            coordination: mode,
        };
        let sequence = self.next_session;
        self.next_session = sequence
            .checked_add(1)
            .ok_or(CollaborationError::SessionCapacity)?;
        let id = format!("{}-session-{sequence}", self.incarnation);
        let token = CollaborationToken {
            id: id.clone(),
            incarnation: self.incarnation.clone(),
        };
        let mut participants = BTreeMap::new();
        participants.insert(
            host.to_owned(),
            Participant {
                role: ParticipantRole::Editor,
                joined_at_sequence: 0,
            },
        );
        self.sessions.insert(
            id,
            Session {
                descriptor: descriptor.clone(),
                host: host.to_owned(),
                participants,
                next_sequence: 1,
                events: VecDeque::new(),
                retained_payload_bytes: 0,
                closed: false,
            },
        );
        Ok((token, descriptor))
    }

    /// Join one participant using a trusted, externally admitted identity.
    pub fn join(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        participant: &str,
        role: ParticipantRole,
        now_ms: u64,
    ) -> Result<SessionDescriptor, CollaborationError> {
        let session = self.session_mut(token, now_ms)?;
        if owner != session.descriptor.owner {
            return Err(CollaborationError::ParticipantDenied);
        }
        validate_id(participant, "participant")?;
        if session.participants.contains_key(participant) {
            return Err(CollaborationError::Invalid("participant already joined"));
        }
        if session.participants.len() >= MAX_PARTICIPANTS {
            return Err(CollaborationError::ParticipantCapacity);
        }
        let joined_at_sequence = session.next_sequence;
        append_event(
            session,
            CollaborationEventKind::ParticipantJoined {
                participant: participant.to_owned(),
                role,
            },
        )?;
        session.participants.insert(
            participant.to_owned(),
            Participant {
                role,
                joined_at_sequence,
            },
        );
        Ok(session.descriptor.clone())
    }

    /// Accept an edit proposal into the bounded session event stream. This
    /// retains its bytes in a bounded volatile event; no item-store write is
    /// possible here.
    pub fn accept_edit(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        participant: &str,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<AcceptedEdit, CollaborationError> {
        let session = self.session_mut(token, now_ms)?;
        if owner != session.descriptor.owner {
            return Err(CollaborationError::ParticipantDenied);
        }
        let member = session
            .participants
            .get(participant)
            .ok_or(CollaborationError::ParticipantDenied)?;
        if member.role != ParticipantRole::Editor {
            return Err(CollaborationError::EditDenied);
        }
        if payload.is_empty() || payload.len() > MAX_EVENT_BYTES {
            return Err(CollaborationError::Invalid("edit payload size"));
        }
        let payload_hex = hex(payload);
        let evicted_payload_bytes = if session.events.len() >= MAX_EVENTS {
            session.events.front().map(event_payload_bytes).unwrap_or(0)
        } else {
            0
        };
        let retained_after_eviction = session
            .retained_payload_bytes
            .saturating_sub(evicted_payload_bytes);
        if retained_after_eviction.saturating_add(payload_hex.len())
            > MAX_SESSION_RETAINED_PAYLOAD_BYTES
        {
            return Err(CollaborationError::EventCapacity);
        }
        let edit = AcceptedEdit {
            sequence: session.next_sequence,
            participant: participant.to_owned(),
            digest: hex(&Sha256::digest(payload)),
            bytes: payload.len(),
            payload_hex: Some(payload_hex),
            session_only: true,
        };
        append_event(
            session,
            CollaborationEventKind::EditAccepted { edit: edit.clone() },
        )?;
        session.retained_payload_bytes = retained_after_eviction
            + edit
                .payload_hex
                .as_ref()
                .map(String::len)
                .unwrap_or_default();
        Ok(edit)
    }

    /// Read bounded session events after a cursor. A retention gap is explicit.
    pub fn observe(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        participant: &str,
        after_sequence: u64,
        limit: usize,
        now_ms: u64,
    ) -> Result<CollaborationBatch, CollaborationError> {
        self.observe_inner(
            token,
            owner,
            participant,
            ObservationWindow {
                after_sequence,
                limit,
                now_ms,
            },
            false,
        )
    }

    /// Observe the same event stream with proposal bytes explicitly included.
    /// The broker must use a distinct operation and manifest capability for
    /// this path; setting a request flag alone is not authorization.
    pub fn observe_with_payloads(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        participant: &str,
        after_sequence: u64,
        limit: usize,
        now_ms: u64,
    ) -> Result<CollaborationBatch, CollaborationError> {
        self.observe_inner(
            token,
            owner,
            participant,
            ObservationWindow {
                after_sequence,
                limit,
                now_ms,
            },
            true,
        )
    }

    fn observe_inner(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        participant: &str,
        window: ObservationWindow,
        include_payloads: bool,
    ) -> Result<CollaborationBatch, CollaborationError> {
        let ObservationWindow {
            after_sequence,
            limit,
            now_ms,
        } = window;
        if limit == 0 || limit > 128 {
            return Err(CollaborationError::Invalid("observation limit"));
        }
        let session = self.session_mut(token, now_ms)?;
        if owner != session.descriptor.owner {
            return Err(CollaborationError::ParticipantDenied);
        }
        let member = session
            .participants
            .get(participant)
            .ok_or(CollaborationError::ParticipantDenied)?;
        let joined_at_sequence = member.joined_at_sequence;
        let first = session
            .events
            .iter()
            .find(|event| event.sequence >= joined_at_sequence)
            .map(|event| event.sequence)
            .unwrap_or(session.next_sequence.max(joined_at_sequence));
        let latest = session.next_sequence.saturating_sub(1);
        if after_sequence > latest {
            return Err(CollaborationError::Invalid("observation cursor ahead"));
        }
        let cursor = after_sequence.max(joined_at_sequence.saturating_sub(1));
        let has_gap = cursor.saturating_add(1) < first;
        let effective = if has_gap {
            first.saturating_sub(1)
        } else {
            cursor
        };
        let pending: Vec<_> = session
            .events
            .iter()
            .filter(|event| event.sequence > effective && event.sequence >= joined_at_sequence)
            .take(limit + 1)
            .cloned()
            .collect();
        let mut events = Vec::with_capacity(limit.min(pending.len()));
        let mut has_more = false;
        for event in pending.iter() {
            if events.len() >= limit {
                has_more = true;
                break;
            }
            let mut visible_event = event.clone();
            if !include_payloads {
                if let CollaborationEventKind::EditAccepted { edit } = &mut visible_event.kind {
                    edit.payload_hex = None;
                }
            }
            let mut candidate_events = events.clone();
            candidate_events.push(visible_event.clone());
            let candidate = CollaborationBatch {
                events: candidate_events,
                next_sequence: event.sequence,
                has_more: true,
                has_gap,
                first_available_sequence: first,
            };
            let candidate_bytes =
                serde_json::to_vec(&candidate).map_err(|_| CollaborationError::EventCapacity)?;
            if candidate_bytes.len() > MAX_OBSERVE_RESPONSE_BYTES {
                if events.is_empty() {
                    return Err(CollaborationError::EventCapacity);
                }
                has_more = true;
                break;
            }
            events.push(visible_event);
        }
        if pending.len() > events.len() {
            has_more = true;
        }
        let next_sequence = events
            .last()
            .map(|event| event.sequence)
            .unwrap_or(effective);
        Ok(CollaborationBatch {
            events,
            next_sequence,
            has_more,
            has_gap,
            first_available_sequence: first,
        })
    }

    /// Revoke one non-host participant. Session authority changes immediately;
    /// future observations and edit proposals for that participant are denied.
    pub fn revoke(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        host: &str,
        participant: &str,
        now_ms: u64,
    ) -> Result<(), CollaborationError> {
        let session = self.session_mut(token, now_ms)?;
        if owner != session.descriptor.owner || host != session.host {
            return Err(CollaborationError::ParticipantDenied);
        }
        if participant == session.host || !session.participants.contains_key(participant) {
            return Err(CollaborationError::ParticipantDenied);
        }
        append_event(
            session,
            CollaborationEventKind::ParticipantRevoked {
                participant: participant.to_owned(),
            },
        )?;
        session.participants.remove(participant);
        Ok(())
    }

    pub fn close(
        &mut self,
        token: &CollaborationToken,
        owner: &str,
        host: &str,
        now_ms: u64,
    ) -> Result<(), CollaborationError> {
        let session = self.session_mut(token, now_ms)?;
        if owner != session.descriptor.owner || host != session.host {
            return Err(CollaborationError::ParticipantDenied);
        }
        session.closed = true;
        session.events.clear();
        session.retained_payload_bytes = 0;
        Ok(())
    }

    fn session_mut(
        &mut self,
        token: &CollaborationToken,
        now_ms: u64,
    ) -> Result<&mut Session, CollaborationError> {
        self.advance_time(now_ms)?;
        self.expire_due(now_ms);
        if token.incarnation != self.incarnation {
            return Err(CollaborationError::SessionNotFound);
        }
        let session = self
            .sessions
            .get_mut(&token.id)
            .ok_or(CollaborationError::SessionNotFound)?;
        if now_ms >= session.descriptor.expires_at_ms {
            session.closed = true;
            return Err(CollaborationError::SessionExpired);
        }
        if session.closed {
            return Err(CollaborationError::SessionNotFound);
        }
        Ok(session)
    }

    fn advance_time(&mut self, now_ms: u64) -> Result<(), CollaborationError> {
        if self.last_now_ms.is_some_and(|last| now_ms < last) {
            return Err(CollaborationError::ClockRegression);
        }
        self.last_now_ms = Some(now_ms);
        Ok(())
    }

    fn expire_due(&mut self, now_ms: u64) {
        for session in self.sessions.values_mut() {
            if now_ms >= session.descriptor.expires_at_ms {
                session.closed = true;
                session.events.clear();
                session.retained_payload_bytes = 0;
            }
        }
    }

    fn purge_closed_if_full(&mut self) {
        if self.sessions.len() >= self.max_sessions {
            self.sessions.retain(|_, session| !session.closed);
        }
    }

    fn active_sessions(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| !session.closed)
            .count()
    }

    /// Trusted teardown hook. Revoking a host closes each of its sessions;
    /// revoking a peer removes only that peer's participant authority.
    pub fn revoke_participant(&mut self, participant: &str) -> Result<usize, CollaborationError> {
        validate_id(participant, "participant")?;
        // This operation spans every live session owned by the participant.
        // Check sequence headroom for all peer revocations before closing host
        // sessions or changing membership in any session.
        if self.sessions.values().any(|session| {
            !session.closed
                && session.host != participant
                && session.participants.contains_key(participant)
                && session.next_sequence.checked_add(1).is_none()
        }) {
            return Err(CollaborationError::EventCapacity);
        }
        let mut affected = 0;
        for session in self.sessions.values_mut().filter(|session| !session.closed) {
            if session.host == participant {
                session.closed = true;
                session.events.clear();
                session.retained_payload_bytes = 0;
                affected += 1;
            } else if session.participants.contains_key(participant) {
                append_event(
                    session,
                    CollaborationEventKind::ParticipantRevoked {
                        participant: participant.to_owned(),
                    },
                )?;
                session.participants.remove(participant);
                affected += 1;
            }
        }
        Ok(affected)
    }
}

fn append_event(
    session: &mut Session,
    kind: CollaborationEventKind,
) -> Result<(), CollaborationError> {
    let sequence = session.next_sequence;
    session.next_sequence = sequence
        .checked_add(1)
        .ok_or(CollaborationError::EventCapacity)?;
    session
        .events
        .push_back(CollaborationEvent { sequence, kind });
    if session.events.len() > MAX_EVENTS {
        if let Some(evicted) = session.events.pop_front() {
            session.retained_payload_bytes = session
                .retained_payload_bytes
                .saturating_sub(event_payload_bytes(&evicted));
        }
    }
    Ok(())
}

fn event_payload_bytes(event: &CollaborationEvent) -> usize {
    match &event.kind {
        CollaborationEventKind::EditAccepted { edit } => edit
            .payload_hex
            .as_ref()
            .map(String::len)
            .unwrap_or_default(),
        _ => 0,
    }
}

fn validate_ttl(ttl_ms: u64) -> Result<(), CollaborationError> {
    if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
        return Err(CollaborationError::Invalid("session TTL"));
    }
    Ok(())
}

fn validate_id(value: &str, name: &'static str) -> Result<(), CollaborationError> {
    if value.is_empty() || value.len() > 128 || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(CollaborationError::Invalid(name));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ozmafs::{ItemValue, PutReceipt, ReceiptOutcome};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_store_path() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ozmafs-collab-{nonce}"))
    }

    fn fixture() -> (
        PathBuf,
        LocalItemStore,
        CollaborationSessions,
        CollaborationToken,
    ) {
        let root = temp_store_path();
        let mut store = LocalItemStore::open(&root).unwrap();
        let first: PutReceipt = store.put("alice", "doc", "seed-a", 0, b"A").unwrap();
        assert_eq!(first.outcome, ReceiptOutcome::Committed);
        // A separate owner must not move this session's observation cursor.
        store.put("mallory", "private", "seed-m", 0, b"M").unwrap();
        let mut sessions = CollaborationSessions::new(4).unwrap();
        let (token, descriptor) = sessions
            .open(
                &store,
                CollaborationOpenRequest {
                    owner: "alice",
                    item: "doc",
                    host: "host",
                    mode: CoordinationMode::Direct,
                    now_ms: 100,
                    ttl_ms: 1_000,
                },
            )
            .unwrap();
        assert_eq!(descriptor.initial_revision, 1);
        assert_eq!(descriptor.observation_position, 1);
        (root, store, sessions, token)
    }

    #[test]
    fn session_edits_are_scoped_and_never_publish_to_the_item_store() {
        let (root, store, mut sessions, token) = fixture();
        let joined = sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 110)
            .unwrap();
        assert_eq!(joined.initial_revision, 1);
        assert_eq!(joined.observation_position, 1);
        sessions
            .join(&token, "alice", "viewer", ParticipantRole::Observer, 110)
            .unwrap();
        let accepted = sessions
            .accept_edit(&token, "alice", "editor", b"proposed B", 120)
            .unwrap();
        assert!(accepted.session_only);
        assert_eq!(
            accepted.payload_hex.as_deref(),
            Some("70726f706f7365642042")
        );
        assert_eq!(accepted.sequence, 3);
        assert_eq!(store.get("alice", "doc", None).unwrap().bytes, b"A");

        assert_eq!(
            sessions.accept_edit(&token, "alice", "viewer", b"unauthorized", 121),
            Err(CollaborationError::EditDenied)
        );
        assert_eq!(
            sessions.observe(&token, "mallory", "mallory", 0, 8, 122),
            Err(CollaborationError::ParticipantDenied)
        );
        let observed = sessions
            .observe_with_payloads(&token, "alice", "viewer", 0, 8, 123)
            .unwrap();
        assert_eq!(observed.events.len(), 2);
        assert!(matches!(
            observed.events[1].kind,
            CollaborationEventKind::EditAccepted { .. }
        ));
        let CollaborationEventKind::EditAccepted { edit } = &observed.events[1].kind else {
            unreachable!();
        };
        assert_eq!(edit.payload_hex.as_deref(), Some("70726f706f7365642042"));
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn late_or_rejoined_participants_cannot_observe_prior_payloads() {
        let (root, _store, mut sessions, token) = fixture();
        sessions
            .accept_edit(&token, "alice", "host", b"host-private", 110)
            .unwrap();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 111)
            .unwrap();
        let late_page = sessions
            .observe(&token, "alice", "editor", 0, 16, 112)
            .unwrap();
        assert!(!late_page
            .events
            .iter()
            .any(|event| matches!(event.kind, CollaborationEventKind::EditAccepted { .. })));

        sessions
            .accept_edit(&token, "alice", "editor", b"editor-private", 113)
            .unwrap();
        sessions
            .revoke(&token, "alice", "host", "editor", 114)
            .unwrap();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 115)
            .unwrap();
        let rejoined_page = sessions
            .observe(&token, "alice", "editor", 0, 16, 116)
            .unwrap();
        assert!(!rejoined_page
            .events
            .iter()
            .any(|event| matches!(event.kind, CollaborationEventKind::EditAccepted { .. })));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn process_restart_invalidates_old_session_epoch_and_payload_authority() {
        let (root, store, mut sessions, token) = fixture();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 110)
            .unwrap();
        sessions
            .accept_edit(&token, "alice", "editor", b"uncommitted proposal", 111)
            .unwrap();
        let old_incarnation = sessions.incarnation.clone();
        drop(sessions);

        // A daemon restart constructs a fresh coordinator with a fresh random
        // incarnation. We deliberately do not persist or restore bearer tokens,
        // participant grants, or proposed payloads without an authority capable
        // of re-admitting each identity.
        let mut restarted = CollaborationSessions::new(4).unwrap();
        assert_ne!(restarted.incarnation, old_incarnation);
        assert_eq!(
            restarted.observe_with_payloads(&token, "alice", "editor", 0, 8, 120),
            Err(CollaborationError::SessionNotFound)
        );

        // Re-opening the same item creates a new session epoch; the former
        // token cannot observe the newly admitted session either.
        let (new_token, descriptor) = restarted
            .open(
                &store,
                CollaborationOpenRequest {
                    owner: "alice",
                    item: "doc",
                    host: "host",
                    mode: CoordinationMode::Direct,
                    now_ms: 121,
                    ttl_ms: 1_000,
                },
            )
            .unwrap();
        assert_ne!(new_token.id(), token.id());
        assert_eq!(descriptor.initial_revision, 1);
        assert_eq!(
            restarted.observe(&token, "alice", "host", 0, 8, 122),
            Err(CollaborationError::SessionNotFound)
        );
        assert!(restarted
            .observe(&new_token, "alice", "host", 0, 8, 122)
            .unwrap()
            .events
            .is_empty());
        assert_eq!(store.get("alice", "doc", None).unwrap().bytes, b"A");
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retained_payloads_and_observation_pages_have_explicit_byte_bounds() {
        let (root, store, mut sessions, token) = fixture();
        let max_payload = vec![0xff; MAX_EVENT_BYTES];
        sessions
            .accept_edit(&token, "alice", "host", &max_payload, 110)
            .unwrap();
        sessions
            .accept_edit(&token, "alice", "host", &max_payload, 111)
            .unwrap();
        assert_eq!(
            sessions.accept_edit(&token, "alice", "host", b"third", 112),
            Err(CollaborationError::EventCapacity)
        );

        let first_page = sessions
            .observe_with_payloads(&token, "alice", "host", 0, 128, 113)
            .unwrap();
        assert!(first_page.has_more);
        assert_eq!(first_page.events.len(), 1);
        assert_eq!(first_page.next_sequence, 1);
        let second_page = sessions
            .observe_with_payloads(&token, "alice", "host", first_page.next_sequence, 128, 114)
            .unwrap();
        assert_eq!(second_page.events.len(), 1);
        assert!(!second_page.has_more);
        assert_eq!(store.get("alice", "doc", None).unwrap().bytes, b"A");

        sessions.close(&token, "alice", "host", 115).unwrap();
        assert_eq!(sessions.sessions[token.id()].retained_payload_bytes, 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn revocation_is_host_scoped_and_closes_the_participant_authority() {
        let (root, _store, mut sessions, token) = fixture();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 110)
            .unwrap();
        sessions
            .join(&token, "alice", "viewer", ParticipantRole::Observer, 110)
            .unwrap();
        assert_eq!(
            sessions.revoke(&token, "alice", "editor", "host", 120),
            Err(CollaborationError::ParticipantDenied)
        );
        sessions
            .revoke(&token, "alice", "host", "editor", 121)
            .unwrap();
        assert_eq!(
            sessions.accept_edit(&token, "alice", "editor", b"late edit", 122),
            Err(CollaborationError::ParticipantDenied)
        );
        assert_eq!(
            sessions.observe(&token, "alice", "editor", 0, 8, 123),
            Err(CollaborationError::ParticipantDenied)
        );
        sessions.close(&token, "alice", "host", 124).unwrap();
        assert_eq!(
            sessions.observe(&token, "alice", "host", 0, 8, 125),
            Err(CollaborationError::SessionNotFound)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bounded_event_retention_reports_a_gap_and_rejects_future_cursor() {
        let (root, _store, mut sessions, token) = fixture();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 110)
            .unwrap();
        sessions
            .join(&token, "alice", "viewer", ParticipantRole::Observer, 110)
            .unwrap();
        for index in 0..MAX_EVENTS {
            sessions
                .accept_edit(
                    &token,
                    "alice",
                    "editor",
                    format!("edit-{index}").as_bytes(),
                    120,
                )
                .unwrap();
        }
        let page = sessions
            .observe(&token, "alice", "host", 0, 1, 121)
            .unwrap();
        assert!(page.has_gap);
        assert_eq!(page.first_available_sequence, 3);
        assert_eq!(page.next_sequence, 3);
        assert_eq!(
            sessions.observe(&token, "alice", "host", u64::MAX, 1, 122),
            Err(CollaborationError::Invalid("observation cursor ahead"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn membership_changes_are_atomic_with_event_sequence_allocation() {
        let (root, _store, mut sessions, token) = fixture();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 110)
            .unwrap();
        let session = sessions.sessions.get_mut(token.id()).unwrap();
        session.next_sequence = u64::MAX;

        assert_eq!(
            sessions.join(&token, "alice", "observer", ParticipantRole::Observer, 120),
            Err(CollaborationError::EventCapacity)
        );
        assert!(!sessions
            .sessions
            .get(token.id())
            .unwrap()
            .participants
            .contains_key("observer"));
        assert_eq!(
            sessions.revoke(&token, "alice", "host", "editor", 121),
            Err(CollaborationError::EventCapacity)
        );
        assert!(sessions
            .sessions
            .get(token.id())
            .unwrap()
            .participants
            .contains_key("editor"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn participant_revocation_preflights_all_sessions_before_mutating_any() {
        let (root, store, mut sessions, first_token) = fixture();
        sessions
            .join(
                &first_token,
                "alice",
                "editor",
                ParticipantRole::Editor,
                110,
            )
            .unwrap();
        let (second_token, _) = sessions
            .open(
                &store,
                CollaborationOpenRequest {
                    owner: "alice",
                    item: "doc",
                    host: "second-host",
                    mode: CoordinationMode::Direct,
                    now_ms: 110,
                    ttl_ms: 1_000,
                },
            )
            .unwrap();
        sessions
            .join(
                &second_token,
                "alice",
                "editor",
                ParticipantRole::Editor,
                111,
            )
            .unwrap();

        // Make the final map entry fail sequence allocation, ensuring an
        // earlier eligible session would otherwise have been revoked first.
        let last_id = sessions.sessions.keys().next_back().unwrap().clone();
        sessions.sessions.get_mut(&last_id).unwrap().next_sequence = u64::MAX;
        let first_events = sessions.sessions[first_token.id()].events.clone();
        let second_events = sessions.sessions[second_token.id()].events.clone();

        assert_eq!(
            sessions.revoke_participant("editor"),
            Err(CollaborationError::EventCapacity)
        );
        for token in [&first_token, &second_token] {
            assert!(sessions.sessions[token.id()]
                .participants
                .contains_key("editor"));
        }
        assert_eq!(sessions.sessions[first_token.id()].events, first_events);
        assert_eq!(sessions.sessions[second_token.id()].events, second_events);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ttl_clock_and_coordination_mode_are_explicit() {
        let (root, store, mut sessions, token) = fixture();
        sessions
            .join(&token, "alice", "editor", ParticipantRole::Editor, 110)
            .unwrap();
        assert_eq!(
            sessions.accept_edit(&token, "alice", "editor", b"x", 109),
            Err(CollaborationError::ClockRegression)
        );
        assert_eq!(
            sessions.accept_edit(&token, "alice", "editor", b"x", 1_100),
            Err(CollaborationError::SessionExpired)
        );
        let (arbitrated, descriptor) = sessions
            .open(
                &store,
                CollaborationOpenRequest {
                    owner: "alice",
                    item: "doc",
                    host: "host-2",
                    mode: CoordinationMode::Arbitrated,
                    now_ms: 1_101,
                    ttl_ms: 500,
                },
            )
            .unwrap();
        assert_eq!(descriptor.coordination, CoordinationMode::Arbitrated);
        assert_eq!(
            sessions.join(&arbitrated, "alice", "", ParticipantRole::Editor, 1_102),
            Err(CollaborationError::Invalid("participant"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn open_position_is_owner_local_and_initial_revision_stays_pinned() {
        let (root, mut store, mut sessions, token) = fixture();
        store.put("mallory", "private", "m-2", 2, b"M2").unwrap();
        store.put("alice", "doc", "a-2", 1, b"B").unwrap();
        let latest: ItemValue = store.get("alice", "doc", None).unwrap();
        assert_eq!(latest.bytes, b"B");
        sessions
            .join(&token, "alice", "observer", ParticipantRole::Observer, 200)
            .unwrap();
        let descriptor = sessions
            .sessions
            .get(token.id())
            .unwrap()
            .descriptor
            .clone();
        assert_eq!(descriptor.initial_revision, 1);
        assert_eq!(descriptor.observation_position, 1);
        drop(sessions);
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
