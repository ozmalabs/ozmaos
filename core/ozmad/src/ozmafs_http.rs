//! Bounded HTTP/S item-open and delegated-search client boundary.
//!
//! The transport is injected so TLS, credential resolution, DNS policy and
//! socket deadlines belong to a concrete host adapter. This module rejects
//! redirects and bounds response bodies; it does not treat a URL, search hit,
//! or test transport as authorization.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler};
use crate::pqc_tls::hybrid_required_config;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Read, Take};
use std::time::{Duration, Instant};
use ureq::{
    http::Uri,
    tls::{RootCerts, TlsConfig},
    Agent, ResponseExt,
};

pub const MAX_HTTP_ITEM_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_HTTP_SEARCH_PAGE_BYTES: usize = 256 * 1024;
pub const MAX_SEARCH_RESULTS: usize = 100;
pub const MAX_SEARCH_QUERY_BYTES: usize = 1024;
pub const MAX_SEARCH_CURSOR_BYTES: usize = 512;
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_HTTP_BROKER_ITEM_BYTES: usize = 8 * 1024;
pub const MAX_HTTP_BROKER_RESPONSE_BYTES: usize = 48 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpItemError {
    InvalidUrl,
    InvalidInput,
    Unauthorized,
    NotFound,
    RedirectDenied,
    UnexpectedStatus(u16),
    TooLarge,
    InvalidResponse,
    DigestMismatch,
    Deadline,
    Transport(String),
}

/// Caller authority is supplied separately from a URL. A concrete transport
/// resolves `credential_handle` through its host authority and binds it to
/// caller/owner; the strings themselves are not proof of authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpAuthorizationContext {
    pub caller: String,
    pub owner: String,
    pub credential_handle: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectPolicy {
    Deny,
}

pub struct HttpGet<'a> {
    pub url: &'a str,
    pub authorization: Option<&'a HttpAuthorizationContext>,
    pub deadline: Instant,
    pub max_response_bytes: usize,
    pub redirect_policy: RedirectPolicy,
}

pub struct HttpResponse {
    pub status: u16,
    /// The transport reports the final URL even when redirects are denied.
    /// The client requires byte-for-byte equality with the requested URL.
    pub final_url: String,
    pub content_type: String,
    pub body: Box<dyn Read>,
}

/// Implementations must enforce `deadline`, use authenticated TLS for HTTPS,
/// resolve the supplied credential handle for each request, and never follow
/// redirects when `Deny` is requested. Callers must not treat a fake
/// implementation as authorization or network evidence.
pub trait HttpTransport {
    fn get(&mut self, request: HttpGet<'_>) -> Result<HttpResponse, HttpItemError>;
}

/// Native HTTP/S transport for public item and search endpoints.
///
/// This adapter uses the platform TLS verifier and disables proxy environment
/// configuration and redirects. It intentionally refuses authorization
/// contexts: resolving a credential handle requires a host authority adapter,
/// which this public-origin implementation does not provide.
pub struct UreqHttpTransport {
    agent: Agent,
    pqc_required: bool,
}

impl UreqHttpTransport {
    pub fn new() -> Self {
        Self::with_tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
            false,
        )
    }

    /// Build a transport that requires TLS 1.3 with the hybrid
    /// X25519MLKEM768 key exchange for HTTPS requests.
    pub fn new_pqc_required() -> Self {
        Self::with_tls_config(hybrid_required_config(), true)
    }

    fn with_tls_config(tls_config: TlsConfig, pqc_required: bool) -> Self {
        let agent: Agent = Agent::config_builder()
            .tls_config(tls_config)
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();
        Self {
            agent,
            pqc_required,
        }
    }
}

impl Default for UreqHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransport for UreqHttpTransport {
    fn get(&mut self, request: HttpGet<'_>) -> Result<HttpResponse, HttpItemError> {
        if request.authorization.is_some() {
            return Err(HttpItemError::Unauthorized);
        }
        if request.redirect_policy != RedirectPolicy::Deny {
            return Err(HttpItemError::InvalidInput);
        }
        let uri: Uri = request.url.parse().map_err(|_| HttpItemError::InvalidUrl)?;
        let scheme = uri.scheme_str().ok_or(HttpItemError::InvalidUrl)?;
        if scheme != "http" && scheme != "https" {
            return Err(HttpItemError::InvalidUrl);
        }
        if self.pqc_required && scheme != "https" {
            return Err(HttpItemError::InvalidUrl);
        }
        let remaining = request
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(HttpItemError::Deadline)?;
        let response = self
            .agent
            .get(request.url)
            .header("Accept-Encoding", "identity")
            .config()
            .timeout_global(Some(remaining))
            .build()
            .call()
            .map_err(map_ureq_error)?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(HttpItemError::RedirectDenied);
        }
        let final_url = response.get_uri().to_string();
        if final_url != request.url {
            return Err(HttpItemError::RedirectDenied);
        }
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        if content_type.len() > 256 || content_type.chars().any(char::is_control) {
            return Err(HttpItemError::InvalidResponse);
        }
        if response
            .headers()
            .get("content-encoding")
            .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(HttpItemError::InvalidResponse);
        }
        let (_, body) = response.into_parts();
        let bounded_body = body
            .into_with_config()
            .limit((request.max_response_bytes.saturating_add(1)) as u64)
            .reader();
        Ok(HttpResponse {
            status,
            final_url,
            content_type,
            body: Box::new(bounded_body),
        })
    }
}

fn map_ureq_error(error: ureq::Error) -> HttpItemError {
    match error {
        ureq::Error::Timeout(_) => HttpItemError::Deadline,
        ureq::Error::StatusCode(status) => HttpItemError::UnexpectedStatus(status),
        other => HttpItemError::Transport(other.to_string()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteItem {
    pub source_url: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub content_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub item_id: String,
    pub title: String,
    pub snippet: String,
    /// This is a locator only. It conveys no read grant; opening it requires a
    /// fresh caller authorization context through `open_http_item`.
    pub url: String,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchPage {
    pub hits: Vec<SearchHit>,
    pub next_cursor: Option<String>,
    pub complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSearchPage {
    hits: Vec<WireSearchHit>,
    next_cursor: Option<String>,
    complete: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSearchHit {
    item_id: String,
    title: String,
    snippet: String,
    url: String,
    revision: Option<String>,
}

/// Fetch an HTTP/S item with caller-supplied authority, a bounded body, and an
/// optional exact SHA-256 pin. The transport must not follow redirects.
pub fn open_http_item(
    transport: &mut dyn HttpTransport,
    url: &str,
    authorization: Option<&HttpAuthorizationContext>,
    expected_sha256: Option<&str>,
    timeout: Duration,
) -> Result<RemoteItem, HttpItemError> {
    open_http_item_with_limit(
        transport,
        url,
        authorization,
        expected_sha256,
        timeout,
        MAX_HTTP_ITEM_BYTES,
    )
}

/// Fetch an item with a caller-selected limit no larger than the global HTTP
/// item bound. Broker adapters use this to bound encoded local IPC responses
/// before the response bytes are allocated.
pub fn open_http_item_with_limit(
    transport: &mut dyn HttpTransport,
    url: &str,
    authorization: Option<&HttpAuthorizationContext>,
    expected_sha256: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<RemoteItem, HttpItemError> {
    validate_http_url(url, false)?;
    validate_auth(authorization)?;
    validate_auth_transport(url, authorization)?;
    if max_bytes == 0 || max_bytes > MAX_HTTP_ITEM_BYTES {
        return Err(HttpItemError::InvalidInput);
    }
    if let Some(pin) = expected_sha256 {
        validate_digest(pin)?;
    }
    let deadline = deadline(timeout)?;
    let response = transport.get(HttpGet {
        url,
        authorization,
        deadline,
        max_response_bytes: max_bytes,
        redirect_policy: RedirectPolicy::Deny,
    })?;
    validate_response(url, &response)?;
    match response.status {
        200 => {}
        401 | 403 => return Err(HttpItemError::Unauthorized),
        404 => return Err(HttpItemError::NotFound),
        status => return Err(HttpItemError::UnexpectedStatus(status)),
    }
    if Instant::now() >= deadline {
        return Err(HttpItemError::Deadline);
    }
    let bytes = read_bounded(response.body, max_bytes)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    if expected_sha256.is_some_and(|expected| expected != sha256) {
        return Err(HttpItemError::DigestMismatch);
    }
    Ok(RemoteItem {
        source_url: url.to_owned(),
        bytes,
        sha256,
        content_type: response.content_type,
    })
}

/// Query a caller-selected delegated search endpoint. Search results remain
/// metadata; consumers must separately authorize and open any hit.
pub fn search_http_items(
    transport: &mut dyn HttpTransport,
    endpoint: &str,
    query: &str,
    cursor: Option<&str>,
    authorization: Option<&HttpAuthorizationContext>,
    timeout: Duration,
) -> Result<SearchPage, HttpItemError> {
    validate_http_url(endpoint, true)?;
    validate_auth(authorization)?;
    validate_auth_transport(endpoint, authorization)?;
    if query.is_empty()
        || query.len() > MAX_SEARCH_QUERY_BYTES
        || query.chars().any(char::is_control)
    {
        return Err(HttpItemError::InvalidInput);
    }
    if cursor.is_some_and(|value| {
        value.is_empty()
            || value.len() > MAX_SEARCH_CURSOR_BYTES
            || value.chars().any(char::is_control)
    }) {
        return Err(HttpItemError::InvalidInput);
    }
    let deadline = deadline(timeout)?;
    let mut url = format!(
        "{}/?q={}",
        endpoint.trim_end_matches('/'),
        percent_encode(query.as_bytes())
    );
    if let Some(cursor) = cursor {
        url.push_str("&cursor=");
        url.push_str(&percent_encode(cursor.as_bytes()));
    }
    let response = transport.get(HttpGet {
        url: &url,
        authorization,
        deadline,
        max_response_bytes: MAX_HTTP_SEARCH_PAGE_BYTES,
        redirect_policy: RedirectPolicy::Deny,
    })?;
    validate_response(&url, &response)?;
    match response.status {
        200 => {}
        401 | 403 => return Err(HttpItemError::Unauthorized),
        404 => return Err(HttpItemError::NotFound),
        status => return Err(HttpItemError::UnexpectedStatus(status)),
    }
    if Instant::now() >= deadline {
        return Err(HttpItemError::Deadline);
    }
    let bytes = read_bounded(response.body, MAX_HTTP_SEARCH_PAGE_BYTES)?;
    let page: WireSearchPage =
        serde_json::from_slice(&bytes).map_err(|_| HttpItemError::InvalidResponse)?;
    if page.hits.len() > MAX_SEARCH_RESULTS {
        return Err(HttpItemError::TooLarge);
    }
    if page.next_cursor.as_ref().is_some_and(|value| {
        value.is_empty()
            || value.len() > MAX_SEARCH_CURSOR_BYTES
            || value.chars().any(char::is_control)
            // A provider that returns the requested cursor as its next cursor
            // makes no pagination progress and can trap a caller in a loop.
            || cursor.is_some_and(|requested| value == requested)
    }) {
        return Err(HttpItemError::InvalidResponse);
    }
    // `complete` marks the end of this result set. A continuation cursor on
    // that page is contradictory and can send clients beyond the declared
    // terminal result.
    if page.complete && page.next_cursor.is_some() {
        return Err(HttpItemError::InvalidResponse);
    }
    if !page.complete && page.next_cursor.is_none() {
        return Err(HttpItemError::InvalidResponse);
    }
    let mut hits = Vec::with_capacity(page.hits.len());
    let mut item_ids = HashSet::<String>::with_capacity(page.hits.len());
    for hit in page.hits {
        if hit.item_id.is_empty()
            || hit.item_id.len() > 256
            || hit.title.len() > 1024
            || hit.snippet.len() > 4096
            || hit.item_id.chars().any(char::is_control)
            || hit.title.chars().any(char::is_control)
            || hit.snippet.chars().any(char::is_control)
        {
            return Err(HttpItemError::InvalidResponse);
        }
        // One page must identify each item at most once. Duplicate IDs with
        // different locators or revisions are ambiguous to consumers.
        if !item_ids.insert(hit.item_id.clone()) {
            return Err(HttpItemError::InvalidResponse);
        }
        validate_http_url(&hit.url, false).map_err(|_| HttpItemError::InvalidResponse)?;
        if hit.revision.as_ref().is_some_and(|value| {
            value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
        }) {
            return Err(HttpItemError::InvalidResponse);
        }
        hits.push(SearchHit {
            item_id: hit.item_id,
            title: hit.title,
            snippet: hit.snippet,
            url: hit.url,
            revision: hit.revision,
        });
    }
    Ok(SearchPage {
        hits,
        next_cursor: page.next_cursor,
        complete: page.complete,
    })
}

/// One public origin supplied by trusted host configuration. Apps may select
/// only its opaque `id`; paths and search endpoints stay anchored to this
/// configured origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicHttpOrigin {
    id: String,
    base_origin: String,
    search_path: Option<String>,
}

impl PublicHttpOrigin {
    pub fn new(
        id: impl Into<String>,
        base_origin: impl AsRef<str>,
        search_path: Option<String>,
    ) -> Result<Self, HttpItemError> {
        let id = id.into();
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(HttpItemError::InvalidInput);
        }
        let uri: Uri = base_origin
            .as_ref()
            .parse()
            .map_err(|_| HttpItemError::InvalidUrl)?;
        let scheme = uri.scheme_str().ok_or(HttpItemError::InvalidUrl)?;
        let authority = uri.authority().ok_or(HttpItemError::InvalidUrl)?;
        if (scheme != "http" && scheme != "https")
            || authority.host().is_empty()
            || authority.as_str().contains('@')
            || uri.path() != "/"
            || uri.query().is_some()
            || base_origin.as_ref().contains('#')
        {
            return Err(HttpItemError::InvalidUrl);
        }
        if search_path
            .as_ref()
            .is_some_and(|path| !valid_configured_path(path, true))
        {
            return Err(HttpItemError::InvalidUrl);
        }
        Ok(Self {
            id,
            base_origin: format!("{scheme}://{authority}"),
            search_path,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    fn item_url(&self, path: &str) -> Result<String, HttpItemError> {
        if !valid_configured_path(path, false) {
            return Err(HttpItemError::InvalidInput);
        }
        Ok(format!("{}/{path}", self.base_origin))
    }

    fn search_url(&self) -> Result<String, HttpItemError> {
        let path = self
            .search_path
            .as_deref()
            .ok_or(HttpItemError::InvalidInput)?;
        Ok(format!("{}{}", self.base_origin, path))
    }

    fn allows_hit_url(&self, url: &str) -> bool {
        same_http_origin(&self.base_origin, url)
    }
}

fn valid_configured_path(path: &str, absolute: bool) -> bool {
    if path.is_empty()
        || path.len() > 2048
        || path.contains(['?', '#', '%', '\\', ':'])
        || path.chars().any(char::is_control)
    {
        return false;
    }
    if absolute != path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    path.trim_start_matches('/').split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
            })
    })
}

fn same_http_origin(left: &str, right: &str) -> bool {
    fn key(value: &str) -> Option<(String, String, Option<u16>)> {
        let uri: Uri = value.parse().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let authority = uri.authority()?;
        if authority.as_str().contains('@') {
            return None;
        }
        Some((
            scheme,
            authority.host().to_ascii_lowercase(),
            authority.port_u16(),
        ))
    }
    key(left).zip(key(right)).is_some_and(|(a, b)| a == b)
}

/// Trusted, context-derived authority for one broker request. `origins` must
/// come from root-owned configuration or equivalent host policy, never from
/// the request body.
#[derive(Debug, Clone)]
pub struct PublicHttpAccessGrant {
    pub caller_id: String,
    pub owner_id: String,
    pub operations: Vec<Operation>,
    pub origins: Vec<PublicHttpOrigin>,
}

pub trait PublicHttpAccessPolicy<C> {
    fn grant_for_context(&self, context: &C) -> Result<PublicHttpAccessGrant, BrokerFault>;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicHttpOpenRequest {
    origin_id: String,
    path: String,
    expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicHttpSearchRequest {
    origin_id: String,
    query: String,
    cursor: Option<String>,
}

/// Public-only HTTP item/search broker service. The outer local broker must
/// authenticate the peer and authorize the operation before invoking this
/// handler; this service additionally checks the trusted context's explicit
/// operation grants and origin list.
pub struct PublicHttpBroker<P> {
    policy: P,
    transport: UreqHttpTransport,
    timeout: Duration,
}

impl<P> PublicHttpBroker<P> {
    pub fn new(policy: P, timeout: Duration) -> Result<Self, BrokerFault> {
        if timeout.is_zero() || timeout > MAX_HTTP_TIMEOUT {
            return Err(BrokerFault::InvalidRequest);
        }
        Ok(Self {
            policy,
            transport: UreqHttpTransport::new(),
            timeout,
        })
    }
}

impl<C, P: PublicHttpAccessPolicy<C>> RequestHandler<C> for PublicHttpBroker<P> {
    fn handle(&mut self, context: &C, request: &BrokerRequest) -> Result<Value, BrokerFault> {
        let operation = request.operation;
        if !matches!(
            operation,
            Operation::OzmaFsHttpOpen | Operation::OzmaFsHttpSearch
        ) {
            return Err(BrokerFault::Unsupported);
        }
        let grant = self.policy.grant_for_context(context)?;
        if !valid_scope_id(&grant.caller_id)
            || !valid_scope_id(&grant.owner_id)
            || !grant.operations.contains(&operation)
        {
            return Err(BrokerFault::Denied);
        }
        validate_origins(&grant.origins)?;
        match operation {
            Operation::OzmaFsHttpOpen => {
                let body: PublicHttpOpenRequest = parse_http_payload(request)?;
                let origin = find_origin(&grant.origins, &body.origin_id)?;
                let url = origin.item_url(&body.path).map_err(map_http_broker_error)?;
                let item = open_http_item_with_limit(
                    &mut self.transport,
                    &url,
                    None,
                    body.expected_sha256.as_deref(),
                    self.timeout,
                    MAX_HTTP_BROKER_ITEM_BYTES,
                )
                .map_err(map_http_broker_error)?;
                let result = json!({
                    "source_url": item.source_url,
                    "sha256": item.sha256,
                    "content_type": item.content_type,
                    "bytes": item.bytes,
                });
                ensure_http_response_bound(&result)?;
                Ok(result)
            }
            Operation::OzmaFsHttpSearch => {
                let body: PublicHttpSearchRequest = parse_http_payload(request)?;
                let selected = find_origin(&grant.origins, &body.origin_id)?;
                let endpoint = selected.search_url().map_err(map_http_broker_error)?;
                let page = search_http_items(
                    &mut self.transport,
                    &endpoint,
                    &body.query,
                    body.cursor.as_deref(),
                    None,
                    self.timeout,
                )
                .map_err(map_http_broker_error)?;
                if page.hits.iter().any(|hit| {
                    !grant
                        .origins
                        .iter()
                        .any(|origin| origin.allows_hit_url(&hit.url))
                }) {
                    return Err(BrokerFault::Denied);
                }
                let hits: Vec<Value> = page
                    .hits
                    .into_iter()
                    .map(|hit| {
                        json!({
                            "item_id": hit.item_id,
                            "title": hit.title,
                            "snippet": hit.snippet,
                            "url": hit.url,
                            "revision": hit.revision,
                        })
                    })
                    .collect();
                let result = json!({
                    "hits": hits,
                    "next_cursor": page.next_cursor,
                    "complete": page.complete,
                });
                ensure_http_response_bound(&result)?;
                Ok(result)
            }
            _ => Err(BrokerFault::Unsupported),
        }
    }
}

fn parse_http_payload<T: for<'de> Deserialize<'de>>(
    request: &BrokerRequest,
) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

fn valid_scope_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

fn validate_origins(origins: &[PublicHttpOrigin]) -> Result<(), BrokerFault> {
    if origins.len() > 64 {
        return Err(BrokerFault::Unavailable);
    }
    for (index, origin) in origins.iter().enumerate() {
        if origins[..index]
            .iter()
            .any(|previous| previous.id == origin.id)
        {
            return Err(BrokerFault::Unavailable);
        }
    }
    Ok(())
}

fn find_origin<'a>(
    origins: &'a [PublicHttpOrigin],
    id: &str,
) -> Result<&'a PublicHttpOrigin, BrokerFault> {
    origins
        .iter()
        .find(|origin| origin.id == id)
        .ok_or(BrokerFault::Denied)
}

fn ensure_http_response_bound(value: &Value) -> Result<(), BrokerFault> {
    let size = serde_json::to_vec(value)
        .map_err(|_| BrokerFault::Unavailable)?
        .len();
    if size > MAX_HTTP_BROKER_RESPONSE_BYTES {
        return Err(BrokerFault::ResourceExhausted);
    }
    Ok(())
}

fn map_http_broker_error(error: HttpItemError) -> BrokerFault {
    match error {
        HttpItemError::InvalidUrl
        | HttpItemError::InvalidInput
        | HttpItemError::InvalidResponse => BrokerFault::InvalidRequest,
        HttpItemError::Unauthorized | HttpItemError::RedirectDenied => BrokerFault::Denied,
        HttpItemError::NotFound => BrokerFault::NotFound,
        HttpItemError::TooLarge => BrokerFault::ResourceExhausted,
        HttpItemError::Deadline | HttpItemError::Transport(_) => BrokerFault::Unavailable,
        HttpItemError::UnexpectedStatus(_) | HttpItemError::DigestMismatch => BrokerFault::Conflict,
    }
}

fn validate_auth(auth: Option<&HttpAuthorizationContext>) -> Result<(), HttpItemError> {
    if let Some(auth) = auth {
        for value in [&auth.caller, &auth.owner, &auth.credential_handle] {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(HttpItemError::InvalidInput);
            }
        }
    }
    Ok(())
}

fn validate_auth_transport(
    url: &str,
    auth: Option<&HttpAuthorizationContext>,
) -> Result<(), HttpItemError> {
    if auth.is_some() && !url.starts_with("https://") {
        return Err(HttpItemError::InvalidUrl);
    }
    Ok(())
}

fn deadline(timeout: Duration) -> Result<Instant, HttpItemError> {
    if timeout.is_zero() || timeout > MAX_HTTP_TIMEOUT {
        return Err(HttpItemError::InvalidInput);
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or(HttpItemError::InvalidInput)
}

fn validate_http_url(url: &str, endpoint: bool) -> Result<(), HttpItemError> {
    if url.is_empty()
        || url.len() > 4096
        || url.chars().any(char::is_control)
        || url.contains(' ')
        || url.contains('\\')
        || url.contains('#')
    {
        return Err(HttpItemError::InvalidUrl);
    }
    let authority_start = if url.starts_with("https://") {
        8
    } else if url.starts_with("http://") {
        7
    } else {
        return Err(HttpItemError::InvalidUrl);
    };
    let remainder = &url[authority_start..];
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.starts_with('.')
        || authority.ends_with('.')
    {
        return Err(HttpItemError::InvalidUrl);
    }
    if endpoint && remainder[authority_end..].contains('?') {
        return Err(HttpItemError::InvalidUrl);
    }
    Ok(())
}

fn validate_response(requested_url: &str, response: &HttpResponse) -> Result<(), HttpItemError> {
    if response.final_url != requested_url {
        return Err(HttpItemError::RedirectDenied);
    }
    if response.content_type.len() > 256 || response.content_type.chars().any(char::is_control) {
        return Err(HttpItemError::InvalidResponse);
    }
    Ok(())
}

fn validate_digest(digest: &str) -> Result<(), HttpItemError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(HttpItemError::InvalidInput);
    }
    Ok(())
}

fn read_bounded(reader: Box<dyn Read>, limit: usize) -> Result<Vec<u8>, HttpItemError> {
    let mut bounded = Vec::with_capacity(4096);
    let mut limited: Take<Box<dyn Read>> = reader.take((limit + 1) as u64);
    limited.read_to_end(&mut bounded).map_err(map_body_error)?;
    if bounded.len() > limit {
        return Err(HttpItemError::TooLarge);
    }
    Ok(bounded)
}

fn map_body_error(error: std::io::Error) -> HttpItemError {
    let message = error.to_string();
    let lowercase = message.to_ascii_lowercase();
    if error.kind() == std::io::ErrorKind::TimedOut
        || lowercase.contains("timeout")
        || lowercase.contains("timed out")
    {
        HttpItemError::Deadline
    } else {
        HttpItemError::Transport(message)
    }
}

fn percent_encode(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            result.push(byte as char);
        } else {
            result.push('%');
            result.push(
                char::from_digit((byte >> 4) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            result.push(
                char::from_digit((byte & 0x0f) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::{self, JoinHandle};

    fn one_shot_http(
        status: &'static str,
        headers: &'static str,
        body: Vec<u8>,
    ) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let task = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_http_request(&stream);
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
            request
        });
        (format!("http://{address}"), task)
    }

    fn delayed_body_http(delay: Duration) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let task = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_request(&stream);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
            thread::sleep(delay);
            let _ = stream.write_all(b"x");
        });
        (format!("http://{address}"), task)
    }

    fn read_http_request(stream: &TcpStream) -> String {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            request.push_str(&line);
        }
        request
    }

    struct FakeTransport {
        expected_url: Option<String>,
        response_url: String,
        status: u16,
        content_type: String,
        body: Vec<u8>,
        saw_auth: bool,
        max_bytes: usize,
    }

    impl HttpTransport for FakeTransport {
        fn get(&mut self, request: HttpGet<'_>) -> Result<HttpResponse, HttpItemError> {
            self.expected_url = Some(request.url.to_owned());
            self.saw_auth = request.authorization.is_some();
            self.max_bytes = request.max_response_bytes;
            assert_eq!(request.redirect_policy, RedirectPolicy::Deny);
            assert!(request.deadline > Instant::now());
            Ok(HttpResponse {
                status: self.status,
                final_url: if self.response_url.is_empty() {
                    request.url.to_owned()
                } else {
                    self.response_url.clone()
                },
                content_type: self.content_type.clone(),
                body: Box::new(Cursor::new(self.body.clone())),
            })
        }
    }

    fn fake(body: Vec<u8>) -> FakeTransport {
        FakeTransport {
            expected_url: None,
            response_url: String::new(),
            status: 200,
            content_type: "application/octet-stream".into(),
            body,
            saw_auth: false,
            max_bytes: 0,
        }
    }

    #[test]
    fn item_open_passes_caller_authority_and_verifies_digest() {
        let body = b"remote bytes".to_vec();
        let pin = format!("{:x}", Sha256::digest(&body));
        let auth = HttpAuthorizationContext {
            caller: "app-a".into(),
            owner: "owner-a".into(),
            credential_handle: "cred-1".into(),
        };
        let mut transport = fake(body.clone());
        let item = open_http_item(
            &mut transport,
            "https://example.test/docs/1",
            Some(&auth),
            Some(&pin),
            DEFAULT_HTTP_TIMEOUT,
        )
        .unwrap();
        assert_eq!(item.bytes, body);
        assert_eq!(item.sha256, pin);
        assert!(transport.saw_auth);
        assert_eq!(transport.max_bytes, MAX_HTTP_ITEM_BYTES);
    }

    #[test]
    fn item_open_rejects_credentials_redirects_oversize_and_bad_digest() {
        let mut transport = fake(b"x".to_vec());
        assert_eq!(
            open_http_item(
                &mut transport,
                "https://user@example.test/x",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::InvalidUrl)
        );
        let auth = HttpAuthorizationContext {
            caller: "app-a".into(),
            owner: "owner-a".into(),
            credential_handle: "cred-1".into(),
        };
        assert_eq!(
            open_http_item(
                &mut transport,
                "http://example.test/x",
                Some(&auth),
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::InvalidUrl)
        );
        transport.response_url = "https://other.test/x".into();
        assert_eq!(
            open_http_item(
                &mut transport,
                "https://example.test/x",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::RedirectDenied)
        );
        transport.response_url.clear();
        transport.body = vec![0; MAX_HTTP_ITEM_BYTES + 1];
        assert_eq!(
            open_http_item(
                &mut transport,
                "https://example.test/x",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::TooLarge)
        );
        transport.body = b"different".to_vec();
        assert_eq!(
            open_http_item(
                &mut transport,
                "https://example.test/x",
                None,
                Some(&"0".repeat(64)),
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::DigestMismatch)
        );
    }

    #[test]
    fn search_paginates_with_encoded_query_and_hits_are_not_authority() {
        let body = br#"{"hits":[{"item_id":"doc-1","title":"Title","snippet":"text","url":"https://example.test/doc/1","revision":"r7"}],"next_cursor":"next/1","complete":false}"#.to_vec();
        let auth = HttpAuthorizationContext {
            caller: "app-a".into(),
            owner: "owner-a".into(),
            credential_handle: "cred-1".into(),
        };
        let mut transport = fake(body);
        let page = search_http_items(
            &mut transport,
            "https://search.example.test/api",
            "A & B",
            Some("c/1"),
            Some(&auth),
            DEFAULT_HTTP_TIMEOUT,
        )
        .unwrap();
        assert_eq!(page.hits.len(), 1);
        assert_eq!(page.next_cursor.as_deref(), Some("next/1"));
        assert!(!page.complete);
        assert_eq!(
            transport.expected_url.as_deref(),
            Some("https://search.example.test/api/?q=A%20%26%20B&cursor=c%2F1")
        );
        assert!(transport.saw_auth);
        // A search hit only supplies a locator. The transport sees no implicit
        // authorization until the caller explicitly supplies one to open.
    }

    #[test]
    fn search_rejects_bad_endpoint_page_and_oversize_response() {
        let mut transport = fake(b"{}".to_vec());
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api?token=x",
                "q",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::InvalidUrl)
        );
        transport.body = vec![b' '; MAX_HTTP_SEARCH_PAGE_BYTES + 1];
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::TooLarge)
        );
        transport.body = br#"{"hits":[{"item_id":"x","title":"x","snippet":"x","url":"file:///etc/passwd","revision":null}],"next_cursor":null,"complete":true}"#.to_vec();
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT
            ),
            Err(HttpItemError::InvalidResponse)
        );
    }

    #[test]
    fn search_rejects_duplicate_items_and_non_advancing_cursor() {
        let duplicate_items = br#"{"hits":[{"item_id":"doc-1","title":"First","snippet":"a","url":"https://search.test/a","revision":"r1"},{"item_id":"doc-1","title":"Second","snippet":"b","url":"https://search.test/b","revision":"r2"}],"next_cursor":null,"complete":true}"#.to_vec();
        let mut transport = fake(duplicate_items);
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::InvalidResponse)
        );

        transport.body = br#"{"hits":[],"next_cursor":"page-2","complete":false}"#.to_vec();
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                Some("page-2"),
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::InvalidResponse)
        );

        transport.body = br#"{"hits":[],"next_cursor":"page-3","complete":true}"#.to_vec();
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::InvalidResponse)
        );

        transport.body = br#"{"hits":[],"next_cursor":null,"complete":false}"#.to_vec();
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::InvalidResponse)
        );
    }

    #[test]
    fn maps_http_denials_and_rejects_unbounded_inputs() {
        let mut transport = fake(b"ignored".to_vec());
        for (status, expected) in [
            (401, HttpItemError::Unauthorized),
            (403, HttpItemError::Unauthorized),
            (404, HttpItemError::NotFound),
            (503, HttpItemError::UnexpectedStatus(503)),
        ] {
            transport.status = status;
            assert_eq!(
                open_http_item(
                    &mut transport,
                    "https://example.test/x",
                    None,
                    None,
                    DEFAULT_HTTP_TIMEOUT,
                ),
                Err(expected)
            );
        }
        transport.status = 200;
        assert_eq!(
            open_http_item(
                &mut transport,
                "https://example.test/x",
                None,
                None,
                Duration::ZERO,
            ),
            Err(HttpItemError::InvalidInput)
        );
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "x\ny",
                None,
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::InvalidInput)
        );
        let too_long_cursor = "x".repeat(MAX_SEARCH_CURSOR_BYTES + 1);
        assert_eq!(
            search_http_items(
                &mut transport,
                "https://search.test/api",
                "q",
                Some(&too_long_cursor),
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::InvalidInput)
        );
    }

    #[test]
    fn ureq_transport_fetches_public_item_with_identity_and_denies_redirects() {
        let bytes = b"public provider bytes".to_vec();
        let pin = format!("{:x}", Sha256::digest(&bytes));
        let (origin, server) =
            one_shot_http("200 OK", "Content-Type: text/plain\r\n", bytes.clone());
        let url = format!("{origin}/item/1");
        let mut transport = UreqHttpTransport::new();
        let item =
            open_http_item(&mut transport, &url, None, Some(&pin), DEFAULT_HTTP_TIMEOUT).unwrap();
        assert_eq!(item.bytes, bytes);
        assert_eq!(item.sha256, pin);
        let request = server.join().unwrap();
        assert!(request.starts_with("GET /item/1 HTTP/1.1\r\n"));
        assert!(request
            .to_ascii_lowercase()
            .contains("accept-encoding: identity\r\n"));

        let (origin, server) = one_shot_http(
            "302 Found",
            "Location: http://127.0.0.1:1/redirected\r\n",
            Vec::new(),
        );
        let mut transport = UreqHttpTransport::new();
        assert_eq!(
            open_http_item(
                &mut transport,
                &format!("{origin}/redirect"),
                None,
                None,
                DEFAULT_HTTP_TIMEOUT,
            ),
            Err(HttpItemError::RedirectDenied)
        );
        server.join().unwrap();

        let search_body = br#"{"hits":[{"item_id":"doc-1","title":"Guide","snippet":"public text","url":"https://example.test/doc/1","revision":"r4"}],"next_cursor":null,"complete":true}"#;
        let (origin, server) = one_shot_http(
            "200 OK",
            "Content-Type: application/json\r\n",
            search_body.to_vec(),
        );
        let mut transport = UreqHttpTransport::new();
        let page = search_http_items(
            &mut transport,
            &format!("{origin}/search"),
            "A & B",
            None,
            None,
            DEFAULT_HTTP_TIMEOUT,
        )
        .unwrap();
        assert_eq!(page.hits.len(), 1);
        assert_eq!(page.hits[0].item_id, "doc-1");
        assert!(page.complete);
        let request = server.join().unwrap();
        assert!(request.starts_with("GET /search/?q=A%20%26%20B HTTP/1.1\r\n"));
    }

    #[test]
    fn ureq_public_transport_refuses_credentials_and_expired_deadlines() {
        let mut transport = UreqHttpTransport::new();
        let auth = HttpAuthorizationContext {
            caller: "app-a".into(),
            owner: "owner-a".into(),
            credential_handle: "credential-1".into(),
        };
        assert!(matches!(
            transport.get(HttpGet {
                url: "https://example.test/item",
                authorization: Some(&auth),
                deadline: Instant::now() + DEFAULT_HTTP_TIMEOUT,
                max_response_bytes: MAX_HTTP_ITEM_BYTES,
                redirect_policy: RedirectPolicy::Deny,
            }),
            Err(HttpItemError::Unauthorized)
        ));
        assert!(matches!(
            transport.get(HttpGet {
                url: "http://127.0.0.1:1/item",
                authorization: None,
                deadline: Instant::now(),
                max_response_bytes: MAX_HTTP_ITEM_BYTES,
                redirect_policy: RedirectPolicy::Deny,
            }),
            Err(HttpItemError::Deadline)
        ));
    }

    #[test]
    fn ureq_transport_deadline_covers_body_reading() {
        let (origin, server) = delayed_body_http(Duration::from_millis(250));
        let mut transport = UreqHttpTransport::new();
        let result = open_http_item(
            &mut transport,
            &format!("{origin}/slow"),
            None,
            None,
            Duration::from_millis(50),
        );
        assert_eq!(result, Err(HttpItemError::Deadline));
        server.join().unwrap();
    }

    struct HttpPolicy {
        grant: PublicHttpAccessGrant,
    }

    impl PublicHttpAccessPolicy<&'static str> for HttpPolicy {
        fn grant_for_context(
            &self,
            context: &&'static str,
        ) -> Result<PublicHttpAccessGrant, BrokerFault> {
            if *context != "trusted-session" {
                return Err(BrokerFault::Denied);
            }
            Ok(self.grant.clone())
        }
    }

    fn http_policy(base: &str, operations: Vec<Operation>) -> HttpPolicy {
        HttpPolicy {
            grant: PublicHttpAccessGrant {
                caller_id: "app-instance-1".into(),
                owner_id: "owner-1".into(),
                operations,
                origins: vec![
                    PublicHttpOrigin::new("public", base, Some("/search".into())).unwrap(),
                ],
            },
        }
    }

    fn broker_request(operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: crate::broker::PROTOCOL_VERSION,
            request_id: "http-request-1".into(),
            operation,
            payload: crate::broker::StrictJson(payload),
        }
    }

    #[test]
    fn broker_http_open_uses_trusted_origin_and_explicit_grant() {
        let bytes = b"broker public item".to_vec();
        let pin = format!("{:x}", Sha256::digest(&bytes));
        let (base, server) = one_shot_http(
            "200 OK",
            "Content-Type: application/octet-stream\r\n",
            bytes,
        );
        let policy = http_policy(&base, vec![Operation::OzmaFsHttpOpen]);
        let mut handler = PublicHttpBroker::new(policy, DEFAULT_HTTP_TIMEOUT).unwrap();

        let denied = broker_request(
            Operation::OzmaFsHttpOpen,
            json!({"origin_id":"public","path":"item/1","url":"http://evil.test"}),
        );
        assert_eq!(
            handler.handle(&"trusted-session", &denied),
            Err(BrokerFault::InvalidRequest)
        );

        let denied_authority = broker_request(
            Operation::OzmaFsHttpOpen,
            json!({"origin_id":"public","path":"item/1","caller":"attacker","owner":"other"}),
        );
        assert_eq!(
            handler.handle(&"trusted-session", &denied_authority),
            Err(BrokerFault::InvalidRequest)
        );

        let denied_path = broker_request(
            Operation::OzmaFsHttpOpen,
            json!({"origin_id":"public","path":"../secrets"}),
        );
        assert_eq!(
            handler.handle(&"trusted-session", &denied_path),
            Err(BrokerFault::InvalidRequest)
        );

        let denied_operation = broker_request(
            Operation::OzmaFsHttpSearch,
            json!({"origin_id":"public","query":"q"}),
        );
        assert_eq!(
            handler.handle(&"trusted-session", &denied_operation),
            Err(BrokerFault::Denied)
        );

        let request = broker_request(
            Operation::OzmaFsHttpOpen,
            json!({"origin_id":"public","path":"item/1","expected_sha256":pin}),
        );
        let value = handler.handle(&"trusted-session", &request).unwrap();
        assert_eq!(value["sha256"], pin);
        assert_eq!(value["bytes"], json!(b"broker public item"));
        assert_eq!(
            server.join().unwrap().lines().next().unwrap(),
            "GET /item/1 HTTP/1.1"
        );
    }

    #[test]
    fn broker_http_search_rejects_hits_outside_trusted_origins() {
        let body = br#"{"hits":[{"item_id":"x","title":"X","snippet":"text","url":"https://evil.test/x","revision":null}],"next_cursor":null,"complete":true}"#.to_vec();
        let (base, server) = one_shot_http("200 OK", "Content-Type: application/json\r\n", body);
        let policy = http_policy(&base, vec![Operation::OzmaFsHttpSearch]);
        let mut handler = PublicHttpBroker::new(policy, DEFAULT_HTTP_TIMEOUT).unwrap();
        let request = broker_request(
            Operation::OzmaFsHttpSearch,
            json!({"origin_id":"public","query":"safe query"}),
        );
        assert_eq!(
            handler.handle(&"trusted-session", &request),
            Err(BrokerFault::Denied)
        );
        let line = server.join().unwrap();
        assert!(line.starts_with("GET /search/?q=safe%20query HTTP/1.1"));
    }

    #[test]
    fn public_origin_config_rejects_ambiguous_origins_and_paths() {
        assert!(PublicHttpOrigin::new("bad id", "https://example.test", None).is_err());
        assert!(PublicHttpOrigin::new("public", "https://user@example.test", None).is_err());
        assert!(PublicHttpOrigin::new("public", "https://example.test/path", None).is_err());
        assert!(PublicHttpOrigin::new(
            "public",
            "https://example.test",
            Some("//evil.test".into())
        )
        .is_err());
        assert!(
            PublicHttpOrigin::new("public", "https://example.test", Some("/../search".into()))
                .is_err()
        );
    }
}
