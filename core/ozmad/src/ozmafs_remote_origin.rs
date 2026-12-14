//! Bounded, read-only content-addressed origin boundary for OzmaFS.
//!
//! This module validates origin bytes before callers may publish them locally.
//! It deliberately does not implement transport, credentials, mutable refs, or
//! write fencing; those remain properties of a concrete provider.

use crate::pqc_tls::hybrid_required_config;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::time::Duration;
use ureq::{
    http::Uri,
    tls::{RootCerts, TlsConfig},
    Agent,
};

pub const MAX_ORIGIN_OBJECT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_HTTP_ORIGIN_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginError {
    InvalidDigest,
    NotFound,
    TooLarge,
    DigestMismatch,
    Timeout,
    HttpStatus(u16),
    InvalidOrigin,
    UnsupportedEncoding,
    Io(String),
}

/// A transport adapter returns a streaming body for the requested immutable
/// SHA-256 object. Implementations must authenticate and authorize the origin
/// independently; the digest is an integrity check, not an authority token.
pub trait ReadOnlyObjectOrigin {
    fn open_object(&mut self, sha256: &str) -> Result<Box<dyn Read>, OriginError>;
}

/// Direct, read-only HTTP(S) object origin. The base URI must identify an
/// origin root (no credentials, query, or fragment). Redirects and proxy
/// environment variables are disabled so the configured origin remains the
/// network destination. Both constructors use platform root certificates and
/// hostname verification; `new_pqc_required` additionally requires hybrid TLS.
/// This adapter authenticates no application or origin identity; callers must
/// supply any required authorization through a separately reviewed adapter.
pub struct HttpReadOnlyObjectOrigin {
    base_url: String,
    timeout: Duration,
    agent: Agent,
}

impl HttpReadOnlyObjectOrigin {
    pub fn new(base_url: impl AsRef<str>, timeout: Duration) -> Result<Self, OriginError> {
        Self::new_with_tls(base_url, timeout, None)
    }

    /// Construct an HTTPS-only origin that requires the hybrid
    /// X25519MLKEM768 key exchange. Plain HTTP URLs are rejected.
    pub fn new_pqc_required(
        base_url: impl AsRef<str>,
        timeout: Duration,
    ) -> Result<Self, OriginError> {
        Self::new_with_tls(base_url, timeout, Some(hybrid_required_config()))
    }

    fn new_with_tls(
        base_url: impl AsRef<str>,
        timeout: Duration,
        tls_config: Option<TlsConfig>,
    ) -> Result<Self, OriginError> {
        let hybrid_required = tls_config.is_some();
        if timeout.is_zero() || timeout > MAX_HTTP_ORIGIN_TIMEOUT {
            return Err(OriginError::InvalidOrigin);
        }
        let uri: Uri = base_url
            .as_ref()
            .parse()
            .map_err(|_| OriginError::InvalidOrigin)?;
        let Some(scheme) = uri.scheme_str() else {
            return Err(OriginError::InvalidOrigin);
        };
        if scheme != "http" && scheme != "https" {
            return Err(OriginError::InvalidOrigin);
        }
        if hybrid_required && scheme != "https" {
            return Err(OriginError::InvalidOrigin);
        }
        let Some(authority) = uri.authority() else {
            return Err(OriginError::InvalidOrigin);
        };
        if authority.host().is_empty()
            || authority.as_str().contains('@')
            || uri.path() != "/"
            || uri.query().is_some()
            || base_url.as_ref().contains('#')
        {
            return Err(OriginError::InvalidOrigin);
        }
        let base_url = format!("{scheme}://{authority}");
        let builder = Agent::config_builder();
        let builder = if let Some(tls_config) = tls_config {
            builder.tls_config(tls_config)
        } else {
            builder.tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
        };
        let agent: Agent = builder
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();
        Ok(Self {
            base_url,
            timeout,
            agent,
        })
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

impl ReadOnlyObjectOrigin for HttpReadOnlyObjectOrigin {
    fn open_object(&mut self, sha256: &str) -> Result<Box<dyn Read>, OriginError> {
        if !is_sha256_digest(sha256) {
            return Err(OriginError::InvalidDigest);
        }
        let url = format!("{}/{sha256}", self.base_url);
        let response = self
            .agent
            .get(&url)
            .header("Accept-Encoding", "identity")
            .call()
            .map_err(map_http_error)?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(OriginError::NotFound);
        }
        if status != 200 {
            return Err(OriginError::HttpStatus(status));
        }
        if let Some(encoding) = response.headers().get("content-encoding") {
            let encoding = encoding
                .to_str()
                .map_err(|_| OriginError::UnsupportedEncoding)?;
            if !encoding.eq_ignore_ascii_case("identity") {
                return Err(OriginError::UnsupportedEncoding);
            }
        }
        if let Some(length) = response.headers().get("content-length") {
            let length = length
                .to_str()
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| OriginError::Io("invalid content-length".into()))?;
            if length > MAX_ORIGIN_OBJECT_BYTES as u64 {
                return Err(OriginError::TooLarge);
            }
        }
        let (_, body) = response.into_parts();
        Ok(Box::new(
            body.into_with_config()
                .limit((MAX_ORIGIN_OBJECT_BYTES + 1) as u64)
                .reader(),
        ))
    }
}

fn is_sha256_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn map_http_error(error: ureq::Error) -> OriginError {
    match error {
        ureq::Error::Timeout(_) => OriginError::Timeout,
        ureq::Error::StatusCode(404) => OriginError::NotFound,
        ureq::Error::StatusCode(status) => OriginError::HttpStatus(status),
        other => OriginError::Io(other.to_string()),
    }
}

fn map_read_error(error: io::Error) -> OriginError {
    let message = error.to_string();
    let lowercase = message.to_ascii_lowercase();
    if error.kind() == io::ErrorKind::TimedOut
        || lowercase.contains("timeout")
        || lowercase.contains("timed out")
    {
        OriginError::Timeout
    } else {
        OriginError::Io(message)
    }
}

/// Read at most `MAX_ORIGIN_OBJECT_BYTES + 1`, then verify the requested digest.
/// The extra byte distinguishes an oversized response without unbounded reads.
pub fn fetch_verified_object(
    origin: &mut dyn ReadOnlyObjectOrigin,
    sha256: &str,
) -> Result<Vec<u8>, OriginError> {
    if !is_sha256_digest(sha256) {
        return Err(OriginError::InvalidDigest);
    }
    let stream = origin.open_object(sha256)?;
    let mut bounded = Vec::with_capacity(4096);
    stream
        .take((MAX_ORIGIN_OBJECT_BYTES + 1) as u64)
        .read_to_end(&mut bounded)
        .map_err(map_read_error)?;
    if bounded.len() > MAX_ORIGIN_OBJECT_BYTES {
        return Err(OriginError::TooLarge);
    }
    let actual = format!("{:x}", Sha256::digest(&bounded));
    if actual != sha256 {
        return Err(OriginError::DigestMismatch);
    }
    Ok(bounded)
}

impl From<io::Error> for OriginError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::{self, JoinHandle};

    struct MemoryOrigin(Option<Vec<u8>>);

    impl ReadOnlyObjectOrigin for MemoryOrigin {
        fn open_object(&mut self, _sha256: &str) -> Result<Box<dyn Read>, OriginError> {
            self.0
                .take()
                .map(|bytes| Box::new(Cursor::new(bytes)) as Box<dyn Read>)
                .ok_or(OriginError::NotFound)
        }
    }

    fn fake_http_origin(
        status: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        delay_body: Option<Duration>,
    ) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let status = status.to_owned();
        let headers = headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect::<String>();
        let body = body.to_vec();
        let task = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_http_request(stream, &status, &headers, &body, delay_body)
        });
        (format!("http://{address}"), task)
    }

    fn serve_http_request(
        mut stream: TcpStream,
        status: &str,
        headers: &str,
        body: &[u8],
        delay_body: Option<Duration>,
    ) -> String {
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
        write!(
            stream,
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.flush().unwrap();
        if let Some(delay) = delay_body {
            thread::sleep(delay);
        }
        let _ = stream.write_all(body);
        request
    }

    fn fake_chunked_origin(body: Vec<u8>) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let task = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n", body.len()).unwrap();
            stream.write_all(&body).unwrap();
            stream.write_all(b"\r\n0\r\n\r\n").unwrap();
            stream.flush().unwrap();
        });
        (format!("http://{address}"), task)
    }

    #[test]
    fn accepts_only_exact_content_addressed_bytes() {
        let bytes = b"immutable origin object".to_vec();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        assert_eq!(
            fetch_verified_object(&mut MemoryOrigin(Some(bytes.clone())), &digest),
            Ok(bytes)
        );
        assert_eq!(
            fetch_verified_object(&mut MemoryOrigin(Some(b"different".to_vec())), &digest),
            Err(OriginError::DigestMismatch)
        );
    }

    #[test]
    fn rejects_malformed_addresses_and_bounds_streaming_reads() {
        assert_eq!(
            fetch_verified_object(&mut MemoryOrigin(Some(vec![])), "../object"),
            Err(OriginError::InvalidDigest)
        );
        assert_eq!(
            fetch_verified_object(
                &mut MemoryOrigin(Some(vec![0; MAX_ORIGIN_OBJECT_BYTES + 1])),
                &"0".repeat(64),
            ),
            Err(OriginError::TooLarge)
        );
    }

    #[test]
    fn reports_missing_object() {
        assert_eq!(
            fetch_verified_object(&mut MemoryOrigin(None), &"0".repeat(64)),
            Err(OriginError::NotFound)
        );
    }

    #[test]
    fn http_origin_fetches_only_digest_addressed_identity_bytes() {
        let bytes = b"HTTP content-addressed origin";
        let digest = format!("{:x}", Sha256::digest(bytes));
        let (base_url, server) = fake_http_origin(
            "200 OK",
            &[("Content-Type", "application/octet-stream")],
            bytes,
            None,
        );
        let mut origin = HttpReadOnlyObjectOrigin::new(base_url, Duration::from_secs(2)).unwrap();
        assert_eq!(origin.timeout(), Duration::from_secs(2));
        assert_eq!(fetch_verified_object(&mut origin, &digest).unwrap(), bytes);
        let request = server.join().unwrap();
        assert!(request.starts_with(&format!("GET /{digest} HTTP/1.1\r\n")));
        assert!(request
            .to_ascii_lowercase()
            .contains("accept-encoding: identity\r\n"));
    }

    #[test]
    fn http_origin_maps_not_found_redirect_and_digest_mismatch() {
        let digest = "a".repeat(64);
        let (base_url, server) = fake_http_origin("404 Not Found", &[], b"", None);
        let mut origin = HttpReadOnlyObjectOrigin::new(base_url, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            origin.open_object(&digest),
            Err(OriginError::NotFound)
        ));
        server.join().unwrap();

        let (base_url, server) =
            fake_http_origin("302 Found", &[("Location", "/redirected")], b"moved", None);
        let mut origin = HttpReadOnlyObjectOrigin::new(base_url, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            origin.open_object(&digest),
            Err(OriginError::HttpStatus(302))
        ));
        assert!(server.join().unwrap().starts_with("GET /"));

        let body = b"different bytes";
        let expected = format!("{:x}", Sha256::digest(b"expected bytes"));
        let (base_url, server) = fake_http_origin("200 OK", &[], body, None);
        let mut origin = HttpReadOnlyObjectOrigin::new(base_url, Duration::from_secs(2)).unwrap();
        assert_eq!(
            fetch_verified_object(&mut origin, &expected),
            Err(OriginError::DigestMismatch)
        );
        server.join().unwrap();
    }

    #[test]
    fn http_origin_rejects_oversized_encoded_and_unbounded_body_responses() {
        let digest = "a".repeat(64);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_ORIGIN_OBJECT_BYTES + 1
            )
            .unwrap();
            stream.flush().unwrap();
        });
        let mut origin =
            HttpReadOnlyObjectOrigin::new(format!("http://{address}"), Duration::from_secs(2))
                .unwrap();
        assert!(matches!(
            origin.open_object(&digest),
            Err(OriginError::TooLarge)
        ));
        server.join().unwrap();

        let (base_url, server) = fake_chunked_origin(vec![b'x'; MAX_ORIGIN_OBJECT_BYTES + 1]);
        let mut origin = HttpReadOnlyObjectOrigin::new(base_url, Duration::from_secs(5)).unwrap();
        assert_eq!(
            fetch_verified_object(&mut origin, &digest),
            Err(OriginError::TooLarge)
        );
        server.join().unwrap();

        let (base_url, server) = fake_http_origin(
            "200 OK",
            &[("Content-Encoding", "gzip")],
            b"compressed bytes",
            None,
        );
        let mut origin = HttpReadOnlyObjectOrigin::new(base_url, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            origin.open_object(&digest),
            Err(OriginError::UnsupportedEncoding)
        ));
        server.join().unwrap();

        let (base_url, server) = fake_http_origin(
            "200 OK",
            &[],
            b"slow body",
            Some(Duration::from_millis(180)),
        );
        let mut origin =
            HttpReadOnlyObjectOrigin::new(base_url, Duration::from_millis(60)).unwrap();
        assert_eq!(
            fetch_verified_object(&mut origin, &digest),
            Err(OriginError::Timeout)
        );
        let _ = server.join().unwrap();
    }

    #[test]
    fn http_origin_rejects_ambiguous_base_urls_and_digests() {
        for base in [
            "ftp://example.test",
            "http://user@example.test",
            "http://example.test/path",
            "http://example.test/?token=x",
            "http://example.test/#fragment",
        ] {
            assert!(
                matches!(
                    HttpReadOnlyObjectOrigin::new(base, Duration::from_secs(1)),
                    Err(OriginError::InvalidOrigin)
                ),
                "accepted invalid origin URI {base:?}"
            );
        }
        assert!(matches!(
            HttpReadOnlyObjectOrigin::new("https://example.test", Duration::ZERO),
            Err(OriginError::InvalidOrigin)
        ));
        assert!(matches!(
            HttpReadOnlyObjectOrigin::new(
                "https://example.test",
                MAX_HTTP_ORIGIN_TIMEOUT + Duration::from_secs(1)
            ),
            Err(OriginError::InvalidOrigin)
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut origin =
            HttpReadOnlyObjectOrigin::new(format!("http://{address}"), Duration::from_secs(1))
                .unwrap();
        assert!(matches!(
            origin.open_object("../escape"),
            Err(OriginError::InvalidDigest)
        ));
    }
}
