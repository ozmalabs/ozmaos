//! Browser profile: trusted host observations only. No renderer API or filling.
use crate::contract::Error;
use url::{Origin, Url};

pub struct Document<'a> {
    pub committed: &'a str,
    pub action: &'a str,
    pub generation: u64,
    pub main_frame: bool,
    pub tls_verified: bool,
    pub mixed_content: bool,
    pub opaque: bool,
}

fn origin(text: &str) -> Result<Origin, Error> {
    if text.len() > 8192
        || !text.starts_with("https://")
        || text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(Error::Denied);
    }
    let authority = text[8..]
        .split(['/', '?', '#'])
        .next()
        .ok_or(Error::Denied)?;
    if authority.is_empty() || authority.contains(['@', '%']) {
        return Err(Error::Denied);
    }
    let parsed = Url::parse(text).map_err(|_| Error::Denied)?;
    if parsed.host().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::Denied);
    }
    Ok(parsed.origin())
}

/// The broker maps an opaque audience to a trusted stored origin. Never accept
/// `expected` or observation flags from the requesting page or control message.
pub fn check(expected: &str, generation: u64, doc: Document<'_>) -> Result<(), Error> {
    if generation == 0
        || generation != doc.generation
        || !doc.main_frame
        || !doc.tls_verified
        || doc.mixed_content
        || doc.opaque
    {
        return Err(Error::Denied);
    }
    let registered = origin(expected)?;
    if registered.ascii_serialization() != expected
        || registered != origin(doc.committed)?
        || registered != origin(doc.action)?
    {
        return Err(Error::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAGE: Document<'static> = Document {
        committed: "https://bücher.example:443/login",
        action: "https://xn--bcher-kva.example/submit",
        generation: 2,
        main_frame: true,
        tls_verified: true,
        mixed_content: false,
        opaque: false,
    };
    #[test]
    fn exact_https_document() {
        let audience = "https://xn--bcher-kva.example";
        assert!(check(audience, 2, PAGE).is_ok());
        for page in [
            Document {
                generation: 3,
                ..PAGE
            },
            Document {
                main_frame: false,
                ..PAGE
            },
            Document {
                mixed_content: true,
                ..PAGE
            },
            Document {
                tls_verified: false,
                ..PAGE
            },
            Document {
                opaque: true,
                ..PAGE
            },
        ] {
            assert_eq!(check(audience, 2, page), Err(Error::Denied));
        }
        for url in [
            "http://bücher.example",
            "https://bücher.example:444",
            "https://sub.bücher.example",
            "https://bücher.example.evil",
            "https://@bücher.example",
            "https:///bücher.example",
            "data:,",
            "about:blank",
        ] {
            assert_eq!(
                check(
                    audience,
                    2,
                    Document {
                        committed: url,
                        ..PAGE
                    }
                ),
                Err(Error::Denied)
            );
            assert_eq!(
                check(
                    audience,
                    2,
                    Document {
                        action: url,
                        ..PAGE
                    }
                ),
                Err(Error::Denied)
            );
        }
    }
}
