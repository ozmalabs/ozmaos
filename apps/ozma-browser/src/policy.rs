use url::Url;

const INVALID: &str = "Enter an HTTP or HTTPS address without credentials.";

fn parse(input: &str) -> Result<Url, String> {
    if input.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\\' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(INVALID.into());
    }
    let (scheme, rest) = input.split_once("://").ok_or(INVALID)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        || authority.is_empty()
        || authority.contains('@')
    {
        return Err(INVALID.into());
    }
    let url = Url::parse(input).map_err(|_| INVALID)?;
    if url.host().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err(INVALID.into());
    }
    Ok(url)
}

pub fn allowed(uri: &str) -> bool {
    parse(uri).is_ok()
}

pub fn normalize(input: &str) -> Result<String, String> {
    let text = input.trim_matches(' ');
    let head = text.split(['/', '?', '#']).next().unwrap_or_default();
    let url = if head.ends_with(':') && text.starts_with(&format!("{head}//")) {
        parse(text)?
    } else {
        if head.contains(':') && !head.starts_with('[') {
            let (host, port) = head.split_once(':').ok_or(INVALID)?;
            if !(host.eq_ignore_ascii_case("localhost") || host.contains('.'))
                || port.parse::<u16>().is_err()
            {
                return Err(INVALID.into());
            }
        }
        parse(&format!("https://{text}"))?
    };
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_addresses() {
        for (input, expected) in [
            (" EXAMPLE.org ", "https://example.org/"),
            (
                "HTTP://127.0.0.1:8080/x?q=1#y",
                "http://127.0.0.1:8080/x?q=1#y",
            ),
            ("localhost:8080", "https://localhost:8080/"),
            ("[::1]:444/a", "https://[::1]:444/a"),
            ("bücher.de", "https://xn--bcher-kva.de/"),
            ("a.org/a%20b", "https://a.org/a%20b"),
            (
                "example.org/?next=https://a.org",
                "https://example.org/?next=https://a.org",
            ),
        ] {
            assert_eq!(normalize(input).unwrap(), expected);
            assert!(allowed(expected));
        }
        assert!(!allowed("example.org"));
    }

    #[test]
    fn refuse_unsafe_or_ambiguous_addresses() {
        for input in [
            "",
            "javascript:alert(1)",
            "javascript:123",
            "data:text/html,hi",
            "file:///etc/passwd",
            "about:blank",
            "https://@host",
            "https://x:y@host/",
            "mailto:a@b",
            "ftp://example.org",
            "//other",
            "https:///host",
            "https://example.org\\@a",
            "a\nb",
            "a\0b",
            "https://host:70000",
            "https://example.org/\u{202e}txt.exe",
        ] {
            assert!(normalize(input).is_err(), "{input}");
            assert!(!allowed(input));
        }
    }
}
