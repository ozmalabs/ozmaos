use ozmaro01_readonly_provider::{FileDevice, Provider, PAGE_SIZE};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

const MAX: usize = 1024 * 1024;
fn bad(s: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, s)
}
fn hex(s: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad("pin must be 64 lowercase hex digits").into());
    }
    let mut a = [0; 32];
    for i in 0..32 {
        a[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(a)
}
fn response(
    s: &mut TcpStream,
    status: &str,
    data: &[u8],
    range: Option<(u64, u64, u64)>,
) -> std::io::Result<()> {
    let extra = range
        .map(|(a, b, total)| format!("Content-Range: bytes {a}-{b}/{total}\r\n"))
        .unwrap_or_default();
    let mime = if status == "200 Plan" {
        "application/json"
    } else {
        "application/octet-stream"
    };
    write!(s,"HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: {mime}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\n{extra}Connection: close\r\n\r\n",data.len())?;
    s.write_all(data)
}
fn serve(
    mut s: TcpStream,
    provider: &Provider<'_, FileDevice>,
    app: &str,
    allowed: &BTreeSet<String>,
    plan: &[u8],
) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut req = Vec::new();
    let mut buf = [0; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 8192 {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        req.extend_from_slice(&buf[..n]);
    }
    if !req.ends_with(b"\r\n\r\n") {
        return response(&mut s, "400 Bad Request", b"", None);
    }
    let text = String::from_utf8_lossy(&req);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let host = s.local_addr()?.to_string();
    if !text
        .lines()
        .any(|h| h.eq_ignore_ascii_case(&format!("Host: {host}")))
    {
        return response(&mut s, "403 Forbidden", b"", None);
    }
    if parts.next() != Some("GET") {
        return response(&mut s, "405 Method Not Allowed", b"", None);
    }
    let path = parts.next().unwrap_or("");
    let range = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("range"))
        .map(|(_, v)| v.trim());
    let parsed = range.and_then(|r| {
        let (a, b) = r.strip_prefix("bytes=")?.split_once('-')?;
        Some((
            a.parse::<u64>().ok()?,
            if b.is_empty() {
                u64::MAX
            } else {
                b.parse::<u64>().ok()?
            },
        ))
    });
    if range.is_some() && parsed.is_none() {
        return response(&mut s, "416 Range Not Satisfiable", b"", None);
    }
    if path == "/plan" || path == "/" {
        return response(&mut s, "200 Plan", plan, None);
    }
    let prefix = format!("/resource/{app}/");
    if let Some(rel) = path.strip_prefix(&prefix) {
        if rel.is_empty() || rel.contains("..") || rel.contains('%') || !allowed.contains(rel) {
            return response(&mut s, "404 Not Found", b"", None);
        }
        let name = format!("file:{app}:{rel}");
        let r = match provider.resolve(&name, "native", None, &mut [0; PAGE_SIZE]) {
            Ok(r) => r,
            Err(_) => return response(&mut s, "404 Not Found", b"", None),
        };
        let (start, end, status, extra) = if let Some((a, b)) = parsed {
            if a >= r.size() || b < a {
                return response(&mut s, "416 Range Not Satisfiable", b"", None);
            }
            let last = b.min(r.size() - 1);
            (
                a,
                last + 1,
                "206 Partial Content",
                Some((a, last, r.size())),
            )
        } else {
            (0, r.size(), "200 OK", None)
        };
        if end - start > MAX as u64 {
            return response(&mut s, "413 Content Too Large", b"", None);
        }
        let mut body = vec![0; (end - start) as usize];
        let bs = 65536;
        if r.read_range(
            start,
            &mut body,
            &mut [0; PAGE_SIZE],
            &mut vec![0; bs],
            &mut vec![0; bs],
        )
        .is_err()
        {
            return response(&mut s, "500 Internal Server Error", b"", None);
        }
        return response(&mut s, status, &body, extra);
    }
    response(&mut s, "404 Not Found", b"", None)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        return Err(bad("usage: serve IMAGE PIN APP PORT").into());
    }
    let pin = hex(&a[2])?;
    let port: u16 = a[4].parse()?;
    let device = FileDevice(std::fs::File::open(&a[1])?);
    let provider = Provider::open(&device, pin, &mut [0; PAGE_SIZE])
        .map_err(|e| format!("provider: {e:?}"))?;
    let app = &a[3];
    let resource = provider
        .resolve(&format!("app:{app}"), "native", None, &mut [0; PAGE_SIZE])
        .map_err(|e| format!("plan: {e:?}"))?;
    if resource.size() > MAX as u64 {
        return Err(bad("plan too large").into());
    }
    let mut plan = vec![0; resource.size() as usize];
    let bs = 65536;
    resource
        .read_range(
            0,
            &mut plan,
            &mut [0; PAGE_SIZE],
            &mut vec![0; bs],
            &mut vec![0; bs],
        )
        .map_err(|e| format!("read plan: {e:?}"))?;
    let json: Value = serde_json::from_slice(&plan)?;
    if json.get("id").and_then(Value::as_str) != Some(app) {
        return Err(bad("plan app mismatch").into());
    }
    let allowed: BTreeSet<String> = json
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| f.get("path")?.as_str())
        .map(str::to_owned)
        .collect();
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    for stream in listener.incoming() {
        if let Ok(s) = stream {
            let _ = serve(s, &provider, app, &allowed, &plan);
        }
    }
    Ok(())
}
