//! Just enough HTTP/1.1 for one browser: one request per connection, small bodies.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
/// To receive a whole request. Browsers open spare connections; those end here too.
const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Nothing from outside, nothing inline, and no other page can frame the panel.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                      img-src 'self' data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub struct Request {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    /// From `Authorization: Bearer <key>`.
    pub key: Option<String>,
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    content_type: &'static str,
    pub body: String,
}

impl Response {
    pub fn asset(content_type: &'static str, body: &str) -> Self {
        Self {
            status: 200,
            content_type,
            body: body.to_owned(),
        }
    }

    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: value.to_string(),
        }
    }

    pub fn error(status: u16, message: &str) -> Self {
        Self::json(status, &serde_json::json!({ "error": message }))
    }

    fn bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            413 => "Content Too Large",
            _ => "Internal Server Error",
        };
        // `no-store`: some answers have a device's private key.
        format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
             Cache-Control: no-store\r\nContent-Security-Policy: {POLICY}\r\nX-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\r\n{}",
            self.status,
            self.content_type,
            self.body.len(),
            self.body
        )
        .into_bytes()
    }
}

pub fn answer(mut stream: TcpStream, respond: impl FnOnce(&Request) -> Response) {
    let _ = stream.set_write_timeout(Some(TIME_LIMIT));
    let response = match read(&mut stream) {
        Ok(request) => respond(&request),
        Err(Some(refused)) => refused,
        Err(None) => return,
    };
    let _ = stream.write_all(&response.bytes());
}

/// `Err(None)` if the connection ended or took too long.
fn read(stream: &mut TcpStream) -> Result<Request, Option<Response>> {
    let bad = |status, message| Some(Response::error(status, message));
    let deadline = Instant::now() + TIME_LIMIT;
    let mut data = Vec::new();
    let mut more = |data: &mut Vec<u8>| -> Result<(), Option<Response>> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return Err(None);
        }
        let mut chunk = [0; 4096];
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => Err(None),
            Ok(n) => {
                data.extend_from_slice(&chunk[..n]);
                Ok(())
            }
        }
    };

    let (mut request, head, length) = loop {
        if let Some(parsed) = parse_head(&data).map_err(|m| bad(400, m))? {
            break parsed;
        }
        if data.len() > MAX_HEAD {
            return Err(bad(413, "the request is too long"));
        }
        more(&mut data)?;
    };
    if length > MAX_BODY {
        return Err(bad(413, "the request is too long"));
    }
    while data.len() < head + length {
        more(&mut data)?;
    }
    request.body = data[head..head + length].to_vec();
    Ok(request)
}

/// The request without its body, the length of its head and of its body. `None` if there is more
/// to come.
pub(crate) fn parse_head(data: &[u8]) -> Result<Option<(Request, usize, usize)>, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut headers);
    let head = match parsed.parse(data) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err("not an HTTP request"),
    };
    let header = |name: &str| -> Result<Option<&str>, &'static str> {
        let mut found = parsed
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let value = found.next().map(|h| std::str::from_utf8(h.value));
        if found.next().is_some() {
            return Err("repeated header");
        }
        value.transpose().map_err(|_| "header that isn't text")
    };
    if header("transfer-encoding")?.is_some() {
        return Err("Transfer-Encoding is not supported");
    }
    let length = match header("content-length")? {
        Some(n) => n.trim().parse().map_err(|_| "wrong Content-Length")?,
        None => 0,
    };
    let key = header("authorization")?.and_then(|v| v.strip_prefix("Bearer "));
    let request = Request {
        method: parsed.method.unwrap_or_default().to_owned(),
        path: parsed.path.unwrap_or_default().to_owned(),
        host: header("host")?.map(|h| h.trim().to_owned()),
        key: key.map(|k| k.trim().to_owned()),
        body: Vec::new(),
    };
    Ok(Some((request, head, length)))
}
