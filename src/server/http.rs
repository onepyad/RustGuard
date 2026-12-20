use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const MAX_WORKERS: usize = 64;
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 128;
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub cookies: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub peer_ip: String,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    pub fn is_https(&self) -> bool {
        self.header("x-forwarded-proto")
            .is_some_and(|v| v.eq_ignore_ascii_case("https"))
    }
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub cache_no_store: bool,
}

impl HttpResponse {
    pub fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value)
            .unwrap_or_else(|_| br#"{"ok":false,"error":"serialization error"}"#.to_vec());
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body,
            cache_no_store: true,
        }
    }

    pub fn html(html: &'static str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            extra_headers: vec![(
                "Content-Security-Policy".to_string(),
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'".to_string(),
            )],
            body: html.as_bytes().to_vec(),
            cache_no_store: false,
        }
    }

    pub fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &serde_json::json!({
                "ok": false,
                "error": message.into(),
            }),
        )
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    fn write_to(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let mut head = String::with_capacity(512);
        head.push_str(&format!("HTTP/1.1 {} {}\r\n", self.status, self.reason));
        head.push_str(&format!("Content-Type: {}\r\n", self.content_type));
        head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        head.push_str("X-Content-Type-Options: nosniff\r\n");
        head.push_str("X-Frame-Options: DENY\r\n");
        head.push_str("Referrer-Policy: no-referrer\r\n");
        if self.cache_no_store {
            head.push_str("Cache-Control: no-store\r\n");
        }
        for (k, v) in &self.extra_headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("Connection: close\r\n\r\n");

        stream.write_all(head.as_bytes())?;
        stream.write_all(&self.body)?;
        stream.flush()
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

struct WorkerLimiter {
    active: Mutex<usize>,
    cvar: Condvar,
    max: usize,
}

impl WorkerLimiter {
    fn new(max: usize) -> Self {
        Self {
            active: Mutex::new(0),
            cvar: Condvar::new(),
            max,
        }
    }

    fn acquire(self: &Arc<Self>) -> WorkerPermit {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *guard >= self.max {
            guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        *guard += 1;
        WorkerPermit {
            limiter: Arc::clone(self),
        }
    }
}

struct WorkerPermit {
    limiter: Arc<WorkerLimiter>,
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        let mut guard = self.limiter.active.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_sub(1);
        self.limiter.cvar.notify_one();
    }
}

pub struct ServerHandle {
    pub addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn wait(mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }

    #[cfg(test)]
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

pub fn start_server<F>(addr: &str, handler: F) -> Result<ServerHandle>
where
    F: Fn(&HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    let listener =
        TcpListener::bind(addr).with_context(|| format!("failed to bind HTTP server on {addr}"))?;
    let local_addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let handler = Arc::new(handler);
    let limiter = Arc::new(WorkerLimiter::new(MAX_WORKERS));

    let thread = thread::spawn(move || {
        for incoming in listener.incoming() {
            if shutdown_loop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if shutdown_loop.load(Ordering::SeqCst) {
                break;
            }
            let permit = limiter.acquire();
            let handler = Arc::clone(&handler);
            let _ = thread::Builder::new()
                .name("rg-http-worker".to_string())
                .spawn(move || {
                    let _permit = permit;
                    handle_connection(stream, &*handler);
                });
        }
    });

    Ok(ServerHandle {
        addr: local_addr,
        shutdown,
        thread: Some(thread),
    })
}

fn handle_connection<F>(mut stream: TcpStream, handler: &F)
where
    F: Fn(&HttpRequest) -> HttpResponse,
{
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let response = match read_request(&mut stream) {
        Ok(Some(req)) => handler(&req),
        Ok(None) => return,
        Err(ParseErr::BadRequest(msg)) => HttpResponse::error(400, msg),
        Err(ParseErr::PayloadTooLarge) => HttpResponse::error(413, "request body exceeds 2 MiB"),
        Err(ParseErr::HeadersTooLarge) => {
            HttpResponse::error(431, "request headers exceed limit")
        }
        Err(ParseErr::Io) => return,
    };

    let _ = response.write_to(&mut stream);
}

enum ParseErr {
    BadRequest(&'static str),
    PayloadTooLarge,
    HeadersTooLarge,
    Io,
}

fn read_request(stream: &mut TcpStream) -> std::result::Result<Option<HttpRequest>, ParseErr> {
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let mut reader = BufReader::with_capacity(8192, stream);
    let mut line = String::new();
    let mut header_bytes = 0usize;

    let first_n = read_bounded_line(&mut reader, &mut line, MAX_HEADER_BYTES)?;
    if first_n == 0 {
        return Ok(None);
    }
    header_bytes += first_n;

    let req_line = line.trim_end_matches(['\r', '\n']);
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .filter(|s| !s.is_empty() && s.len() <= 16)
        .ok_or(ParseErr::BadRequest("invalid request line"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or(ParseErr::BadRequest("missing request target"))?;
    let version = parts
        .next()
        .ok_or(ParseErr::BadRequest("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(ParseErr::BadRequest("unsupported HTTP version"));
    }

    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let path = percent_decode(raw_path);
    let query = raw_query.map(parse_query).unwrap_or_default();

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        line.clear();
        let n = read_bounded_line(&mut reader, &mut line, MAX_HEADER_BYTES - header_bytes)?;
        if n == 0 {
            return Err(ParseErr::BadRequest("unexpected EOF in headers"));
        }
        header_bytes += n;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(ParseErr::HeadersTooLarge);
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err(ParseErr::BadRequest("malformed header"));
        };
        let key = name.trim().to_ascii_lowercase();
        let value = val.trim().to_string();
        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|prev: &mut String| {
                    prev.push_str("; ");
                    prev.push_str(&value);
                })
                .or_insert(value);
        } else {
            headers.insert(key, value);
        }
    }

    let cookies = headers
        .get("cookie")
        .map(|raw| parse_cookies(raw))
        .unwrap_or_default();

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let len: usize = cl_raw
            .parse()
            .map_err(|_| ParseErr::BadRequest("invalid Content-Length"))?;
        if len > MAX_BODY_BYTES {
            return Err(ParseErr::PayloadTooLarge);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| ParseErr::Io)?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        cookies,
        body,
        peer_ip,
    }))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::result::Result<usize, ParseErr> {
    let mut total = 0usize;
    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(|_| ParseErr::Io)?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(ParseErr::HeadersTooLarge);
            }
            raw.extend_from_slice(&available[..take]);
            reader.consume(take);
            total += take;
            break;
        } else {
            let take = available.len();
            if total + take > max_bytes {
                return Err(ParseErr::HeadersTooLarge);
            }
            raw.extend_from_slice(available);
            reader.consume(take);
            total += take;
        }
    }
    let s = String::from_utf8(raw).map_err(|_| ParseErr::BadRequest("non-UTF8 header"))?;
    out.push_str(&s);
    Ok(total)
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> std::result::Result<Vec<u8>, ParseErr> {
    let mut body = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = read_bounded_line(reader, &mut line, 1024)?;
        if n == 0 {
            return Err(ParseErr::BadRequest("truncated chunked body"));
        }
        let size_str = line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| ParseErr::BadRequest("invalid chunk size"))?;
        if chunk_len == 0 {
            // Drain trailing CRLF
            line.clear();
            let _ = read_bounded_line(reader, &mut line, 1024);
            break;
        }
        if body.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err(ParseErr::PayloadTooLarge);
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| ParseErr::Io)?;
        // Drain chunk trailing CRLF
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| ParseErr::Io)?;
    }
    Ok(body)
}

fn parse_cookies(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        if !k.is_empty() {
            map.insert(k, v);
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
