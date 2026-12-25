//! Native Windows WinHTTP client for central management server synchronization.
//!
//! Uses `winhttp.dll` with `WINHTTP_ACCESS_TYPE_DEFAULT_PROXY` so binaries remain
//! compatible with Windows 7 / Server 2008 R2 through Windows 11 / Server 2025
//! with zero external OpenSSL or runtime DLL dependencies.

use crate::config::CentralConfig;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    ffi::c_void,
    net::Ipv6Addr,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    },
};

const SYNC_API_SUFFIX: &str = "/api/v1/agent/sync";
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const RESOLVE_TIMEOUT_MS: i32 = 5_000;
const CONNECT_TIMEOUT_MS: i32 = 8_000;
const SEND_TIMEOUT_MS: i32 = 10_000;
const RECEIVE_TIMEOUT_MS: i32 = 15_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(crate) fn parse_sync_url(base_url: &str) -> Result<ParsedUrl> {
    let url = base_url.trim();
    ensure!(!url.is_empty(), "central URL must not be empty");
    ensure!(url.len() <= 512, "central URL must be at most 512 bytes");
    ensure!(
        !url.bytes().any(|b| b <= 0x20 || b == 0x7f),
        "central URL must not contain whitespace or control characters"
    );

    let (https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        bail!("central URL must start with http:// or https://");
    };

    ensure!(
        !rest.contains('?') && !rest.contains('#'),
        "central base URL must not contain query or fragment"
    );

    let (authority, raw_path) = match rest.split_once('/') {
        Some((auth, path)) => (auth, path),
        None => (rest, ""),
    };
    ensure!(
        !authority.is_empty() && !authority.contains('@'),
        "central URL must contain a valid host"
    );

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (h, after) = bracketed
            .split_once(']')
            .context("unclosed IPv6 bracket in central URL")?;
        ensure!(!h.is_empty(), "central URL has empty IPv6 host");
        ensure!(
            h.parse::<Ipv6Addr>().is_ok(),
            "central URL has invalid IPv6 host"
        );
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            bail!("central URL has invalid authority after IPv6 bracket");
        };
        (h.to_owned(), port)
    } else if let Some((h, port_str)) = authority.split_once(':') {
        ensure!(!h.is_empty(), "central URL must contain a non-empty host");
        ensure!(
            !h.contains(':') && !port_str.contains(':'),
            "IPv6 hosts in central URL must be enclosed in brackets"
        );
        (h.to_owned(), parse_port(port_str)?)
    } else {
        ensure!(
            !authority.contains('[') && !authority.contains(']'),
            "central URL has malformed host brackets"
        );
        (authority.to_owned(), default_port)
    };

    let prefix = raw_path.trim_matches('/');
    let path = if prefix.is_empty() {
        SYNC_API_SUFFIX.to_owned()
    } else {
        format!("/{prefix}{SYNC_API_SUFFIX}")
    };

    Ok(ParsedUrl {
        https,
        host,
        port,
        path,
    })
}

fn parse_port(raw: &str) -> Result<u16> {
    let port: u16 = raw
        .parse()
        .with_context(|| format!("invalid port '{raw}' in central URL"))?;
    ensure!(port > 0, "central URL port must be non-zero");
    Ok(port)
}

struct WinHttpHandle(*mut c_void);

impl WinHttpHandle {
    fn new(ptr: *mut c_void, op: &str) -> Result<Self> {
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error()).with_context(|| op.to_owned());
        }
        Ok(Self(ptr))
    }

    fn raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is a live WinHTTP handle owned by this guard.
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

pub fn post_sync(cfg: &CentralConfig, payload: &Value) -> Result<(Value, crate::sync_health::Sample)> {
    let body = serde_json::to_vec(payload).context("serialize central sync payload")?;
    send_sync(cfg, body, false)
}

pub fn send_sync(cfg: &CentralConfig, body: Vec<u8>, gzip: bool) -> Result<(Value, crate::sync_health::Sample)> {
    ensure!(cfg.enabled, "central synchronization is disabled");
    cfg.validate().map_err(anyhow::Error::msg)?;
    let parsed = parse_sync_url(&cfg.url)?;

    ensure!(
        body.len() <= MAX_RESPONSE_BYTES,
        "central sync request payload exceeds 2 MiB limit"
    );

    let user_agent = wide(&format!("RustGuard/{}", env!("CARGO_PKG_VERSION")));
    let connect_host = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    let server_name = wide(&connect_host);
    let verb = wide("POST");
    let object_name = wide(&parsed.path);
    let headers = wide(&format!(
        "Authorization: Bearer {}\r\nContent-Type: application/json\r\n{}",
        cfg.token.trim(),
        if gzip { "Content-Encoding: gzip\r\n" } else { "" }
    ));

    // SAFETY: user_agent is NUL-terminated for the duration of WinHttpOpen; handle is closed by Drop.
    let session = WinHttpHandle::new(
        unsafe {
            WinHttpOpen(
                user_agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                null(),
                null(),
                0,
            )
        },
        "WinHttpOpen",
    )?;

    // SAFETY: session is a valid WinHTTP session handle.
    if unsafe {
        WinHttpSetTimeouts(
            session.raw(),
            RESOLVE_TIMEOUT_MS,
            CONNECT_TIMEOUT_MS,
            SEND_TIMEOUT_MS,
            RECEIVE_TIMEOUT_MS,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("WinHttpSetTimeouts");
    }

    // SAFETY: session is valid and server_name is NUL-terminated.
    let connect = WinHttpHandle::new(
        unsafe { WinHttpConnect(session.raw(), server_name.as_ptr(), parsed.port, 0) },
        "WinHttpConnect",
    )?;

    let flags = if parsed.https { WINHTTP_FLAG_SECURE } else { 0 };
    // SAFETY: connect is valid; verb and object_name are NUL-terminated.
    let request = WinHttpHandle::new(
        unsafe {
            WinHttpOpenRequest(
                connect.raw(),
                verb.as_ptr(),
                object_name.as_ptr(),
                null(),
                null(),
                null(),
                flags,
            )
        },
        "WinHttpOpenRequest",
    )?;

    let body_len = body.len() as u32;
    let body_ptr = if body.is_empty() {
        null()
    } else {
        body.as_ptr().cast::<c_void>()
    };
    let headers_len = (headers.len().saturating_sub(1)) as u32;

    // Measure only the actual HTTP exchange, excluding diagnostics compression and service polling.
    let start_ms = crate::sync_health::wall_ms();
    let start = std::time::Instant::now();
    // SAFETY: request is valid; headers and body buffers remain alive through the synchronous call.
    if unsafe {
        WinHttpSendRequest(
            request.raw(),
            headers.as_ptr(),
            headers_len,
            body_ptr,
            body_len,
            body_len,
            0,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("WinHttpSendRequest");
    }

    // SAFETY: request is valid and WinHttpSendRequest succeeded.
    if unsafe { WinHttpReceiveResponse(request.raw(), null_mut()) } == 0 {
        return Err(std::io::Error::last_os_error()).context("WinHttpReceiveResponse");
    }

    let mut status_code: u32 = 0;
    let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
    // SAFETY: status_code buffer matches status_size for WINHTTP_QUERY_FLAG_NUMBER.
    if unsafe {
        WinHttpQueryHeaders(
            request.raw(),
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast::<c_void>(),
            &mut status_size,
            null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("WinHttpQueryHeaders");
    }

    let mut resp_bytes = Vec::new();
    loop {
        let mut avail: u32 = 0;
        // SAFETY: request is valid and avail is writable.
        if unsafe { WinHttpQueryDataAvailable(request.raw(), &mut avail) } == 0 {
            return Err(std::io::Error::last_os_error()).context("WinHttpQueryDataAvailable");
        }
        if avail == 0 {
            break;
        }
        let remaining = MAX_RESPONSE_BYTES.saturating_sub(resp_bytes.len());
        ensure!(remaining > 0, "central server response exceeds 2 MiB limit");
        let to_read = (avail as usize).min(remaining).min(64 * 1024);
        let mut chunk = vec![0u8; to_read];
        let mut bytes_read: u32 = 0;
        // SAFETY: chunk has capacity for to_read bytes and lives across WinHttpReadData.
        if unsafe {
            WinHttpReadData(
                request.raw(),
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut bytes_read,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error()).context("WinHttpReadData");
        }
        if bytes_read == 0 {
            break;
        }
        resp_bytes.extend_from_slice(&chunk[..bytes_read as usize]);
        ensure!(
            resp_bytes.len() <= MAX_RESPONSE_BYTES,
            "central server response exceeds 2 MiB limit"
        );
    }

    let elapsed = start.elapsed();
    let end_ms = crate::sync_health::wall_ms();
    if !(200..300).contains(&status_code) {
        let snippet = String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(256)]);
        let snippet = snippet.trim();
        if snippet.is_empty() {
            bail!("central server returned HTTP {status_code}");
        }
        bail!("central server returned HTTP {status_code}: {snippet}");
    }

    let mut resp: Value =
        serde_json::from_slice(&resp_bytes).context("parse central server JSON response")?;
    if resp["fleet"].is_object() {
        resp["_wire_bytes"] = Value::from(resp_bytes.len());
    }
    let sample = crate::sync_health::Sample::measure(start_ms, end_ms, elapsed, &resp);
    Ok((resp, sample))
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "windows-host".to_owned())
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 is an open registry key handle owned by this wrapper.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn read_reg_sz(hkey: HKEY, value_name: &str) -> Option<String> {
    let name_w = wide(value_name);
    let mut reg_type: REG_VALUE_TYPE = 0;
    let mut byte_len: u32 = 0;
    // SAFETY: hkey is a valid open registry key; querying size with null data pointer.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut reg_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || reg_type != REG_SZ || byte_len == 0 || byte_len > 4096 {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    // SAFETY: buf has byte_len bytes available for RegQueryValueExW.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            null(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || reg_type != REG_SZ {
        return None;
    }
    let slice = &buf[..byte_len as usize];
    let units: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let trimmed = units
        .iter()
        .position(|&u| u == 0)
        .map_or(units.as_slice(), |end| &units[..end]);
    let s = String::from_utf16_lossy(trimmed).trim().to_owned();
    if s.is_empty() { None } else { Some(s) }
}

pub fn os_version() -> String {
    let subkey = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let mut raw_key: HKEY = null_mut();
    // SAFETY: subkey is NUL-terminated; raw_key receives the opened key handle on ERROR_SUCCESS.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut raw_key,
        )
    };
    if rc != ERROR_SUCCESS || raw_key.is_null() {
        return "Windows".to_owned();
    }
    let key = RegKey(raw_key);
    let product = read_reg_sz(key.0, "ProductName");
    let build = read_reg_sz(key.0, "CurrentBuildNumber");
    match (product, build) {
        (Some(p), Some(b)) => format!("{p} (Build {b})"),
        (Some(p), None) => p,
        (None, Some(b)) => format!("Windows (Build {b})"),
        (None, None) => "Windows".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    #[test]
    fn parse_sync_url_valid_and_invalid_cases() {
        assert_eq!(
            parse_sync_url("http://127.0.0.1:8080").unwrap(),
            ParsedUrl {
                https: false,
                host: "127.0.0.1".into(),
                port: 8080,
                path: "/api/v1/agent/sync".into(),
            }
        );
        assert_eq!(
            parse_sync_url("https://guard.example.com/sub").unwrap(),
            ParsedUrl {
                https: true,
                host: "guard.example.com".into(),
                port: 443,
                path: "/sub/api/v1/agent/sync".into(),
            }
        );
        assert_eq!(
            parse_sync_url("https://guard.example.com/sub/").unwrap(),
            ParsedUrl {
                https: true,
                host: "guard.example.com".into(),
                port: 443,
                path: "/sub/api/v1/agent/sync".into(),
            }
        );
        assert_eq!(
            parse_sync_url("http://guard.example.com").unwrap(),
            ParsedUrl {
                https: false,
                host: "guard.example.com".into(),
                port: 80,
                path: "/api/v1/agent/sync".into(),
            }
        );
        assert_eq!(
            parse_sync_url("https://[::1]:8443").unwrap(),
            ParsedUrl {
                https: true,
                host: "::1".into(),
                port: 8443,
                path: "/api/v1/agent/sync".into(),
            }
        );
        assert_eq!(
            parse_sync_url("http://[2001:db8::1]/panel/").unwrap(),
            ParsedUrl {
                https: false,
                host: "2001:db8::1".into(),
                port: 80,
                path: "/panel/api/v1/agent/sync".into(),
            }
        );

        for bad in [
            "",
            "ftp://guard.example.com",
            "https://",
            "https:///path",
            "http://:8080",
            "http://[]:8080",
            "http://[::1",
            "http://[not-ipv6]:8080",
            "http://host:0",
            "http://host:70000",
            "https://user:pass@host",
            "https://host name",
            "https://host/path?a=1",
            "https://host/path#frag",
        ] {
            assert!(
                parse_sync_url(bad).is_err(),
                "expected parse error for: {bad}"
            );
        }
    }

    #[test]
    fn hostname_and_os_version_are_non_empty() {
        assert!(!hostname().is_empty());
        assert!(!os_version().is_empty());
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = headers_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "unexpected EOF before body");
            buf.extend_from_slice(&tmp[..n]);
        }
        (headers_str, buf[header_end..header_end + content_len].to_vec())
    }

    #[test]
    fn sends_binary_gzip_over_winhttp() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (headers, body) = read_http_request(&mut stream);
            assert!(headers.lines().any(|l| l.eq_ignore_ascii_case("content-encoding: gzip")));
            let decoded = guard_core::diagnostic_wire::gunzip_sync(&body).unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&decoded).unwrap()["diagnostic_report"]["id"],"sample");
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}").unwrap();
        });
        let cfg = CentralConfig {
            enabled: true, url: format!("http://{addr}"), token: "test-secret-123".into(),
            ..CentralConfig::default()
        };
        let body = guard_core::diagnostic_wire::gzip_sync(&mut json!({"diagnostic_report":{"id":"sample"}}))?;
        assert_eq!(send_sync(&cfg,body,true)?.0["ok"],true);
        server.join().unwrap();
        Ok(())
    }

    #[test]
    fn post_sync_roundtrip_over_localhost_winhttp() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (headers, body) = read_http_request(&mut stream);
            assert!(
                headers.starts_with("POST /prefix/api/v1/agent/sync HTTP/1.1\r\n"),
                "unexpected request line: {headers}"
            );
            assert!(
                headers
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("authorization: bearer test-secret-123")),
                "missing bearer header in:\n{headers}"
            );
            assert!(
                headers
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("content-type: application/json")),
                "missing content-type header in:\n{headers}"
            );
            let parsed_req: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed_req["agent_name"], "win-agent-01");
            assert_eq!(parsed_req["desired_count"], 2);

            let resp_body = serde_json::to_vec(&json!({
                "ok": true,
                "server_time": 1_767_323_500u64,
                "agent_id": 7,
                "lists_revision": 4,
                "lists": {
                    "allow": ["10.0.0.0/8"],
                    "deny": { "203.0.113.5": null }
                },
                "policy_revision": 2,
                "policy": null
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(&resp_body).unwrap();
            stream.flush().unwrap();
        });

        let cfg = CentralConfig {
            enabled: true,
            url: format!("http://{addr}/prefix"),
            token: "test-secret-123".into(),
            agent_name: Some("win-agent-01".into()),
            ..CentralConfig::default()
        };
        let payload = json!({
            "agent_name": "win-agent-01",
            "desired_count": 2,
        });
        let (resp, _) = post_sync(&cfg, &payload)?;
        server.join().unwrap();

        assert_eq!(resp["ok"], true);
        assert_eq!(resp["agent_id"], 7);
        assert_eq!(resp["lists_revision"], 4);
        assert_eq!(resp["lists"]["allow"][0], "10.0.0.0/8");
        Ok(())
    }

    #[test]
    fn post_sync_surfaces_http_error_status() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_http_request(&mut stream);
            let body = br#"{"error":"invalid agent token"}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        });

        let cfg = CentralConfig {
            enabled: true,
            url: format!("http://{addr}"),
            token: "wrong-token".into(),
            ..CentralConfig::default()
        };
        let err = post_sync(&cfg, &json!({})).unwrap_err();
        server.join().unwrap();
        let msg = format!("{err:#}");
        assert!(msg.contains("401"), "expected HTTP 401 in error: {msg}");
        Ok(())
    }
}
