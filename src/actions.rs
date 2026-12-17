//! Asynchronous post-block action runner (custom command execution + WinHTTP webhooks).
//!
//! Designed for zero extra external dependencies and Windows 7 through Windows 11 compatibility:
//! - Custom commands run via `cmd.exe /C` with `CREATE_NO_WINDOW` and strict timeout enforcement.
//! - Webhooks use native `winhttp.dll` (`WINHTTP_ACCESS_TYPE_DEFAULT_PROXY` + TLS 1.2).
//! - All attacker-controlled placeholders are stripped of shell metacharacters before expansion.

use std::{
    net::{IpAddr, Ipv6Addr},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
pub const MIN_TIMEOUT_SECS: u64 = 1;
pub const MAX_TIMEOUT_SECS: u64 = 60;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_WEBHOOK_URL_LEN: usize = 2048;
const MAX_CMD_LEN: usize = 4096;

/// Configuration for automated actions executed when an IP is blocked.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ActionsConfig {
    pub enabled: bool,
    /// Optional command line template supporting `{ip}`, `{protocol}`, `{country}`,
    /// `{username}`, `{until}`, and `{timestamp}`.
    pub on_block_cmd: Option<String>,
    /// Execution/HTTP timeout in seconds (default 15, clamped to `1..=60`).
    pub timeout_secs: u64,
    /// Optional HTTP/HTTPS webhook URL (e.g. Telegram Bot API, Discord, Slack, or custom endpoint).
    pub webhook_url: Option<String>,
}

impl Default for ActionsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            on_block_cmd: None,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            webhook_url: None,
        }
    }
}

impl ActionsConfig {
    /// Returns `timeout_secs` clamped to the safe `1..=60` range.
    pub fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS)
    }

    /// Validates action configuration fields.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs) {
            return Err(format!(
                "actions.timeout_secs must be in {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}"
            ));
        }

        if let Some(cmd) = self.on_block_cmd.as_deref() {
            let trimmed = cmd.trim();
            if trimmed.len() > MAX_CMD_LEN {
                return Err(format!(
                    "actions.on_block_cmd must be at most {MAX_CMD_LEN} bytes"
                ));
            }
            if trimmed
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
            {
                return Err("actions.on_block_cmd must not contain newline or NUL characters".into());
            }
        }

        if let Some(url) = self.webhook_url.as_deref() {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                parse_webhook_url(trimmed)?;
            }
        }

        Ok(())
    }
}

/// Context for a single block event passed to external actions and webhooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEvent {
    pub ip: IpAddr,
    pub protocol: String,
    pub country: Option<String>,
    pub username: Option<String>,
    pub until: Option<u64>,
    pub at: u64,
}

/// Strips shell metacharacters and control characters so attacker-controlled values
/// cannot inject commands into `cmd.exe /C`.
fn sanitize_shell_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '&' | '|'
                        | ';'
                        | '<'
                        | '>'
                        | '^'
                        | '"'
                        | '\''
                        | '`'
                        | '%'
                        | '!'
                        | '$'
                        | '('
                        | ')'
                )
        })
        .collect()
}

/// Expands `{ip}`, `{protocol}`, `{country}`, `{username}`, `{until}`, and `{timestamp}`
/// in a single pass after sanitizing attacker-controlled fields against shell injection.
pub fn expand_placeholders(template: &str, ev: &ActionEvent) -> String {
    let ip = ev.ip.to_string();
    let protocol = sanitize_shell_value(&ev.protocol);
    let country = ev
        .country
        .as_deref()
        .map(sanitize_shell_value)
        .unwrap_or_default();
    let username = ev
        .username
        .as_deref()
        .map(sanitize_shell_value)
        .unwrap_or_default();
    let until = ev.until.map(|u| u.to_string()).unwrap_or_default();
    let timestamp = ev.at.to_string();

    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('}') {
            let key = &after_open[..end];
            match key {
                "ip" => out.push_str(&ip),
                "protocol" => out.push_str(&protocol),
                "country" => out.push_str(&country),
                "username" => out.push_str(&username),
                "until" => out.push_str(&until),
                "timestamp" => out.push_str(&timestamp),
                _ => {
                    out.push('{');
                    out.push_str(key);
                    out.push('}');
                }
            }
            rest = &after_open[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Expands placeholders in a webhook URL path/query with URL percent-encoding.
fn expand_url_placeholders(template: &str, ev: &ActionEvent) -> String {
    let ip = percent_encode(&ev.ip.to_string());
    let protocol = percent_encode(&sanitize_shell_value(&ev.protocol));
    let country = ev
        .country
        .as_deref()
        .map(|c| percent_encode(&sanitize_shell_value(c)))
        .unwrap_or_default();
    let username = ev
        .username
        .as_deref()
        .map(|u| percent_encode(&sanitize_shell_value(u)))
        .unwrap_or_default();
    let until = ev.until.map(|u| u.to_string()).unwrap_or_default();
    let timestamp = ev.at.to_string();

    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('}') {
            let key = &after_open[..end];
            match key {
                "ip" => out.push_str(&ip),
                "protocol" => out.push_str(&protocol),
                "country" => out.push_str(&country),
                "username" => out.push_str(&username),
                "until" => out.push_str(&until),
                "timestamp" => out.push_str(&timestamp),
                _ => {
                    out.push('{');
                    out.push_str(key);
                    out.push('}');
                }
            }
            rest = &after_open[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedWebhookUrl {
    https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_webhook_url(raw: &str) -> Result<ParsedWebhookUrl, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("actions.webhook_url must not be empty".into());
    }
    if url.len() > MAX_WEBHOOK_URL_LEN {
        return Err(format!(
            "actions.webhook_url must be at most {MAX_WEBHOOK_URL_LEN} bytes"
        ));
    }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("actions.webhook_url must not contain whitespace or control characters".into());
    }

    let (https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("actions.webhook_url must start with http:// or https://".into());
    };

    // Split authority from path/query/fragment.
    let split_pos = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_pos];
    let tail = &rest[split_pos..];
    // Strip fragment if present.
    let tail_no_frag = tail.split('#').next().unwrap_or("");
    let path_and_query = if tail_no_frag.is_empty() {
        "/".to_owned()
    } else if tail_no_frag.starts_with('?') {
        format!("/{tail_no_frag}")
    } else {
        tail_no_frag.to_owned()
    };

    if authority.is_empty() || authority.contains('@') {
        return Err("actions.webhook_url must contain a valid host".into());
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((h, after)) = bracketed.split_once(']') else {
            return Err("unclosed IPv6 bracket in actions.webhook_url".into());
        };
        if h.is_empty() || h.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 host in actions.webhook_url".into());
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("invalid authority after IPv6 bracket in actions.webhook_url".into());
        };
        (h.to_owned(), port)
    } else if let Some((h, port_str)) = authority.split_once(':') {
        if h.is_empty() || h.contains(':') || port_str.contains(':') {
            return Err("invalid host:port in actions.webhook_url".into());
        }
        (h.to_owned(), parse_port(port_str)?)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err("malformed host brackets in actions.webhook_url".into());
        }
        (authority.to_owned(), default_port)
    };

    Ok(ParsedWebhookUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port '{raw}' in actions.webhook_url"))?;
    if port == 0 {
        return Err("actions.webhook_url port must be non-zero".into());
    }
    Ok(port)
}

/// Dispatches configured block actions (command and/or webhook) on a detached background thread
/// so the service monitoring loop never blocks.
pub fn dispatch_async(cfg: &ActionsConfig, ev: ActionEvent) {
    if !cfg.enabled {
        return;
    }
    let cmd_template = cfg
        .on_block_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let webhook_template = cfg
        .webhook_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if cmd_template.is_none() && webhook_template.is_none() {
        return;
    }

    let timeout = Duration::from_secs(cfg.effective_timeout_secs());
    let _ = thread::Builder::new()
        .name("rustguard-action".into())
        .spawn(move || {
            if let Some(tmpl) = cmd_template {
                let expanded = expand_placeholders(&tmpl, &ev);
                run_command_with_timeout(&expanded, timeout);
            }
            if let Some(url_tmpl) = webhook_template {
                let _ = send_webhook(&url_tmpl, &ev, timeout);
            }
        });
}

fn run_command_with_timeout(expanded_cmd: &str, timeout: Duration) {
    if expanded_cmd.is_empty()
        || expanded_cmd
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return;
    }

    #[cfg(windows)]
    let spawn_result = Command::new("cmd.exe")
        .arg("/C")
        .raw_arg(expanded_cmd)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(not(windows))]
    let spawn_result = Command::new("sh")
        .arg("-c")
        .arg(expanded_cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    let Ok(mut child) = spawn_result else {
        return;
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn build_webhook_payload(ev: &ActionEvent) -> serde_json::Value {
    let text = match ev
        .country
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        Some(cc) => format!("RustGuard: blocked {} [{}] ({})", ev.ip, cc, ev.protocol),
        None => format!("RustGuard: blocked {} ({})", ev.ip, ev.protocol),
    };
    serde_json::json!({
        "event": "blocked",
        "ip": ev.ip.to_string(),
        "country": ev.country,
        "protocol": ev.protocol,
        "username": ev.username,
        "until": ev.until,
        "text": text,
    })
}

#[cfg(windows)]
fn send_webhook(url_template: &str, ev: &ActionEvent, timeout: Duration) -> Result<(), String> {
    use std::{
        ffi::c_void,
        ptr::null,
    };
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_OPTION_SECURE_PROTOCOLS,
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
    };

    struct WinHttpHandle(*mut c_void);

    impl WinHttpHandle {
        fn new(ptr: *mut c_void, op: &str) -> Result<Self, String> {
            if ptr.is_null() {
                return Err(format!("{op}: {}", std::io::Error::last_os_error()));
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

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    let expanded_url = expand_url_placeholders(url_template, ev);
    let parsed = parse_webhook_url(&expanded_url)?;
    let payload = build_webhook_payload(ev);
    let body = serde_json::to_vec(&payload).map_err(|e| format!("serialize webhook body: {e}"))?;

    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    let user_agent = wide(&format!("RustGuard/{}", env!("CARGO_PKG_VERSION")));
    let connect_host = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    let server_name = wide(&connect_host);
    let verb = wide("POST");
    let object_name = wide(&parsed.path_and_query);
    let headers = wide("Content-Type: application/json\r\n");

    // SAFETY: user_agent is NUL-terminated; handle is closed by Drop.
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
    unsafe {
        let _ = WinHttpSetTimeouts(
            session.raw(),
            timeout_ms.min(5_000),
            timeout_ms,
            timeout_ms,
            timeout_ms,
        );
        if parsed.https {
            // Best-effort TLS 1.2 enablement for Windows 7 SP1+ compatibility.
            let tls12: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            let _ = WinHttpSetOption(
                session.raw(),
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                (&tls12 as *const u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
            );
        }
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
        return Err(format!(
            "WinHttpSendRequest: {}",
            std::io::Error::last_os_error()
        ));
    }

    // SAFETY: request is valid and WinHttpSendRequest succeeded.
    if unsafe { WinHttpReceiveResponse(request.raw(), std::ptr::null_mut()) } == 0 {
        return Err(format!(
            "WinHttpReceiveResponse: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(())
}

#[cfg(not(windows))]
fn send_webhook(_url_template: &str, _ev: &ActionEvent, _timeout: Duration) -> Result<(), String> {
    Err("native WinHTTP webhooks are only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> ActionEvent {
        ActionEvent {
            ip: "203.0.113.42".parse().unwrap(),
            protocol: "rdp".into(),
            country: Some("CN".into()),
            username: Some("Administrator".into()),
            until: Some(1_700_003_600),
            at: 1_700_000_000,
        }
    }

    #[test]
    fn placeholder_expansion_substitutes_all_fields() {
        let ev = sample_event();
        let out = expand_placeholders(
            "alert.exe --ip {ip} --proto {protocol} --cc {country} --user {username} --until {until} --ts {timestamp} {unknown}",
            &ev,
        );
        assert_eq!(
            out,
            "alert.exe --ip 203.0.113.42 --proto rdp --cc CN --user Administrator --until 1700003600 --ts 1700000000 {unknown}"
        );

        // Missing optional fields expand cleanly to empty string.
        let bare = ActionEvent {
            ip: "2001:db8::1".parse().unwrap(),
            protocol: "openssh".into(),
            country: None,
            username: None,
            until: None,
            at: 42,
        };
        assert_eq!(
            expand_placeholders("{ip}|{country}|{username}|{until}|{timestamp}", &bare),
            "2001:db8::1||||42"
        );
    }

    #[test]
    fn shell_metacharacters_are_stripped_from_attacker_inputs() {
        let ev = ActionEvent {
            ip: "198.51.100.9".parse().unwrap(),
            protocol: "rdp & whoami".into(),
            country: Some("RU|calc".into()),
            username: Some("admin & calc.exe | whoami; del * > out < in ^\r\n\"%COMSPEC%\"!`$(id)".into()),
            until: Some(999),
            at: 123,
        };

        let out = expand_placeholders("notify.bat {ip} {protocol} {country} {username}", &ev);
        assert!(!out.contains('&'));
        assert!(!out.contains('|'));
        assert!(!out.contains(';'));
        assert!(!out.contains('<'));
        assert!(!out.contains('>'));
        assert!(!out.contains('^'));
        assert!(!out.contains('\r'));
        assert!(!out.contains('\n'));
        assert!(!out.contains('"'));
        assert!(!out.contains('%'));
        assert!(!out.contains('!'));
        assert!(!out.contains('`'));
        assert!(!out.contains('$'));
        assert!(!out.contains('('));
        assert!(!out.contains(')'));
        assert!(out.starts_with("notify.bat 198.51.100.9 "));

        // Username containing "{ip}" must not trigger secondary expansion.
        let nested = ActionEvent {
            username: Some("{ip}".into()),
            ..sample_event()
        };
        assert_eq!(expand_placeholders("{username}", &nested), "{ip}");
    }

    #[test]
    fn actions_config_validation() {
        let mut cfg = ActionsConfig::default();
        assert_eq!(cfg.timeout_secs, 15);
        assert!(cfg.validate().is_ok());

        // Timeout bounds 1..=60
        cfg.timeout_secs = 0;
        assert!(cfg.validate().is_err());
        assert_eq!(cfg.effective_timeout_secs(), 1);

        cfg.timeout_secs = 61;
        assert!(cfg.validate().is_err());
        assert_eq!(cfg.effective_timeout_secs(), 60);

        cfg.timeout_secs = 30;
        assert!(cfg.validate().is_ok());

        // Valid Telegram-style and IPv6 webhook URLs
        cfg.webhook_url = Some(
            "https://api.telegram.org/bot123:ABC/sendMessage?chat_id=-1001&text=Blocked+{ip}".into(),
        );
        assert!(cfg.validate().is_ok());

        cfg.webhook_url = Some("http://[::1]:8080/hook?k=v".into());
        assert!(cfg.validate().is_ok());

        // Invalid webhook URLs
        cfg.webhook_url = Some("ftp://example.com/hook".into());
        assert!(cfg.validate().is_err());

        cfg.webhook_url = Some("https://example.com/has space".into());
        assert!(cfg.validate().is_err());

        cfg.webhook_url = Some("https://:443/hook".into());
        assert!(cfg.validate().is_err());

        cfg.webhook_url = None;

        // Command with newline is rejected
        cfg.on_block_cmd = Some("echo ok\ncalc.exe".into());
        assert!(cfg.validate().is_err());

        cfg.on_block_cmd = Some("powershell.exe -File C:\\alert.ps1 {ip}".into());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn webhook_payload_and_url_placeholder_encoding() {
        let ev = sample_event();
        let payload = build_webhook_payload(&ev);
        assert_eq!(payload["event"], "blocked");
        assert_eq!(payload["ip"], "203.0.113.42");
        assert_eq!(payload["country"], "CN");
        assert_eq!(payload["protocol"], "rdp");
        assert_eq!(payload["username"], "Administrator");
        assert_eq!(payload["until"], 1_700_003_600);
        assert_eq!(payload["text"], "RustGuard: blocked 203.0.113.42 [CN] (rdp)");

        let ev_attack = ActionEvent {
            username: Some("admin & calc".into()),
            ..ev
        };
        let url = expand_url_placeholders(
            "https://api.telegram.org/botT/sendMessage?chat_id=1&text={ip}_{username}",
            &ev_attack,
        );
        assert_eq!(
            url,
            "https://api.telegram.org/botT/sendMessage?chat_id=1&text=203.0.113.42_admin%20%20calc"
        );
    }
}
