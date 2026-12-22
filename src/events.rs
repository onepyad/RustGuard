//! Local Security log adapter. Network logons (type 3) are ambiguous and
//! require separate correlation before they can be classified as RDP.
use guard_core::Protocol;
use regex::Regex;
use std::{net::IpAddr, sync::LazyLock};

#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub record: u64,
    pub at: u64,
    pub ip: Option<IpAddr>,
    pub username: Option<String>,
}

/// Normalizes a raw username extracted from logs/events: strips control characters,
/// trims whitespace and surrounding quotes, rejects empty / `"-"` / `"N/A"`, and
/// caps length at 128 characters.
pub fn sanitize_username(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("N/A") {
        return None;
    }
    Some(trimmed.chars().take(128).collect())
}

const RDP_NLA_CHANNEL: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";
const RDP_NLA_PROVIDER: &str = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS";
#[cfg(windows)]
const RDP_NLA_SELECTOR: &str = "EventID=140";
#[cfg(windows)]
const ERROR_EVT_CHANNEL_NOT_FOUND: i32 = 15007;

/// Returns `true` when an Event Log error indicates `ERROR_EVT_CHANNEL_NOT_FOUND`
/// (Win32 error 15007), e.g. `RdpCoreTS/Operational` on Windows 7 / Server 2008 R2.
pub fn is_channel_not_found(err: &str) -> bool {
    err.contains("os error 15007") || err.contains("ERROR_EVT_CHANNEL_NOT_FOUND")
}

fn parse_ip_or_socket(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = s.parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        return inner.parse::<IpAddr>().ok();
    }
    None
}

pub fn parse(xml: &str) -> Result<Event, String> {
    parse_inner(Protocol::Rdp, xml, false)
}

pub fn parse_module(p: Protocol, xml: &str) -> Result<Event, String> {
    parse_inner(p, xml, true)
}

/// Parses an event from `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational`
/// (EventID 140), which records failed RDP NLA connections with `<Data Name="IPString">`.
pub fn parse_rdp_nla(xml: &str) -> Result<Event, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    let system = root
        .children()
        .find(|n| n.has_tag_name("System"))
        .ok_or("missing System")?;
    let value = |name: &str| {
        system
            .children()
            .find(|n| n.has_tag_name(name))
            .and_then(|n| n.text())
            .map(str::trim)
    };
    let timestamp = system
        .children()
        .find(|n| n.has_tag_name("TimeCreated"))
        .and_then(|n| n.attribute("SystemTime"))
        .ok_or("missing SystemTime")?;
    let at = time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
        .map_err(|e| e.to_string())?
        .unix_timestamp()
        .try_into()
        .map_err(|_| "negative timestamp")?;
    let record = value("EventRecordID")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|id| *id > 0)
        .ok_or("invalid EventRecordID")?;
    let provider = system
        .children()
        .find(|n| n.has_tag_name("Provider"))
        .and_then(|n| n.attribute("Name"))
        .unwrap_or("");
    let id = value("EventID").unwrap_or("");
    let channel = value("Channel");
    let data = root.children().find(|n| n.has_tag_name("EventData"));
    let field = |name: &str| {
        data.and_then(|d| {
            d.children()
                .find(|n| n.has_tag_name("Data") && n.attribute("Name") == Some(name))
        })
        .and_then(|n| n.text())
        .map(str::trim)
    };
    let ip = if channel == Some(RDP_NLA_CHANNEL) && provider == RDP_NLA_PROVIDER && id == "140" {
        field("IPString").and_then(parse_ip_or_socket)
    } else {
        None
    };
    Ok(Event {
        record,
        at,
        ip,
        username: None,
    })
}

fn parse_inner(p: Protocol, xml: &str, strict: bool) -> Result<Event, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    let system = root
        .children()
        .find(|n| n.has_tag_name("System"))
        .ok_or("missing System")?;
    let value = |name: &str| {
        system
            .children()
            .find(|n| n.has_tag_name(name))
            .and_then(|n| n.text())
            .map(str::trim)
    };
    let timestamp = system
        .children()
        .find(|n| n.has_tag_name("TimeCreated"))
        .and_then(|n| n.attribute("SystemTime"))
        .ok_or("missing SystemTime")?;
    let at = time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
        .map_err(|e| e.to_string())?
        .unix_timestamp()
        .try_into()
        .map_err(|_| "negative timestamp")?;
    let record = value("EventRecordID")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|id| *id > 0)
        .ok_or("invalid EventRecordID")?;
    let data = root.children().find(|n| n.has_tag_name("EventData"));
    let field = |name: &str| {
        data.and_then(|d| {
            d.children()
                .find(|n| n.has_tag_name("Data") && n.attribute("Name") == Some(name))
        })
        .and_then(|n| n.text())
        .map(str::trim)
    };
    let (channel, _) = source(p)?;
    let provider = system
        .children()
        .find(|n| n.has_tag_name("Provider"))
        .and_then(|n| n.attribute("Name"))
        .unwrap_or("");
    let id = value("EventID").unwrap_or("");
    let parts: Vec<&str> = data
        .into_iter()
        .flat_map(|d| d.children())
        .filter(|n| n.has_tag_name("Data"))
        .map(|n| n.text().unwrap_or("").trim())
        .collect();
    let (ip, username) = if (strict || value("Channel").is_some())
        && value("Channel") != Some(channel)
    {
        (None, None)
    } else {
        match p {
            Protocol::Rdp
                if id == "4625"
                    && (provider == "Microsoft-Windows-Security-Auditing"
                        || (!strict && provider.is_empty()))
                    && field("LogonType") == Some("10") =>
            {
                let ip = field("IpAddress").and_then(|v| v.parse().ok());
                let username = if ip.is_some() {
                    let user = field("TargetUserName").and_then(sanitize_username);
                    let domain = field("TargetDomainName").and_then(sanitize_username);
                    match (domain, user) {
                        (Some(d), Some(u)) => sanitize_username(&format!("{d}\\{u}")),
                        (None, Some(u)) => Some(u),
                        _ => None,
                    }
                } else {
                    None
                };
                (ip, username)
            }
            Protocol::Smb
                if id == "4625"
                    && (provider == "Microsoft-Windows-Security-Auditing"
                        || (!strict && provider.is_empty()))
                    && field("LogonType") == Some("3") =>
            {
                let ip = field("IpAddress")
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .filter(|ip| {
                        let norm = guard_core::normalize(*ip);
                        !norm.is_loopback() && !norm.is_unspecified()
                    });
                let username = if ip.is_some() {
                    let user = field("TargetUserName").and_then(sanitize_username);
                    let domain = field("TargetDomainName").and_then(sanitize_username);
                    match (domain, user) {
                        (Some(d), Some(u)) => sanitize_username(&format!("{d}\\{u}")),
                        (None, Some(u)) => Some(u),
                        _ => None,
                    }
                } else {
                    None
                };
                (ip, username)
            }
            Protocol::OpenSsh if id == "4" && provider == "OpenSSH" => {
                match parts.iter().find_map(|s| log_failure_with_user(p, s)) {
                    Some((ip, user)) => (Some(ip), user),
                    None => (None, None),
                }
            }
            Protocol::MsSql
                if id == "18456"
                    && (provider == "MSSQLSERVER" || provider.starts_with("MSSQL$")) =>
            {
                let client_field = field("ClientIP");
                let ip = client_field
                    .and_then(|s| s.parse().ok())
                    .or_else(|| parts.last().copied().and_then(sql_client));
                let username = if ip.is_some() {
                    parts
                        .first()
                        .copied()
                        .filter(|s| Some(*s) != client_field)
                        .and_then(sanitize_username)
                } else {
                    None
                };
                (ip, username)
            }
            Protocol::MsVpn if id == "20271" && provider == "RemoteAccess" => {
                let ip = field("ClientIP")
                    .or_else(|| field("IpAddress"))
                    .or_else(|| field("RemoteAddress"))
                    .or_else(|| parts.get(1).copied())
                    .and_then(|v| v.parse().ok());
                let username = if ip.is_some() {
                    parts.first().copied().and_then(sanitize_username)
                } else {
                    None
                };
                (ip, username)
            }
            Protocol::MySql
                if matches!(id, "0" | "100" | "1045" | "10926")
                    && provider.to_ascii_lowercase().starts_with("mysql") =>
            {
                match parts.iter().find_map(|s| log_failure_with_user(p, s)) {
                    Some((ip, user)) => (Some(ip), user),
                    None => (None, None),
                }
            }
            _ => (None, None),
        }
    };
    Ok(Event {
        record,
        at,
        ip,
        username,
    })
}

#[cfg(windows)]
pub use win::{poll, poll_module, poll_rdp_nla};
#[cfg(windows)]
#[allow(unused_imports)]
pub use win::{probe_all_channels, sample_channels};

#[cfg(windows)]
mod win {
    use super::{
        ERROR_EVT_CHANNEL_NOT_FOUND, Event, Protocol, RDP_NLA_CHANNEL, RDP_NLA_SELECTOR,
        parse_module, parse_rdp_nla, source,
    };
    use std::io::Error;
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS},
        System::EventLog::*,
    };

    struct Handle(EVT_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: this wrapper uniquely owns one valid query or record.
            unsafe {
                EvtClose(self.0);
            }
        }
    }

    fn render(event: &Handle) -> Result<String, String> {
        let mut buf = vec![0u16; 2048];
        loop {
            let mut used = 0;
            let mut count = 0;
            // SAFETY: EvtRender writes at most the provided byte count into our UTF-16 buffer.
            let ok = unsafe {
                EvtRender(
                    0,
                    event.0,
                    EvtRenderEventXml,
                    (buf.len() * 2) as u32,
                    buf.as_mut_ptr().cast(),
                    &mut used,
                    &mut count,
                )
            };
            if ok != 0 {
                return String::from_utf16(&buf[..used as usize / 2])
                    .map(|s| s.trim_end_matches('\0').to_owned())
                    .map_err(|e| e.to_string());
            }
            let err = Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
                || used as usize <= buf.len() * 2
                || used > 4_194_304
            {
                return Err(format!("EvtRender: {err}"));
            }
            buf.resize((used as usize).div_ceil(2), 0);
        }
    }

    /// None reads newest first. Startup uses a limit of one.
    /// Some selects subsequent failed logons in ascending record order.
    pub fn poll(after: Option<u64>, limit: usize) -> Result<Vec<Event>, String> {
        poll_module(Protocol::Rdp, after, limit)
    }

    pub fn poll_module(
        p: Protocol,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Event>, String> {
        let (channel, selector) = source(p)?;
        poll_channel(channel, selector, after, limit, |xml| parse_module(p, xml))
    }

    /// Polls `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` EventID 140
    /// for RDP NLA failed authentication attempts.
    pub fn poll_rdp_nla(after: Option<u64>, limit: usize) -> Result<Vec<Event>, String> {
        poll_channel(
            RDP_NLA_CHANNEL,
            RDP_NLA_SELECTOR,
            after,
            limit,
            parse_rdp_nla,
        )
    }

    type Reader = fn(Option<u64>, usize) -> Result<Vec<Event>, String>;
    const CHANNELS: [(&str, Reader); 7] = [
        ("RDP (Security 4625)", poll),
        ("RDP NLA (RdpCoreTS/Operational 140)", poll_rdp_nla),
        ("OpenSSH (OpenSSH/Operational 4)", |a, n| {
            poll_module(Protocol::OpenSsh, a, n)
        }),
        ("MS-SQL (Application 18456)", |a, n| {
            poll_module(Protocol::MsSql, a, n)
        }),
        ("MySQL (Application)", |a, n| {
            poll_module(Protocol::MySql, a, n)
        }),
        ("MS VPN (System 20271)", |a, n| {
            poll_module(Protocol::MsVpn, a, n)
        }),
        ("SMB (Security 4625 / LogonType 3)", |a, n| {
            poll_module(Protocol::Smb, a, n)
        }),
    ];

    pub fn probe_all_channels() -> Vec<(String, Result<(), String>)> {
        CHANNELS
            .iter()
            .map(|(name, read)| {
                let result = read(None, 1).and_then(|v| {
                    let pos = v.first().map_or(0, |e| e.record);
                    read(Some(pos), 1).map(|_| ())
                });
                (name.to_string(), result)
            })
            .collect()
    }

    pub fn sample_channels(all: bool, limit: u32) -> Vec<serde_json::Value> {
        CHANNELS
            .iter()
            .take(if all { CHANNELS.len() } else { 2 })
            .map(|(name, read)| super::summary(name, read(None, limit as usize)))
            .collect()
    }
    fn poll_channel<F>(
        channel: &str,
        selector: &str,
        after: Option<u64>,
        limit: usize,
        parser: F,
    ) -> Result<Vec<Event>, String>
    where
        F: Fn(&str) -> Result<Event, String>,
    {
        let path: Vec<u16> = channel.encode_utf16().chain([0]).collect();
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (xpath, direction, max) = match after {
            None => (
                format!("*[System[{selector}]]"),
                EvtQueryReverseDirection,
                limit,
            ),
            Some(id) => (
                format!("*[System[({selector}) and EventRecordID > {id}]]"),
                EvtQueryForwardDirection,
                limit,
            ),
        };
        let query: Vec<u16> = xpath.encode_utf16().chain([0]).collect();
        // SAFETY: both strings are NUL terminated and alive for the call.
        let raw = unsafe {
            EvtQuery(
                0,
                path.as_ptr(),
                query.as_ptr(),
                EvtQueryChannelPath | direction,
            )
        };
        if raw == 0 {
            let err = Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_EVT_CHANNEL_NOT_FOUND) {
                return Err(format!(
                    "{channel} EvtQuery: ERROR_EVT_CHANNEL_NOT_FOUND ({err})"
                ));
            }
            return Err(format!("{channel} EvtQuery: {err}"));
        }
        let handle = Handle(raw);
        let mut output = Vec::new();
        for _ in 0..max {
            let mut record = 0;
            let mut returned = 0;
            // SAFETY: valid query, one output slot, synchronous call.
            if unsafe { EvtNext(handle.0, 1, &mut record, 1000, 0, &mut returned) } == 0 {
                let err = Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    break;
                }
                return Err(format!("{channel} EvtNext: {err}"));
            }
            if returned != 1 || record == 0 {
                return Err("EvtNext returned no handle".into());
            }
            output.push(parser(&render(&Handle(record))?)?);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sample_counts_without_exposing_records() {
        let event = |ip| Event {
            record: 17,
            at: 1,
            ip,
            username: Some("private-user".into()),
        };
        let row = summary(
            "sample",
            Ok(vec![event(None), event(Some("192.0.2.1".parse().unwrap()))]),
        );
        assert_eq!(
            row,
            serde_json::json!({"state":"matched","channel":"sample","scanned":2,"matched":1})
        );
        assert_eq!(
            summary("sample", Ok(vec![event(None)]))["state"],
            "no_match"
        );
        assert_eq!(summary("sample", Ok(vec![]))["state"], "empty");
        for (error, state) in [
            ("private-user (os error 5)", "access_denied"),
            ("os error 15007", "channel_missing"),
            ("private-user", "read_error"),
        ] {
            let row = summary("sample", Err(error.to_owned()));
            assert_eq!(row["state"], state);
            assert!(row["scanned"].is_null() && row["matched"].is_null());
            assert!(!row.to_string().contains("private-user"));
        }
    }
    use super::*;
    fn xml(kind: &str, ip: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><TimeCreated SystemTime='2024-01-01T00:00:00.1234567Z'/><EventID>4625</EventID><EventRecordID>9876543210</EventRecordID></System><EventData><Data Name='IpAddress'>{ip}</Data><Data Name='LogonType'>{kind}</Data></EventData></Event>"
        )
    }
    #[test]
    fn remote_interactive() {
        for ip in ["203.0.113.1", "2001:db8::2", "::ffff:192.0.2.2"] {
            assert_eq!(
                parse(&xml("10", ip)).unwrap(),
                Event {
                    record: 9876543210,
                    at: 1704067200,
                    ip: Some(ip.parse().unwrap()),
                    username: None,
                }
            );
        }
    }
    #[test]
    fn ignored_records_still_advance_cursor() {
        for input in [
            xml("3", "203.0.113.1"),
            xml("10", "-"),
            xml("10", "203.0.113.1").replace("4625", "4624"),
        ] {
            assert_eq!(
                parse(&input).unwrap(),
                Event {
                    record: 9876543210,
                    at: 1704067200,
                    ip: None,
                    username: None,
                }
            );
        }
        assert!(parse("<Event/>").is_err());
    }

    #[test]
    fn rdp_nla_ip_formats_and_filters() {
        let make = |channel: &str, provider: &str, id: &str, ip_str: &str| {
            format!(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
                 <System>\
                   <Provider Name='{provider}'/>\
                   <EventID>{id}</EventID>\
                   <TimeCreated SystemTime='2025-06-01T12:00:00.0000000Z'/>\
                   <EventRecordID>42</EventRecordID>\
                   <Channel>{channel}</Channel>\
                 </System>\
                 <EventData>\
                   <Data Name='IPString'>{ip_str}</Data>\
                 </EventData>\
                 </Event>"
            )
        };

        for (raw, expected) in [
            ("192.0.2.5", "192.0.2.5"),
            ("192.0.2.5:54321", "192.0.2.5"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::1]:54321", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("  198.51.100.7:12345  ", "198.51.100.7"),
        ] {
            let ev = parse_rdp_nla(&make(RDP_NLA_CHANNEL, RDP_NLA_PROVIDER, "140", raw)).unwrap();
            assert_eq!(ev.record, 42);
            assert_eq!(ev.at, 1748779200);
            assert_eq!(ev.ip, Some(expected.parse().unwrap()), "input={raw}");
        }

        // Wrong EventID, wrong channel, wrong provider, or invalid IPString -> ip: None
        for bad in [
            make(RDP_NLA_CHANNEL, RDP_NLA_PROVIDER, "141", "192.0.2.5"),
            make("Security", RDP_NLA_PROVIDER, "140", "192.0.2.5"),
            make(RDP_NLA_CHANNEL, "Other-Provider", "140", "192.0.2.5"),
            make(RDP_NLA_CHANNEL, RDP_NLA_PROVIDER, "140", "-"),
            make(RDP_NLA_CHANNEL, RDP_NLA_PROVIDER, "140", "not-an-ip:123"),
        ] {
            let ev = parse_rdp_nla(&bad).unwrap();
            assert_eq!(ev.record, 42);
            assert_eq!(ev.ip, None);
        }

        assert!(parse_rdp_nla("<Event/>").is_err());
    }

    #[test]
    fn detects_missing_channel_error() {
        assert!(is_channel_not_found(
            "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational EvtQuery: The specified channel could not be found. (os error 15007)"
        ));
        assert!(is_channel_not_found(
            "RdpCoreTS/Operational EvtQuery: ERROR_EVT_CHANNEL_NOT_FOUND (os error 15007)"
        ));
        assert!(!is_channel_not_found(
            "Security EvtQuery: Access is denied. (os error 5)"
        ));
    }
}

#[cfg(any(windows, test))]
fn summary(name: &str, result: Result<Vec<Event>, String>) -> serde_json::Value {
    use serde_json::json;
    match result {
        Ok(items) => {
            let matched = items.iter().filter(|e| e.ip.is_some()).count();
            let state = if items.is_empty() {
                "empty"
            } else if matched == 0 {
                "no_match"
            } else {
                "matched"
            };
            json!({"channel":name,"state":state,"scanned":items.len(),"matched":matched})
        }
        Err(e) => {
            let kind = if e.contains("os error 5)") {
                "access_denied"
            } else if is_channel_not_found(&e) {
                "channel_missing"
            } else {
                "read_error"
            };
            json!({"channel":name,"state":kind,"scanned":null,"matched":null})
        }
    }
}

fn source(p: Protocol) -> Result<(&'static str, &'static str), String> {
    Ok(match p {
        Protocol::Rdp | Protocol::Smb => ("Security", "EventID=4625"),
        Protocol::MsSql => ("Application", "EventID=18456"),
        Protocol::MySql => (
            "Application",
            "EventID=0 or EventID=100 or EventID=1045 or EventID=10926",
        ),
        Protocol::MsVpn => ("System", "EventID=20271"),
        Protocol::OpenSsh => ("OpenSSH/Operational", "EventID=4"),
        _ => return Err(format!("Unsupported event channel: {p:?}")),
    })
}

fn sql_client(s: &str) -> Option<IpAddr> {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\[(?:CLIENT|КЛИЕНТ):\s*([0-9a-f:.]+)\]\s*$").unwrap());
    RE.captures(s)?[1].parse().ok()
}

pub fn log_failure(p: Protocol, line: &str) -> Option<IpAddr> {
    log_failure_with_user(p, line).map(|(ip, _)| ip)
}

pub fn log_failure_with_user(p: Protocol, line: &str) -> Option<(IpAddr, Option<String>)> {
    static SSH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(?P<user1>.+?)|Invalid user (?P<user2>.+?)) from (?P<ip>[0-9a-fA-F:.]+) port [0-9]+(?: ssh2)?(?: \[preauth\])?\s*$").unwrap()
    });
    static MYSQL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"Access denied for user '(?P<user>[^']*)'@'(?P<ip>[0-9A-Fa-f:.]+)' \(using password: (?:YES|NO)\)")
            .unwrap()
    });
    static MSSQL_USER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:Login failed for user|Ошибка входа пользователя)\s+'([^']+)'").unwrap()
    });
    static SIP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"RemoteAddress="IPV[46]/(?:UDP|TCP|TLS|WS|WSS)/([0-9a-fA-F:.]+)/[0-9]+""#)
            .unwrap()
    });
    match p {
        Protocol::MySql => {
            let caps = MYSQL.captures(line)?;
            let ip = caps.name("ip")?.as_str().parse().ok()?;
            let user = caps
                .name("user")
                .and_then(|m| sanitize_username(m.as_str()));
            Some((ip, user))
        }
        Protocol::MsSql
            if line.contains("Login failed for user")
                || line.contains("Ошибка входа пользователя") =>
        {
            let ip = sql_client(line)?;
            let user = MSSQL_USER
                .captures(line)
                .and_then(|c| c.get(1))
                .and_then(|m| sanitize_username(m.as_str()));
            Some((ip, user))
        }
        Protocol::OpenSsh => {
            let caps = SSH.captures(line)?;
            let ip = caps.name("ip")?.as_str().parse().ok()?;
            let user = caps
                .name("user1")
                .or_else(|| caps.name("user2"))
                .and_then(|m| sanitize_username(m.as_str()));
            Some((ip, user))
        }
        Protocol::Sip
            if [
                "InvalidPassword",
                "InvalidAccountID",
                "ChallengeResponseFailed",
            ]
            .iter()
            .any(|e| line.contains(&format!("SecurityEvent=\"{e}\"")))
                && (line.contains("Service=\"PJSIP\"") || line.contains("Service=\"SIP\"")) =>
        {
            Some((SIP.captures(line)?[1].parse().ok()?, None))
        }
        _ => None,
    }
}

pub fn log_success(p: Protocol, line: &str) -> Option<IpAddr> {
    static SSH_OK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"Accepted (?:password|publickey|keyboard-interactive(?:/pam)?|gssapi-with-mic) for .+ from ([0-9a-fA-F:.]+) port [0-9]+").unwrap()
    });
    static FTP_OK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:\(\[?(?P<legacy>[0-9a-f:.]+)\]?\)>|\[FTP Session \d+ \[?(?P<current>[0-9a-f:.]+)\]?(?: [^\]]*)?\])\s*(?:[<>-]+\s*)?230 (?:Logged on|Login successful)\b").unwrap()
    });
    static DOVECOT_OK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|\s)(?P<service>imap|pop3)-login: Login: user=[^,\r\n]*,[^\r\n]*?rip=(?P<ip>[a-f0-9:.]+)(?:,|\s|$)").unwrap()
    });
    match p {
        Protocol::OpenSsh => SSH_OK.captures(line)?[1].parse().ok(),
        Protocol::Ftp => {
            let caps = FTP_OK.captures(line)?;
            caps.name("legacy")
                .or_else(|| caps.name("current"))?
                .as_str()
                .parse()
                .ok()
        }
        Protocol::Imap | Protocol::Pop3 => {
            let caps = DOVECOT_OK.captures(line)?;
            let wanted = if p == Protocol::Imap { "imap" } else { "pop3" };
            if !caps["service"].eq_ignore_ascii_case(wanted) {
                return None;
            }
            caps["ip"].parse().ok()
        }
        _ => None,
    }
}

#[cfg(test)]
mod sources {
    use super::*;
    use Protocol::*;
    #[test]
    fn text_sources() {
        for (p, msg) in [
            (
                OpenSsh,
                "sshd: Failed password for invalid user guest from 192.0.2.1 port 41000 ssh2",
            ),
            (OpenSsh, "sshd: Invalid user test from 192.0.2.1 port 3000"),
            (
                MsSql,
                "Logon Login failed for user 'foo'. [CLIENT: 192.0.2.1]",
            ),
            (
                MySql,
                "Access denied for user 'foo'@'192.0.2.1' (using password: YES)",
            ),
            (
                Sip,
                r#"SecurityEvent="InvalidPassword",Service="PJSIP",RemoteAddress="IPV4/UDP/192.0.2.1/5060""#,
            ),
        ] {
            assert_eq!(log_failure(p, msg), Some("192.0.2.1".parse().unwrap()));
            assert_eq!(log_failure(p, &msg.replace("192.0.2.1", "unknown")), None);
            assert_eq!(
                log_failure(p, "Accepted password for test from 192.0.2.1 port 345 ssh2"),
                None
            );
        }
    }

    #[test]
    fn text_successes() {
        let ipv4: IpAddr = "192.0.2.1".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::1".parse().unwrap();
        for (p, line, expected) in [
            (
                OpenSsh,
                "sshd: Accepted password for alice from 192.0.2.1 port 51234 ssh2",
                ipv4,
            ),
            (
                OpenSsh,
                "sshd[42]: Accepted publickey for root from 2001:db8::1 port 44321 ssh2: ED25519",
                ipv6,
            ),
            (
                OpenSsh,
                "sshd: Accepted keyboard-interactive/pam for bob from 192.0.2.1 port 1234 ssh2",
                ipv4,
            ),
            (
                OpenSsh,
                "sshd: Accepted gssapi-with-mic for bob from 192.0.2.1 port 1234 ssh2",
                ipv4,
            ),
            (Ftp, "(000001) - u (192.0.2.1)> 230 Logged on", ipv4),
            (
                Ftp,
                "[FTP Session 8 2001:db8::1 u] 230 Login successful.",
                ipv6,
            ),
            (
                Imap,
                "dovecot: imap-login: Login: user=<alice>, method=PLAIN, rip=192.0.2.1, lip=::1",
                ipv4,
            ),
            (
                Pop3,
                "dovecot: pop3-login: Login: user=<bob>, method=PLAIN, rip=2001:db8::1, lip=::1",
                ipv6,
            ),
        ] {
            assert_eq!(log_success(p, line), Some(expected), "line={line}");
        }
        // Failures and wrong protocols must not match log_success
        assert_eq!(
            log_success(
                OpenSsh,
                "sshd: Failed password for root from 192.0.2.1 port 2222 ssh2"
            ),
            None
        );
        assert_eq!(
            log_success(
                Ftp,
                "[FTP Session 8 192.0.2.1 u] 530 Login or password incorrect."
            ),
            None
        );
        assert_eq!(
            log_success(
                Imap,
                "dovecot: pop3-login: Login: user=<bob>, rip=192.0.2.1, lip=::1"
            ),
            None
        );
        assert_eq!(
            log_success(
                Pop3,
                "dovecot: imap-login: Login: user=<alice>, rip=192.0.2.1, lip=::1"
            ),
            None
        );
        assert_eq!(
            log_success(
                Rdp,
                "sshd: Accepted password for alice from 192.0.2.1 port 51234 ssh2"
            ),
            None
        );
    }

    #[test]
    fn xml_sources() {
        for (p, id, provider, body) in [
            (
                OpenSsh,
                4,
                "OpenSSH",
                "<Data Name='payload'>Invalid user test from 2001:db8::1 port 3045</Data>",
            ),
            (
                MsSql,
                18456,
                "MSSQL$DB",
                "<Data>foo</Data><Data>[CLIENT: 2001:db8::1]</Data>",
            ),
            (
                MsVpn,
                20271,
                "RemoteAccess",
                "<Data>example</Data><Data>2001:db8::1</Data><Data>reason</Data>",
            ),
            (
                MySql,
                100,
                "MySQL80",
                "<Data>Access denied for user 'foo'@'2001:db8::1' (using password: NO)</Data>",
            ),
            (
                Rdp,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "<Data Name='LogonType'>10</Data><Data Name='IpAddress'>2001:db8::1</Data>",
            ),
            (
                Smb,
                4625,
                "Microsoft-Windows-Security-Auditing",
                "<Data Name='LogonType'>3</Data><Data Name='IpAddress'>2001:db8::1</Data>",
            ),
        ] {
            let channel = source(p).unwrap().0;
            let xml = format!(
                "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='{provider}'/><Channel>{channel}</Channel><EventID>{id}</EventID><EventRecordID>1</EventRecordID></System><EventData>{body}</EventData></Event>"
            );
            assert_eq!(
                parse_module(p, &xml).unwrap().ip,
                Some("2001:db8::1".parse().unwrap())
            );
            assert_eq!(
                parse_module(p, &xml.replace(provider, "OTHER")).unwrap().ip,
                None
            );
            assert_eq!(
                parse_module(p, &xml.replace("<Channel>", "<Channel>other-"))
                    .unwrap()
                    .ip,
                None
            );
        }
    }

    #[test]
    fn username_extraction_across_protocols() {
        // sanitize_username edge cases
        assert_eq!(sanitize_username(""), None);
        assert_eq!(sanitize_username("   "), None);
        assert_eq!(sanitize_username("-"), None);
        assert_eq!(sanitize_username("N/A"), None);
        assert_eq!(sanitize_username("n/a"), None);
        assert_eq!(sanitize_username("  'admin\x00\r\n'  ").as_deref(), Some("admin"));
        assert_eq!(sanitize_username(&"a".repeat(200)).unwrap().len(), 128);

        // RDP 4625 with domain and without domain
        let rdp_domain = "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='Microsoft-Windows-Security-Auditing'/><Channel>Security</Channel><EventID>4625</EventID><EventRecordID>10</EventRecordID></System><EventData><Data Name='LogonType'>10</Data><Data Name='IpAddress'>192.0.2.10</Data><Data Name='TargetDomainName'>CORP</Data><Data Name='TargetUserName'>Administrator</Data></EventData></Event>";
        let ev = parse_module(Rdp, rdp_domain).unwrap();
        assert_eq!(ev.ip, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(ev.username.as_deref(), Some("CORP\\Administrator"));

        let rdp_no_domain = "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='Microsoft-Windows-Security-Auditing'/><Channel>Security</Channel><EventID>4625</EventID><EventRecordID>11</EventRecordID></System><EventData><Data Name='LogonType'>10</Data><Data Name='IpAddress'>192.0.2.11</Data><Data Name='TargetDomainName'>-</Data><Data Name='TargetUserName'>backup</Data></EventData></Event>";
        let ev = parse_module(Rdp, rdp_no_domain).unwrap();
        assert_eq!(ev.username.as_deref(), Some("backup"));

        // OpenSSH XML & text
        let ssh_xml = "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='OpenSSH'/><Channel>OpenSSH/Operational</Channel><EventID>4</EventID><EventRecordID>12</EventRecordID></System><EventData><Data Name='payload'>Failed password for invalid user guest from 192.0.2.12 port 41000 ssh2</Data></EventData></Event>";
        assert_eq!(
            parse_module(OpenSsh, ssh_xml).unwrap().username.as_deref(),
            Some("guest")
        );
        assert_eq!(
            log_failure_with_user(OpenSsh, "sshd: Invalid user testuser from 192.0.2.1 port 3000"),
            Some(("192.0.2.1".parse().unwrap(), Some("testuser".into())))
        );
        assert_eq!(
            log_failure_with_user(
                OpenSsh,
                "sshd: Failed publickey for root from 192.0.2.1 port 2222 ssh2"
            ),
            Some(("192.0.2.1".parse().unwrap(), Some("root".into())))
        );

        // MS-SQL 18456 XML & text
        let mssql_xml = "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='MSSQLSERVER'/><Channel>Application</Channel><EventID>18456</EventID><EventRecordID>13</EventRecordID></System><EventData><Data>sa</Data><Data>Reason: Password did not match</Data><Data>[CLIENT: 192.0.2.13]</Data></EventData></Event>";
        assert_eq!(
            parse_module(MsSql, mssql_xml).unwrap().username.as_deref(),
            Some("sa")
        );
        assert_eq!(
            log_failure_with_user(
                MsSql,
                "Logon Login failed for user 'sa'. [CLIENT: 192.0.2.13]"
            ),
            Some(("192.0.2.13".parse().unwrap(), Some("sa".into())))
        );

        // MySQL XML & text
        let mysql_xml = "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='MySQL80'/><Channel>Application</Channel><EventID>100</EventID><EventRecordID>14</EventRecordID></System><EventData><Data>Access denied for user 'root'@'192.0.2.14' (using password: YES)</Data></EventData></Event>";
        assert_eq!(
            parse_module(MySql, mysql_xml).unwrap().username.as_deref(),
            Some("root")
        );

        // RRAS / MS VPN 20271 XML
        let rras_xml = "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/><Provider Name='RemoteAccess'/><Channel>System</Channel><EventID>20271</EventID><EventRecordID>15</EventRecordID></System><EventData><Data>vpnuser</Data><Data>192.0.2.15</Data><Data>bad password</Data></EventData></Event>";
        assert_eq!(
            parse_module(MsVpn, rras_xml).unwrap().username.as_deref(),
            Some("vpnuser")
        );
    }

    #[test]
    fn smb_logon_type_3_and_rdp_isolation() {
        let make = |logon_type: &str, ip: &str, domain: &str, user: &str| {
            format!(
                "<Event><System><TimeCreated SystemTime='2025-01-01T00:00:00Z'/>\
                 <Provider Name='Microsoft-Windows-Security-Auditing'/>\
                 <Channel>Security</Channel><EventID>4625</EventID><EventRecordID>77</EventRecordID></System>\
                 <EventData>\
                   <Data Name='LogonType'>{logon_type}</Data>\
                   <Data Name='IpAddress'>{ip}</Data>\
                   <Data Name='TargetDomainName'>{domain}</Data>\
                   <Data Name='TargetUserName'>{user}</Data>\
                 </EventData></Event>"
            )
        };

        // SMB matches LogonType 3 and extracts IP + DOMAIN\User
        let smb_xml = make("3", "203.0.113.44", "WORKGROUP", "Administrator");
        let ev = parse_module(Smb, &smb_xml).unwrap();
        assert_eq!(ev.record, 77);
        assert_eq!(ev.ip, Some("203.0.113.44".parse().unwrap()));
        assert_eq!(ev.username.as_deref(), Some("WORKGROUP\\Administrator"));

        // RDP ignores LogonType 3
        let rdp_on_3 = parse_module(Rdp, &smb_xml).unwrap();
        assert_eq!(rdp_on_3.ip, None);
        assert_eq!(rdp_on_3.username, None);

        // SMB ignores LogonType 10, while RDP matches it
        let rdp_xml = make("10", "203.0.113.45", "-", "rdpuser");
        let smb_on_10 = parse_module(Smb, &rdp_xml).unwrap();
        assert_eq!(smb_on_10.ip, None);
        assert_eq!(smb_on_10.username, None);

        let rdp_on_10 = parse_module(Rdp, &rdp_xml).unwrap();
        assert_eq!(rdp_on_10.ip, Some("203.0.113.45".parse().unwrap()));
        assert_eq!(rdp_on_10.username.as_deref(), Some("rdpuser"));

        // SMB ignores "-", loopback, and unspecified addresses
        for ignored_ip in ["-", "127.0.0.1", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1"] {
            let ev = parse_module(Smb, &make("3", ignored_ip, "CORP", "bob")).unwrap();
            assert_eq!(ev.ip, None, "expected None for {ignored_ip}");
            assert_eq!(ev.username, None, "expected None username for {ignored_ip}");
        }
    }
}

#[cfg(all(test, windows))]
#[test]
#[ignore = "Read-only check of the local Windows log API, no event contents emitted"]
fn probe_windows_channels() {
    for p in [
        Protocol::Rdp,
        Protocol::MsSql,
        Protocol::MySql,
        Protocol::MsVpn,
        Protocol::OpenSsh,
        Protocol::Smb,
    ] {
        let result = poll_module(p, None, 1).and_then(|v| {
            let pos = v.first().map_or(0, |e| e.record);
            poll_module(p, Some(pos), 1).map(|_| ())
        });
        println!("{p:?}: {result:?}");
    }
}
