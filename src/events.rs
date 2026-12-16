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
}

pub fn parse(xml: &str) -> Result<Event, String> {
    parse_inner(Protocol::Rdp, xml, false)
}

pub fn parse_module(p: Protocol, xml: &str) -> Result<Event, String> {
    parse_inner(p, xml, true)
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
    let mut parts = data
        .into_iter()
        .flat_map(|d| d.children())
        .filter(|n| n.has_tag_name("Data"))
        .map(|n| n.text().unwrap_or("").trim());
    let ip = if (strict || value("Channel").is_some()) && value("Channel") != Some(channel) {
        None
    } else {
        match p {
            Protocol::Rdp
                if id == "4625"
                    && (provider == "Microsoft-Windows-Security-Auditing"
                        || (!strict && provider.is_empty()))
                    && field("LogonType") == Some("10") =>
            {
                field("IpAddress").and_then(|v| v.parse().ok())
            }
            Protocol::OpenSsh if id == "4" && provider == "OpenSSH" => {
                parts.find_map(|s| log_failure(p, s))
            }
            Protocol::MsSql
                if id == "18456"
                    && (provider == "MSSQLSERVER" || provider.starts_with("MSSQL$")) =>
            {
                field("ClientIP")
                    .and_then(|s| s.parse().ok())
                    .or_else(|| parts.next_back().and_then(sql_client))
            }
            Protocol::MsVpn if id == "20271" && provider == "RemoteAccess" => field("ClientIP")
                .or_else(|| field("IpAddress"))
                .or_else(|| field("RemoteAddress"))
                .or_else(|| parts.nth(1))
                .and_then(|v| v.parse().ok()),
            Protocol::MySql
                if matches!(id, "0" | "100" | "1045" | "10926")
                    && provider.to_ascii_lowercase().starts_with("mysql") =>
            {
                parts.find_map(|s| log_failure(p, s))
            }
            _ => None,
        }
    };
    Ok(Event { record, at, ip })
}

#[cfg(windows)]
pub use win::{poll, poll_module};

#[cfg(windows)]
mod win {
    use super::{Event, Protocol, parse_module, source};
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

    /// None selects only the most recent failed logon for initial cursor setup.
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
        let path: Vec<u16> = channel.encode_utf16().chain([0]).collect();
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (xpath, direction, max) = match after {
            None => (
                format!("*[System[{selector}]]"),
                EvtQueryReverseDirection,
                1,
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
            return Err(format!("{channel} EvtQuery: {}", Error::last_os_error()));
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
            output.push(parse_module(p, &render(&Handle(record))?)?);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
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
                    ip: Some(ip.parse().unwrap())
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
                    ip: None
                }
            );
        }
        assert!(parse("<Event/>").is_err());
    }
}

fn source(p: Protocol) -> Result<(&'static str, &'static str), String> {
    Ok(match p {
        Protocol::Rdp => ("Security", "EventID=4625"),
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
    static SSH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for .+|Invalid user .+) from ([0-9a-fA-F:.]+) port [0-9]+(?: ssh2)?(?: \[preauth\])?\s*$").unwrap()
    });
    static MYSQL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"Access denied for user '.+'@'([0-9A-Fa-f:.]+)' \(using password: (?:YES|NO)\)")
            .unwrap()
    });
    static SIP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"RemoteAddress="IPV[46]/(?:UDP|TCP|TLS|WS|WSS)/([0-9a-fA-F:.]+)/[0-9]+""#)
            .unwrap()
    });
    match p {
        Protocol::MySql => MYSQL.captures(line)?[1].parse().ok(),
        Protocol::MsSql
            if line.contains("Login failed for user")
                || line.contains("Ошибка входа пользователя") =>
        {
            sql_client(line)
        }
        Protocol::OpenSsh => SSH.captures(line)?[1].parse().ok(),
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
            SIP.captures(line)?[1].parse().ok()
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
    ] {
        let result = poll_module(p, None, 1).and_then(|v| {
            let pos = v.first().map_or(0, |e| e.record);
            poll_module(p, Some(pos), 1).map(|_| ())
        });
        println!("{p:?}: {result:?}");
    }
}
