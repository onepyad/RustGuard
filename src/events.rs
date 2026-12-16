//! Local Security log adapter. Network logons (type 3) are ambiguous and
//! require separate correlation before they can be classified as RDP.
use std::net::IpAddr;

#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub record: u64,
    pub at: u64,
    pub ip: Option<IpAddr>,
}

pub fn parse(xml: &str) -> Result<Event, String> {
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
    let ip = if value("EventID") == Some("4625") && field("LogonType") == Some("10") {
        field("IpAddress").and_then(|v| v.parse().ok())
    } else {
        None
    };
    Ok(Event { record, at, ip })
}

#[cfg(windows)]
pub use win::poll;

#[cfg(windows)]
mod win {
    use super::{Event, parse};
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
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (xpath, direction, max) = match after {
            None => (
                "*[System[EventID=4625]]".to_owned(),
                EvtQueryReverseDirection,
                1,
            ),
            Some(id) => (
                format!("*[System[EventID=4625 and EventRecordID > {id}]]"),
                EvtQueryForwardDirection,
                limit,
            ),
        };
        let query: Vec<u16> = xpath.encode_utf16().chain([0]).collect();
        // SAFETY: both strings are NUL terminated and alive for the call.
        let raw = unsafe {
            EvtQuery(
                0,
                windows_sys::w!("Security"),
                query.as_ptr(),
                EvtQueryChannelPath | direction,
            )
        };
        if raw == 0 {
            return Err(format!("Security EvtQuery: {}", Error::last_os_error()));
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
                return Err(format!("Security EvtNext: {err}"));
            }
            if returned != 1 || record == 0 {
                return Err("EvtNext returned no handle".into());
            }
            output.push(parse(&render(&Handle(record))?)?);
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
