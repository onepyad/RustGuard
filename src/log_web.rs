//! One parser per input stream. Headers only affect subsequent rows of this stream.
use guard_core::Protocol;
use regex::Regex;
use std::{net::IpAddr, sync::LazyLock};

#[derive(Default)]
pub struct Parser {
    fields: Option<Vec<String>>,
}

fn host(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = s.parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    s.strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .and_then(|inner| inner.parse().ok())
}

/// Parses the first valid IP from an `X-Forwarded-For` header value such as
/// `"203.0.113.45, 10.0.0.1"`, `"203.0.113.45,+10.0.0.1"`, or `"203.0.113.45:54321"`.
fn parse_xff(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    for part in trimmed.split(',') {
        let candidate = part
            .trim()
            .trim_matches(|c| c == '+' || c == '"' || c == '\'')
            .trim();
        if candidate.is_empty() || candidate == "-" {
            continue;
        }
        if let Some(ip) = host(candidate) {
            return Some(ip);
        }
    }
    None
}

/// Splits a W3C log row on ASCII whitespace while keeping double-quoted values intact
/// (e.g. `"203.0.113.45, 10.0.0.1"` stays a single column).
fn split_w3c_fields(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            let start = i + 1;
            i = start;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            out.push(&line[start..i]);
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            out.push(&line[start..i]);
        }
    }
    out
}

/// Extracts the client IP from inline `X-Forwarded-For:` or `xff=` fields in
/// Apache / Nginx combined or generic HTTP access logs.
fn extract_inline_xff(line: &str) -> Option<IpAddr> {
    static XFF_INLINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(?:^|[\s"';,(])(?:x-forwarded-for\s*:\s*|xff\s*=\s*)(?:"(?P<quoted>[^"]+)"|'(?P<squoted>[^']+)'|(?P<bare>[^\s"';)]+(?:\s*,\s*[^\s"';)]+)*))"#)
            .unwrap()
    });
    for caps in XFF_INLINE.captures_iter(line) {
        let raw = caps
            .name("quoted")
            .or_else(|| caps.name("squoted"))
            .or_else(|| caps.name("bare"))?
            .as_str();
        if let Some(ip) = parse_xff(raw) {
            return Some(ip);
        }
    }
    None
}

fn rdweb(uri: &str) -> bool {
    uri.to_ascii_lowercase().starts_with("/rdweb/")
}

impl Parser {
    pub fn parse(
        &mut self,
        protocol: Protocol,
        line: &str,
        pattern: Option<&Regex>,
    ) -> Option<IpAddr> {
        self.parse_with_user(protocol, line, pattern)
            .map(|(ip, _)| ip)
    }

    #[allow(dead_code)]
    pub fn parse_with_user(
        &mut self,
        protocol: Protocol,
        line: &str,
        pattern: Option<&Regex>,
    ) -> Option<(IpAddr, Option<String>)> {
        let line = line.trim_start_matches('\u{feff}').trim();
        if let Some(fields) = line.strip_prefix("#Fields:") {
            self.fields = Some(
                fields
                    .split_ascii_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect(),
            );
            return None;
        }
        if line.starts_with('#') {
            return None;
        }
        if pattern.is_some()
            || !matches!(
                protocol,
                Protocol::Http | Protocol::Ftp | Protocol::RdWebAccess | Protocol::Smtp
            )
        {
            return failure_with_user(protocol, line, pattern);
        }
        let Some(fields) = self.fields.as_ref() else {
            return failure_with_user(protocol, line, None);
        };
        let row = split_w3c_fields(line);
        if row.len() != fields.len() {
            return None;
        }
        let get = |key: &str| fields.iter().position(|f| f == key).map(|i| row[i]);
        let status = get("sc-status")?;
        match protocol {
            Protocol::Ftp if status == "530" && get("cs-method")?.eq_ignore_ascii_case("PASS") => {}
            Protocol::Smtp if status == "535" => {}
            Protocol::Http | Protocol::RdWebAccess if status == "401" => {
                if protocol == Protocol::RdWebAccess && !rdweb(get("cs-uri-stem")?) {
                    return None;
                }
                // IIS initial authentication challenges are normally 401.2.
                if get("sc-substatus").is_some_and(|s| s != "1") {
                    return None;
                }
            }
            _ => return None,
        }
        let xff_ip = if matches!(protocol, Protocol::Http | Protocol::RdWebAccess) {
            get("x-forwarded-for").and_then(parse_xff)
        } else {
            None
        };
        let ip = xff_ip.or_else(|| get("c-ip").and_then(host))?;
        let user = get("cs-username").and_then(crate::events::sanitize_username);
        Some((ip, user))
    }
}

#[allow(dead_code)]
pub fn failure(protocol: Protocol, line: &str, pattern: Option<&Regex>) -> Option<IpAddr> {
    failure_with_user(protocol, line, pattern).map(|(ip, _)| ip)
}

pub fn failure_with_user(
    protocol: Protocol,
    line: &str,
    pattern: Option<&Regex>,
) -> Option<(IpAddr, Option<String>)> {
    static COMMON: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^(?P<ip>\S+) \S+ (?P<user>\S+) \[[^\]]+\] "\S+ (?P<uri>\S+) HTTP/[0-9.]+" 401(?: |$)"#,
        )
        .unwrap()
    });
    static DOVECOT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|\s)(?P<service>imap|pop3)-login: [^\r\n]*?\(auth failed[^)]*\): .*?, rip=(?P<ip>[a-f0-9:.]+)(?:,|\s|$)").unwrap()
    });
    static DOVECOT_USER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"user=<([^>]*)>").unwrap());
    static POSTFIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|\s)postfix/(?:[a-z0-9_-]+/)?smtpd\[\d+\]: warning: [^\s\[]*\[(?P<ip>[0-9a-f:.]+)\](?::\d+)?: SASL \S+ authentication failed(?:\b|$)").unwrap()
    });
    static HMAIL_SMTP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)"SMTPD"\s+[^\r\n]*?"(?P<ip>\[?[0-9a-f:.]+\]?)"\s+"SENT:\s*535\b[^\r\n"]*?(?:Authentication failed|Authentication unsuccessful|Invalid user)"#).unwrap()
    });
    static HMAIL_IMAP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)"IMAPD"\s+[^\r\n]*?"(?P<ip>\[?[0-9a-f:.]+\]?)"\s+"SENT:\s*\S+\s+NO\s+(?:Invalid user name or password|LOGIN failed|Authentication failed)"#).unwrap()
    });
    static HMAIL_POP3: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)"POP3D"\s+[^\r\n]*?"(?P<ip>\[?[0-9a-f:.]+\]?)"\s+"SENT:\s*-ERR\s+(?:Invalid user name or password|Authentication failed|Logon failure)"#).unwrap()
    });
    static EXCHANGE_SMTP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i),(?:\[[0-9a-f:.]+\]|[0-9a-f:.]+):\d+,(?P<ip>\[[0-9a-f:.]+\](?::\d+)?|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|[0-9a-f:]*::[0-9a-f:.]*|(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}),>,535\s+(?:5\.7\.3\s+Authentication unsuccessful|Invalid Username or Password)\b").unwrap()
    });
    static WIN_SMTP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|[\s,\t])(?P<ip>\[[0-9a-f:.]+\](?::\d+)?|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|[0-9a-f:]*::[0-9a-f:.]*|(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4})[\s,\t][^\r\n]*?\b535\s+(?:5\.7\.3\s+Authentication unsuccessful|Invalid Username or Password)\b").unwrap()
    });
    static FTP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:\(\d+\)\s*-\s*(?P<legacy_user>[^\s(]+)\s*\((?P<legacy>[0-9a-f:.]+)\)>|\((?P<legacy_nouser>[0-9a-f:.]+)\)>|\[FTP Session \d+ (?P<current>[0-9a-f:.]+)(?: (?P<current_user>[^\]]*))?\])\s*(?:[<>-]+\s*)?530 (?:Login (?:or password incorrect|incorrect|authentication failed)|Authentication failed|Not logged in|User cannot log in)\b").unwrap()
    });
    static VSFTP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"FAIL LOGIN: Client "(?P<ip>[a-fA-F0-9:.]+)""#).unwrap());
    if let Some(re) = pattern {
        let caps = re.captures(line)?;
        let ip = host(caps.name("ip")?.as_str())?;
        let user = caps
            .name("user")
            .and_then(|m| crate::events::sanitize_username(m.as_str()));
        return Some((ip, user));
    }
    match protocol {
        Protocol::Http | Protocol::RdWebAccess => {
            let caps = COMMON.captures(line)?;
            if protocol == Protocol::RdWebAccess && !rdweb(&caps["uri"]) {
                return None;
            }
            let ip = extract_inline_xff(line).or_else(|| host(&caps["ip"]))?;
            let user = caps
                .name("user")
                .and_then(|m| crate::events::sanitize_username(m.as_str()));
            Some((ip, user))
        }
        Protocol::Imap => {
            if let Some(caps) = DOVECOT.captures(line)
                && caps["service"].eq_ignore_ascii_case("imap")
            {
                let ip = host(&caps["ip"])?;
                let user = DOVECOT_USER
                    .captures(line)
                    .and_then(|c| c.get(1))
                    .and_then(|m| crate::events::sanitize_username(m.as_str()));
                return Some((ip, user));
            }
            let caps = HMAIL_IMAP.captures(line)?;
            Some((host(&caps["ip"])?, None))
        }
        Protocol::Pop3 => {
            if let Some(caps) = DOVECOT.captures(line)
                && caps["service"].eq_ignore_ascii_case("pop3")
            {
                let ip = host(&caps["ip"])?;
                let user = DOVECOT_USER
                    .captures(line)
                    .and_then(|c| c.get(1))
                    .and_then(|m| crate::events::sanitize_username(m.as_str()));
                return Some((ip, user));
            }
            let caps = HMAIL_POP3.captures(line)?;
            Some((host(&caps["ip"])?, None))
        }
        Protocol::Smtp => {
            let caps = POSTFIX
                .captures(line)
                .or_else(|| HMAIL_SMTP.captures(line))
                .or_else(|| EXCHANGE_SMTP.captures(line))
                .or_else(|| WIN_SMTP.captures(line))?;
            Some((host(&caps["ip"])?, None))
        }
        Protocol::Ftp => {
            if let Some(c) = FTP.captures(line) {
                let ip = host(
                    c.name("legacy")
                        .or_else(|| c.name("legacy_nouser"))
                        .or_else(|| c.name("current"))?
                        .as_str(),
                )?;
                let user = c
                    .name("legacy_user")
                    .or_else(|| c.name("current_user"))
                    .and_then(|m| crate::events::sanitize_username(m.as_str()));
                return Some((ip, user));
            }
            let caps = VSFTP.captures(line)?;
            Some((host(&caps["ip"])?, None))
        }
        _ => None,
    }
}

fn parse_month(m: &str) -> Option<time::Month> {
    use time::Month::*;
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(January),
        "feb" => Some(February),
        "mar" => Some(March),
        "apr" => Some(April),
        "may" => Some(May),
        "jun" => Some(June),
        "jul" => Some(July),
        "aug" => Some(August),
        "sep" => Some(September),
        "oct" => Some(October),
        "nov" => Some(November),
        "dec" => Some(December),
        _ => None,
    }
}

/// Safely extracts a Unix timestamp (seconds) from common log line formats:
/// - RFC3339 / ISO8601 (`2026-01-02T03:04:05Z`, `2026-01-02T03:04:05+02:00`)
/// - Apache / Nginx (`[02/Jan/2026:03:04:05 +0000]`)
/// - IIS W3C / UTC datetime (`2026-01-02 03:04:05`)
pub fn parse_timestamp(line: &str) -> Option<u64> {
    static RFC3339: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?:^|[\s\[(\x22',])(?P<ts>\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2}))",
        )
        .unwrap()
    });
    static APACHE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"\[(?P<d>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<y>\d{4}):(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) (?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})\]",
        )
        .unwrap()
    });
    static W3C: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?:^|[\s\[\x22])(?P<y>\d{4})-(?P<mon>\d{2})-(?P<d>\d{2}) (?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})(?:\.\d+)?(?:[Zz]|(?P<sign>[+-])(?P<oh>\d{2}):?(?P<om>\d{2}))?(?:$|[\s\],;\x22])",
        )
        .unwrap()
    });

    if let Some(caps) = RFC3339.captures(line)
        && let Ok(dt) = time::OffsetDateTime::parse(
            &caps["ts"],
            &time::format_description::well_known::Rfc3339,
        )
        && let Ok(ts) = u64::try_from(dt.unix_timestamp())
    {
        return Some(ts);
    }

    if let Some(caps) = APACHE.captures(line) {
        let year: i32 = caps["y"].parse().ok()?;
        let month = parse_month(&caps["mon"])?;
        let day: u8 = caps["d"].parse().ok()?;
        let hour: u8 = caps["h"].parse().ok()?;
        let min: u8 = caps["m"].parse().ok()?;
        let sec: u8 = caps["s"].parse().ok()?;
        let sign: i8 = if &caps["sign"] == "-" { -1 } else { 1 };
        let oh: i8 = caps["oh"].parse().ok()?;
        let om: i8 = caps["om"].parse().ok()?;
        let date = time::Date::from_calendar_date(year, month, day).ok()?;
        let t = time::Time::from_hms(hour, min, sec).ok()?;
        let offset = time::UtcOffset::from_hms(sign * oh, sign * om, 0).ok()?;
        let ts = time::PrimitiveDateTime::new(date, t)
            .assume_offset(offset)
            .unix_timestamp();
        return u64::try_from(ts).ok();
    }

    if let Some(caps) = W3C.captures(line) {
        let year: i32 = caps["y"].parse().ok()?;
        let month = time::Month::try_from(caps["mon"].parse::<u8>().ok()?).ok()?;
        let day: u8 = caps["d"].parse().ok()?;
        let hour: u8 = caps["h"].parse().ok()?;
        let min: u8 = caps["m"].parse().ok()?;
        let sec: u8 = caps["s"].parse().ok()?;
        let date = time::Date::from_calendar_date(year, month, day).ok()?;
        let t = time::Time::from_hms(hour, min, sec).ok()?;
        let offset = match (caps.name("sign"), caps.name("oh"), caps.name("om")) {
            (Some(s), Some(oh), Some(om)) => {
                let sign: i8 = if s.as_str() == "-" { -1 } else { 1 };
                let oh: i8 = oh.as_str().parse().ok()?;
                let om: i8 = om.as_str().parse().ok()?;
                time::UtcOffset::from_hms(sign * oh, sign * om, 0).ok()?
            }
            _ => time::UtcOffset::UTC,
        };
        let ts = time::PrimitiveDateTime::new(date, t)
            .assume_offset(offset)
            .unix_timestamp();
        return u64::try_from(ts).ok();
    }

    None
}

/// Interactive pattern/sample test helper combining `Parser` and `events::log_failure`.
#[allow(dead_code)]
pub fn test_line(protocol: Protocol, line: &str, pattern: Option<&Regex>) -> Option<IpAddr> {
    let mut parser = Parser::default();
    for raw in line.lines() {
        if let Some(ip) = parser.parse(protocol, raw, pattern).or_else(|| {
            if pattern.is_none() {
                crate::events::log_failure(protocol, raw)
            } else {
                None
            }
        }) {
            return Some(ip);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use Protocol::*;
    #[test]
    fn w3c_columns_and_challenges() {
        let mut p = Parser::default();
        for protocol in [Http, RdWebAccess] {
            p.parse(
                protocol,
                "#Fields: sc-status c-ip cs-uri-stem sc-substatus",
                None,
            );
            assert!(
                p.parse(protocol, "401 192.0.2.1 /RDWeb/login 1", None)
                    .is_some()
            );
            for row in [
                "200 192.0.2.1 /rdweb/login 1",
                "401 192.0.2.1 /rdweb/login 2",
                "401 192.0.2.1 /rdweb/login",
            ] {
                assert!(p.parse(protocol, row, None).is_none());
            }
        }
        assert!(
            p.parse(RdWebAccess, "401 192.0.2.1 /elsewhere 1", None)
                .is_none()
        );
        p.parse(Ftp, "#Fields: c-ip cs-method sc-status", None);
        assert!(p.parse(Ftp, "2001:db8::1 PASS 530", None).is_some());
        assert!(p.parse(Ftp, "2001:db8::1 USER 530", None).is_none());
    }
    #[test]
    fn mail_logs() {
        for (p, name) in [(Imap, "imap"), (Pop3, "pop3")] {
            let l = format!(
                "dovecot: {name}-login: Disconnected (auth failed, 1 attempts): user=<u>, rip=2001:db8::1, lip=::1"
            );
            assert!(failure(p, &l, None).is_some());
            assert!(failure(p, &l.replace("auth failed", "no auth attempts"), None).is_none());
            assert!(failure(if p == Imap { Pop3 } else { Imap }, &l, None).is_none());
        }
        let line = "postfix/submission/smtpd[123]: warning: unknown[192.0.2.2]: SASL LOGIN authentication failed: error";
        assert!(failure(Smtp, line, None).is_some());
        assert!(failure(Smtp, &line.replace("failed", "ok"), None).is_none());
    }

    #[test]
    fn windows_mail_servers_hmailserver_and_exchange_iis_smtp() {
        let ipv4: IpAddr = "192.0.2.5".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::5".parse().unwrap();

        // hMailServer SMTP / IMAP / POP3
        let hmail_smtp = r#""SMTPD"	3456	12	"2026-01-02 03:04:05.123"	"192.0.2.5"	"SENT: 535 Authentication failed. Restarting authentication process.""#;
        let hmail_smtp_v6 = r#""SMTPD" 3456 12 "2026-01-02 03:04:05.123" "2001:db8::5" "SENT: 535 Authentication failed""#;
        let hmail_imap = r#""IMAPD"	3456	14	"2026-01-02 03:04:05.123"	"192.0.2.5"	"SENT: A001 NO Invalid user name or password.""#;
        let hmail_pop3 = r#""POP3D"	3456	15	"2026-01-02 03:04:05.123"	"192.0.2.5"	"SENT: -ERR Invalid user name or password.""#;

        assert_eq!(failure(Smtp, hmail_smtp, None), Some(ipv4));
        assert_eq!(failure(Smtp, hmail_smtp_v6, None), Some(ipv6));
        assert_eq!(failure(Imap, hmail_imap, None), Some(ipv4));
        assert_eq!(failure(Pop3, hmail_pop3, None), Some(ipv4));
        assert_eq!(parse_timestamp(hmail_smtp), Some(1_767_323_045));

        // Cross-protocol isolation and non-error hMailServer lines
        assert_eq!(failure(Imap, hmail_smtp, None), None);
        assert_eq!(failure(Pop3, hmail_imap, None), None);
        assert_eq!(failure(Smtp, hmail_pop3, None), None);
        assert_eq!(
            failure(
                Smtp,
                r#""SMTPD" 3456 12 "2026-01-02 03:04:05.123" "192.0.2.5" "SENT: 235 authenticated.""#,
                None
            ),
            None
        );
        assert_eq!(
            failure(
                Imap,
                r#""IMAPD" 3456 14 "2026-01-02 03:04:05.123" "192.0.2.5" "SENT: A001 OK LOGIN completed""#,
                None
            ),
            None
        );
        assert_eq!(
            failure(
                Pop3,
                r#""POP3D" 3456 15 "2026-01-02 03:04:05.123" "192.0.2.5" "SENT: +OK mailbox locked""#,
                None
            ),
            None
        );

        // Exchange Receive Connector CSV (must capture remote client IP, NOT local server IP)
        let exchange_v4 = "2026-01-02T03:04:05.123Z,EXCH01\\Default Frontend EXCH01,08DC1234,12,10.0.0.10:25,192.0.2.5:54321,>,535 5.7.3 Authentication unsuccessful,";
        let exchange_v6 = "2026-01-02T03:04:05.123Z,EXCH01\\Default Frontend EXCH01,08DC1234,12,[::1]:25,[2001:db8::5]:54321,>,535 5.7.3 Authentication unsuccessful,";
        assert_eq!(failure(Smtp, exchange_v4, None), Some(ipv4));
        assert_eq!(failure(Smtp, exchange_v6, None), Some(ipv6));
        assert_eq!(
            failure(
                Smtp,
                &exchange_v4.replace("535 5.7.3 Authentication unsuccessful", "235 2.7.0 Authentication successful"),
                None
            ),
            None
        );

        // MailEnable / IIS SMTP plain activity lines
        let mailenable = "01/02/26 03:04:05\tSMTP-IN\tA1B2C3\t192.0.2.5\tAUTH\tAUTH LOGIN\t535 Invalid Username or Password\t34\t12";
        let iis_smtp_plain = "2026-01-02 03:04:05 192.0.2.5 - SMTPSVC1 WIN-MAIL 10.0.0.10 25 AUTH - 535 5.7.3 Authentication unsuccessful";
        let iis_smtp_v6 = "2026-01-02 03:04:05 2001:db8::5 - SMTPSVC1 WIN-MAIL ::1 25 AUTH - 535 5.7.3 Authentication unsuccessful";
        assert_eq!(failure(Smtp, mailenable, None), Some(ipv4));
        assert_eq!(failure(Smtp, iis_smtp_plain, None), Some(ipv4));
        assert_eq!(failure(Smtp, iis_smtp_v6, None), Some(ipv6));

        // IIS SMTP W3C header format
        let mut p = Parser::default();
        p.parse(Smtp, "#Fields: date time c-ip cs-method sc-status", None);
        assert_eq!(
            p.parse(Smtp, "2026-01-02 03:04:05 192.0.2.5 AUTH 535", None),
            Some(ipv4)
        );
        assert_eq!(
            p.parse(Smtp, "2026-01-02 03:04:05 192.0.2.5 AUTH 235", None),
            None
        );
    }
    #[test]
    fn ftp_logs() {
        for line in [
            "(000001) - u (192.0.2.1)> 530 Login incorrect.",
            "[FTP Session 8 192.0.2.1 u] 530 Login or password incorrect.",
        ] {
            assert!(failure(Ftp, line, None).is_some());
            assert!(failure(Ftp, &line.replace("530", "230"), None).is_none());
        }
        assert!(failure(Ftp, r#"FAIL LOGIN: Client "192.0.2.7""#, None).is_some());
    }
    #[test]
    fn combined_and_form() {
        let l = r#"192.0.2.1 - u [01/Jan/2026:00:00:00 +0000] "GET /RDWeb/ HTTP/1.1" 401 0"#;
        assert!(failure(Http, l, None).is_some());
        assert!(failure(Http, &l.replace("401", "200"), None).is_none());
        let re = Regex::new(r"^FAIL (?P<ip>\S+)$").unwrap();
        assert!(failure(WebForms, "FAIL 192.0.2.4", Some(&re)).is_some());
        assert!(failure(WebForms, "OK 192.0.2.4", Some(&re)).is_none());
        assert!(failure(WebForms, l, None).is_none());
    }

    #[test]
    fn parse_timestamps() {
        // 2026-01-02T03:04:05Z == 1767323045
        let expected = 1_767_323_045;
        assert_eq!(
            parse_timestamp("2026-01-02T03:04:05Z sshd: Failed password from 192.0.2.1"),
            Some(expected)
        );
        assert_eq!(
            parse_timestamp("2026-01-02T05:04:05.123+02:00 auth failed"),
            Some(expected)
        );
        assert_eq!(
            parse_timestamp("2026-01-02 03:04:05 192.0.2.1 GET /RDWeb/Pages/login.aspx - 443 - 401 1"),
            Some(expected)
        );
        assert_eq!(
            parse_timestamp(
                r#"192.0.2.1 - u [02/Jan/2026:03:04:05 +0000] "GET / HTTP/1.1" 401 0"#
            ),
            Some(expected)
        );
        assert_eq!(
            parse_timestamp(
                r#"192.0.2.1 - u [02/Jan/2026:05:04:05 +0200] "GET / HTTP/1.1" 401 0"#
            ),
            Some(expected)
        );
        assert_eq!(
            parse_timestamp(
                r#"192.0.2.1 - u [01/Jan/2026:22:04:05 -0500] "GET / HTTP/1.1" 401 0"#
            ),
            Some(expected)
        );
        assert_eq!(parse_timestamp("2026-02-30 03:04:05 invalid date"), None);
        assert_eq!(parse_timestamp("FAIL 192.0.2.1"), None);
    }

    #[test]
    fn test_line_helper() {
        assert_eq!(
            test_line(
                OpenSsh,
                "sshd: Failed password for root from 192.0.2.9 port 2222 ssh2",
                None
            ),
            Some("192.0.2.9".parse().unwrap())
        );
        assert_eq!(
            test_line(
                Http,
                r#"203.0.113.5 - u [02/Jan/2026:03:04:05 +0000] "GET /admin HTTP/1.1" 401 0"#,
                None
            ),
            Some("203.0.113.5".parse().unwrap())
        );
        assert_eq!(
            test_line(
                Http,
                "#Fields: sc-status c-ip cs-uri-stem sc-substatus\n401 198.51.100.3 /login 1",
                None
            ),
            Some("198.51.100.3".parse().unwrap())
        );
        let re = Regex::new(r"^DENY ip=(?P<ip>\S+)$").unwrap();
        assert_eq!(
            test_line(WebForms, "DENY ip=192.0.2.44", Some(&re)),
            Some("192.0.2.44".parse().unwrap())
        );
        assert_eq!(test_line(WebForms, "ALLOW ip=192.0.2.44", Some(&re)), None);
    }

    #[test]
    fn username_extraction_web_mail_ftp_and_custom() {
        let ipv4: IpAddr = "192.0.2.1".parse().unwrap();
        let ipv6: IpAddr = "2001:db8::1".parse().unwrap();

        // Dovecot IMAP & POP3
        assert_eq!(
            failure_with_user(
                Imap,
                "dovecot: imap-login: Disconnected (auth failed, 1 attempts): user=<alice@example.com>, rip=2001:db8::1, lip=::1",
                None
            ),
            Some((ipv6, Some("alice@example.com".into())))
        );
        assert_eq!(
            failure_with_user(
                Pop3,
                "dovecot: pop3-login: Disconnected (auth failed, 1 attempts): user=<bob>, rip=192.0.2.1, lip=::1",
                None
            ),
            Some((ipv4, Some("bob".into())))
        );

        // FileZilla current & legacy
        assert_eq!(
            failure_with_user(
                Ftp,
                "[FTP Session 8 192.0.2.1 ftpuser] 530 Login or password incorrect.",
                None
            ),
            Some((ipv4, Some("ftpuser".into())))
        );
        assert_eq!(
            failure_with_user(Ftp, "(000001) - legacyu (192.0.2.1)> 530 Login incorrect.", None),
            Some((ipv4, Some("legacyu".into())))
        );

        // W3C IIS cs-username
        let mut p = Parser::default();
        p.parse_with_user(
            Http,
            "#Fields: sc-status c-ip cs-username cs-uri-stem sc-substatus",
            None,
        );
        assert_eq!(
            p.parse_with_user(Http, "401 192.0.2.1 corp\\jdoe /admin 1", None),
            Some((ipv4, Some("corp\\jdoe".into())))
        );
        assert_eq!(
            p.parse_with_user(Http, "401 192.0.2.1 - /admin 1", None),
            Some((ipv4, None))
        );

        // Custom regex with optional (?P<user>...)
        let re = Regex::new(r"^FAIL ip=(?P<ip>\S+) user=(?P<user>\S+)$").unwrap();
        assert_eq!(
            failure_with_user(WebForms, "FAIL ip=192.0.2.1 user=admin", Some(&re)),
            Some((ipv4, Some("admin".into())))
        );
        assert_eq!(
            failure_with_user(WebForms, "FAIL ip=192.0.2.1 user=-", Some(&re)),
            Some((ipv4, None))
        );
    }

    #[test]
    fn x_forwarded_for_w3c_iis_and_http_logs() {
        let client_ip: IpAddr = "203.0.113.45".parse().unwrap();
        let proxy_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let client_v6: IpAddr = "2001:db8::45".parse().unwrap();

        // W3C IIS logs with X-Forwarded-For column (HTTP and RD Web Access)
        for protocol in [Http, RdWebAccess] {
            let mut p = Parser::default();
            p.parse(
                protocol,
                "#Fields: sc-status c-ip cs-uri-stem sc-substatus X-Forwarded-For",
                None,
            );
            // Single IP in X-Forwarded-For
            assert_eq!(
                p.parse(protocol, "401 10.0.0.1 /RDWeb/Pages/login.aspx 1 203.0.113.45", None),
                Some(client_ip)
            );
            // IP with port in X-Forwarded-For
            assert_eq!(
                p.parse(
                    protocol,
                    "401 10.0.0.1 /RDWeb/Pages/login.aspx 1 203.0.113.45:54321",
                    None
                ),
                Some(client_ip)
            );
            // Chained IPs (IIS '+'-encoded space and quoted comma-space)
            assert_eq!(
                p.parse(
                    protocol,
                    "401 10.0.0.1 /RDWeb/Pages/login.aspx 1 203.0.113.45,+10.0.0.2",
                    None
                ),
                Some(client_ip)
            );
            assert_eq!(
                p.parse(
                    protocol,
                    r#"401 10.0.0.1 /RDWeb/Pages/login.aspx 1 "203.0.113.45, 10.0.0.2""#,
                    None
                ),
                Some(client_ip)
            );
            // '-' or invalid value falls back to c-ip
            assert_eq!(
                p.parse(protocol, "401 10.0.0.1 /RDWeb/Pages/login.aspx 1 -", None),
                Some(proxy_ip)
            );
            assert_eq!(
                p.parse(
                    protocol,
                    "401 10.0.0.1 /RDWeb/Pages/login.aspx 1 not-an-ip",
                    None
                ),
                Some(proxy_ip)
            );
        }

        // Apache / Nginx combined logs with X-Forwarded-For: and xff=
        let xff_header = r#"10.0.0.1 - u [01/Jan/2026:00:00:00 +0000] "GET /RDWeb/Pages/login.aspx HTTP/1.1" 401 0 "-" "Mozilla/5.0" "X-Forwarded-For: 203.0.113.45, 10.0.0.2""#;
        let xff_kv_quoted = r#"10.0.0.1 - u [01/Jan/2026:00:00:00 +0000] "GET /admin HTTP/1.1" 401 0 xff="203.0.113.45, 10.0.0.2""#;
        let xff_kv_port = r#"10.0.0.1 - u [01/Jan/2026:00:00:00 +0000] "GET /admin HTTP/1.1" 401 0 xff=203.0.113.45:54321"#;
        let xff_v6 = r#"10.0.0.1 - u [01/Jan/2026:00:00:00 +0000] "GET /RDWeb/ HTTP/1.1" 401 0 X-Forwarded-For: [2001:db8::45]:44321"#;
        let xff_dash = r#"10.0.0.1 - u [01/Jan/2026:00:00:00 +0000] "GET /admin HTTP/1.1" 401 0 xff=-"#;
        let xff_invalid = r#"10.0.0.1 - u [01/Jan/2026:00:00:00 +0000] "GET /admin HTTP/1.1" 401 0 X-Forwarded-For: invalid"#;

        assert_eq!(failure(Http, xff_header, None), Some(client_ip));
        assert_eq!(failure(RdWebAccess, xff_header, None), Some(client_ip));
        assert_eq!(failure(Http, xff_kv_quoted, None), Some(client_ip));
        assert_eq!(failure(Http, xff_kv_port, None), Some(client_ip));
        assert_eq!(failure(RdWebAccess, xff_v6, None), Some(client_v6));
        assert_eq!(failure(Http, xff_dash, None), Some(proxy_ip));
        assert_eq!(failure(Http, xff_invalid, None), Some(proxy_ip));
    }
}
