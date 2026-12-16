//! One parser per input stream. Headers only affect subsequent rows of this stream.
use guard_core::Protocol;
use regex::Regex;
use std::{net::IpAddr, sync::LazyLock};

#[derive(Default)]
pub struct Parser {
    fields: Option<Vec<String>>,
}

fn host(raw: &str) -> Option<IpAddr> {
    raw.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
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
                Protocol::Http | Protocol::Ftp | Protocol::RdWebAccess
            )
        {
            return failure(protocol, line, pattern);
        }
        let Some(fields) = self.fields.as_ref() else {
            return failure(protocol, line, None);
        };
        let row: Vec<_> = line.split_ascii_whitespace().collect();
        if row.len() != fields.len() {
            return None;
        }
        let get = |key: &str| fields.iter().position(|f| f == key).map(|i| row[i]);
        let status = get("sc-status")?;
        match protocol {
            Protocol::Ftp if status == "530" && get("cs-method")?.eq_ignore_ascii_case("PASS") => {}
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
        host(get("c-ip")?)
    }
}

pub fn failure(protocol: Protocol, line: &str, pattern: Option<&Regex>) -> Option<IpAddr> {
    static COMMON: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "\S+ (?P<uri>\S+) HTTP/[0-9.]+" 401(?: |$)"#)
            .unwrap()
    });
    static DOVECOT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|\s)(?P<service>imap|pop3)-login: [^\r\n]*?\(auth failed[^)]*\): .*?, rip=(?P<ip>[a-f0-9:.]+)(?:,|\s|$)").unwrap()
    });
    static POSTFIX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|\s)postfix/(?:[a-z0-9_-]+/)?smtpd\[\d+\]: warning: [^\s\[]*\[(?P<ip>[0-9a-f:.]+)\](?::\d+)?: SASL \S+ authentication failed(?:\b|$)").unwrap()
    });
    static FTP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:\((?P<legacy>[0-9a-f:.]+)\)>|\[FTP Session \d+ (?P<current>[0-9a-f:.]+)(?: [^\]]*)?\])\s*(?:[<>-]+\s*)?530 (?:Login (?:or password incorrect|incorrect|authentication failed)|Authentication failed|Not logged in|User cannot log in)\b").unwrap()
    });
    static VSFTP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"FAIL LOGIN: Client "(?P<ip>[a-fA-F0-9:.]+)""#).unwrap());
    if let Some(re) = pattern {
        return host(re.captures(line)?.name("ip")?.as_str());
    }
    let captures = match protocol {
        Protocol::Http | Protocol::RdWebAccess => {
            let caps = COMMON.captures(line)?;
            if protocol == Protocol::RdWebAccess && !rdweb(&caps["uri"]) {
                return None;
            }
            caps
        }
        Protocol::Imap | Protocol::Pop3 => {
            let caps = DOVECOT.captures(line)?;
            let wanted = if protocol == Protocol::Imap {
                "imap"
            } else {
                "pop3"
            };
            if !caps["service"].eq_ignore_ascii_case(wanted) {
                return None;
            }
            caps
        }
        Protocol::Smtp => POSTFIX.captures(line)?,
        Protocol::Ftp => {
            if let Some(c) = FTP.captures(line) {
                return host(c.name("legacy").or_else(|| c.name("current"))?.as_str());
            }
            VSFTP.captures(line)?
        }
        _ => return None,
    };
    host(&captures["ip"])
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
}
