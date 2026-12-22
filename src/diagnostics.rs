use serde_json::{Value, json};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_REPORT: usize = guard_core::diagnostic_wire::RAW_LIMIT;
// The service rotates at 2 MiB. Bound reads even if rotation fails.
const MAX_FILE: u64 = 3 * 1024 * 1024;

fn tail(path: &Path) -> io::Result<(Vec<u8>, bool)> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(MAX_FILE);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.take(len - start).read_to_end(&mut buf)?;
    if start > 0 {
        let skip = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |n| n + 1);
        buf.drain(..skip);
    }
    Ok((buf, start > 0))
}

// Do not export arbitrary messages, including exception text, URLs, paths,
// process arguments, addresses or user-controlled identifiers.
fn allowed(event: &str, name: &str, value: &str) -> bool {
    match name {
        "protocol" | "proto" => matches!(
            value,
            "rdp"
                | "ftp"
                | "http"
                | "imap"
                | "pop3"
                | "smtp"
                | "mysql"
                | "mssql"
                | "sip"
                | "openssh"
                | "webforms"
                | "rdweb"
                | "msvpn"
                | "smb"
        ),
        "decision" => matches!(
            value,
            "disabled" | "exempt" | "counted" | "already_blocked" | "would_block"
        ),
        "reason" => matches!(
            value,
            "shutdown"
                | "transport_close"
                | "tls_fatal_alert"
                | "client_abort"
                | "quick_disconnect"
                | "port_scan_rst"
                | "port_scan_syn"
                | "ftp_530"
                | "smtp_535"
                | "http_401"
                | "imap_no"
                | "pop3_err"
                | "sip_403"
                | "sip_401"
        ),
        "mode" => matches!(value, "observe" | "enforce" | "cleanup"),
        "monitor_mode" => matches!(value, "logs" | "traffic" | "both"),
        "traffic_method" => matches!(value, "npcap" | "raw" | "auto"),
        "phase" => matches!(
            value,
            "Idle"
                | "Checking"
                | "Downloading"
                | "Installing"
                | "Available"
                | "Current"
                | "Updated"
                | "Failed"
        ),
        "debug" | "enabled" | "traffic_active" | "first_start" | "pull_settings" | "pull_lists"
        | "push_events" | "share_bans" | "actions_enabled" => matches!(value, "true" | "false"),
        "action" => matches!(value, "change" | "unblock" | "sync"),
        "list" => matches!(value, "allow" | "deny"),
        "op" => matches!(value, "add" | "remove"),
        _ => {
            matches!(
                (event, name),
                ("heartbeat", "desired" | "packets")
                    | ("update_general", "poll_secs" | "retention_secs")
                    | ("central_sync", "lists_rev" | "policy_rev" | "events")
                    | ("configure_central", "sync_secs")
                    | ("seed_local_allowlist", "count")
                    | ("import_list", "added" | "invalid")
                    | ("unblock_all", "cleared_deny")
                    | ("clear_history", "cleared")
                    | ("geoip_offline_downloaded", "ranges")
                    | ("autodiscovery", "applied")
            ) && value.parse::<u64>().is_ok_and(|n| n.to_string() == value)
        }
    }
}

fn sanitize(ts: &str, message: &str) -> Option<String> {
    let mut words = message.split_ascii_whitespace();
    let mut event = words.next()?;
    let mut line = ts.to_owned();
    for prefix in ["[DEBUG]", "[NPCAP]"] {
        if event == prefix {
            line.push(' ');
            line.push_str(prefix);
            event = words.next()?;
        }
    }
    if !matches!(
        event,
        "failure"
            | "attempt"
            | "conn"
            | "close"
            | "traffic_failure"
            | "collector_error"
            | "collector_error_cleared"
            | "ban_triggered"
            | "geoip_ban"
            | "debug_mode"
            | "mode_change"
            | "service_start"
            | "service_stop"
            | "service_update"
            | "updater_disabled"
            | "service_loop_error"
            | "central_sync"
            | "central_sync_error"
            | "heartbeat"
            | "autodiscovery"
            | "configure"
            | "configure_central"
            | "configure_advanced"
            | "update_general"
            | "reset_protocol"
            | "seed_local_allowlist"
            | "import_list"
            | "clear_history"
            | "unblock_all"
            | "ipc_mutation"
            | "auto_allow_external_ip"
            | "rdp_trusted"
            | "geoip_offline_downloaded"
            | "protected_hosts_error"
            | "wfp_active"
            | "wfp_init_error"
            | "wfp_sync_error"
            | "wfp_sync_error_cleared"
            | "firewall_enable"
            | "firewall_sync_error"
            | "firewall_sync_error_cleared"
            | "firewall_rules_cleaned_wfp_primary"
    ) {
        return None;
    }
    line.push(' ');
    line.push_str(event);
    // Drop quoted payloads, including apparent fields inside a username.
    let mut quoted = false;
    for word in words.take(64) {
        if word.contains('"') {
            quoted ^= word.matches('"').count() % 2 == 1;
            continue;
        }
        if quoted {
            continue;
        }
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        if matches!(key, "error" | "err" | "errors" | "config" | "url" | "path") {
            break;
        }
        if allowed(event, key, value) && line.len() + word.len() < 384 {
            line.push(' ');
            line.push_str(word);
        }
    }
    if (event.contains("error") || matches!(event, "service_update" | "updater_disabled"))
        && let Some((_, suffix)) = message.rsplit_once("(os error ")
        && let Some((raw, _)) = suffix.split_once(')')
        && let Ok(code) = raw.parse::<i32>()
    {
        line.push_str(&format!(" os_error={code}"));
    }
    Some(line)
}

/// Inclusive UTC epoch seconds. Read existing logs only; never change debug mode.
pub fn collect(path: Option<&Path>, debug_enabled: bool, from: u64, to: u64) -> Value {
    let mut report = json!({
        "debug_enabled":debug_enabled,"status":"unavailable","truncated":false,
        "lines":[],"version":env!("CARGO_PKG_VERSION"),"from":from,"to":to
    });
    let Some(path) = path.filter(|_| from <= to) else {
        return report;
    };
    let mut rotated = path.as_os_str().to_os_string();
    rotated.push(".1");
    let mut lines = Vec::new();
    let mut available = false;
    let mut partial = false;
    let mut truncated = false;
    // "unavailable" is the longest status. Output alphabet never needs JSON escaping.
    let mut budget = MAX_REPORT - serde_json::to_vec(&report).unwrap().len();
    'files: for (source, optional) in [(path, false), (Path::new(&rotated), true)] {
        let (data, cut) = match tail(source) {
            Ok(data) => data,
            Err(e) if optional && e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                partial = true;
                continue;
            }
        };
        available = true;
        truncated |= cut;
        for bytes in data.rsplit(|&b| b == b'\n').filter(|b| !b.is_empty()) {
            let Some((ts, message)) = std::str::from_utf8(bytes)
                .ok()
                .and_then(|line| line.split_once(' '))
            else {
                partial = true;
                continue;
            };
            let Some(at) = OffsetDateTime::parse(ts, &Rfc3339)
                .ok()
                .filter(|_| ts.len() == 20 && ts.ends_with('Z'))
                .and_then(|t| u64::try_from(t.unix_timestamp()).ok())
            else {
                partial = true;
                continue;
            };
            if !(from..=to).contains(&at) {
                continue;
            }
            let Some(line) = sanitize(ts, message) else {
                continue;
            };
            let cost = line.len() + 3;
            if cost > budget {
                truncated = true;
                break 'files;
            }
            budget -= cost;
            lines.push(line);
        }
    }
    lines.reverse();
    report["truncated"] = truncated.into();
    report["lines"] = lines.into();
    report["status"] = if !available {
        "unavailable"
    } else if partial || truncated {
        "partial"
    } else {
        "ok"
    }
    .into();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn only_structured_data_crosses_the_boundary() {
        let ts = "2026-12-22T20:09:45Z";
        let line = sanitize(ts, r#"traffic_failure protocol=rdp ip=192.168.90.1 user="alice packets=333" reason=tls_fatal_alert decision=exempt unknown=secret"#).unwrap();
        assert_eq!(
            line,
            format!("{ts} traffic_failure protocol=rdp reason=tls_fatal_alert decision=exempt")
        );
        assert_eq!(
            sanitize(
                ts,
                "[DEBUG] [NPCAP] close proto=rdp client=1.2.3.4:5 reason=transport_close"
            )
            .unwrap(),
            format!("{ts} [DEBUG] [NPCAP] close proto=rdp reason=transport_close")
        );
        assert_eq!(
            sanitize(ts, "collector_error protocol=ftp err=secret (os error 5)").unwrap(),
            format!("{ts} collector_error protocol=ftp os_error=5")
        );
        assert_eq!(
            sanitize(ts, "central_sync_error error=https://secret?token=abc"),
            Some(format!("{ts} central_sync_error"))
        );
        assert!(sanitize(ts, "random_event password=secret").is_none());
    }

    #[test]
    fn rotation_bounds_availability_and_cap() {
        let dir = std::env::temp_dir().join(format!(
            "guard-diag-{}-{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("guard.log");
        let backup = dir.join("guard.log.1");
        assert_eq!(collect(None, false, 0, 9)["status"], "unavailable");
        assert_eq!(collect(Some(&path), false, 0, 9)["status"], "unavailable");
        fs::write(
            &backup,
            "1970-01-01T00:00:00Z service_start\n1970-01-01T00:00:01Z heartbeat packets=1\n",
        )
        .unwrap();
        assert_eq!(collect(Some(&path), false, 0, 9)["status"], "partial");
        fs::write(
            &path,
            "1970-01-01T00:00:02Z heartbeat packets=2\n1970-01-01T00:00:03Z service_stop\n",
        )
        .unwrap();
        let r = collect(Some(&path), false, 1, 2);
        assert_eq!(r["status"], "ok");
        assert_eq!(
            r["lines"],
            json!([
                "1970-01-01T00:00:01Z heartbeat packets=1",
                "1970-01-01T00:00:02Z heartbeat packets=2"
            ])
        );
        fs::write(
            &path,
            "1970-01-01T00:00:02Z heartbeat packets=2\n".repeat(90000)
                + "1970-01-01T00:00:03Z service_stop\n",
        )
        .unwrap();
        let r = collect(Some(&path), true, 1, u64::MAX);
        assert_eq!(r["status"], "partial");
        assert_eq!(r["truncated"], true);
        assert!(serde_json::to_vec(&r).unwrap().len() <= MAX_REPORT);
        assert_eq!(
            r["lines"].as_array().unwrap().last().unwrap(),
            "1970-01-01T00:00:03Z service_stop"
        );
        fs::remove_file(path).unwrap();
        fs::remove_file(backup).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
