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
                    | ("time_sync", "code")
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
            | "time_sync"
            | "time_sync_error"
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

// Files are scanned newest first. Keep each summary at the time of its last
// occurrence so trimming the oldest entries still preserves current state.
struct Run {
    index: usize,
    base: usize,
    earliest: u64,
    count: usize,
    max_gap: u64,
    revision: Option<u64>,
    key: String,
}

#[derive(Default)]
struct Routine {
    sync: Option<Run>,
    heartbeat: Option<Run>,
}

impl Routine {
    fn push(&mut self, lines: &mut Vec<String>, line: String, at: u64, message: &str) {
        let (ts, body) = line.split_once(' ').unwrap();
        let sync = || {
            let mut fields = body.strip_prefix("central_sync ")?.split_ascii_whitespace();
            let rev = fields
                .next()?
                .strip_prefix("lists_rev=")?
                .parse::<u64>()
                .ok()?;
            let policy = fields.next()?.strip_prefix("policy_rev=")?;
            (fields.next()? == "events=0" && fields.next().is_none()).then_some((rev, policy))
        };
        let (slot, key, revision) = if let Some((rev, policy)) = sync() {
            (&mut self.sync, policy, Some(rev))
        } else if body.starts_with("heartbeat ") && message.len() <= 2048 {
            // Compare the full local message, but never export unfiltered text.
            (&mut self.heartbeat, message, None)
        } else {
            match body.split_ascii_whitespace().next() {
                Some("central_sync" | "central_sync_error" | "time_sync" | "time_sync_error") => self.sync = None,
                Some("service_start" | "service_stop" | "configure_central" | "mode_change") => {
                    *self = Self::default()
                }
                Some("heartbeat") => self.heartbeat = None,
                _ => {}
            }
            lines.push(line);
            return;
        };
        if let Some(run) = slot
            && run.key == key
            && at <= run.earliest
            && revision <= run.revision
        {
            use std::fmt::Write;
            run.count += 1;
            run.max_gap = run.max_gap.max(run.earliest - at);
            run.earliest = at;
            run.revision = revision;
            let summary = &mut lines[run.index];
            summary.truncate(run.base);
            write!(
                summary,
                " count={} first={ts} max_gap_secs={}",
                run.count, run.max_gap
            )
            .unwrap();
            if let Some(rev) = revision {
                write!(summary, " first_lists_rev={rev}").unwrap();
            }
            return;
        }
        *slot = Some(Run {
            index: lines.len(),
            base: line.len(),
            earliest: at,
            count: 1,
            max_gap: 0,
            revision,
            key: key.to_owned(),
        });
        lines.push(line);
    }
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
    let mut routine = Routine::default();
    for (source, optional) in [(path, false), (Path::new(&rotated), true)] {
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
            routine.push(&mut lines, line, at, message);
        }
    }
    let keep = lines
        .iter()
        .take_while(|line| {
            let cost = line.len() + 3;
            if cost > budget {
                return false;
            }
            budget -= cost;
            true
        })
        .count();
    truncated |= keep < lines.len();
    lines.truncate(keep);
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
    fn routine_keeps_boundaries_and_security_events() {
        let mut r = Routine::default();
        let mut lines = Vec::new();
        let mut add = |t, msg: &str| {
            let ts = format!("1970-01-01T00:00:{t:02}Z");
            r.push(&mut lines, sanitize(&ts, msg).unwrap(), t, msg);
        };
        let ok = "central_sync ok lists_rev=12 policy_rev=3 events=0";
        add(59, ok);
        add(58, "heartbeat packets=1 protocols_running=[secret]");
        add(57, "failure protocol=rdp");
        add(56, "failure protocol=rdp");
        add(55, "heartbeat packets=1 protocols_running=[secret]");
        add(50, "central_sync ok lists_rev=10 policy_rev=3 events=0");
        add(48, "central_sync_error error=secret");
        add(47, ok);
        add(46, "central_sync ok lists_rev=12 policy_rev=2 events=0");
        add(45, "central_sync ok lists_rev=12 policy_rev=2 events=1");
        add(44, "central_sync ok lists_rev=12 policy_rev=2 events=1");
        assert_eq!(lines.len(), 9);
        assert!(
            lines[0]
                .ends_with("count=2 first=1970-01-01T00:00:50Z max_gap_secs=9 first_lists_rev=10")
        );
        assert!(lines[1].contains("count=2"));
        assert!(!lines.join(" ").contains("secret"));
        assert_eq!(lines.iter().filter(|l| l.contains("failure")).count(), 2);
    }

    #[test]
    fn five_hundred_repeats_across_rotation() {
        let dir = std::env::temp_dir().join(format!("rg-repeat-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("guard.log");
        let batch =
            "1970-01-01T00:00:01Z central_sync ok lists_rev=9 policy_rev=2 events=0\n".repeat(250);
        fs::write(&path, &batch).unwrap();
        fs::write(dir.join("guard.log.1"), &batch).unwrap();
        let report = collect(Some(&path), false, 0, 10);
        assert_eq!(report["status"], "ok");
        assert_eq!(report["lines"].as_array().unwrap().len(), 1);
        assert!(report["lines"][0].as_str().unwrap().contains("count=500 "));
        fs::remove_file(path).unwrap();
        fs::remove_file(dir.join("guard.log.1")).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    #[ignore = "Requires a local sanitized export via RUSTGUARD_TEST_EXPORT"]
    fn measure_routine_export() {
        let file: Value = serde_json::from_slice(
            &fs::read(std::env::var_os("RUSTGUARD_TEST_EXPORT").unwrap()).unwrap(),
        )
        .unwrap();
        let mut totals = [0usize; 4];
        for a in file["agents"].as_array().unwrap() {
            let Some(input) = a["report"]["lines"].as_array() else {
                continue;
            };
            let mut r = Routine::default();
            let mut lines = Vec::new();
            for l in input.iter().rev() {
                let (ts, msg) = l.as_str().unwrap().split_once(' ').unwrap();
                let at = OffsetDateTime::parse(ts, &Rfc3339)
                    .unwrap()
                    .unix_timestamp() as u64;
                r.push(&mut lines, sanitize(ts, msg).unwrap(), at, msg);
            }
            lines.reverse();
            let represented: usize = lines
                .iter()
                .map(|l| {
                    l.split_once(" count=").map_or(1, |(_, n)| {
                        n.split_whitespace()
                            .next()
                            .unwrap()
                            .parse::<usize>()
                            .unwrap()
                    })
                })
                .sum();
            assert_eq!(represented, input.len());
            totals[0] += input.len();
            totals[1] += lines.len();
            for (i, rows) in [json!(input), json!(lines)].into_iter().enumerate() {
                let mut payload = json!({"diagnostic_report":{"report":{"lines":rows}}});
                totals[2 + i] += guard_core::diagnostic_wire::gzip_sync(&mut payload)
                    .unwrap()
                    .len();
            }
        }
        println!("rows and gzip before/after {totals:?}");
    }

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
