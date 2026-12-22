pub use crate::request::Request;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use guard_core::Protocol;
use serde_json::{Value, json};
use std::{net::IpAddr, path::PathBuf};

#[derive(Parser)]
#[command(version, about = "GuardObserver local service management")]
struct Cli {
    /// Emit compact JSON for IPC responses.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListKind {
    Allow,
    Deny,
}

impl ListKind {
    fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Generate a starter TOML configuration file.
    Init {
        #[arg(default_value = "guard.toml")]
        path: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Validate a local TOML configuration.
    Check {
        #[arg(default_value = "guard.toml")]
        config: PathBuf,
    },
    /// Replay XML files in order using an in-memory database.
    Replay {
        config: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Check read access to Windows Event Log channels.
    Probe {
        /// Probe all supported Windows Event Log channels.
        #[arg(long)]
        all: bool,
        /// Count parsed IPs in the latest N candidate events per channel without displaying records.
        #[arg(long,value_parser=clap::value_parser!(u32).range(1..=1000))]
        sample: Option<u32>,
    },
    /// Discover installed Windows services and optionally activate matching monitoring modules.
    Discover {
        /// Apply discovered services to the running GuardObserver service via IPC.
        #[arg(long)]
        apply: bool,
    },
    /// Run under Windows Service Control Manager.
    Service { config: PathBuf },
    /// Manage the GuardObserver Windows service via Service Control Manager.
    #[command(subcommand, alias = "daemon")]
    Svc(Svc),
    /// Run in the foreground.
    Console {
        #[arg(default_value = "guard.toml")]
        config: PathBuf,
        /// Enable verbose debug logging and mirror audit log lines to stderr.
        #[arg(long)]
        debug: bool,
    },
    /// Inspect owned Windows Firewall rules without making changes.
    FirewallAudit,
    /// Manage central management server synchronization.
    #[command(subcommand)]
    Central(CentralCmd),
    /// Show service state and mode.
    Status,
    /// Show traffic capture diagnostics, Npcap availability, and detected RDP port.
    TrafficInfo,
    /// Probe local Npcap/WinPcap DLL, interfaces, and RDP port without IPC.
    TrafficProbe,
    /// Show recent GuardObserver service log lines (guard.log).
    Logs {
        /// Number of trailing log lines to fetch (1..=1000).
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
        lines: u32,
    },
    /// Toggle persistent debug logging in the running GuardObserver service (on/off).
    Debug {
        #[arg(value_name = "on|off", action = clap::ArgAction::Set, value_parser = parse_debug_arg)]
        state: bool,
    },
    /// Fetch an atomic snapshot of status, blocked IPs, lists, and history.
    Snapshot {
        #[arg(long, default_value_t = 25, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Switch firewall enforcement mode at runtime (observe, enforce, cleanup).
    Mode {
        #[arg(value_parser = parse_mode_arg)]
        mode: String,
    },
    /// Reset a protocol's runtime overrides back to TOML defaults.
    ResetProtocol {
        /// Protocol name (e.g. rdp, openssh, http) or index (0..13).
        #[arg(value_parser = parse_protocol_index)]
        protocol: usize,
    },
    /// Test a protocol's log file readability and regex/built-in IP extraction.
    TestPattern {
        /// Protocol name (e.g. rdp, openssh, http) or index (0..13).
        #[arg(value_parser = parse_protocol_index)]
        protocol: usize,
        /// Local log file path (supports {yyyyMMdd} and {yyMMdd}).
        #[arg(long)]
        path: Option<String>,
        /// Custom regex with a named (?P<ip>...) capture group.
        #[arg(long)]
        pattern: Option<String>,
        /// Sample log line to test against.
        #[arg(long)]
        sample: Option<String>,
    },
    /// Show both managed lists.
    Lists,
    /// Manage trusted IP addresses and CIDR networks.
    #[command(subcommand)]
    Allow(Allow),
    /// Manage denied IP addresses.
    #[command(subcommand)]
    Deny(Deny),
    /// Add a denied IP address, optionally with an expiry.
    Block(Block),
    /// Clear a manual or automatic block.
    Unblock { ip: IpAddr },
    /// Clear all manual deny entries and automatic bans.
    UnblockAll,
    /// Show current blocking decisions.
    Blocked,
    /// Request immediate synchronization under the configured policy.
    Sync,
    /// Clear all stored authentication failure history.
    ClearHistory,
    /// Bulk-import IP addresses or CIDR networks from a local text or CSV file.
    ImportList {
        /// Target list: allow or deny.
        #[arg(value_name = "allow|deny", value_parser = parse_list_kind)]
        list: ListKind,
        /// Path to a local text or CSV file (first column if comma-separated).
        file: PathBuf,
        /// Duration in seconds for deny entries. Omit for permanent entries.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=315360000))]
        seconds: Option<u64>,
    },
    /// Update polling interval and history retention window at runtime.
    SetGeneral {
        /// Polling interval in seconds (1..=60).
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=60))]
        poll_secs: u64,
        /// History retention window in seconds.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=9_223_372_036_854_775_807))]
        retention_secs: u64,
    },
    /// Show recent decisions.
    History {
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
        /// Number of most recent entries to skip (for pagination).
        #[arg(long, default_value_t = 0)]
        offset: u32,
        /// Filter by protocol name (e.g. rdp, openssh, http) or index (0..12).
        #[arg(long, value_parser = parse_protocol_label)]
        protocol: Option<String>,
        /// Filter by decision (counted, would_block, already_blocked, exempt, disabled).
        #[arg(long, value_parser = parse_decision_arg)]
        decision: Option<String>,
    },
}

#[derive(Subcommand)]
enum CentralCmd {
    /// Show central management server status and sync revisions.
    Status,
    /// Trigger immediate synchronization with the central management server.
    Sync,
    /// Configure central management server synchronization at runtime.
    Config {
        /// Enable central server synchronization.
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Disable central server synchronization.
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Central server base URL (e.g. https://guard.example.com:8443).
        #[arg(long)]
        url: Option<String>,
        /// Agent authentication token (omit to keep existing token).
        #[arg(long)]
        token: Option<String>,
        /// Custom agent display name (defaults to Windows hostname).
        #[arg(long)]
        name: Option<String>,
        /// Synchronization interval in seconds (5..=3600).
        #[arg(long, value_parser = clap::value_parser!(u64).range(5..=3600))]
        sync_secs: Option<u64>,
        /// Pull policy settings from central server (true/false).
        #[arg(long, action = clap::ArgAction::Set)]
        pull_settings: Option<bool>,
        /// Pull centralized allow/deny lists (true/false).
        #[arg(long, action = clap::ArgAction::Set)]
        pull_lists: Option<bool>,
        /// Push authentication failure events to central server (true/false).
        #[arg(long, action = clap::ArgAction::Set)]
        push_events: Option<bool>,
        /// Share local manual and automatic bans with central server (true/false).
        #[arg(long, action = clap::ArgAction::Set)]
        share_bans: Option<bool>,
    },
}

#[derive(Subcommand)]
enum Svc {
    #[command(hide = true)]
    Bootstrap { config: PathBuf },
    /// Install GuardObserver as a Windows service (creates default config if missing and starts it).
    Install {
        /// Absolute path to guard.toml.
        config: PathBuf,
        /// Configure manual (on-demand) startup instead of automatic.
        #[arg(long)]
        manual: bool,
        /// Do not start the service immediately after installation.
        #[arg(long)]
        no_start: bool,
        /// Optional central management server URL to write into guard.toml.
        #[arg(long)]
        server_url: Option<String>,
        /// Optional central management server token to write into guard.toml.
        #[arg(long)]
        server_token: Option<String>,
        /// Optional custom agent display name for central management.
        #[arg(long)]
        agent_name: Option<String>,
    },
    /// Install or reinstall (update) the GuardObserver Windows service.
    Reinstall {
        /// Absolute path to guard.toml.
        config: PathBuf,
        /// Configure manual (on-demand) startup instead of automatic.
        #[arg(long)]
        manual: bool,
        /// Do not start the service immediately after reinstallation.
        #[arg(long)]
        no_start: bool,
        /// Optional central management server URL to write into guard.toml.
        #[arg(long)]
        server_url: Option<String>,
        /// Optional central management server token to write into guard.toml.
        #[arg(long)]
        server_token: Option<String>,
        /// Optional custom agent display name for central management.
        #[arg(long)]
        agent_name: Option<String>,
    },
    /// Stop (if running) and uninstall the GuardObserver Windows service.
    Uninstall,
    /// Start the GuardObserver Windows service.
    Start,
    /// Stop the GuardObserver Windows service.
    Stop,
    /// Restart the GuardObserver Windows service.
    Restart,
    /// Query Windows Service Control Manager status for GuardObserver.
    Status,
}

#[derive(clap::Args)]
struct Block {
    ip: IpAddr,
    /// Duration in seconds. Omit for a permanent entry.
    #[arg(long,value_parser=clap::value_parser!(u64).range(1..=315360000))]
    seconds: Option<u64>,
}
#[derive(Subcommand)]
enum Allow {
    Add {
        #[arg(value_parser=parse_network)]
        network: guard_core::Network,
    },
    Remove {
        #[arg(value_parser=parse_network)]
        network: guard_core::Network,
    },
    List,
}
#[derive(Subcommand)]
enum Deny {
    Add(Block),
    Remove { ip: IpAddr },
    List,
}

fn parse_network(s: &str) -> Result<guard_core::Network, String> {
    s.parse().map_err(str::to_owned)
}

fn parse_mode_arg(s: &str) -> Result<String, String> {
    let mode = crate::config::parse_mode(s)?;
    Ok(match mode {
        crate::config::Mode::Observe => "observe",
        crate::config::Mode::Enforce => "enforce",
        crate::config::Mode::Cleanup => "cleanup",
    }
    .to_owned())
}

fn parse_protocol_index(s: &str) -> Result<usize, String> {
    let trimmed = s.trim();
    if let Ok(index) = trimmed.parse::<usize>() {
        if index < Protocol::ALL.len() {
            return Ok(index);
        }
        return Err(format!(
            "protocol index {index} out of range (expected 0..={})",
            Protocol::ALL.len() - 1
        ));
    }
    let needle = trimmed.to_ascii_lowercase();
    Protocol::ALL
        .iter()
        .position(|&p| {
            crate::storage::label(p) == needle || format!("{p:?}").to_ascii_lowercase() == needle
        })
        .ok_or_else(|| {
            let names: Vec<_> = Protocol::ALL
                .iter()
                .map(|&p| crate::storage::label(p))
                .collect();
            format!(
                "unknown protocol '{s}' (expected 0..{} or one of: {})",
                Protocol::ALL.len() - 1,
                names.join(", ")
            )
        })
}

fn parse_protocol_label(s: &str) -> Result<String, String> {
    let idx = parse_protocol_index(s)?;
    Ok(crate::storage::label(Protocol::ALL[idx]).to_owned())
}

fn parse_decision_arg(s: &str) -> Result<String, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "counted" => Ok("counted".into()),
        "would_block" => Ok("would_block".into()),
        "already_blocked" => Ok("already_blocked".into()),
        "exempt" => Ok("exempt".into()),
        "disabled" => Ok("disabled".into()),
        other => Err(format!(
            "invalid decision '{other}': expected counted, would_block, already_blocked, exempt, or disabled"
        )),
    }
}

fn parse_list_kind(s: &str) -> Result<ListKind, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(ListKind::Allow),
        "deny" => Ok(ListKind::Deny),
        other => Err(format!("invalid list '{other}': expected allow or deny")),
    }
}

fn parse_debug_arg(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        other => Err(format!("invalid debug state '{other}': expected on or off")),
    }
}

fn parse_import_entries(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.trim_start_matches('\u{feff}').lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let first = trimmed.split(',').next().unwrap_or("").trim();
        let unquoted = first
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| first.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(first)
            .trim();
        if unquoted.is_empty() || unquoted.starts_with('#') || unquoted.starts_with(';') {
            continue;
        }
        out.push(unquoted.to_owned());
    }
    out
}

fn chunk_import_requests(
    allow: bool,
    entries: Vec<String>,
    seconds: Option<u64>,
) -> Result<Vec<Request>> {
    ensure!(
        seconds.is_none() || !allow,
        "--seconds is only supported for deny list imports"
    );
    ensure!(entries.len() <= 10_000, "too many entries (max 10000)");
    if entries.is_empty() {
        return Ok(vec![Request::ImportList {
            allow,
            entries,
            seconds,
        }]);
    }
    // Keep each serialized IPC message comfortably below the 4096-byte pipe request limit.
    const MAX_IPC_PAYLOAD: usize = 3800;
    let mut chunks = Vec::new();
    let mut batch: Vec<String> = Vec::new();
    for entry in entries {
        let mut candidate = batch.clone();
        candidate.push(entry.clone());
        let req = Request::ImportList {
            allow,
            entries: candidate,
            seconds,
        };
        if !batch.is_empty() && serde_json::to_vec(&req)?.len() > MAX_IPC_PAYLOAD {
            chunks.push(Request::ImportList {
                allow,
                entries: std::mem::take(&mut batch),
                seconds,
            });
        }
        batch.push(entry);
    }
    if !batch.is_empty() {
        chunks.push(Request::ImportList {
            allow,
            entries: batch,
            seconds,
        });
    }
    Ok(chunks)
}

fn print_value(value: &Value, compact_json: bool) -> Result<()> {
    if compact_json {
        println!("{value}");
    } else if let Value::String(message) = value {
        println!("{message}");
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

fn dispatch(command: Command) -> Result<(Request, Option<&'static str>)> {
    use Command::*;
    let req = match command {
        Status => Request::Status,
        TrafficInfo => Request::TrafficInfo,
        Logs { lines } => Request::ServiceLog { limit: lines },
        Debug { state } => Request::SetDebug { enabled: state },
        Snapshot { limit } => Request::Snapshot {
            history_limit: limit,
        },
        Mode { mode } => Request::SetMode { mode },
        ResetProtocol { protocol } => Request::ResetProtocol { index: protocol },
        TestPattern {
            protocol,
            path,
            pattern,
            sample,
        } => Request::TestPattern {
            index: protocol,
            path,
            pattern,
            sample,
        },
        Lists => Request::Lists,
        Sync => Request::Sync,
        Blocked => Request::Blocked,
        History {
            limit,
            offset,
            protocol,
            decision,
        } => Request::History {
            limit,
            offset,
            protocol,
            decision,
        },
        Unblock { ip } => Request::Unblock { ip },
        UnblockAll => Request::UnblockAll,
        ClearHistory => Request::ClearHistory,
        SetGeneral {
            poll_secs,
            retention_secs,
        } => Request::UpdateGeneral {
            poll_secs,
            retention_secs,
        },
        Central(self::CentralCmd::Status) => return Ok((Request::Status, Some("central"))),
        Central(self::CentralCmd::Sync) => Request::CentralSyncNow,
        Discover { apply: true } => Request::DiscoverServices { apply: true },
        Central(self::CentralCmd::Config {
            enable,
            disable,
            url,
            token,
            name,
            sync_secs,
            pull_settings,
            pull_lists,
            push_events,
            share_bans,
        }) => {
            let defaults = crate::config::CentralConfig::default();
            let enabled = if enable {
                true
            } else if disable {
                false
            } else {
                url.is_some()
            };
            Request::ConfigureCentral {
                enabled,
                url: url.unwrap_or_default(),
                token,
                agent_name: name,
                sync_secs: sync_secs.unwrap_or(defaults.sync_secs),
                pull_settings: pull_settings.unwrap_or(defaults.pull_settings),
                pull_lists: pull_lists.unwrap_or(defaults.pull_lists),
                push_events: push_events.unwrap_or(defaults.push_events),
                share_bans: share_bans.unwrap_or(defaults.share_bans),
            }
        }
        Allow(self::Allow::List) => return Ok((Request::Lists, Some("allow"))),
        Deny(self::Deny::List) => return Ok((Request::Lists, Some("deny"))),
        Allow(self::Allow::Add { network }) => Request::Change {
            allow: true,
            add: true,
            value: network.to_string(),
            seconds: None,
        },
        Allow(self::Allow::Remove { network }) => Request::Change {
            allow: true,
            add: false,
            value: network.to_string(),
            seconds: None,
        },
        Deny(self::Deny::Remove { ip }) => Request::Change {
            allow: false,
            add: false,
            value: ip.to_string(),
            seconds: None,
        },
        Block(b) | Deny(self::Deny::Add(b)) => Request::Change {
            allow: false,
            add: true,
            value: b.ip.to_string(),
            seconds: b.seconds,
        },
        _ => anyhow::bail!("local command requires local execution"),
    };
    Ok((req, None))
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    use Command::*;
    let is_logs_cmd = matches!(cli.command, Logs { .. });
    let (req, section) = match cli.command {
        FirewallAudit => {
            let (inbound, outbound) = crate::firewall::WindowsFirewall::new()?.audit_details()?;
            let all_ips: std::collections::BTreeSet<IpAddr> =
                inbound.union(&outbound).copied().collect();
            println!(
                "{}",
                serde_json::json!({
                    "managed_rules": inbound.len() + outbound.len(),
                    "inbound_count": inbound.len(),
                    "outbound_count": outbound.len(),
                    "addresses": all_ips,
                })
            );
            return Ok(());
        }
        TrafficProbe => {
            return crate::local(
                if cli.json {
                    "traffic-probe-json"
                } else {
                    "traffic-probe"
                },
                PathBuf::new(),
                vec![],
            );
        }
        Init { path, force } => {
            return crate::local(if force { "init-force" } else { "init" }, path, vec![]);
        }
        Check { config } => return crate::local("check", config, vec![]),
        Console { config, debug } => {
            return crate::local(
                if debug { "console-debug" } else { "console" },
                config,
                vec![],
            );
        }
        Service { config } => return crate::local("service", config, vec![]),
        Svc(sub) => {
            return match sub {
                self::Svc::Bootstrap { config } => crate::bootstrap_service(config),
                self::Svc::Install {
                    config,
                    manual,
                    no_start,
                    server_url,
                    server_token,
                    agent_name,
                } => crate::svc_install(
                    config,
                    manual,
                    false,
                    !no_start,
                    server_url,
                    server_token,
                    agent_name,
                ),
                self::Svc::Reinstall {
                    config,
                    manual,
                    no_start,
                    server_url,
                    server_token,
                    agent_name,
                } => crate::svc_install(
                    config,
                    manual,
                    true,
                    !no_start,
                    server_url,
                    server_token,
                    agent_name,
                ),
                self::Svc::Uninstall => crate::local("svc-uninstall", PathBuf::new(), vec![]),
                self::Svc::Start => crate::local("svc-start", PathBuf::new(), vec![]),
                self::Svc::Stop => crate::local("svc-stop", PathBuf::new(), vec![]),
                self::Svc::Restart => crate::local("svc-restart", PathBuf::new(), vec![]),
                self::Svc::Status => crate::local(
                    if cli.json {
                        "svc-status-json"
                    } else {
                        "svc-status"
                    },
                    PathBuf::new(),
                    vec![],
                ),
            };
        }
        Replay { config, files } => return crate::local("replay", config, files),
        Probe { all, sample } => {
            if let Some(n) = sample {
                #[cfg(windows)]
                {
                    let rows = crate::events::sample_channels(all, n);
                    if cli.json {
                        println!("{}", Value::Array(rows));
                    } else {
                        println!(
                            "{:<42} {:<18} {:>8} {:>8}",
                            "Channel", "State", "Scanned", "Matched"
                        );
                        for row in rows {
                            let number = |key: &str| {
                                row[key]
                                    .as_u64()
                                    .map(|v| v.to_string())
                                    .unwrap_or_else(|| "-".into())
                            };
                            println!(
                                "{:<42} {:<18} {:>8} {:>8}",
                                row["channel"].as_str().unwrap_or_default(),
                                row["state"].as_str().unwrap_or_default(),
                                number("scanned"),
                                number("matched")
                            );
                        }
                    }
                    return Ok(());
                }
                #[cfg(not(windows))]
                anyhow::bail!("Windows Event Log required for {n} samples");
            }
            let cmd = match (all, cli.json) {
                (false, false) => "probe",
                (false, true) => "probe-json",
                (true, false) => "probe-all",
                (true, true) => "probe-all-json",
            };
            return crate::local(cmd, PathBuf::new(), vec![]);
        }
        Discover { apply: false } => {
            return crate::local(
                if cli.json { "discover-json" } else { "discover" },
                PathBuf::new(),
                vec![],
            );
        }
        ImportList {
            list,
            file,
            seconds,
        } => {
            let allow = list.is_allow();
            ensure!(
                seconds.is_none() || !allow,
                "--seconds is only supported for deny list imports"
            );
            let raw = std::fs::read_to_string(&file)
                .with_context(|| format!("read import file {}", file.display()))?;
            let entries = parse_import_entries(&raw);
            let chunks = chunk_import_requests(allow, entries, seconds)?;
            let value = if chunks.len() == 1 {
                crate::ipc::request(&chunks[0])?
            } else {
                let mut total_added: u64 = 0;
                let mut total_invalid: Vec<Value> = Vec::new();
                let mut last_resp = Value::Null;
                for req in chunks {
                    let resp = crate::ipc::request(&req)?;
                    total_added += resp["added"].as_u64().unwrap_or(0);
                    if let Some(arr) = resp["invalid"].as_array() {
                        for item in arr {
                            if total_invalid.len() < 50 {
                                total_invalid.push(item.clone());
                            }
                        }
                    }
                    last_resp = resp;
                }
                json!({
                    "added": total_added,
                    "invalid": total_invalid,
                    "mode": last_resp["mode"],
                    "desired_count": last_resp["desired_count"],
                    "synchronized": last_resp["synchronized"],
                })
            };
            return print_value(&value, cli.json);
        }
        cmd => dispatch(cmd)?,
    };
    let response = crate::ipc::request(&req)?;
    if is_logs_cmd && !cli.json {
        if let Some(lines) = response.get("lines").and_then(Value::as_array) {
            for line in lines {
                if let Some(s) = line.as_str() {
                    println!("{s}");
                }
            }
        }
        return Ok(());
    }
    let value = match section {
        Some(key) => response
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("missing {key} in service response"))?,
        None => &response,
    };
    print_value(value, cli.json)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &str) -> Cli {
        Cli::try_parse_from(std::iter::once("guard").chain(args.split_whitespace())).unwrap()
    }
    #[test]
    fn probe_bounds() {
        assert!(matches!(
            parse("probe --sample 1").command,
            Command::Probe {
                all: false,
                sample: Some(1)
            }
        ));
        assert!(matches!(
            parse("probe --all --sample 1000 --json").command,
            Command::Probe {
                all: true,
                sample: Some(1000)
            }
        ));
        for n in ["0", "1001", "bad"] {
            assert!(Cli::try_parse_from(["guard", "probe", "--sample", n]).is_err());
        }
    }
    #[test]
    fn clap_contract() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        assert!(
            matches!(parse("replay x.toml a.xml b.xml").command,Command::Replay{files,..} if files.len()==2)
        );
        assert!(parse("deny list --json").json);
        assert_eq!(
            dispatch(parse("allow list").command).unwrap(),
            (Request::Lists, Some("allow"))
        );
    }
    #[test]
    fn timed_block_alias() {
        let a = dispatch(parse("block 2001:db8::1 --seconds 60").command).unwrap();
        let b = dispatch(parse("deny add 2001:db8::1 --seconds 60").command).unwrap();
        assert_eq!(a, b);
        let wire = serde_json::to_string(&a.0).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&wire).unwrap(), a.0);
    }
    #[test]
    fn new_cli_commands_parse_and_dispatch() {
        assert!(matches!(
            parse("init C:\\Guard\\guard.toml --force").command,
            Command::Init { force: true, .. }
        ));
        assert!(matches!(
            parse("init").command,
            Command::Init { force: false, .. }
        ));
        assert!(matches!(
            parse("probe").command,
            Command::Probe {
                all: false,
                sample: None
            }
        ));
        assert!(matches!(
            parse("probe --all").command,
            Command::Probe {
                all: true,
                sample: None
            }
        ));
        assert_eq!(
            dispatch(parse("mode enforce").command).unwrap(),
            (
                Request::SetMode {
                    mode: "enforce".into()
                },
                None
            )
        );
        assert_eq!(
            dispatch(parse("mode CLEANUP").command).unwrap(),
            (
                Request::SetMode {
                    mode: "cleanup".into()
                },
                None
            )
        );
        assert_eq!(
            dispatch(parse("snapshot --limit 100").command).unwrap(),
            (Request::Snapshot { history_limit: 100 }, None)
        );
        assert_eq!(
            dispatch(parse("reset-protocol rdp").command).unwrap(),
            (Request::ResetProtocol { index: 0 }, None)
        );
        assert_eq!(
            dispatch(parse("reset-protocol openssh").command).unwrap(),
            (Request::ResetProtocol { index: 9 }, None)
        );
        assert_eq!(
            dispatch(parse("reset-protocol 12").command).unwrap(),
            (Request::ResetProtocol { index: 12 }, None)
        );
        assert_eq!(
            dispatch(parse("reset-protocol rdwebaccess").command).unwrap(),
            (Request::ResetProtocol { index: 11 }, None)
        );
        let tp = Cli::try_parse_from([
            "guard",
            "test-pattern",
            "http",
            "--path",
            r"C:\Logs\iis.log",
            "--pattern",
            r"client=(?P<ip>\S+)",
            "--sample",
            "client=203.0.113.1",
        ])
        .unwrap();
        assert_eq!(
            dispatch(tp.command).unwrap(),
            (
                Request::TestPattern {
                    index: 2,
                    path: Some(r"C:\Logs\iis.log".into()),
                    pattern: Some(r"client=(?P<ip>\S+)".into()),
                    sample: Some("client=203.0.113.1".into()),
                },
                None
            )
        );
        assert_eq!(
            dispatch(parse("unblock-all").command).unwrap(),
            (Request::UnblockAll, None)
        );
        assert_eq!(
            dispatch(parse("clear-history").command).unwrap(),
            (Request::ClearHistory, None)
        );
        assert_eq!(
            dispatch(parse("set-general --poll-secs 5 --retention-secs 86400").command).unwrap(),
            (
                Request::UpdateGeneral {
                    poll_secs: 5,
                    retention_secs: 86_400,
                },
                None
            )
        );
        assert_eq!(
            dispatch(
                parse("history --limit 50 --offset 100 --protocol rdwebaccess --decision would_block")
                    .command
            )
            .unwrap(),
            (
                Request::History {
                    limit: 50,
                    offset: 100,
                    protocol: Some("rdweb".into()),
                    decision: Some("would_block".into()),
                },
                None
            )
        );
        assert!(matches!(
            parse("import-list deny blocklist.csv --seconds 3600").command,
            Command::ImportList {
                list: ListKind::Deny,
                seconds: Some(3600),
                ..
            }
        ));
        assert!(matches!(
            parse("import-list allow trusted.txt").command,
            Command::ImportList {
                list: ListKind::Allow,
                seconds: None,
                ..
            }
        ));
    }

    #[test]
    fn import_list_parsing_and_chunking() {
        let csv = "\u{feff}# header comment\n\n  ; another comment\n\"192.0.2.1\",brute force\n'203.0.113.0/24',office\n 198.51.100.7 \n\"#commented-in-quotes\",x\n";
        let entries = parse_import_entries(csv);
        assert_eq!(entries, vec!["192.0.2.1", "203.0.113.0/24", "198.51.100.7"]);

        // Allow + seconds is rejected.
        assert!(chunk_import_requests(true, entries.clone(), Some(60)).is_err());

        // Small list stays in one request.
        let single = chunk_import_requests(false, entries, Some(600)).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(
            single[0],
            Request::ImportList {
                allow: false,
                entries: vec![
                    "192.0.2.1".into(),
                    "203.0.113.0/24".into(),
                    "198.51.100.7".into()
                ],
                seconds: Some(600),
            }
        );

        // Large list splits into IPC-safe chunks under 4096 bytes each.
        let many: Vec<String> = (1..=400).map(|i| format!("198.51.100.{}", i % 250 + 1)).collect();
        let chunks = chunk_import_requests(false, many, None).unwrap();
        assert!(chunks.len() > 1);
        let mut total = 0;
        for req in &chunks {
            assert!(serde_json::to_vec(req).unwrap().len() <= 4096);
            if let Request::ImportList { entries, .. } = req {
                total += entries.len();
            }
        }
        assert_eq!(total, 400);
    }
    #[test]
    fn service_management_subcommands_parse() {
        assert!(matches!(
            parse("svc bootstrap C:\\Guard\\guard.toml").command,
            Command::Svc(Svc::Bootstrap { config }) if config == std::path::Path::new(r"C:\Guard\guard.toml")
        ));
        assert!(matches!(
            parse("svc install C:\\Guard\\guard.toml").command,
            Command::Svc(Svc::Install { manual: false, .. })
        ));
        assert!(matches!(
            parse("svc install C:\\Guard\\guard.toml --manual --no-start").command,
            Command::Svc(Svc::Install {
                manual: true,
                no_start: true,
                ..
            })
        ));
        assert!(matches!(
            parse("svc install C:\\Guard\\guard.toml --server-url https://guard.example.com --server-token tok123 --agent-name edge-01").command,
            Command::Svc(Svc::Install {
                server_url: Some(ref u),
                server_token: Some(ref t),
                agent_name: Some(ref n),
                ..
            }) if u == "https://guard.example.com" && t == "tok123" && n == "edge-01"
        ));
        assert!(matches!(
            parse("svc reinstall C:\\Guard\\guard.toml").command,
            Command::Svc(Svc::Reinstall {
                manual: false,
                no_start: false,
                ..
            })
        ));
        assert!(matches!(
            parse("svc reinstall C:\\Guard\\guard.toml --manual --no-start --server-url https://guard.example.com --server-token tok123").command,
            Command::Svc(Svc::Reinstall {
                manual: true,
                no_start: true,
                server_url: Some(ref u),
                server_token: Some(ref t),
                agent_name: None,
                ..
            }) if u == "https://guard.example.com" && t == "tok123"
        ));
        assert!(matches!(
            parse("daemon uninstall").command,
            Command::Svc(Svc::Uninstall)
        ));
        assert!(matches!(
            parse("svc start").command,
            Command::Svc(Svc::Start)
        ));
        assert!(matches!(
            parse("svc stop").command,
            Command::Svc(Svc::Stop)
        ));
        assert!(matches!(
            parse("svc restart").command,
            Command::Svc(Svc::Restart)
        ));
        assert!(matches!(
            parse("svc status --json").command,
            Command::Svc(Svc::Status)
        ));
        // Existing SCM invocation remains backwards-compatible.
        assert!(matches!(
            parse("service C:\\Guard\\guard.toml").command,
            Command::Service { .. }
        ));
    }
    #[test]
    fn central_subcommands_parse_and_dispatch() {
        assert_eq!(
            dispatch(parse("central status").command).unwrap(),
            (Request::Status, Some("central"))
        );
        assert_eq!(
            dispatch(parse("central sync").command).unwrap(),
            (Request::CentralSyncNow, None)
        );
        assert_eq!(
            dispatch(
                parse(
                    "central config --enable --url https://guard.example.com:8443 --token secret123 --name srv-01 --sync-secs 45 --pull-settings false --pull-lists true --push-events true --share-bans true"
                )
                .command
            )
            .unwrap(),
            (
                Request::ConfigureCentral {
                    enabled: true,
                    url: "https://guard.example.com:8443".into(),
                    token: Some("secret123".into()),
                    agent_name: Some("srv-01".into()),
                    sync_secs: 45,
                    pull_settings: false,
                    pull_lists: true,
                    push_events: true,
                    share_bans: true,
                },
                None
            )
        );
        assert_eq!(
            dispatch(parse("central config --disable").command).unwrap(),
            (
                Request::ConfigureCentral {
                    enabled: false,
                    url: String::new(),
                    token: None,
                    agent_name: None,
                    sync_secs: 30,
                    pull_settings: true,
                    pull_lists: true,
                    push_events: true,
                    share_bans: true,
                },
                None
            )
        );
        assert!(matches!(
            parse("discover").command,
            Command::Discover { apply: false }
        ));
        assert!(parse("discover --json").json);
        let apply_req = dispatch(parse("discover --apply").command).unwrap();
        assert_eq!(apply_req, (Request::DiscoverServices { apply: true }, None));
        let wire = serde_json::to_string(&apply_req.0).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&wire).unwrap(), apply_req.0);

        let ti_req = dispatch(parse("traffic-info").command).unwrap();
        assert_eq!(ti_req, (Request::TrafficInfo, None));
        let wire_ti = serde_json::to_string(&ti_req.0).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&wire_ti).unwrap(), ti_req.0);

        // Logs, Debug, TrafficProbe, Console --debug
        let logs_default = dispatch(parse("logs").command).unwrap();
        assert_eq!(logs_default, (Request::ServiceLog { limit: 100 }, None));
        let logs_custom = dispatch(parse("logs --lines 250").command).unwrap();
        assert_eq!(logs_custom, (Request::ServiceLog { limit: 250 }, None));
        let wire_logs = serde_json::to_string(&logs_custom.0).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&wire_logs).unwrap(), logs_custom.0);

        let dbg_on = dispatch(parse("debug on").command).unwrap();
        assert_eq!(dbg_on, (Request::SetDebug { enabled: true }, None));
        let dbg_off = dispatch(parse("debug OFF").command).unwrap();
        assert_eq!(dbg_off, (Request::SetDebug { enabled: false }, None));
        let wire_dbg = serde_json::to_string(&dbg_on.0).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&wire_dbg).unwrap(), dbg_on.0);

        assert!(matches!(parse("traffic-probe").command, Command::TrafficProbe));
        assert!(parse("traffic-probe --json").json);
        assert!(matches!(
            parse("console guard.toml").command,
            Command::Console { debug: false, .. }
        ));
        assert!(matches!(
            parse("console guard.toml --debug").command,
            Command::Console { debug: true, .. }
        ));
    }

    #[test]
    fn rejects_invalid_commands() {
        for cmd in [
            "central config --enable --disable",
            "central config --enable --sync-secs 4",
            "central config --enable --sync-secs 3601",
            "history --limit 0",
            "history --limit 1001",
            "history --protocol invalid",
            "history --decision bogus",
            "logs --lines 0",
            "logs --lines 1001",
            "debug maybe",
            "snapshot --limit 0",
            "snapshot --limit 1001",
            "mode invalid",
            "reset-protocol 14",
            "reset-protocol unknown",
            "test-pattern 99",
            "block 192.0.2.1 --seconds 0",
            "deny add 192.0.2.0/24",
            "allow add invalid",
            "unblock invalid",
            "import-list invalid ips.txt",
            "import-list deny ips.txt --seconds 0",
            "set-general --poll-secs 0 --retention-secs 3900",
            "set-general --poll-secs 61 --retention-secs 3900",
            "set-general --poll-secs 5 --retention-secs 0",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("guard").chain(cmd.split_whitespace()))
                    .is_err(),
                "expected failure for: {cmd}"
            );
        }
    }
}
