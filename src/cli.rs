pub use crate::request::Request;
use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::Value;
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

#[derive(Subcommand)]
enum Command {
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
    /// Check read access to Windows Security events.
    Probe,
    /// Run under Windows Service Control Manager.
    Service { config: PathBuf },
    /// Run in the foreground.
    Console {
        #[arg(default_value = "guard.toml")]
        config: PathBuf,
    },
    /// Inspect owned Windows Firewall rules without making changes.
    #[cfg(windows)]
    FirewallAudit,
    /// Show service state and mode.
    Status,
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
    /// Show current blocking decisions.
    Blocked,
    /// Request immediate synchronization under the configured policy.
    Sync,
    /// Show recent decisions.
    History {
        #[arg(long,default_value_t=25,value_parser=clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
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
fn dispatch(command: Command) -> Result<(Request, Option<&'static str>)> {
    use Command::*;
    let req = match command {
        Status => Request::Status,
        Lists => Request::Lists,
        Sync => Request::Sync,
        Blocked => Request::Blocked,
        History { limit } => Request::History { limit },
        Unblock { ip } => Request::Unblock { ip },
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
    let (req, section) = match cli.command {
        #[cfg(windows)]
        FirewallAudit => {
            let ips = crate::firewall::WindowsFirewall::new()?.inventory()?;
            println!(
                "{}",
                serde_json::json!({"managed_rules":ips.len(),"addresses":ips})
            );
            return Ok(());
        }
        Check { config } => return crate::local("check", config, vec![]),
        Console { config } => return crate::local("console", config, vec![]),
        Service { config } => return crate::local("service", config, vec![]),
        Replay { config, files } => return crate::local("replay", config, files),
        Probe => return crate::local("probe", PathBuf::new(), vec![]),
        cmd => dispatch(cmd)?,
    };
    let response = crate::ipc::request(&req)?;
    let value = match section {
        Some(key) => response
            .get(key)
            .ok_or_else(|| anyhow::anyhow!("missing {key} in service response"))?,
        None => &response,
    };
    if cli.json {
        println!("{value}");
    } else if let Value::String(message) = value {
        println!("{message}");
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &str) -> Cli {
        Cli::try_parse_from(std::iter::once("guard").chain(args.split_whitespace())).unwrap()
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
    fn rejects_invalid_commands() {
        for cmd in [
            "history --limit 0",
            "history --limit 1001",
            "block 192.0.2.1 --seconds 0",
            "deny add 192.0.2.0/24",
            "allow add invalid",
            "unblock invalid",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("guard").chain(cmd.split_whitespace()))
                    .is_err()
            );
        }
    }
}
