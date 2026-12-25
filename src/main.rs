use anyhow::{Context, Result};
use guard_core::{Decision, Engine, Network, Policy, Protocol, Rule};
use std::path::Path;
mod actions;
mod central;
mod sync_health;
mod time_sync;
mod cli;
mod collectors;
mod config;
mod control;
mod diagnostics;
mod discover;
mod events;
mod firewall;
mod geoip;
mod ipc;
mod lists;
mod log_web;
mod request;
mod service;
mod service_update;
mod storage;
mod traffic;
#[cfg(windows)]
mod wfp;
use config::Config;
use storage::Store;

fn load(path: &Path) -> Result<Config> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Config::parse(&raw).map_err(anyhow::Error::msg)
}

struct Monitor {
    db: Store,
    engine: Engine,
    last: u64,
    pending_filters: std::collections::BTreeMap<std::net::IpAddr, std::time::Instant>,
    retention: u64,
}

impl Monitor {
    #[cfg(test)]
    fn baseline(db: &mut Store, latest: u64) -> Result<()> {
        match db.cursor()? {
            None => db.checkpoint(latest)?,
            Some(id) if id > latest => db.checkpoint(0)?,
            _ => {}
        }
        Ok(())
    }

    fn restore(mut db: Store, cfg: Config, now: u64) -> Result<Self> {
        db.init_lists()?;
        let since = now.saturating_sub(cfg.retention_secs);
        db.prune(since, now)?;
        let mut trusted = cfg.trusted;
        trusted.extend(db.lists(now)?.allow);
        if cfg.central.enabled && cfg.central.pull_lists {
            // Expiry uses the persisted centre clock in Control, including immediately after restart.
            trusted.extend(db.central_lists(0)?.allow);
        }
        let mut engine = Engine::new(cfg.policy, trusted);
        engine.set_blocking_rules(cfg.blocking_rules);
        for (&p, setting) in &cfg.modules {
            let nets = setting.parsed_exclusions().map_err(anyhow::Error::msg)?;
            engine.set_protocol_trusted(p, nets);
        }
        let mut last = 0;
        for (at, ip, proto, until) in db.recover(since, now)? {
            last = last.max(at.min(now));
            if let Some(deadline) = until {
                engine.advance(last).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                engine.restore_ban_with_protocol(ip, deadline, Some(proto));
                continue;
            }
            engine
                .failure(last, proto, ip)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        }
        Ok(Self {
            db,
            engine,
            last,
            pending_filters: Default::default(),
            retention: cfg.retention_secs,
        })
    }

    fn track_decision(&mut self, ip: std::net::IpAddr, d: Decision) {
        if matches!(d, Decision::BlockUntil(_)) && self.pending_filters.len() < 100_000 {
            self.pending_filters
                .entry(ip)
                .or_insert_with(std::time::Instant::now);
        }
    }

    fn process(&mut self, ev: events::Event, now: u64) -> Result<Option<Decision>> {
        self.receive(Protocol::Rdp, ev, now)
    }
    fn receive(
        &mut self,
        protocol: Protocol,
        ev: events::Event,
        now: u64,
    ) -> Result<Option<Decision>> {
        if self
            .db
            .cursor_for(protocol)?
            .is_some_and(|id| ev.record <= id)
        {
            return Ok(None);
        }
        let Some(ip) = ev
            .ip
            .filter(|_| ev.at >= now.saturating_sub(self.retention))
        else {
            self.db.checkpoint_for(protocol, ev.record)?;
            return Ok(None);
        };
        let at = self.last.max(ev.at.min(now));
        let ip = guard_core::normalize(ip);

        self.last = at;
        let decision = self
            .engine
            .failure_with_user(at, protocol, ip, ev.username.as_deref())
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        self.track_decision(ip, decision);
        let recorded = match ev.username.as_deref() {
            Some(user) => self.db.record_stream_with_user(
                storage::label(protocol),
                ev.record,
                at,
                ip,
                protocol,
                decision,
                Some(user),
            )?,
            None => self.db.record(ev.record, at, ip, protocol, decision)?,
        };
        anyhow::ensure!(recorded, "concurrent observer on same database");
        Ok(Some(decision))
    }

    fn idle(&mut self, now: u64) -> Result<()> {
        self.last = self.last.max(now);
        let expired: Vec<(std::net::IpAddr, Option<Protocol>)> = self
            .engine
            .ban_details()
            .iter()
            .filter(|(_, info)| info.until <= self.last)
            .map(|(&ip, info)| (ip, info.protocol))
            .collect();
        self.engine
            .advance(self.last)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        for (ip, proto) in expired {
            let _ = self.db.record_unblock(self.last, ip, proto, "expired");
        }
        Ok(())
    }
}

fn main() -> Result<()> {
    cli::run()
}
fn init_config(path: &Path, force: bool) -> Result<()> {
    anyhow::ensure!(
        !path.exists() || force,
        "{} already exists (pass --force to overwrite)",
        path.display()
    );
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    std::fs::write(path, config::default_toml())
        .with_context(|| format!("write {}", path.display()))?;
    println!("Wrote starter configuration to {}", path.display());
    println!("Next steps:");
    println!("  1. Review trusted networks and protocols in {}", path.display());
    println!("  2. Validate: guard-core check {}", path.display());
    println!("  3. Run in foreground: guard-core console {}", path.display());
    println!(
        "  4. Install Windows service: guard-core svc install <absolute-path-to-guard.toml>"
    );
    Ok(())
}

fn run_probe(all: bool, json_output: bool) -> Result<()> {
    if all {
        let results = events::probe_all_channels();
        if json_output {
            let items: Vec<_> = results
                .into_iter()
                .map(|(channel, res)| match res {
                    Ok(()) => serde_json::json!({"channel": channel, "ok": true, "error": serde_json::Value::Null}),
                    Err(err) => serde_json::json!({"channel": channel, "ok": false, "error": err}),
                })
                .collect();
            println!("{}", serde_json::Value::Array(items));
        } else {
            for (channel, res) in results {
                match res {
                    Ok(()) => println!("[OK]  {channel}"),
                    Err(err) => println!("[ERR] {channel}: {err}"),
                }
            }
        }
        return Ok(());
    }
    let sec = events::poll(None, 1);
    let nla = events::poll_rdp_nla(None, 1);
    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "security": match &sec {
                    Ok(_) => serde_json::json!({"ok": true, "error": serde_json::Value::Null}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                },
                "rdp_nla": match &nla {
                    Ok(_) => serde_json::json!({"ok": true, "error": serde_json::Value::Null}),
                    Err(e) => serde_json::json!({"ok": false, "error": e}),
                }
            })
        );
    } else {
        match &sec {
            Ok(_) => println!("Security log readable"),
            Err(e) => println!("Security log unavailable: {e}"),
        }
        match &nla {
            Ok(_) => println!("RDP NLA (RdpCoreTS/Operational) readable"),
            Err(e) => println!("RDP NLA (RdpCoreTS/Operational) unavailable: {e}"),
        }
    }
    if let (Err(sec_err), Err(nla_err)) = (sec, nla) {
        anyhow::bail!("Security: {sec_err}; RDP NLA: {nla_err}");
    }
    Ok(())
}

fn run_discover(json_output: bool) -> Result<()> {
    let detected = discover::detect_system_services();
    if json_output {
        println!("{}", serde_json::json!({ "detected": detected }));
    } else if detected.is_empty() {
        println!("No supported Windows services detected.");
    } else {
        println!("Detected Windows services ({}):", detected.len());
        for item in &detected {
            match &item.path {
                Some(path) => println!(
                    "  [{:2}] {:<8} {} ({})",
                    item.index, item.protocol, item.reason, path
                ),
                None => println!(
                    "  [{:2}] {:<8} {} (Windows Event Log)",
                    item.index, item.protocol, item.reason
                ),
            }
        }
    }
    Ok(())
}

fn run_traffic_probe(json_output: bool) -> Result<()> {
    let summary = traffic::probe_summary();
    if json_output {
        println!("{summary}");
        return Ok(());
    }
    let avail = summary["npcap_available"].as_bool().unwrap_or(false);
    let rdp_port = summary["rdp_detected_port"].as_u64().unwrap_or(3389);
    println!("RDP detected port: {rdp_port}");
    if avail {
        let path = summary["npcap_path"].as_str().unwrap_or("<unknown>");
        println!("Npcap/WinPcap: available ({path})");
    } else {
        println!("Npcap/WinPcap: unavailable");
    }
    if let Some(err) = summary["npcap_error"].as_str() {
        println!("Npcap error: {err}");
    }
    if let Some(ifaces) = summary["npcap_interfaces"].as_array() {
        println!("Npcap interfaces ({}):", ifaces.len());
        for (idx, item) in ifaces.iter().enumerate() {
            let name = item["name"].as_str().unwrap_or("");
            let desc = item["description"].as_str().unwrap_or("");
            if desc.is_empty() {
                println!("  [{idx}] {name}");
            } else {
                println!("  [{idx}] {desc} ({name})");
            }
        }
    }
    Ok(())
}

/// Never register LocalSystem to run out of a removable or user-writable ZIP directory.
fn bootstrap_service(config: std::path::PathBuf) -> Result<()> {
    let source = std::env::current_exe()?;
    let dir = std::path::PathBuf::from(
        std::env::var_os("ProgramFiles").context("ProgramFiles is unavailable")?,
    )
    .join("RustGuard");
    std::fs::create_dir_all(&dir)?;
    let core = dir.join("guard-core.exe");
    if source == core {
        return svc_install(config, false, false, true, None, None, None);
    }
    std::fs::copy(&source, &core)?;
    let status = std::process::Command::new(core)
        .args(["svc", "install"])
        .arg(config)
        .status()?;
    anyhow::ensure!(
        status.success(),
        "GuardObserver installation failed: {status}"
    );
    Ok(())
}

fn svc_install(
    path: std::path::PathBuf,
    manual: bool,
    reinstall: bool,
    auto_start: bool,
    server_url: Option<String>,
    server_token: Option<String>,
    agent_name: Option<String>,
) -> Result<()> {
    let start_mode = if manual { "manual" } else { "auto" };
    service::install_or_reinstall(
        &path,
        start_mode,
        reinstall,
        auto_start,
        server_url.as_deref(),
        server_token.as_deref(),
        agent_name.as_deref(),
    )?;
    let verb = if reinstall { "Reinstalled" } else { "Installed" };
    let started = if auto_start { ", started" } else { "" };
    println!(
        "{verb} GuardObserver Windows service (start={start_mode}{started}, config={})",
        path.display()
    );
    Ok(())
}

fn local(command: &str, path: std::path::PathBuf, files: Vec<std::path::PathBuf>) -> Result<()> {
    match Some(command) {
        Some("check") => {
            let cfg = load(&path)?;
            println!(
                "OK firewall={:?}, poll={}s, database={}",
                cfg.firewall,
                cfg.poll_secs,
                cfg.database.display()
            );
        }
        Some("init") => init_config(&path, false)?,
        Some("init-force") => init_config(&path, true)?,
        Some("replay") => {
            let cfg = load(&path)?;
            let mut m = Monitor::restore(Store::open(Path::new(":memory:"))?, cfg, 0)?;
            let mut n = 0;
            for file in files {
                let ev =
                    events::parse(&std::fs::read_to_string(file)?).map_err(anyhow::Error::msg)?;
                let now = ev.at;
                if let Some(decision) = m.process(ev, now)? {
                    println!("{decision:?}");
                    n += 1;
                }
                m.idle(now)?;
            }
            println!("observed={n} simulated_blocks={}", m.engine.blocked().len());
        }
        Some("probe") => run_probe(false, false)?,
        Some("probe-json") => run_probe(false, true)?,
        Some("probe-all") => run_probe(true, false)?,
        Some("probe-all-json") => run_probe(true, true)?,
        Some("discover") => run_discover(false)?,
        Some("discover-json") => run_discover(true)?,
        Some("service") => {
            anyhow::ensure!(path.is_absolute(), "absolute configuration path required");
            service::dispatch(path)?;
        }
        Some("console") => service::console(&path, false)?,
        Some("console-debug") => service::console(&path, true)?,
        Some("traffic-probe") => run_traffic_probe(false)?,
        Some("traffic-probe-json") => run_traffic_probe(true)?,
        Some("svc-uninstall") => {
            service::uninstall()?;
            println!("Uninstalled GuardObserver Windows service");
        }
        Some("svc-start") => {
            service::start_service()?;
            println!("GuardObserver service started");
        }
        Some("svc-stop") => {
            service::stop_service()?;
            println!("GuardObserver service stopped");
        }
        Some("svc-restart") => {
            service::restart_service()?;
            println!("GuardObserver service restarted");
        }
        Some("svc-status") => {
            let status = service::query_service_status()?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Some("svc-status-json") => {
            let status = service::query_service_status()?;
            println!("{status}");
        }
        _ => anyhow::bail!("unsupported command"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(record: u64) -> events::Event {
        events::Event {
            record,
            at: 100 + record,
            ip: Some("192.0.2.1".parse().unwrap()),
            username: None,
        }
    }
    #[test]
    fn initial_cursor_resume_and_reset() -> Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;
        Monitor::baseline(&mut db, 101)?;
        assert_eq!(db.cursor()?, Some(101));
        Monitor::baseline(&mut db, 202)?;
        assert_eq!(db.cursor()?, Some(101));
        Monitor::baseline(&mut db, 3)?;
        assert_eq!(db.cursor()?, Some(0));
        Ok(())
    }
    #[test]
    fn unrelated_records_do_not_count() -> Result<()> {
        let cfg = load(Path::new("guard.example.toml"))?;
        let mut m = Monitor::restore(Store::open(Path::new(":memory:"))?, cfg, 0)?;
        let mut skipped = event(1);
        skipped.ip = None;
        assert_eq!(m.process(skipped, 101)?, None);
        assert_eq!(m.db.cursor()?, Some(1));
        assert_eq!(m.process(event(2), 102)?, Some(Decision::Counted(1)));
        assert_eq!(m.process(event(3), 900000)?, None);
        assert_eq!(m.db.cursor()?, Some(3));
        assert_eq!(m.db.history(0)?.len(), 1);
        Ok(())
    }
    #[test]
    fn shorter_profile_does_not_drop_an_existing_year_ban_on_restart() -> Result<()> {
        let short = load(Path::new("guard.example.toml"))?;
        let mut long = short.clone();
        let rdp = long.modules.get_mut(&Protocol::Rdp).unwrap();
        rdp.window = 3_600;
        rdp.duration = 31_536_000;
        long.rebuild().map_err(anyhow::Error::msg)?;
        assert_eq!(long.retention_secs, 31_536_000);

        let mut m = Monitor::restore(Store::open(Path::new(":memory:"))?, long, 100)?;
        for record in 1..=3 {
            m.process(event(record), 100 + record)?;
        }
        let now = 100 + 30 * 86_400;
        m.db.prune(now - short.retention_secs, now)?;
        let mut m = Monitor::restore(m.db, short.clone(), now)?;
        assert_eq!(m.engine.blocked().len(), 1);
        m.idle(103 + 31_536_000)?;
        assert!(m.engine.blocked().is_empty());
        let m = Monitor::restore(m.db, short, 104 + 31_536_000)?;
        assert!(m.engine.blocked().is_empty());
        Ok(())
    }

    #[test]
    fn restart_and_expiry() -> Result<()> {
        let cfg = load(Path::new("guard.example.toml"))?;
        let mut m = Monitor::restore(Store::open(Path::new(":memory:"))?, cfg.clone(), 100)?;
        m.process(event(1), 101)?;
        m.process(event(2), 102)?;
        let mut m = Monitor::restore(m.db, cfg.clone(), 103)?;
        assert_eq!(m.process(event(2), 103)?, None);
        assert_eq!(m.process(event(3), 103)?, Some(Decision::BlockUntil(3703)));
        let mut m = Monitor::restore(m.db, cfg, 104)?;
        assert_eq!(m.engine.blocked().len(), 1);
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            m.engine.ban_details().get(&ip).and_then(|b| b.protocol),
            Some(Protocol::Rdp)
        );
        m.idle(3703)?;
        assert!(m.engine.blocked().is_empty());
        Ok(())
    }
    #[test]
    fn init_creates_valid_config_and_respects_force() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "rustguard-init-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("nested").join("guard.toml");
        local("init", path.clone(), vec![])?;
        assert!(path.exists());
        assert_eq!(load(&path)?.firewall, config::Mode::Enforce);
        assert!(local("init", path.clone(), vec![]).is_err());
        local("init-force", path.clone(), vec![])?;
        assert_eq!(load(&path)?.firewall, config::Mode::Enforce);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
