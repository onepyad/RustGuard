use anyhow::{Context, Result};
use guard_core::{Decision, Engine, Network, Policy, Protocol, Rule};
use std::path::Path;
mod cli;
mod collectors;
mod config;
#[cfg(windows)]
mod control;
mod events;
#[cfg(windows)]
mod firewall;
mod ipc;
mod lists;
mod log_web;
mod request;
#[cfg(windows)]
mod service;
mod storage;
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
        db.prune(since)?;
        let mut trusted = cfg.trusted;
        trusted.extend(db.lists(now)?.allow);
        let mut engine = Engine::new(cfg.policy, trusted);
        let mut last = 0;
        for (at, ip, proto, until) in db.recover(since)? {
            last = last.max(at.min(now));
            if let Some(deadline) = until {
                engine.advance(last).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                engine.restore_ban(ip, deadline);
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
            retention: cfg.retention_secs,
        })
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
            .failure(at, protocol, ip)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        anyhow::ensure!(
            self.db.record(ev.record, at, ip, protocol, decision)?,
            "concurrent observer on same database"
        );
        Ok(Some(decision))
    }

    fn idle(&mut self, now: u64) -> Result<()> {
        self.last = self.last.max(now);
        self.engine
            .advance(self.last)
            .map_err(|e| anyhow::anyhow!("{e:?}"))
    }
}

fn main() -> Result<()> {
    cli::run()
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
        #[cfg(windows)]
        Some("probe") => {
            events::poll(None, 1).map_err(anyhow::Error::msg)?;
            println!("Security log readable");
        }
        #[cfg(windows)]
        Some("service") => {
            anyhow::ensure!(path.is_absolute(), "absolute configuration path required");
            service::dispatch(path)?;
        }
        #[cfg(windows)]
        Some("console") => service::console(&path)?,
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
        m.idle(3703)?;
        assert!(m.engine.blocked().is_empty());
        Ok(())
    }
}
