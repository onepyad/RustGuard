use crate::{
    Monitor, Network,
    cli::Request,
    config::{Config, Mode},
    firewall::WindowsFirewall,
};
use anyhow::{Result, ensure};
use guard_core::Reconciler;
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::IpAddr};

pub struct Control {
    mode: Mode,
    pub sources: crate::collectors::Sources,
    trusted: Vec<Network>,
    firewall: Option<WindowsFirewall>,
    reconciler: Reconciler,
    desired: BTreeSet<IpAddr>,
    errors: Vec<String>,
}

impl Control {
    pub fn new(cfg: &Config) -> Result<Self> {
        let firewall = if cfg.firewall == Mode::Observe {
            None
        } else {
            Some(WindowsFirewall::new()?)
        };
        Ok(Self {
            mode: cfg.firewall,
            sources: crate::collectors::Sources::new(cfg)?,
            trusted: cfg.trusted.clone(),
            firewall,
            reconciler: Reconciler::default(),
            desired: BTreeSet::new(),
            errors: vec![],
        })
    }

    pub fn update(&mut self, m: &mut Monitor, now: u64, rescan: bool) -> Result<()> {
        let lists = m.db.lists(now)?;
        let mut trusted = self.trusted.clone();
        trusted.extend(lists.allow);
        self.desired = m
            .engine
            .blocked()
            .iter()
            .chain(lists.deny.keys())
            .copied()
            .filter(|ip| !trusted.iter().any(|net| net.contains(*ip)))
            .collect();
        m.engine.set_trusted(trusted);
        if let Some(fw) = &mut self.firewall {
            if rescan {
                self.reconciler = Reconciler::from_applied(fw.inventory()?);
            }
            let empty = BTreeSet::new();
            let target = if self.mode == Mode::Cleanup {
                &empty
            } else {
                &self.desired
            };
            self.errors = self
                .reconciler
                .sync(target, fw)
                .into_iter()
                .map(|(ip, e)| format!("{ip}: {e}"))
                .collect();
        }
        Ok(())
    }

    pub fn handle(&mut self, m: &mut Monitor, now: u64, q: Request) -> Result<Value> {
        match q {
            Request::Configure {
                index,
                enabled,
                threshold,
                window,
                duration,
                path,
                pattern,
                revision,
            } => {
                return self.sources.configure(
                    m,
                    index,
                    crate::config::Settings {
                        enabled,
                        threshold,
                        window,
                        duration,
                        path,
                        pattern,
                        revision,
                    },
                );
            }
            Request::Status => {
                return Ok(
                    json!({"mode":self.mode,"protocols":self.sources.status(),"cursor":m.db.cursor()?,"desired_count":self.desired.len(),"firewall_errors":self.errors}),
                );
            }
            Request::Blocked => {
                return Ok(
                    json!({"mode":self.mode,"desired":self.desired,"firewall_errors":self.errors}),
                );
            }
            Request::Lists => {
                let l = m.db.lists(now)?;
                let names =
                    |nets: &[Network]| nets.iter().map(ToString::to_string).collect::<Vec<_>>();
                return Ok(
                    json!({"allow":names(&l.allow),"trusted_config":names(&self.trusted),"deny":l.deny}),
                );
            }
            Request::History { limit } => {
                ensure!((1..=1000).contains(&limit), "invalid limit");
                let mut query=m.db.0.prepare("SELECT record,at,ip,protocol,decision,until_at FROM failures ORDER BY seq DESC LIMIT ?1")?;
                let rows=query.query_map([limit],|r|Ok(json!({"record":r.get::<_,u64>(0)?,"at":r.get::<_,u64>(1)?,"ip":r.get::<_,String>(2)?,"protocol":r.get::<_,String>(3)?,"decision":r.get::<_,String>(4)?,"until":r.get::<_,Option<u64>>(5)?})))?;
                return Ok(Value::Array(rows.collect::<rusqlite::Result<Vec<_>>>()?));
            }
            Request::Change {
                allow,
                add,
                value,
                seconds,
            } => {
                ensure!(
                    seconds.is_none_or(|t| (1..=315360000).contains(&t)),
                    "invalid duration"
                );
                m.db.change(allow, add, &value, seconds.map(|s| now.saturating_add(s)))?;
            }
            Request::Unblock { ip } => {
                let ip = guard_core::normalize(ip);
                let tx = m.db.0.transaction()?;
                tx.execute(
                    "DELETE FROM address_lists WHERE allow=0 AND address=?1",
                    [ip.to_string()],
                )?;
                tx.execute("INSERT OR REPLACE INTO reset_log(ip,through_seq) SELECT ip,MAX(seq) FROM failures WHERE ip=?1 GROUP BY ip",[ip.to_string()])?;
                tx.commit()?;
                m.engine.clear(ip);
            }
            Request::Sync => {}
        }
        self.update(m, now, true)?;
        ensure!(
            self.errors.is_empty(),
            "firewall synchronization incomplete: {:?}",
            self.errors
        );
        Ok(
            json!({"mode":self.mode,"desired_count":self.desired.len(),"synchronized":self.mode!=Mode::Observe}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Store, events::Event};
    #[test]
    fn managed_policy() -> Result<()> {
        let cfg = crate::load(std::path::Path::new("guard.example.toml"))?;
        let mut c = Control::new(&cfg)?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            0,
        )?;
        let ip = "203.0.113.14".parse()?;
        let change = |allow, add| Request::Change {
            allow,
            add,
            value: if allow {
                "203.0.113.0/24".into()
            } else {
                "203.0.113.14".into()
            },
            seconds: if !allow && add { Some(5) } else { None },
        };
        c.handle(&mut m, 1, change(false, true))?;
        assert!(c.desired.contains(&ip));
        c.handle(&mut m, 1, change(true, true))?;
        assert!(c.desired.is_empty());
        c.handle(&mut m, 2, change(true, false))?;
        assert!(c.desired.contains(&ip));
        c.update(&mut m, 6, false)?;
        assert!(c.desired.is_empty());
        for record in 1..=3 {
            m.process(
                Event {
                    ip: Some(ip),
                    at: 7,
                    record,
                },
                7,
            )?;
        }
        c.handle(&mut m, 7, Request::Sync)?;
        assert!(c.desired.contains(&ip));
        c.handle(&mut m, 8, Request::Unblock { ip })?;
        let mut m = Monitor::restore(m.db, cfg.clone(), 9)?;
        assert!(m.engine.blocked().is_empty());
        m.db.prune(10)?;
        for record in 4..=6 {
            m.process(
                Event {
                    ip: Some(ip),
                    at: 10,
                    record,
                },
                10,
            )?;
        }
        let mut m = Monitor::restore(m.db, cfg, 11)?;
        assert!(m.engine.blocked().contains(&ip));
        assert_eq!(
            c.handle(&mut m, 9, Request::History { limit: 3 })?
                .as_array()
                .unwrap()
                .len(),
            3
        );
        Ok(())
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use crate::{Store, ipc::pipe};
    #[test]
    fn configuration_pipe_roundtrip() -> Result<()> {
        let name = format!(r"\\.\pipe\rustguard-config-{}", std::process::id());
        let mut server = pipe::Server::bind(&name, "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)")?;
        let mut cfg = crate::load(std::path::Path::new("guard.example.toml"))?;
        let mut monitor = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            10,
        )?;
        let mut c = Control::new(&cfg)?;
        let t = std::thread::spawn(move || -> Result<()> {
            for i in 0..13 {
                let q = Request::Configure {
                    index: i,
                    enabled: true,
                    threshold: 4,
                    window: 300,
                    duration: 600,
                    path: Some(format!(r"C:\Logs\sample-{i}.log")),
                    pattern: Some(r"^FAIL (?P<ip>\S+)$".into()),
                    revision: 0,
                };
                assert_eq!(pipe::call(&name, &q)?["revision"], 1);
                if i == 0 {
                    assert!(pipe::call(&name, &q).is_err());
                }
            }
            let status = pipe::call(&name, &Request::Status)?;
            for i in 0..13 {
                assert_eq!(status["protocols"][i]["threshold"], 4);
                assert_eq!(status["protocols"][i]["revision"], 1);
            }
            Ok(())
        });
        while !t.is_finished() {
            server.pump(|q| c.handle(&mut monitor, 10, q))?;
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
        t.join().unwrap()?;
        cfg.overlays(&monitor.db)?;
        for p in guard_core::Protocol::ALL {
            assert_eq!(cfg.policy.rule(p).unwrap().threshold(), 4);
        }
        Ok(())
    }
}
