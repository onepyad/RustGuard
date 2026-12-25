//! One independent durable stream per protocol. Source failures are isolated
//! from database errors: the latter must stop the worker before enforcement.
use crate::{
    Monitor, Protocol, Store,
    config::{Config, MonitorMode, Settings},
    events::{self, Event},
    log_web,
    storage::label,
    traffic::{TrafficEvent, TrafficMonitor},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::IpAddr,
    path::Path,
};

const RDP_NLA_KEY: &str = "rdp_nla";
const RDP_NLA_SOURCE: &str = "event:rdp_nla";
const RDP_CHAN_SECURITY: u8 = 0;
const RDP_CHAN_NLA: u8 = 1;
const RDP_CHAN_TRAFFIC: u8 = 2;
const RDP_NLA_MISSING_NOTE: &str =
    "Канал RdpCoreTS/Operational отсутствует в этой версии Windows (используется Security 4625)";

fn rdp_nla_fallback_note(err: &str) -> String {
    if events::is_channel_not_found(err) {
        RDP_NLA_MISSING_NOTE.into()
    } else {
        format!("RDP NLA channel unavailable ({err}); monitoring via Security 4625 only")
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ProtocolStats {
    events_seen: u64,
    blocks_triggered: u64,
    last_event_at: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct PollOutcome {
    pub protocol: Protocol,
    pub ip: IpAddr,
    pub decision: crate::Decision,
}

impl Config {
    pub fn overlays(&mut self, db: &Store) -> Result<()> {
        self.overridden.clear();
        for p in Protocol::ALL {
            if let Some(raw) =
                db.0.query_row(
                    "SELECT settings FROM overrides WHERE protocol=?1",
                    [label(p)],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            {
                self.modules.insert(p, serde_json::from_str(&raw)?);
                self.overridden.insert(p);
            }
        }
        self.rebuild().map_err(anyhow::Error::msg)
    }
}

pub struct Sources {
    pub config: Config,
    pub traffic: TrafficMonitor,
    errors: BTreeMap<Protocol, String>,
    log_checks: BTreeMap<Protocol, Vec<Value>>,
    patterns: BTreeMap<Protocol, regex::Regex>,
    overridden: BTreeSet<Protocol>,
    stats: BTreeMap<Protocol, ProtocolStats>,
    stats_hydrated: bool,
    nla_active: bool,
    rdp_note: Option<String>,
    recent_rdp: BTreeMap<IpAddr, (u64, u8)>,
    traffic_seq: BTreeMap<Protocol, u64>,
    recent_outcomes: Vec<PollOutcome>,
    pending_logs: Vec<String>,
    debug: bool,
}
impl Sources {
    fn new_idle(cfg: &Config) -> Result<Self> {
        let mut s = Self {
            config: cfg.clone(),
            traffic: TrafficMonitor::new(),
            errors: BTreeMap::new(),
            log_checks: BTreeMap::new(),
            patterns: BTreeMap::new(),
            overridden: cfg.overridden.clone(),
            stats: BTreeMap::new(),
            stats_hydrated: false,
            nla_active: false,
            rdp_note: None,
            recent_rdp: BTreeMap::new(),
            traffic_seq: BTreeMap::new(),
            recent_outcomes: Vec::new(),
            pending_logs: Vec::new(),
            debug: false,
        };
        for (&p, setting) in &cfg.modules {
            if let Some(expr) = &setting.pattern {
                s.patterns.insert(p, regex::Regex::new(expr)?);
            }
        }
        Ok(s)
    }

    pub fn new(cfg: &Config) -> Result<Self> {
        let mut s = Self::new_idle(cfg)?;
        s.traffic.reconfigure(cfg);
        s.drain_traffic_diagnostics();
        s.sync_traffic_errors();
        Ok(s)
    }

    fn push_log(&mut self, msg: String) {
        if self.pending_logs.len() < 1024 {
            self.pending_logs.push(msg);
        }
    }

    fn drain_traffic_diagnostics(&mut self) {
        for diag in self.traffic.take_diagnostics() {
            self.push_log(diag);
        }
    }

    pub fn take_logs(&mut self) -> Vec<String> {
        self.drain_traffic_diagnostics();
        std::mem::take(&mut self.pending_logs)
    }

    pub fn set_debug(&mut self, enabled: bool) {
        self.debug = enabled;
        self.traffic.set_debug(enabled);
    }

    pub fn set_blocked_ips(&self, ips: &BTreeSet<IpAddr>) {
        self.traffic.set_blocked_ips(ips);
    }

    fn sync_traffic_errors(&mut self) {
        let err = self.traffic.capture_error().map(str::to_owned);
        for (&p, setting) in &self.config.modules {
            if setting.enabled && setting.monitor_mode == MonitorMode::Traffic {
                match &err {
                    Some(msg) => {
                        self.errors.insert(p, msg.clone());
                    }
                    None => {
                        self.errors.remove(&p);
                    }
                }
            }
        }
    }

    pub fn sync_exclusions(&self, engine: &mut guard_core::Engine) -> Result<()> {
        for (&p, setting) in &self.config.modules {
            let nets = setting.parsed_exclusions().map_err(anyhow::Error::msg)?;
            engine.set_protocol_trusted(p, nets);
        }
        Ok(())
    }

    pub fn hydrate_stats(&mut self, db: &Store) -> Result<()> {
        self.stats.clear();
        for (p, (events_seen, blocks_triggered, last_event_at)) in db.protocol_stats()? {
            self.stats.insert(
                p,
                ProtocolStats {
                    events_seen,
                    blocks_triggered,
                    last_event_at,
                },
            );
        }
        self.stats_hydrated = true;
        Ok(())
    }

    fn record_stat(&mut self, p: Protocol, ip: IpAddr, at: u64, decision: crate::Decision) {
        let entry = self.stats.entry(p).or_default();
        entry.events_seen = entry.events_seen.saturating_add(1);
        if matches!(decision, crate::Decision::BlockUntil(_)) {
            entry.blocks_triggered = entry.blocks_triggered.saturating_add(1);
        }
        entry.last_event_at = Some(entry.last_event_at.map_or(at, |prev| prev.max(at)));
        if self.recent_outcomes.len() < 512 {
            self.recent_outcomes.push(PollOutcome {
                protocol: p,
                ip,
                decision,
            });
        }
    }

    pub fn errors(&self) -> &BTreeMap<Protocol, String> {
        &self.errors
    }

    pub fn running_protocols(&self) -> Vec<&'static str> {
        Protocol::ALL
            .into_iter()
            .filter(|&p| {
                self.config.modules[&p].enabled
                    && !self.errors.contains_key(&p)
                    && self.config.firewall != crate::config::Mode::Cleanup
            })
            .map(label)
            .collect()
    }

    pub fn take_outcomes(&mut self) -> Vec<PollOutcome> {
        std::mem::take(&mut self.recent_outcomes)
    }

    pub fn is_overridden(&self, p: Protocol) -> bool {
        self.overridden.contains(&p)
    }

    pub fn status(&self) -> Value {
        Value::Array(
            Protocol::ALL
                .into_iter()
                .map(|p| {
                    let mut item = json!(self.config.modules[&p]);
                    let stats = self.stats.get(&p).copied().unwrap_or_default();
                    item["module"] = json!(format!("{p:?}"));
                    item["available"] = json!(true);
                    item["error"] = json!(self.errors.get(&p));
                    item["running"] = json!(
                        self.config.modules[&p].enabled
                            && !self.errors.contains_key(&p)
                            && self.config.firewall != crate::config::Mode::Cleanup
                    );
                    if self.config.modules[&p].enabled && self.config.modules[&p].monitor_mode != MonitorMode::Logs {
                        item["active_method"] = json!(self.traffic.active_method());
                        item["capture_error"] = json!(self.traffic.capture_error());
                    }
                    if self.config.modules[&p].enabled
                        && self.config.modules[&p].monitor_mode != MonitorMode::Traffic
                    {
                        item["log_checks"] = json!(self.log_checks.get(&p));
                    }
                    item["events_seen"] = json!(stats.events_seen);
                    item["blocks_triggered"] = json!(stats.blocks_triggered);
                    item["last_event_at"] = json!(stats.last_event_at);
                    item["overridden"] = json!(self.overridden.contains(&p));
                    if p == Protocol::Rdp {
                        item["nla_active"] = json!(self.nla_active);
                        if let Some(note) = &self.rdp_note {
                            item["note"] = json!(note);
                        }
                    }
                    item
                })
                .collect(),
        )
    }

    pub fn configure(
        &mut self,
        m: &mut Monitor,
        index: usize,
        mut setting: Settings,
    ) -> Result<Value> {
        let &p = Protocol::ALL.get(index).context("Unknown protocol")?;
        let old = &self.config.modules[&p];
        ensure!(
            old.revision == setting.revision,
            "Настройки уже изменены. Обновите окно."
        );
        setting.revision = old.revision.checked_add(1).context("revision overflow")?;
        let mut cfg = self.config.clone();
        cfg.modules.insert(p, setting.clone());
        cfg.overridden.insert(p);
        cfg.rebuild().map_err(anyhow::Error::msg)?;
        let raised_retention = cfg.retention_secs > self.config.retention_secs;
        let mut next = Self::new_idle(&cfg)?;
        let exclusions = setting.parsed_exclusions().map_err(anyhow::Error::msg)?;
        let old_paths = old.all_paths();
        let new_paths = setting.all_paths();
        next.log_checks = self.log_checks.clone();
        next.log_checks.remove(&p);
        next.errors = self.errors.clone();
        next.errors.remove(&p);
        next.stats = self.stats.clone();
        next.stats_hydrated = self.stats_hydrated;
        next.traffic_seq = self.traffic_seq.clone();
        next.recent_outcomes = std::mem::take(&mut self.recent_outcomes);
        next.pending_logs = std::mem::take(&mut self.pending_logs);
        next.debug = self.debug;
        next.nla_active = if p == Protocol::Rdp && (!new_paths.is_empty() || setting.monitor_mode == MonitorMode::Traffic) {
            false
        } else {
            self.nla_active
        };
        next.rdp_note = if p == Protocol::Rdp {
            None
        } else {
            self.rdp_note.clone()
        };
        next.recent_rdp = if p == Protocol::Rdp {
            BTreeMap::new()
        } else {
            self.recent_rdp.clone()
        };
        let tx = m.db.0.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO overrides(protocol,settings) VALUES(?1,?2)",
            params![label(p), serde_json::to_string(&setting)?],
        )?;
        tx.execute("INSERT OR REPLACE INTO counter_reset(protocol,through_seq) SELECT protocol,MAX(seq) FROM failures WHERE protocol=?1 GROUP BY protocol",[label(p)])?;
        if old_paths != new_paths || old.enabled != setting.enabled {
            tx.execute(
                "DELETE FROM sources WHERE protocol=?1 OR protocol LIKE ?2",
                params![label(p), format!("{}#%", label(p))],
            )?;
            if p == Protocol::Rdp {
                tx.execute("DELETE FROM sources WHERE protocol=?1", [RDP_NLA_KEY])?;
            }
        }
        tx.commit()?;
        if raised_retention {
            m.db.set_general_overrides(cfg.poll_secs, cfg.retention_secs)?;
            m.retention = cfg.retention_secs;
        }
        m.engine.configure(p, cfg.policy.rule(p));
        m.engine.set_protocol_trusted(p, exclusions);
        next.traffic = std::mem::take(&mut self.traffic);
        next.traffic.set_debug(next.debug);
        next.traffic.reconfigure(&cfg);
        next.drain_traffic_diagnostics();
        next.sync_traffic_errors();
        *self = next;
        Ok(json!({"saved":true,"revision":setting.revision}))
    }

    #[allow(dead_code)]
    pub fn reset_protocol(&mut self, m: &mut Monitor, index: usize) -> Result<Value> {
        let &p = Protocol::ALL.get(index).context("Unknown protocol")?;
        let old = &self.config.modules[&p];
        let new_rev = old.revision.checked_add(1).context("revision overflow")?;
        let mut restored = self.config.defaults.get(&p).cloned().unwrap_or_default();
        restored.revision = new_rev;
        let exclusions = restored.parsed_exclusions().map_err(anyhow::Error::msg)?;
        let mut cfg = self.config.clone();
        cfg.modules.insert(p, restored);
        cfg.overridden.remove(&p);
        cfg.rebuild().map_err(anyhow::Error::msg)?;
        let mut next = Self::new_idle(&cfg)?;
        next.errors = self.errors.clone();
        next.errors.remove(&p);
        next.stats = self.stats.clone();
        next.stats_hydrated = self.stats_hydrated;
        next.traffic_seq = self.traffic_seq.clone();
        next.recent_outcomes = std::mem::take(&mut self.recent_outcomes);
        next.pending_logs = std::mem::take(&mut self.pending_logs);
        next.debug = self.debug;
        next.nla_active = if p == Protocol::Rdp {
            false
        } else {
            self.nla_active
        };
        next.rdp_note = if p == Protocol::Rdp {
            None
        } else {
            self.rdp_note.clone()
        };
        next.recent_rdp = if p == Protocol::Rdp {
            BTreeMap::new()
        } else {
            self.recent_rdp.clone()
        };
        let tx = m.db.0.transaction()?;
        tx.execute("DELETE FROM overrides WHERE protocol=?1", [label(p)])?;
        tx.execute("INSERT OR REPLACE INTO counter_reset(protocol,through_seq) SELECT protocol,MAX(seq) FROM failures WHERE protocol=?1 GROUP BY protocol", [label(p)])?;
        tx.execute(
            "DELETE FROM sources WHERE protocol=?1 OR protocol LIKE ?2",
            params![label(p), format!("{}#%", label(p))],
        )?;
        if p == Protocol::Rdp {
            tx.execute("DELETE FROM sources WHERE protocol=?1", [RDP_NLA_KEY])?;
        }
        tx.commit()?;
        m.engine.configure(p, cfg.policy.rule(p));
        m.engine.set_protocol_trusted(p, exclusions);
        next.traffic = std::mem::take(&mut self.traffic);
        next.traffic.set_debug(next.debug);
        next.traffic.reconfigure(&cfg);
        next.drain_traffic_diagnostics();
        next.sync_traffic_errors();
        *self = next;
        Ok(json!({"reset": true, "revision": new_rev}))
    }

    #[allow(dead_code)]
    pub fn test_pattern(
        &self,
        index: usize,
        path: Option<String>,
        pattern: Option<String>,
        sample: Option<String>,
    ) -> Result<Value> {
        let &p = Protocol::ALL.get(index).context("Unknown protocol")?;
        let compiled = match pattern.as_deref() {
            Some(expr) => {
                ensure!(expr.len() <= 1024, "Pattern must be at most 1024 bytes");
                let re = regex::RegexBuilder::new(expr)
                    .size_limit(1024 * 1024)
                    .build()
                    .map_err(|e| anyhow::anyhow!("Invalid regex: {e}"))?;
                ensure!(
                    re.capture_names().flatten().any(|name| name == "ip"),
                    "Pattern requires a named (?P<ip>...) capture group"
                );
                Some(re)
            }
            None => None,
        };

        let mut file_readable: Option<bool> = None;
        let mut file_error: Option<String> = None;
        let mut file_sample: Option<(String, String)> = None;

        if let Some(raw_path) = path.as_deref() {
            let safe = std::path::Path::new(raw_path).is_absolute()
                && !raw_path.starts_with(r"\\")
                && !raw_path.starts_with("//")
                && !raw_path.contains('\0')
                && raw_path.len() <= 1024;
            if !safe {
                file_readable = Some(false);
                file_error = Some("Specify an absolute local log path".into());
            } else {
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match resolve_log_path(raw_path, now_secs).and_then(|resolved| read_tail_sample(&resolved)) {
                    Ok(found) => {
                        file_readable = Some(true);
                        file_sample = found;
                    }
                    Err(err) => {
                        file_readable = Some(false);
                        file_error = Some(format!("{err:#}"));
                    }
                }
            }
        }

        let explicit_sample = sample.filter(|s| !s.is_empty());
        let (sample_used, matched_ip) = if let Some(s) = explicit_sample {
            let ip = log_web::test_line(p, &s, compiled.as_ref());
            (Some(s), ip)
        } else if let Some((display_line, test_input)) = file_sample {
            let ip = log_web::test_line(p, &test_input, compiled.as_ref());
            (Some(display_line), ip)
        } else {
            (None, None)
        };

        Ok(json!({
            "matched_ip": matched_ip.map(|ip| ip.to_string()),
            "sample_used": sample_used,
            "file_readable": file_readable,
            "file_error": file_error,
        }))
    }

    fn record_check(&mut self, p: Protocol, name: &str, result: &Result<Batch>, now: u64) {
        let status = match result {
            Err(_) => "error",
            Ok(batch) if batch.source.is_empty() => "waiting",
            Ok(batch) if batch.more => "backlog",
            Ok(_) => "ok",
        };
        let error = result
            .as_ref()
            .err()
            .map(|e| format!("{e:#}").chars().take(240).collect::<String>());
        self.log_checks.entry(p).or_default().push(json!({
            "name": name, "status":status, "checked_at":now, "error":error
        }));
    }

    pub fn poll(&mut self, m: &mut Monitor, now: u64, rescan: bool) -> Result<bool> {
        if !self.stats_hydrated {
            self.hydrate_stats(&m.db)?;
        }
        self.traffic.reconfigure(&self.config);
        self.drain_traffic_diagnostics();
        let mut backlog = false;
        for p in Protocol::ALL {
            let s = self.config.modules[&p].clone();
            if !s.enabled {
                continue;
            }
            if s.monitor_mode == MonitorMode::Traffic {
                if p == Protocol::Rdp {
                    self.nla_active = false;
                    self.rdp_note = None;
                }
                match self.traffic.capture_error() {
                    Some(err) => {
                        self.errors.insert(p, err.to_owned());
                    }
                    None => {
                        self.errors.remove(&p);
                    }
                }
                continue;
            }
            self.log_checks.remove(&p);
            let all_paths = s.all_paths();
            if p == Protocol::Rdp && all_paths.is_empty() {
                let sec_prev = load_saved(&m.db, label(p))?;
                let nla_prev = load_saved(&m.db, RDP_NLA_KEY)?;
                let sec_res = event_batch(p, sec_prev.as_ref(), rescan);
                let nla_res = rdp_nla_batch(nla_prev.as_ref(), rescan);
                self.record_check(p, "Security", &sec_res, now);
                self.record_check(p, "RDP NLA", &nla_res, now);
                match (sec_res, nla_res) {
                    (Ok(sec_batch), Ok(nla_batch)) => {
                        self.errors.remove(&p);
                        self.nla_active = true;
                        self.rdp_note = None;
                        backlog |= self.apply_primary_batch(m, p, sec_batch, now)?;
                        backlog |= self.apply_aux_batch(m, p, RDP_NLA_KEY, nla_batch, now)?;
                    }
                    (Err(sec_err), Ok(nla_batch)) => {
                        self.errors.remove(&p);
                        self.nla_active = true;
                        self.rdp_note = Some(format!(
                            "Security log unavailable ({sec_err:#}); monitoring via RDP NLA (RdpCoreTS/Operational)"
                        ));
                        backlog |= self.apply_aux_batch(m, p, RDP_NLA_KEY, nla_batch, now)?;
                    }
                    (Ok(sec_batch), Err(nla_err)) => {
                        self.errors.remove(&p);
                        self.nla_active = false;
                        self.rdp_note = Some(rdp_nla_fallback_note(&format!("{nla_err:#}")));
                        backlog |= self.apply_primary_batch(m, p, sec_batch, now)?;
                    }
                    (Err(sec_err), Err(nla_err)) => {
                        self.nla_active = false;
                        self.rdp_note = None;
                        self.errors.insert(
                            p,
                            format!("Security: {sec_err:#}; RDP NLA: {nla_err:#}"),
                        );
                    }
                }
                continue;
            }
            if p == Protocol::Rdp {
                self.nla_active = false;
                self.rdp_note = None;
            }
            if all_paths.is_empty() {
                let key = label(p);
                let previous = load_saved(&m.db, key)?;
                let result = event_batch(p, previous.as_ref(), rescan);
                self.record_check(p, "Журнал Windows", &result, now);
                let batch = match result {
                    Err(e) => {
                        self.errors.insert(p, format!("{e:#}"));
                        continue;
                    }
                    Ok(b) => b,
                };
                self.errors.remove(&p);
                backlog |= self.apply_primary_batch(m, p, batch, now)?;
            } else {
                let mut path_errors = Vec::new();
                for (idx, path) in all_paths.iter().enumerate() {
                    let stream_key = if idx == 0 {
                        label(p).to_owned()
                    } else {
                        format!("{}#{idx}", label(p))
                    };
                    let previous = load_saved(&m.db, &stream_key)?;
                    let result = file_batch(p, path, self.patterns.get(&p), previous.as_ref(), now);
                    self.record_check(p, path, &result, now);
                    match result {
                        Err(e) => {
                            path_errors.push(format!("{path}: {e:#}"));
                        }
                        Ok(batch) => {
                            backlog |= self.apply_file_batch(m, p, &stream_key, batch, now)?;
                        }
                    }
                }
                if path_errors.is_empty() {
                    self.errors.remove(&p);
                } else {
                    self.errors.insert(p, path_errors.join("; "));
                }
            }
        }

        // Drain network traffic detections and debug lines and feed through the engine & journal.
        let detections = self.traffic.drain();
        for ev in detections {
            match ev {
                TrafficEvent::DebugLine(msg) => {
                    self.push_log(msg);
                }
                TrafficEvent::Failure {
                    protocol: p,
                    ip: raw_ip,
                    at: detected_at,
                    username,
                    reason,
                } => {
                    let s = &self.config.modules[&p];
                    if !s.enabled || s.monitor_mode == MonitorMode::Logs {
                        continue;
                    }
                    let ip = guard_core::normalize(raw_ip);
                    let at = m.last.max(detected_at.min(now));
                    if p == Protocol::Rdp
                        && self.is_rdp_cross_channel_dup(ip, at, RDP_CHAN_TRAFFIC, now)
                    {
                        continue;
                    }
                    let stream_key = format!("{}:traffic", label(p));
                    let seq = match self.traffic_seq.get(&p) {
                        Some(&cur) => cur.saturating_add(1),
                        None => m
                            .db
                            .source_cursor(&stream_key)?
                            .unwrap_or(0)
                            .saturating_add(1),
                    };
                    self.traffic_seq.insert(p, seq);
                    m.last = at;
                    let decision = m
                        .engine
                        .failure_with_user(at, p, ip, username.as_deref())
                        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                    m.track_decision(ip, decision);
                    anyhow::ensure!(
                        m.db.record_stream_with_user(
                            &stream_key,
                            seq,
                            at,
                            ip,
                            p,
                            decision,
                            username.as_deref(),
                        )?,
                        "concurrent observer on same database"
                    );
                    if self.debug || matches!(decision, crate::Decision::BlockUntil(_)) {
                        let dec = match decision {
                            crate::Decision::Disabled => "disabled",
                            crate::Decision::Exempt => "exempt",
                            crate::Decision::Counted(_) => "counted",
                            crate::Decision::AlreadyBlocked => "already_blocked",
                            crate::Decision::BlockUntil(_) => "would_block",
                        };
                        let user_part = username
                            .as_deref()
                            .map(|u| format!(" user=\"{u}\""))
                            .unwrap_or_default();
                        self.push_log(format!(
                            "traffic_failure protocol={} ip={ip}{user_part} reason={reason} decision={dec}",
                            label(p)
                        ));
                    }
                    self.record_stat(p, ip, at, decision);
                }
            }
        }

        Ok(backlog)
    }

    /// Returns `true` if `ip` at `at` duplicates an RDP failure recorded on a
    /// different channel (Security=0, NLA=1, Traffic=2) within 3 seconds.
    /// Otherwise records `(at, channel)` and returns `false`.
    fn is_rdp_cross_channel_dup(&mut self, ip: IpAddr, at: u64, channel: u8, now: u64) -> bool {
        if self.recent_rdp.len() > 256 {
            let cutoff = now.max(at).saturating_sub(60);
            self.recent_rdp.retain(|_, (ts, _)| *ts >= cutoff);
        }
        if let Some(&(prev_at, prev_channel)) = self.recent_rdp.get(&ip)
            && prev_channel != channel
            && prev_at.abs_diff(at) <= 3
        {
            self.recent_rdp.remove(&ip);
            return true;
        }
        self.recent_rdp.insert(ip, (at, channel));
        false
    }

    fn apply_file_batch(
        &mut self,
        m: &mut Monitor,
        p: Protocol,
        stream_key: &str,
        batch: Batch,
        now: u64,
    ) -> Result<bool> {
        if batch.source.is_empty() {
            return Ok(false);
        }
        if batch.reset {
            m.db.0.execute(
                "INSERT OR REPLACE INTO sources(protocol,source,pos,header) VALUES(?1,?2,?3,?4)",
                params![stream_key, batch.source, batch.start, batch.header],
            )?;
        }
        for entry in batch.items {
            match entry {
                Item::Header(pos, fields) => {
                    m.db.0.execute(
                        "UPDATE sources SET header=?2,pos=?3 WHERE protocol=?1",
                        params![stream_key, fields, pos],
                    )?;
                }
                Item::Success(ip) => {
                    m.engine.reset_attempts(ip, p);
                }
                Item::Failure(ev) => {
                    let norm_ip = ev.ip.map(guard_core::normalize);
                    if let Some((at, decision)) =
                        receive_stream(m, stream_key, &batch.source, p, ev, now)?
                        && let Some(ip) = norm_ip
                    {
                        self.record_stat(p, ip, at, decision);
                    }
                }
            }
        }
        if batch.end > batch.start && m.db.source_cursor(stream_key)? != Some(batch.end) {
            m.db.0.execute(
                "INSERT INTO sources(protocol,source,pos) VALUES(?1,?2,?3)
                 ON CONFLICT(protocol) DO UPDATE SET pos=excluded.pos",
                params![stream_key, batch.source, batch.end],
            )?;
        }
        Ok(batch.more)
    }

    fn apply_primary_batch(
        &mut self,
        m: &mut Monitor,
        p: Protocol,
        batch: Batch,
        now: u64,
    ) -> Result<bool> {
        let key = label(p);
        if batch.reset {
            m.db.0.execute(
                "INSERT OR REPLACE INTO sources(protocol,source,pos,header) VALUES(?1,?2,?3,?4)",
                params![key, batch.source, batch.start, batch.header],
            )?;
        }
        let dedup_rdp = p == Protocol::Rdp && batch.source == "event";
        for entry in batch.items {
            match entry {
                Item::Header(pos, fields) => {
                    m.db.0.execute(
                        "UPDATE sources SET header=?2,pos=?3 WHERE protocol=?1",
                        params![key, fields, pos],
                    )?;
                }
                Item::Success(ip) => {
                    m.engine.reset_attempts(ip, p);
                }
                Item::Failure(ev) => {
                    if dedup_rdp
                        && !m.db.cursor_for(p)?.is_some_and(|id| ev.record <= id)
                        && let Some(raw_ip) = ev
                            .ip
                            .filter(|_| ev.at >= now.saturating_sub(m.retention))
                    {
                        let ip = guard_core::normalize(raw_ip);
                        if self.is_rdp_cross_channel_dup(ip, ev.at, RDP_CHAN_SECURITY, now) {
                            m.db.checkpoint_for(p, ev.record)?;
                            continue;
                        }
                    }
                    let norm_ip = ev.ip.map(guard_core::normalize);
                    if let Some(decision) = m.receive(p, ev, now)?
                        && let Some(ip) = norm_ip
                    {
                        self.record_stat(p, ip, m.last, decision);
                    }
                }
            }
        }
        if batch.end > batch.start && m.db.cursor_for(p)? != Some(batch.end) {
            m.db.checkpoint_for(p, batch.end)?;
        }
        Ok(batch.more)
    }

    fn apply_aux_batch(
        &mut self,
        m: &mut Monitor,
        p: Protocol,
        stream_key: &str,
        batch: Batch,
        now: u64,
    ) -> Result<bool> {
        if batch.reset {
            m.db.set_source_cursor(stream_key, &batch.source, batch.start)?;
        }
        let dedup_rdp = p == Protocol::Rdp && stream_key == RDP_NLA_KEY;
        for entry in batch.items {
            if let Item::Failure(ev) = entry {
                if dedup_rdp
                    && !m
                        .db
                        .source_cursor(stream_key)?
                        .is_some_and(|id| ev.record <= id)
                    && let Some(raw_ip) = ev
                        .ip
                        .filter(|_| ev.at >= now.saturating_sub(m.retention))
                {
                    let ip = guard_core::normalize(raw_ip);
                    if self.is_rdp_cross_channel_dup(ip, ev.at, RDP_CHAN_NLA, now) {
                        m.db.set_source_cursor(stream_key, &batch.source, ev.record)?;
                        continue;
                    }
                }
                let norm_ip = ev.ip.map(guard_core::normalize);
                if let Some((at, decision)) =
                    receive_stream(m, stream_key, &batch.source, p, ev, now)?
                    && let Some(ip) = norm_ip
                {
                    self.record_stat(p, ip, at, decision);
                }
            }
        }
        if batch.end > batch.start && m.db.source_cursor(stream_key)? != Some(batch.end) {
            m.db.set_source_cursor(stream_key, &batch.source, batch.end)?;
        }
        Ok(batch.more)
    }
}

fn load_saved(db: &Store, key: &str) -> Result<Option<Saved>> {
    Ok(db
        .0
        .query_row(
            "SELECT source,pos,header FROM sources WHERE protocol=?1",
            [key],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<u64>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()?)
}

fn receive_stream(
    m: &mut Monitor,
    stream_key: &str,
    source_name: &str,
    protocol: Protocol,
    ev: Event,
    now: u64,
) -> Result<Option<(u64, crate::Decision)>> {
    if m.db
        .source_cursor(stream_key)?
        .is_some_and(|id| ev.record <= id)
    {
        return Ok(None);
    }
    let Some(ip) = ev
        .ip
        .filter(|_| ev.at >= now.saturating_sub(m.retention))
    else {
        m.db.set_source_cursor(stream_key, source_name, ev.record)?;
        return Ok(None);
    };
    let at = m.last.max(ev.at.min(now));
    let ip = guard_core::normalize(ip);
    m.last = at;
    let decision = m
        .engine
        .failure_with_user(at, protocol, ip, ev.username.as_deref())
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    m.track_decision(ip, decision);
    let recorded = match ev.username.as_deref() {
        Some(user) => m.db.record_stream_with_user(
            stream_key,
            ev.record,
            at,
            ip,
            protocol,
            decision,
            Some(user),
        )?,
        None => m
            .db
            .record_stream(stream_key, ev.record, at, ip, protocol, decision)?,
    };
    anyhow::ensure!(recorded, "concurrent observer on same database");
    Ok(Some((at, decision)))
}

type Saved = (String, Option<u64>, Option<String>);
enum Item {
    Failure(Event),
    Success(IpAddr),
    Header(u64, String),
}
#[derive(Default)]
struct Batch {
    source: String,
    reset: bool,
    start: u64,
    end: u64,
    header: Option<String>,
    items: Vec<Item>,
    more: bool,
}
fn event_batch(p: Protocol, prev: Option<&Saved>, rescan: bool) -> Result<Batch> {
    let pos = prev.filter(|r| r.0 == "event").and_then(|r| r.1);
    let mut b = Batch {
        source: "event".into(),
        start: pos.unwrap_or_default(),
        ..Batch::default()
    };
    if pos.is_none() || rescan {
        let latest = events::poll_module(p, None, 1)
            .map_err(anyhow::Error::msg)?
            .first()
            .map_or(0, |e| e.record);
        if pos.is_none() {
            b.reset = true;
            b.start = latest;
            return Ok(b);
        }
        if latest < b.start {
            b.reset = true;
            b.start = 0;
        }
    }
    let events = events::poll_module(p, Some(b.start), 256).map_err(anyhow::Error::msg)?;
    b.more = events.len() == 256;
    for e in events {
        b.end = e.record;
        if e.ip.is_some() {
            b.items.push(Item::Failure(e));
        }
    }
    Ok(b)
}
fn rdp_nla_batch(prev: Option<&Saved>, rescan: bool) -> Result<Batch> {
    let pos = prev.filter(|r| r.0 == RDP_NLA_SOURCE).and_then(|r| r.1);
    let mut b = Batch {
        source: RDP_NLA_SOURCE.into(),
        start: pos.unwrap_or_default(),
        ..Batch::default()
    };
    if pos.is_none() || rescan {
        let latest = events::poll_rdp_nla(None, 1)
            .map_err(anyhow::Error::msg)?
            .first()
            .map_or(0, |e| e.record);
        if pos.is_none() {
            b.reset = true;
            b.start = latest;
            return Ok(b);
        }
        if latest < b.start {
            b.reset = true;
            b.start = 0;
        }
    }
    let events = events::poll_rdp_nla(Some(b.start), 256).map_err(anyhow::Error::msg)?;
    b.more = events.len() == 256;
    for e in events {
        b.end = e.record;
        if e.ip.is_some() {
            b.items.push(Item::Failure(e));
        }
    }
    Ok(b)
}
fn identity(f: &File) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut i = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: f remains open throughout the synchronous metadata query.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(format!(
        "{}:{}:{}",
        i.dwVolumeSerialNumber, i.nFileIndexHigh, i.nFileIndexLow
    ))
}

fn decode(data: &[u8], utf16: bool) -> String {
    if utf16 {
        String::from_utf16_lossy(
            &data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect::<Vec<_>>(),
        )
    } else {
        String::from_utf8_lossy(data).into_owned()
    }
}

fn date_stamp_utc(now: u64) -> Option<String> {
    let secs = i64::try_from(now).ok()?;
    let dt = time::OffsetDateTime::from_unix_timestamp(secs).ok()?;
    let date = dt.date();
    Some(format!(
        "{:04}{:02}{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    ))
}

fn resolve_log_target(raw: &str, now: u64) -> Result<Option<String>> {
    let stamp = date_stamp_utc(now);
    let expanded = match &stamp {
        Some(s) => raw.replace("{yyyyMMdd}", s).replace("{yyMMdd}", &s[2..]),
        None => raw.to_owned(),
    };
    if std::fs::metadata(&expanded).is_ok_and(|m| m.is_dir()) {
        let dir = Path::new(&expanded);
        let mut preferred = Vec::new();
        if let Some(s) = &stamp {
            preferred.push(format!("u_ex{}.log", &s[2..]));
            preferred.push(format!("fzs-{s}.log"));
            preferred.push(format!("hmailserver_{s}.log"));
        }
        preferred.push("filezilla-server.log".to_owned());
        for name in preferred {
            let candidate = dir.join(name);
            if std::fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
                return Ok(Some(candidate.to_string_lossy().into_owned()));
            }
        }

        let mut best: Option<(std::time::SystemTime, String)> = None;
        for entry in std::fs::read_dir(dir).context("Cannot scan log directory")? {
            let Ok(entry) = entry else { continue };
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let path = entry.path();
            let is_log = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("log") || ext.eq_ignore_ascii_case("txt")
                });
            if !is_log {
                continue;
            }
            let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            let path_str = path.to_string_lossy().into_owned();
            if best
                .as_ref()
                .is_none_or(|(best_t, best_p)| (mtime, &path_str) > (*best_t, best_p))
            {
                best = Some((mtime, path_str));
            }
        }
        return Ok(best.map(|(_, p)| p));
    }
    Ok(Some(expanded))
}

fn resolve_log_path(raw: &str, now: u64) -> Result<String> {
    resolve_log_target(raw, now)?
        .ok_or_else(|| anyhow::anyhow!("No .log or .txt files found in directory"))
}

fn read_tail_sample(resolved: &str) -> Result<Option<(String, String)>> {
    let mut f = File::open(resolved).context("Cannot open local log")?;
    let meta = f.metadata()?;
    ensure!(meta.is_file(), "Not a regular file");
    let len = meta.len();
    if len == 0 {
        return Ok(None);
    }
    let mut bom = [0; 2];
    let utf16 = f.read(&mut bom)? == 2 && bom == [255, 254];
    let step = if utf16 { 2u64 } else { 1u64 };

    // Inspect prefix for a W3C #Fields header if present.
    f.rewind()?;
    let prefix_len = len.min(65536) - (len.min(65536) % step);
    let mut prefix = vec![0; prefix_len as usize];
    f.read_exact(&mut prefix)?;
    let prefix_text = decode(&prefix, utf16);
    let mut header = prefix_text
        .trim_start_matches('\u{feff}')
        .lines()
        .rfind(|l| l.starts_with("#Fields:"))
        .map(String::from);

    let tail_start = if len > 65536 {
        let s = len - 65536;
        s - (s % step)
    } else {
        0
    };
    f.seek(SeekFrom::Start(tail_start))?;
    let tail_len = (len - tail_start) - ((len - tail_start) % step);
    let mut tail = vec![0; tail_len as usize];
    f.read_exact(&mut tail)?;
    let tail_text = decode(&tail, utf16);
    let tail_clean = tail_text.trim_start_matches('\u{feff}');
    if let Some(h) = tail_clean.lines().rfind(|l| l.starts_with("#Fields:")) {
        header = Some(h.to_owned());
    }

    let last_non_comment = tail_clean
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'));
    let last_line = last_non_comment.or_else(|| {
        tail_clean
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
    });

    Ok(last_line.map(|line| {
        let test_input = match &header {
            Some(h) if !line.starts_with('#') => format!("{h}\n{line}"),
            _ => line.to_owned(),
        };
        (line.to_owned(), test_input)
    }))
}

fn file_batch(
    p: Protocol,
    path: &str,
    pattern: Option<&regex::Regex>,
    prev: Option<&Saved>,
    now: u64,
) -> Result<Batch> {
    // IIS uses UTC names by default. Keep the template/directory as the logical stream ID.
    let Some(resolved) = resolve_log_target(path, now)? else {
        return Ok(Batch::default());
    };
    let mut f = File::open(&resolved).context("Cannot open local log")?;
    let meta = f.metadata()?;
    ensure!(meta.is_file(), "Not a regular file");
    let len = meta.len();
    let source = format!("file:{path}:{resolved}:{}", identity(&f)?);
    let mut bom = [0; 2];
    let utf16 = f.read(&mut bom)? == 2 && bom == [255, 254];
    let step = if utf16 { 2 } else { 1 };
    let same = prev.filter(|s| s.0 == source && s.1.is_some_and(|n| n <= len));
    let baseline = prev.is_none_or(|s| !s.0.starts_with(&format!("file:{path}:")));
    let mut b = Batch {
        source,
        reset: same.is_none(),
        start: same.and_then(|s| s.1).unwrap_or_default(),
        header: same.and_then(|s| s.2.clone()),
        ..Batch::default()
    };
    if baseline {
        f.rewind()?;
        let mut prefix = vec![0; len.min(65536) as usize];
        f.read_exact(&mut prefix)?;
        b.header = decode(&prefix, utf16)
            .trim_start_matches('\u{feff}')
            .lines()
            .rfind(|l| l.starts_with("#Fields:"))
            .map(String::from);
        b.start = len - len % step as u64;
        return Ok(b);
    }
    f.seek(SeekFrom::Start(b.start))?;
    let mut buf = vec![0; (len - b.start).min(512 * 1024) as usize];
    f.read_exact(&mut buf)?;
    let mut parser = log_web::Parser::default();
    if let Some(header) = &b.header {
        parser.parse(p, header, None);
    }
    let mut from = 0;
    for (n, chunk) in buf.chunks_exact(step).enumerate() {
        if chunk[0] != 10 || (utf16 && chunk[1] != 0) {
            continue;
        }
        let to = (n + 1) * step;
        let line = decode(&buf[from..to], utf16);
        let line = line
            .trim_end_matches(['\n', '\r'])
            .trim_start_matches('\u{feff}');
        from = to;
        b.end = b.start + to as u64;
        if line.starts_with("#Fields:") {
            parser.parse(p, line, None);
            b.items.push(Item::Header(b.end, line.to_owned()));
        } else if let Some((ip, username)) = parser.parse_with_user(p, line, pattern).or_else(|| {
            if pattern.is_none() {
                events::log_failure_with_user(p, line)
            } else {
                None
            }
        }) {
            let at = log_web::parse_timestamp(line)
                .map(|ts| ts.clamp(now.saturating_sub(86400), now))
                .unwrap_or(now);
            b.items.push(Item::Failure(Event {
                at,
                ip: Some(ip),
                record: b.end,
                username,
            }));
        } else if pattern.is_none()
            && let Some(ip) = events::log_success(p, line)
        {
            b.items.push(Item::Success(ip));
        }
        if b.items.len() >= 256 {
            break;
        }
    }
    ensure!(
        from > 0 || buf.len() < 512 * 1024,
        "Log line exceeds 512 KiB"
    );
    b.more = from < buf.len() && (b.items.len() >= 256 || buf.len() == 512 * 1024)
        || b.start + (buf.len() as u64) < len;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        io::Write,
        path::{Path, PathBuf},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "rustguard-{}-{tag}-{}.log",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            Self(path)
        }
        fn append(&self, bytes: &[u8]) {
            OpenOptions::new()
                .append(true)
                .open(&self.0)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn setup() -> Result<(Config, Monitor, Sources)> {
        let cfg = crate::load(Path::new("guard.example.toml"))?;
        let m = Monitor::restore(Store::open(Path::new(":memory:"))?, cfg.clone(), 10)?;
        let s = Sources::new(&cfg)?;
        Ok((cfg, m, s))
    }
    fn rule(file: &Temp, pattern: bool) -> Settings {
        Settings {
            enabled: true,
            threshold: 2,
            path: Some(file.0.display().to_string()),
            pattern: pattern.then(|| r"^FAIL (?P<ip>\S+)$".into()),
            ..Settings::default()
        }
    }

    #[test]
    fn thirteen_streams_partial_records_restart_and_isolation() -> Result<()> {
        let (mut original, mut m, mut sources) = setup()?;
        let records = [
            "FAIL 192.0.2.1",
            "[FTP Session 8 192.0.2.2 u] 530 Login or password incorrect.",
            r#"192.0.2.3 - u [test] "GET /secure HTTP/1.1" 401 0"#,
            "imap-login: Disconnected (auth failed): user=<u>, rip=192.0.2.4, lip=::1",
            "pop3-login: Disconnected (auth failed): user=<u>, rip=192.0.2.5, lip=::1",
            "postfix/smtpd[1]: warning: unknown[192.0.2.6]: SASL LOGIN authentication failed",
            "Access denied for user 'test'@'192.0.2.7' (using password: YES)",
            "Logon Login failed for user 'test'. [CLIENT: 192.0.2.8]",
            r#"SecurityEvent="InvalidPassword",Service="SIP",RemoteAddress="IPV4/UDP/192.0.2.9/5060""#,
            "sshd: Failed password for test from 192.0.2.10 port 50000 ssh2",
            "FAIL 192.0.2.11",
            "401 192.0.2.12 /RDWeb/login 1",
            "FAIL 192.0.2.13",
            "FAIL 192.0.2.14",
        ];
        let files: Vec<_> = (0..14).map(|i| Temp::new(&i.to_string())).collect();
        for (i, f) in files.iter().enumerate() {
            let header = if i == 11 {
                "#Fields: sc-status c-ip cs-uri-stem sc-substatus\n"
            } else {
                "old ignored\n"
            };
            std::fs::write(&f.0, header)?;
            sources.configure(&mut m, i, rule(f, matches!(i, 0 | 10 | 12 | 13)))?;
        }
        assert!(sources.configure(&mut m, 0, rule(&files[0], true)).is_err());
        assert!(!sources.poll(&mut m, 20, false)?);
        for (f, line) in files.iter().zip(records) {
            f.append(line.as_bytes());
        }
        sources.poll(&mut m, 21, false)?;
        assert!(m.db.history(0)?.is_empty());
        for f in &files {
            f.append(b"\r\n");
        }
        sources.poll(&mut m, 22, false)?;
        let rows = m.db.history(0)?;
        assert_eq!(rows.len(), 14, "{rows:?}");
        for (i, (_, ip, p)) in rows.into_iter().enumerate() {
            assert_eq!(p, Protocol::ALL[i]);
            assert_eq!(ip.to_string(), format!("192.0.2.{}", i + 1));
        }
        original.overlays(&m.db)?;
        let mut sources = Sources::new(&original)?;
        let mut m = Monitor::restore(m.db, original, 23)?;
        sources.poll(&mut m, 23, false)?;
        assert_eq!(m.db.history(0)?.len(), 14);
        std::fs::remove_file(&files[0].0)?;
        for (f, line) in files.iter().zip(records).skip(1) {
            f.append(format!("{line}\n").as_bytes());
        }
        sources.poll(&mut m, 24, false)?;
        assert!(sources.status()[0]["error"].is_string());
        assert_eq!(m.engine.blocked().len(), 13);
        Ok(())
    }

    #[test]
    fn utf16_log_rename_and_truncation() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        let f = Temp::new("utf16");
        let encode = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        std::fs::write(&f.0, [255, 254])?;
        src.configure(&mut m, 0, rule(&f, true))?;
        src.poll(&mut m, 50, false)?;
        f.append(&encode("FAIL 192.0.2.1\r\n"));
        src.poll(&mut m, 51, false)?;
        std::fs::write(&f.0, "FAIL 192.0.2.2\n")?;
        src.poll(&mut m, 52, false)?;
        let old = Temp::new("rotated");
        std::fs::rename(&f.0, &old.0)?;
        std::fs::write(&f.0, "unrelated data\nFAIL 192.0.2.3\n")?;
        src.poll(&mut m, 53, false)?;
        assert_eq!(m.db.history(0)?.len(), 3);
        Ok(())
    }

    #[test]
    fn reset_protocol_stats_test_pattern_and_nla_stream() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        let f = Temp::new("reset-and-test");
        std::fs::write(&f.0, "init\n")?;

        // Override RDP (index 0) with custom file rule
        let res = src.configure(&mut m, 0, rule(&f, true))?;
        assert_eq!(res["revision"], 1);
        assert_eq!(src.status()[0]["overridden"], true);
        assert_eq!(src.status()[0]["events_seen"], 0);
        assert_eq!(src.status()[0]["blocks_triggered"], 0);
        assert_eq!(src.status()[0]["nla_active"], false);

        // Poll file with real timestamps and verify live stats + clamping
        // 2026-01-02T03:04:05Z = 1767323045; now = 1767323100
        let now = 1_767_323_100;
        src.poll(&mut m, now - 10, false)?;
        f.append(b"FAIL 198.51.100.10\nFAIL 198.51.100.10\n");
        src.poll(&mut m, now, false)?;
        let st = src.status();
        assert_eq!(st[0]["events_seen"], 2);
        assert_eq!(st[0]["blocks_triggered"], 1);
        assert_eq!(st[0]["last_event_at"], now);

        // Test pattern helper: explicit sample, file tail sample, and invalid regex
        let tp = src.test_pattern(
            0,
            None,
            Some(r"^FAIL (?P<ip>\S+)$".into()),
            Some("FAIL 203.0.113.77".into()),
        )?;
        assert_eq!(tp["matched_ip"], "203.0.113.77");
        assert_eq!(tp["sample_used"], "FAIL 203.0.113.77");

        let tp_file = src.test_pattern(
            0,
            Some(f.0.display().to_string()),
            Some(r"^FAIL (?P<ip>\S+)$".into()),
            None,
        )?;
        assert_eq!(tp_file["file_readable"], true);
        assert_eq!(tp_file["file_error"], Value::Null);
        assert_eq!(tp_file["matched_ip"], "198.51.100.10");

        assert!(
            src.test_pattern(0, None, Some(r"^FAIL (\S+)$".into()), Some("FAIL 1.2.3.4".into()))
                .is_err()
        );

        // Reset RDP back to TOML defaults
        let reset = src.reset_protocol(&mut m, 0)?;
        assert_eq!(reset["reset"], true);
        assert_eq!(reset["revision"], 2);
        let st_after = src.status();
        assert_eq!(st_after[0]["overridden"], false);
        assert_eq!(st_after[0]["threshold"], 3);
        assert_eq!(st_after[0]["path"], Value::Null);
        assert_eq!(m.engine.blocked().len(), 1);

        // Independent NLA stream ingestion updates "rdp_nla" cursor without disturbing "rdp"
        m.db.set_source_cursor("rdp", "event", 900_000)?;
        m.db.set_source_cursor(RDP_NLA_KEY, RDP_NLA_SOURCE, 50)?;
        let nla_ip: std::net::IpAddr = "203.0.113.99".parse().unwrap();
        let batch = Batch {
            source: RDP_NLA_SOURCE.into(),
            reset: false,
            start: 50,
            end: 51,
            header: None,
            items: vec![Item::Failure(Event {
                record: 51,
                at: now + 5,
                ip: Some(nla_ip),
                username: None,
            })],
            more: false,
        };
        src.apply_aux_batch(&mut m, Protocol::Rdp, RDP_NLA_KEY, batch, now + 5)?;
        assert_eq!(m.db.source_cursor("rdp")?, Some(900_000));
        assert_eq!(m.db.source_cursor(RDP_NLA_KEY)?, Some(51));
        assert_eq!(src.status()[0]["events_seen"], 3);
        Ok(())
    }

    #[test]
    fn file_batch_extracts_and_clamps_timestamps() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        let f = Temp::new("timestamps");
        std::fs::write(&f.0, "header\n")?;
        // Use HTTP (index 2) with Apache Combined log format
        let setting = Settings {
            enabled: true,
            threshold: 5,
            path: Some(f.0.display().to_string()),
            ..Settings::default()
        };
        src.configure(&mut m, 2, setting)?;
        // 2026-01-02T03:04:05Z == 1767323045
        let ts = 1_767_323_045;
        let now = ts + 120;
        src.poll(&mut m, ts, false)?;
        f.append(
            br#"203.0.113.20 - u [02/Jan/2026:03:04:05 +0000] "GET /secret HTTP/1.1" 401 0
"#,
        );
        src.poll(&mut m, now, false)?;
        let rows = m.db.history(0)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, ts);
        assert_eq!(rows[0].1.to_string(), "203.0.113.20");
        assert_eq!(rows[0].2, Protocol::Http);
        Ok(())
    }

    #[test]
    fn rdp_cross_channel_deduplication() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        // RDP default threshold is 3.
        m.db.set_source_cursor("rdp", "event", 100)?;
        m.db.set_source_cursor(RDP_NLA_KEY, RDP_NLA_SOURCE, 500)?;

        let ip_dup: IpAddr = "203.0.113.41".parse().unwrap();
        let ip_same: IpAddr = "203.0.113.42".parse().unwrap();
        let ip_far: IpAddr = "203.0.113.43".parse().unwrap();

        // 1) Same IP from Security + RdpCoreTS within 3s counts ONCE; cursor still advances.
        let sec1 = Batch {
            source: "event".into(),
            reset: false,
            start: 100,
            end: 101,
            header: None,
            items: vec![Item::Failure(Event {
                record: 101,
                at: 1000,
                ip: Some(ip_dup),
                username: None,
            })],
            more: false,
        };
        let nla1 = Batch {
            source: RDP_NLA_SOURCE.into(),
            reset: false,
            start: 500,
            end: 501,
            header: None,
            items: vec![Item::Failure(Event {
                record: 501,
                at: 1003,
                ip: Some(ip_dup),
                username: None,
            })],
            more: false,
        };
        src.apply_primary_batch(&mut m, Protocol::Rdp, sec1, 1003)?;
        src.apply_aux_batch(&mut m, Protocol::Rdp, RDP_NLA_KEY, nla1, 1003)?;
        assert_eq!(src.status()[0]["events_seen"], 1);
        assert_eq!(m.engine.active_attempts(Protocol::Rdp), 1);
        assert_eq!(m.db.cursor_for(Protocol::Rdp)?, Some(101));
        assert_eq!(m.db.source_cursor(RDP_NLA_KEY)?, Some(501));
        assert_eq!(m.db.history_count()?, 1);

        // 2) Same IP from the SAME channel twice within 1s counts TWICE (real brute force).
        let sec_same = Batch {
            source: "event".into(),
            reset: false,
            start: 101,
            end: 103,
            header: None,
            items: vec![
                Item::Failure(Event {
                    record: 102,
                    at: 1010,
                    ip: Some(ip_same),
                    username: None,
                }),
                Item::Failure(Event {
                    record: 103,
                    at: 1011,
                    ip: Some(ip_same),
                    username: None,
                }),
            ],
            more: false,
        };
        src.apply_primary_batch(&mut m, Protocol::Rdp, sec_same, 1011)?;
        assert_eq!(src.status()[0]["events_seen"], 3);
        assert_eq!(m.engine.active_attempts(Protocol::Rdp), 3);

        // 3) Same IP from opposite channels >= 4s apart counts TWICE.
        let sec_far = Batch {
            source: "event".into(),
            reset: false,
            start: 103,
            end: 104,
            header: None,
            items: vec![Item::Failure(Event {
                record: 104,
                at: 1020,
                ip: Some(ip_far),
                username: None,
            })],
            more: false,
        };
        let nla_far = Batch {
            source: RDP_NLA_SOURCE.into(),
            reset: false,
            start: 501,
            end: 502,
            header: None,
            items: vec![Item::Failure(Event {
                record: 502,
                at: 1024,
                ip: Some(ip_far),
                username: None,
            })],
            more: false,
        };
        src.apply_primary_batch(&mut m, Protocol::Rdp, sec_far, 1024)?;
        src.apply_aux_batch(&mut m, Protocol::Rdp, RDP_NLA_KEY, nla_far, 1024)?;
        assert_eq!(src.status()[0]["events_seen"], 5);
        assert_eq!(m.engine.active_attempts(Protocol::Rdp), 5);
        assert_eq!(m.db.history_count()?, 5);
        Ok(())
    }

    #[test]
    fn verified_login_success_resets_counter_but_keeps_active_ban() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        let f = Temp::new("ssh-success");
        std::fs::write(&f.0, "init\n")?;
        // OpenSsh is index 9; threshold = 3
        let setting = Settings {
            enabled: true,
            threshold: 3,
            window: 300,
            duration: 3600,
            path: Some(f.0.display().to_string()),
            pattern: None,
            revision: 0,
            ..Settings::default()
        };
        src.configure(&mut m, 9, setting)?;
        src.poll(&mut m, 100, false)?;

        let user_ip: IpAddr = "203.0.113.60".parse().unwrap();
        let banned_ip: IpAddr = "203.0.113.61".parse().unwrap();

        // 2 failed attempts + 1 successful login resets the counter
        f.append(
            b"sshd: Failed password for alice from 203.0.113.60 port 50001 ssh2\n\
              sshd: Failed password for alice from 203.0.113.60 port 50002 ssh2\n\
              sshd: Accepted password for alice from 203.0.113.60 port 50003 ssh2\n",
        );
        src.poll(&mut m, 105, false)?;
        assert!(!m.engine.blocked().contains(&user_ip));
        assert_eq!(m.engine.active_attempts(Protocol::OpenSsh), 0);

        // Next failure counts as 1 instead of triggering a ban (threshold = 3)
        f.append(b"sshd: Failed password for alice from 203.0.113.60 port 50004 ssh2\n");
        src.poll(&mut m, 106, false)?;
        assert!(!m.engine.blocked().contains(&user_ip));
        assert_eq!(m.engine.active_attempts(Protocol::OpenSsh), 1);

        // Already-banned IP stays banned even if a success line is logged afterward
        f.append(
            b"sshd: Failed password for root from 203.0.113.61 port 60001 ssh2\n\
              sshd: Failed password for root from 203.0.113.61 port 60002 ssh2\n\
              sshd: Failed password for root from 203.0.113.61 port 60003 ssh2\n\
              sshd: Accepted publickey for root from 203.0.113.61 port 60004 ssh2\n",
        );
        src.poll(&mut m, 110, false)?;
        assert!(m.engine.blocked().contains(&banned_ip));
        Ok(())
    }

    #[test]
    fn win7_missing_nla_channel_note() {
        assert_eq!(
            rdp_nla_fallback_note(
                "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational EvtQuery: The specified channel could not be found. (os error 15007)"
            ),
            RDP_NLA_MISSING_NOTE
        );
        assert_eq!(
            rdp_nla_fallback_note("RdpCoreTS/Operational EvtQuery: ERROR_EVT_CHANNEL_NOT_FOUND"),
            RDP_NLA_MISSING_NOTE
        );
        let other = rdp_nla_fallback_note("Access is denied. (os error 5)");
        assert!(other.contains("Security 4625 only"));
        assert!(other.contains("os error 5"));
    }

    #[test]
    fn multi_directory_polling_and_empty_dir_idle() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "rustguard-multidir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dir1 = root.join("FTPSVC1");
        let dir2 = root.join("FTPSVC2");
        let dir_empty = root.join("FTPSVC3");
        std::fs::create_dir_all(&dir1)?;
        std::fs::create_dir_all(&dir2)?;
        std::fs::create_dir_all(&dir_empty)?;

        // 2026-01-02T03:04:05Z -> yyMMdd = 260102
        let now = 1_767_323_045u64;
        let log1 = dir1.join("u_ex260102.log");
        let log2 = dir2.join("custom-ftp.log");
        std::fs::write(&log1, "#Fields: c-ip cs-method sc-status\n")?;
        std::fs::write(&log2, "init\n")?;

        let (_, mut m, mut src) = setup()?;
        // Disable RDP so poll only inspects FTP (index 1)
        src.configure(
            &mut m,
            0,
            Settings {
                enabled: false,
                ..Settings::default()
            },
        )?;
        src.configure(
            &mut m,
            1,
            Settings {
                enabled: true,
                threshold: 2,
                window: 300,
                duration: 3600,
                path: Some(dir1.display().to_string()),
                paths: vec![dir2.display().to_string(), dir_empty.display().to_string()],
                ..Settings::default()
            },
        )?;

        // Baseline poll succeeds with NO error even though dir_empty has no .log files yet
        src.poll(&mut m, now, false)?;
        assert!(src.status()[1]["error"].is_null());

        // Append failures to BOTH directories simultaneously
        OpenOptions::new()
            .append(true)
            .open(&log1)?
            .write_all(b"198.51.100.71 PASS 530\n198.51.100.71 PASS 530\n")?;
        OpenOptions::new()
            .append(true)
            .open(&log2)?
            .write_all(
                b"[FTP Session 1 198.51.100.72 u] 530 Login or password incorrect.\n\
                  [FTP Session 2 198.51.100.72 u] 530 Login or password incorrect.\n",
            )?;

        src.poll(&mut m, now + 5, false)?;
        assert!(src.status()[1]["error"].is_null());
        let ip1: IpAddr = "198.51.100.71".parse().unwrap();
        let ip2: IpAddr = "198.51.100.72".parse().unwrap();
        assert!(m.engine.blocked().contains(&ip1));
        assert!(m.engine.blocked().contains(&ip2));
        assert!(m.db.source_cursor("ftp")?.is_some());
        assert!(m.db.source_cursor("ftp#1")?.is_some());

        std::fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn per_protocol_exclusions_exempt_rdp_only() -> Result<()> {
        let (_, mut m, mut src) = setup()?;
        let rdp_file = Temp::new("excl-rdp");
        let ftp_file = Temp::new("excl-ftp");
        std::fs::write(&rdp_file.0, "init\n")?;
        std::fs::write(&ftp_file.0, "init\n")?;

        // RDP (index 0): exempt 192.0.2.50
        src.configure(
            &mut m,
            0,
            Settings {
                enabled: true,
                threshold: 2,
                window: 300,
                duration: 3600,
                path: Some(rdp_file.0.display().to_string()),
                pattern: Some(r"^FAIL (?P<ip>\S+)$".into()),
                exclusions: vec!["192.0.2.50".into()],
                ..Settings::default()
            },
        )?;
        // FTP (index 1): NO exclusion for 192.0.2.50
        src.configure(
            &mut m,
            1,
            Settings {
                enabled: true,
                threshold: 2,
                window: 300,
                duration: 3600,
                path: Some(ftp_file.0.display().to_string()),
                ..Settings::default()
            },
        )?;

        src.poll(&mut m, 100, false)?;

        let ip: IpAddr = "192.0.2.50".parse().unwrap();
        // 3 RDP failures for 192.0.2.50 -> must stay exempt and NOT block
        rdp_file.append(b"FAIL 192.0.2.50\nFAIL 192.0.2.50\nFAIL 192.0.2.50\n");
        src.poll(&mut m, 105, false)?;
        assert!(!m.engine.blocked().contains(&ip));
        assert_eq!(m.engine.active_attempts(Protocol::Rdp), 0);

        // 2 FTP failures for 192.0.2.50 -> must count and BLOCK
        ftp_file.append(
            b"[FTP Session 1 192.0.2.50 u] 530 Login incorrect.\n\
              [FTP Session 2 192.0.2.50 u] 530 Login incorrect.\n",
        );
        src.poll(&mut m, 106, false)?;
        assert!(m.engine.blocked().contains(&ip));
        assert_eq!(
            m.engine.ban_details().get(&ip).and_then(|b| b.protocol),
            Some(Protocol::Ftp)
        );
        Ok(())
    }
}
