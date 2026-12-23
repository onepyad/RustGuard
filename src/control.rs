use crate::{
    Monitor, Network, Store,
    cli::Request,
    config::{CentralConfig, Config, Mode, Settings},
    firewall::WindowsFirewall,
    lists::Lists,
    storage::CentralSyncState,
};
use anyhow::{Context, Result, ensure};
use guard_core::{Protocol, Reconciler};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
    time::{Duration, Instant},
};

struct PendingSync {
    worker: std::thread::JoinHandle<Result<(Value, crate::sync_health::Sample)>>,
    max_seq: Option<u64>,
    pushed_count: usize,
    next_ban: Option<IpAddr>,
    obsolete: bool,
    manual: bool,
}

pub struct Control {
    pub(crate) updater: Option<crate::service_update::Updater>,
    pub(crate) time_sync: Option<crate::time_sync::TimeSync>,
    mode: Mode,
    mode_overridden: bool,
    debug: bool,
    started_at: Instant,
    last_heartbeat: Instant,
    poll_secs: u64,
    retention_secs: u64,
    config_path: Option<PathBuf>,
    database_path: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    pub sources: crate::collectors::Sources,
    trusted: Vec<Network>,
    firewall: Option<WindowsFirewall>,
    wfp: Option<crate::wfp::WfpBlocker>,
    wfp_error: Option<String>,
    wfp_logged: bool,
    fw_cleaned_for_wfp: bool,
    reconciler: Reconciler,
    applied_ips: BTreeSet<IpAddr>,
    applied_networks: BTreeSet<Network>,
    desired: BTreeSet<IpAddr>,
    desired_networks: BTreeSet<Network>,
    errors: Vec<String>,
    last_collector_errors: BTreeMap<Protocol, String>,
    last_firewall_errors: Vec<String>,
    central: CentralConfig,
    central_state: CentralSyncState,
    central_allow_count: usize,
    central_deny_count: usize,
    server_sharing: Option<bool>,
    published_bans: Option<u64>,
    last_sync_attempt: Option<Instant>,
    pending_sync: Option<PendingSync>,
    sync_health: crate::sync_health::Health,
    diagnostic_job: Option<Value>,
    sync_id: u64,
    sync_result: Option<(u64, Value)>,
    ban_cursor: Option<IpAddr>,
    blocking_rules: guard_core::BlockingRules,
    geoip_cfg: crate::geoip::GeoIpConfig,
    geoip: crate::geoip::GeoIpResolver,
    actions_cfg: crate::actions::ActionsConfig,
    fw_profiles_cache: Option<(Instant, (bool, bool, bool))>,
    external_ip_rx: Option<std::sync::mpsc::Receiver<IpAddr>>,
    protected_hosts: BTreeSet<Network>,
    hosts_checked: Option<Instant>,
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "observe",
        Mode::Enforce => "enforce",
        Mode::Cleanup => "cleanup",
    }
}

fn monitor_mode_name(mode: crate::config::MonitorMode) -> &'static str {
    match mode {
        crate::config::MonitorMode::Logs => "logs",
        crate::config::MonitorMode::Traffic => "traffic",
        crate::config::MonitorMode::Both => "both",
    }
}

fn traffic_method_name(method: crate::config::TrafficMethod) -> &'static str {
    match method {
        crate::config::TrafficMethod::Npcap => "npcap",
        crate::config::TrafficMethod::RawSockets => "raw_sockets",
    }
}

fn default_example_path(p: Protocol) -> Option<&'static str> {
    static DEFAULTS: std::sync::LazyLock<BTreeMap<Protocol, Option<String>>> =
        std::sync::LazyLock::new(|| {
            Config::parse(crate::config::default_toml())
                .map(|cfg| {
                    cfg.modules
                        .into_iter()
                        .map(|(proto, s)| (proto, s.path))
                        .collect()
                })
                .unwrap_or_default()
        });
    DEFAULTS.get(&p).and_then(|opt| opt.as_deref())
}

impl Control {
    pub fn new(cfg: &Config) -> Result<Self> {
        let firewall = if cfg.firewall == Mode::Observe {
            None
        } else {
            Some(WindowsFirewall::new()?)
        };
        let (wfp, wfp_error) = if cfg.firewall == Mode::Enforce && !cfg!(test) {
            match crate::wfp::WfpBlocker::new() {
                Ok(blocker) => (Some(blocker), None),
                Err(e) => (None, Some(format!("{e:#}"))),
            }
        } else {
            (None, None)
        };
        Ok(Self {
            mode: cfg.firewall,
            mode_overridden: false,
            debug: false,
            started_at: Instant::now(),
            last_heartbeat: Instant::now(),
            poll_secs: cfg.poll_secs,
            retention_secs: cfg.retention_secs,
            config_path: None,
            database_path: None,
            audit_log: None,
            sources: crate::collectors::Sources::new(cfg)?,
            trusted: cfg.trusted.clone(),
            firewall,
            wfp,
            wfp_error,
            wfp_logged: false,
            fw_cleaned_for_wfp: false,
            reconciler: Reconciler::default(),
            applied_ips: BTreeSet::new(),
            applied_networks: BTreeSet::new(),
            desired: BTreeSet::new(),
            desired_networks: BTreeSet::new(),
            errors: vec![],
            last_collector_errors: BTreeMap::new(),
            last_firewall_errors: vec![],
            central: cfg.central.clone(),
            central_state: CentralSyncState::default(),
            central_allow_count: 0,
            central_deny_count: 0,
            server_sharing: None,
            updater: None,
            time_sync: None,
            published_bans: None,
            last_sync_attempt: None,
            pending_sync: None,
            sync_health: Default::default(),
            diagnostic_job: None,
            sync_id: 0,
            sync_result: None,
            ban_cursor: None,
            blocking_rules: cfg.blocking_rules.clone(),
            geoip_cfg: cfg.geoip.clone(),
            geoip: crate::geoip::GeoIpResolver::from_config(&cfg.geoip),
            actions_cfg: cfg.actions.clone(),
            fw_profiles_cache: None,
            external_ip_rx: None,
            protected_hosts: BTreeSet::new(),
            hosts_checked: None,
        })
    }

    pub fn from_config_and_store(cfg: &mut Config, db: &Store) -> Result<Self> {
        let mode_overridden = if let Some(raw_mode) = db.get_mode_override()? {
            cfg.firewall = crate::config::parse_mode(&raw_mode).map_err(anyhow::Error::msg)?;
            true
        } else {
            false
        };
        if let Some(central_override) = db.get_central_override()? {
            cfg.central = central_override;
        }
        if let Some((br, geo, act)) = db.get_advanced_settings()? {
            cfg.blocking_rules = br;
            cfg.geoip = geo;
            cfg.actions = act;
        }
        let debug = db.get_debug_logging()?;
        let central_state = db.get_central_sync_state()?;
        let cached_central = db.central_lists(0)?;
        let mut control = Self::new(cfg)?;
        control.mode_overridden = mode_overridden;
        control.debug = debug;
        control.sources.set_debug(debug);
        control.central_state = central_state;
        control.central_allow_count = cached_central.allow.len();
        control.central_deny_count =
            cached_central.deny.len() + cached_central.deny_networks.len();
        control.sources.hydrate_stats(db)?;
        Ok(control)
    }

    pub fn with_paths(
        mut self,
        config_path: PathBuf,
        database_path: PathBuf,
        audit_log: PathBuf,
    ) -> Self {
        let data_dir = database_path
            .parent()
            .or_else(|| config_path.parent())
            .map(PathBuf::from);
        if let Some(dir) = data_dir
            && self.geoip_cfg.db_path.is_none()
        {
            let default_csv = crate::geoip::default_db_path(&dir);
            if default_csv.exists() {
                if let Ok(n) = self.geoip.load_csv_file(&default_csv) {
                    self.geoip_cfg.db_path = Some(default_csv.to_string_lossy().into_owned());
                    crate::service::append_audit_log(
                        &audit_log,
                        &format!("geoip_offline_loaded ranges={n} path={}", default_csv.display()),
                    );
                }
            } else if self.geoip_cfg.online_lookup && !cfg!(test) {
                self.geoip.spawn_auto_download(default_csv);
            }
        }
        self.config_path = Some(config_path);
        self.database_path = Some(database_path);
        self.audit_log = Some(audit_log);
        self
    }

    fn query_fw_profiles(&mut self) -> Option<(bool, bool, bool)> {
        if let Some((at, states)) = self.fw_profiles_cache
            && at.elapsed() < Duration::from_secs(10)
        {
            return Some(states);
        }
        let states = if let Some(fw) = &self.firewall {
            fw.profile_states().ok()
        } else if !cfg!(test) {
            WindowsFirewall::new().ok().and_then(|fw| fw.profile_states().ok())
        } else {
            None
        };
        if let Some(s) = states {
            self.fw_profiles_cache = Some((Instant::now(), s));
        }
        states
    }

    pub fn poll_secs(&self) -> u64 {
        self.poll_secs
    }

    pub fn trusted_config(&self) -> &[Network] {
        &self.trusted
    }

    /// Spawns a non-blocking background thread to detect the server's own public
    /// (external) IP address and feed it into `sync()` for automatic whitelisting.
    pub fn start_external_ip_discovery(&mut self) {
        if cfg!(test) {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.external_ip_rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("rustguard-extip".into())
            .spawn(move || {
                if let Some(ip) = crate::geoip::detect_public_ip() {
                    let _ = tx.send(ip);
                }
            });
    }

    fn apply_detected_external_ip(&mut self, m: &mut Monitor, ip: IpAddr) -> Result<bool> {
        let ip = guard_core::normalize(ip);
        if crate::geoip::is_non_public_ip(ip) {
            return Ok(false);
        }
        let ip_str = ip.to_string();
        if m.db.get_auto_external_ip()?.as_deref() == Some(ip_str.as_str()) {
            return Ok(false);
        }
        if !self.trusted.iter().any(|net| net.contains(ip)) {
            m.db.change(true, true, &ip_str, None)?;
        }
        m.db.set_auto_external_ip(&ip_str)?;
        self.audit(&format!("auto_allow_external_ip ip={ip}"));
        Ok(true)
    }

    pub fn mode_str(&self) -> &'static str {
        mode_name(self.mode)
    }

    pub fn is_debug(&self) -> bool {
        self.debug
    }

    pub fn enable_runtime_debug(&mut self) {
        self.debug = true;
        self.sources.set_debug(true);
    }

    fn audit(&self, event: &str) {
        if let Some(path) = &self.audit_log {
            crate::service::append_audit_log(path, event);
        }
    }

    pub fn log_debug(&self, msg: &str) {
        if self.debug {
            self.audit(&format!("[DEBUG] {msg}"));
        }
    }

    fn read_service_log(&self, limit: usize) -> Vec<String> {
        self.audit_log
            .as_deref()
            .map(|p| crate::service::read_audit_log_tail(p, limit))
            .unwrap_or_default()
    }

    pub fn flush_diagnostics(&mut self) {
        for diag in self.sources.take_logs() {
            self.audit(&diag);
        }

        let current_errors = self.sources.errors();
        if current_errors != &self.last_collector_errors {
            for p in Protocol::ALL {
                let cur = current_errors.get(&p);
                let prev = self.last_collector_errors.get(&p);
                if cur != prev {
                    match cur {
                        Some(err) => self.audit(&format!(
                            "collector_error protocol={} err={}",
                            crate::storage::label(p),
                            err
                        )),
                        None => self.audit(&format!(
                            "collector_error_cleared protocol={}",
                            crate::storage::label(p)
                        )),
                    }
                }
            }
            self.last_collector_errors = current_errors.clone();
        }

        for outcome in self.sources.take_outcomes() {
            let proto = crate::storage::label(outcome.protocol);
            if let crate::Decision::BlockUntil(until) = outcome.decision {
                let country = self.geoip.lookup(outcome.ip);
                let cc_tag = country
                    .as_deref()
                    .map(|c| format!(" [{c}]"))
                    .unwrap_or_default();
                self.audit(&format!(
                    "ban_triggered protocol={proto} ip={}{cc_tag} until={until}",
                    outcome.ip
                ));
                if self.actions_enabled() {
                    crate::actions::dispatch_async(
                        &self.actions_cfg,
                        crate::actions::ActionEvent {
                            ip: outcome.ip,
                            protocol: proto.to_owned(),
                            country,
                            username: None,
                            until: Some(until),
                            at: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0),
                        },
                    );
                }
            }
            if self.debug {
                let dec = match outcome.decision {
                    crate::Decision::Disabled => "disabled",
                    crate::Decision::Exempt => "exempt",
                    crate::Decision::Counted(_) => "counted",
                    crate::Decision::AlreadyBlocked => "already_blocked",
                    crate::Decision::BlockUntil(_) => "would_block",
                };
                self.log_debug(&format!(
                    "failure protocol={proto} ip={} decision={dec}",
                    outcome.ip
                ));
            }
        }
    }

    fn actions_enabled(&self) -> bool {
        self.mode == Mode::Enforce && self.actions_cfg.enabled
    }

    pub fn is_cleanup(&self) -> bool {
        self.mode == Mode::Cleanup
    }

    pub fn central_sync_due(&self) -> bool {
        if let Some(sync) = &self.pending_sync {
            return sync.worker.is_finished();
        }
        if !self.central.enabled {
            return false;
        }
        if self.time_sync.as_ref().is_some_and(|t| t.finished()) {
            return true;
        }
        match self.last_sync_attempt {
            None => true,
            Some(last) => last.elapsed() >= Duration::from_secs(self.central.sync_secs),
        }
    }

    pub fn tick_updates(&mut self, db: &Store, now: u64) {
        if let Some(task) = &mut self.time_sync {
            match task.poll(db) {
                Ok(None) => {}
                Ok(Some(code)) => {
                    self.audit(&format!("time_sync code={code}"));
                    self.last_sync_attempt = None;
                }
                Err(e) => self.audit(&format!("time_sync_error error={e:#}")),
            }
        }
        let Some(updater) = &mut self.updater else { return };
        match updater.tick(db, now) {
            Ok(false) => return,
            Ok(true) => {
                let report = updater.report();
                let msg = format!("service_update phase={:?} target={} error={}",
                    report.phase, report.target.as_deref().unwrap_or("-"), report.error.as_deref().unwrap_or("-"));
                self.audit(&msg);
            }
            Err(e) => self.audit(&format!("service_update error={e:#}")),
        }
        self.last_sync_attempt = None;
    }

    pub fn maybe_sync_central(&mut self, m: &mut Monitor, now: u64) {
        if !self.central_sync_due() {
            return;
        }
        if let Some(sync) = self.pending_sync.take() {
            // Only join a finished worker. SQLite, COM and policy changes stay
            // on the service thread. Never apply a previous endpoint's response.
            let manual = sync.manual;
            let result = if sync.obsolete {
                Ok(json!({"synced": false, "last_error": "Настройки сервера изменились"}))
            } else {
                self.finish_sync(m, now, sync)
            };
            let value = result.unwrap_or_else(|e| self.sync_failure(m, e));
            // Automatic pages may finish before a manual IPC caller polls.
            if manual {
                self.sync_result = Some((self.sync_id, value));
            }
        } else if let Err(e) = self.start_sync(m, now, false) {
            self.sync_failure(m, e);
        }
    }

    fn sync_failure(&mut self, m: &mut Monitor, error: anyhow::Error) -> Value {
        self.sync_health.failure();
        let message = format!("{error:#}");
        self.central_state.last_error = Some(message.clone());
        let _ = m.db.set_central_sync_state(&self.central_state);
        self.audit(&format!("central_sync_error error={message}"));
        json!({"synced": false, "last_sync_at": self.central_state.last_sync_at, "last_error": message})
    }

    fn apply_mode(&mut self, m: &mut Monitor, next_mode: Mode) -> Result<()> {
        let next_fw = match (next_mode, self.firewall.is_some()) {
            (Mode::Observe, _) => None,
            (Mode::Enforce | Mode::Cleanup, true) => None,
            (Mode::Enforce | Mode::Cleanup, false) => Some(WindowsFirewall::new()?),
        };
        m.db.set_mode_override(Some(mode_name(next_mode)))?;
        if next_mode == Mode::Observe {
            self.firewall = None;
            self.wfp = None;
            self.wfp_error = None;
            self.wfp_logged = false;
            self.reconciler = Reconciler::default();
            self.applied_ips.clear();
            self.applied_networks.clear();
            self.errors.clear();
        } else {
            if let Some(fw) = next_fw {
                self.firewall = Some(fw);
            }
            if next_mode == Mode::Enforce {
                if self.wfp.is_none() && !cfg!(test) {
                    match crate::wfp::WfpBlocker::new() {
                        Ok(blocker) => {
                            self.wfp = Some(blocker);
                            self.wfp_error = None;
                            self.wfp_logged = true;
                            self.audit("wfp_active");
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            self.wfp_error = Some(msg.clone());
                            self.wfp_logged = true;
                            self.audit(&format!("wfp_init_error err={msg}"));
                        }
                    }
                }
            } else {
                self.wfp = None;
                self.wfp_error = None;
                self.wfp_logged = false;
            }
        }
        if let Some(sync) = &mut self.pending_sync {
            sync.obsolete = true;
        }
        self.ban_cursor = None;
        self.last_sync_attempt = None;
        self.mode = next_mode;
        self.mode_overridden = true;
        self.sources.config.firewall = next_mode;
        self.audit(&format!("mode_change mode={}", mode_name(next_mode)));
        Ok(())
    }

    fn apply_general(&mut self, m: &mut Monitor, poll_secs: u64, retention_secs: u64) -> Result<()> {
        let mut candidate = self.sources.config.clone();
        candidate
            .apply_general_overrides(Some(poll_secs), Some(retention_secs))
            .map_err(anyhow::Error::msg)?;
        let retention_secs = candidate.retention_secs;
        m.db.set_general_overrides(poll_secs, retention_secs)?;
        self.sources.config = candidate;
        self.poll_secs = poll_secs;
        self.retention_secs = retention_secs;
        m.retention = retention_secs;
        self.audit(&format!(
            "update_general poll_secs={poll_secs} retention_secs={retention_secs}"
        ));
        Ok(())
    }

    fn apply_central_response(
        &mut self,
        m: &mut Monitor,
        resp: &Value,
        max_seq: Option<u64>,
    ) -> Result<()> {
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let msg = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("central server rejected sync");
            anyhow::bail!("{msg}");
        }

        self.server_sharing = resp["share_bans"].as_bool();
        self.published_bans = resp["published_bans"].as_u64();
        if let Some(seq) = max_seq {
            self.central_state.last_event_seq = self.central_state.last_event_seq.max(seq);
        }

        if self.central.pull_lists {
            if let Some(lists_obj) = resp.get("lists").and_then(Value::as_object) {
                let mut allow = Vec::new();
                if let Some(arr) = lists_obj.get("allow").and_then(Value::as_array) {
                    for entry in arr {
                        let s = entry
                            .as_str()
                            .context("central lists.allow contains non-string entry")?;
                        allow.push(s.to_owned());
                    }
                }
                let mut deny = BTreeMap::new();
                if let Some(map) = lists_obj.get("deny").and_then(Value::as_object) {
                    for (ip, exp) in map {
                        let expiry = if exp.is_null() {
                            None
                        } else {
                            Some(
                                exp.as_u64()
                                    .with_context(|| format!("invalid central deny expiry for {ip}"))?,
                            )
                        };
                        deny.insert(ip.clone(), expiry);
                    }
                }
                let mut deny_networks = BTreeMap::new();
                if let Some(map) = lists_obj.get("deny_networks").and_then(Value::as_object) {
                    for (cidr, exp) in map {
                        let expiry = if exp.is_null() {
                            None
                        } else {
                            Some(exp.as_u64().with_context(|| {
                                format!("invalid central deny network expiry for {cidr}")
                            })?)
                        };
                        deny_networks.insert(cidr.clone(), expiry);
                    }
                }
                m.db.replace_central_lists(&allow, &deny, &deny_networks)?;
            }
            if let Some(rev) = resp.get("lists_revision").and_then(Value::as_u64) {
                self.central_state.lists_revision = rev;
            }
        }

        if self.central.pull_settings {
            if let Some(policy_obj) = resp.get("policy").and_then(Value::as_object) {
                let protection = policy_obj.get("protection").filter(|v| !v.is_null())
                    .map(|v| serde_json::from_value::<guard_core::Protection>(v.clone())).transpose()?;
                if let Some(ref p) = protection {
                    p.validate().map_err(anyhow::Error::msg)?;
                }
                let next_poll = policy_obj
                    .get("poll_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(self.poll_secs);
                let next_retention = policy_obj
                    .get("retention_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(self.retention_secs);

                // Raise retention first if needed so longer protocol windows/bans validate cleanly.
                if next_retention > self.retention_secs {
                    self.apply_general(m, self.poll_secs, next_retention)?;
                }

                if let Some(protocols) = policy_obj.get("protocols").and_then(Value::as_array) {
                    for item in protocols {
                        let index = item
                            .get("index")
                            .and_then(Value::as_u64)
                            .context("central policy protocol missing index")?
                            as usize;
                        let &proto = Protocol::ALL
                            .get(index)
                            .with_context(|| format!("central policy protocol index out of range: {index}"))?;
                        let enabled = item
                            .get("enabled")
                            .and_then(Value::as_bool)
                            .context("central policy protocol missing enabled")?;
                        let threshold = item
                            .get("threshold")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok())
                            .context("central policy protocol missing valid threshold")?;
                        let window = item
                            .get("window")
                            .and_then(Value::as_u64)
                            .context("central policy protocol missing window")?;
                        let duration = item
                            .get("duration")
                            .and_then(Value::as_u64)
                            .context("central policy protocol missing duration")?;
                        let path = item
                            .get("path")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .filter(|s| !s.is_empty());
                        let pattern = item
                            .get("pattern")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .filter(|s| !s.is_empty());

                        let cur = &self.sources.config.modules[&proto];
                        let paths = item
                            .get("paths")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_else(|| cur.paths.clone());
                        let monitor_mode = match item.get("monitor_mode").and_then(Value::as_str) {
                            Some(s) => crate::config::parse_monitor_mode(s)
                                .map_err(anyhow::Error::msg)?,
                            None => cur.monitor_mode,
                        };
                        let traffic_method =
                            match item.get("traffic_method").and_then(Value::as_str) {
                                Some(s) => crate::config::parse_traffic_method(s)
                                    .map_err(anyhow::Error::msg)?,
                                None => cur.traffic_method,
                            };
                        let ports = item
                            .get("ports")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_else(|| cur.ports.clone());
                        let exclusions = item
                            .get("exclusions")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_else(|| cur.exclusions.clone());
                        let server_type = match item.get("server_type") {
                            Some(Value::Null) => None,
                            Some(Value::String(s)) => {
                                let t = s.trim();
                                (!t.is_empty()).then(|| t.to_owned())
                            }
                            _ => cur.server_type.clone(),
                        };

                        if cur.enabled != enabled
                            || cur.threshold != threshold
                            || cur.window != window
                            || cur.duration != duration
                            || cur.path != path
                            || cur.pattern != pattern
                            || cur.paths != paths
                            || cur.monitor_mode != monitor_mode
                            || cur.traffic_method != traffic_method
                            || cur.ports != ports
                            || cur.exclusions != exclusions
                            || cur.server_type != server_type
                        {
                            let rev = cur.revision;
                            self.sources.configure(
                                m,
                                index,
                                Settings {
                                    enabled,
                                    threshold,
                                    window,
                                    duration,
                                    path,
                                    pattern,
                                    revision: rev,
                                    paths,
                                    monitor_mode,
                                    traffic_method,
                                    ports,
                                    exclusions,
                                    server_type,
                                },
                            )?;
                            self.retention_secs = self.sources.config.retention_secs;
                        }
                    }
                }

                if next_poll != self.poll_secs || next_retention != self.retention_secs {
                    self.apply_general(m, next_poll, next_retention)?;
                }

                if let Some(p) = protection {
                    let mut geo = self.geoip_cfg.clone();
                    geo.mode = serde_json::from_value(json!(p.geo_mode))?;
                    geo.countries = p.countries;
                    geo.online_lookup = p.online_lookup;
                    if let Some(path) = p.geo_db_path {
                        geo.db_path = Some(path);
                    }
                    geo.validate().map_err(anyhow::Error::msg)?;
                    let mut actions = self.actions_cfg.clone();
                    actions.enabled = p.actions_enabled;
                    actions.timeout_secs = p.timeout_secs;
                    actions.validate().map_err(anyhow::Error::msg)?;
                    m.db.set_advanced_settings(&p.blocking_rules, &geo, &actions)?;
                    m.engine.set_blocking_rules(p.blocking_rules.clone());
                    self.blocking_rules = p.blocking_rules;
                    if self.geoip_cfg != geo {
                        self.geoip = crate::geoip::GeoIpResolver::from_config(&geo);
                        self.geoip_cfg = geo;
                    }
                    self.actions_cfg = actions;
                }
                if let Some(mode_str) = policy_obj.get("mode").and_then(Value::as_str) {
                    let next_mode =
                        crate::config::parse_mode(mode_str).map_err(anyhow::Error::msg)?;
                    if next_mode != self.mode {
                        self.apply_mode(m, next_mode)?;
                    }
                }
            }
            if let Some(rev) = resp.get("policy_revision").and_then(Value::as_u64) {
                self.central_state.policy_revision = rev;
                self.central_state.profile_revision = resp["profile_revision"].as_u64();
            }
        }

        Ok(())
    }

    fn shared_ban_page(
        &self,
        bans: &BTreeMap<IpAddr, guard_core::BanInfo>,
        manual: &BTreeMap<IpAddr, Option<u64>>,
        now: u64,
    ) -> (Vec<Value>, BTreeMap<IpAddr, Option<u64>>, Option<IpAddr>) {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut automatic = Vec::new();
        let mut local = BTreeMap::new();
        if self.mode != Mode::Enforce || !self.central.share_bans {
            return (automatic, local, None);
        }
        let start = self.ban_cursor.map_or(Unbounded, Excluded);
        let mut last = None;
        for ip in self.desired.range((start, Unbounded)) {
            if !self.reconciler.is_applied(ip) {
                continue;
            }
            // Never upload a downloaded address just because the firewall applied it.
            let auto = bans.get(ip).filter(|info| info.until > now);
            let deny = manual
                .get(ip)
                .copied()
                .filter(|t| t.is_none_or(|t| t > now));
            if auto.is_none() && deny.is_none() {
                continue;
            }
            if Network::from_ip(*ip).unsafe_for_global_deny() {
                continue;
            }
            if automatic.len() + local.len() == guard_core::MAX_SYNC_BATCH {
                return (automatic, local, last);
            }
            if let Some(expiry) = deny
                && expiry.is_none_or(|t| auto.is_none_or(|info| t >= info.until))
            {
                local.insert(*ip, expiry);
            } else if let Some(info) = auto {
                automatic.push(json!({
                    "ip": ip,
                    "protocol": info.protocol.map(crate::storage::label).unwrap_or(""),
                    "until": info.until,
                }));
            }
            last = Some(*ip);
        }
        (automatic, local, None)
    }

    fn start_sync(&mut self, m: &mut Monitor, now: u64, manual: bool) -> Result<Value> {
        if let Some(sync) = &mut self.pending_sync {
            ensure!(!sync.obsolete, "Предыдущая синхронизация ещё завершается");
            sync.manual |= manual;
            return Ok(json!({"pending": self.sync_id}));
        }
        self.last_sync_attempt = Some(Instant::now());
        if !self.central.enabled {
            return Ok(json!({
                "synced": false,
                "last_sync_at": self.central_state.last_sync_at,
                "last_error": "Центральный сервер отключён",
            }));
        }

        let pending_events = if self.central.push_events {
            m.db.events_since_seq(self.central_state.last_event_seq, 200)?
        } else {
            Vec::new()
        };
        let pushed_count = pending_events.len();
        let max_seq = pending_events.last().map(|(seq, _)| *seq);
        let recent_events: Vec<Value> = pending_events.into_iter().map(|(_, v)| v).collect();

        let local = m.db.lists(now)?;
        let cloud = m.db.central_lists(now)?;
        let (shared_bans, manual_bans, next_ban) =
            self.shared_ban_page(m.engine.ban_details(), &local.deny, now);
        let mut local_applied = 0usize;
        let mut cloud_applied = 0usize;
        if self.mode == Mode::Enforce {
            for ip in self
                .desired
                .iter()
                .filter(|ip| self.reconciler.is_applied(ip))
            {
                if local.deny.contains_key(ip) || m.engine.ban_details().contains_key(ip) {
                    local_applied += 1;
                }
                if self.central.pull_lists && cloud.deny.contains_key(ip) {
                    cloud_applied += 1;
                }
            }
            if self.central.pull_lists {
                for net in &self.desired_networks {
                    if self.applied_networks.contains(net)
                        && cloud.deny_networks.contains_key(net)
                    {
                        cloud_applied += 1;
                    }
                }
            }
        }

        let host = crate::central::hostname();
        let agent_name = self
            .central
            .agent_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| host.clone());
        let firewall_enabled = if self.wfp.is_some() {
            Some(true)
        } else {
            self.query_fw_profiles().map(|(d, p, u)| d && p && u)
        };
        let payload = json!({
            "agent_name": agent_name,
            "hostname": host,
            "os_version": crate::central::os_version(),
            "agent_version": env!("CARGO_PKG_VERSION"),
            "updater": self.updater.as_ref().map(|u| u.report()),
            "mode": mode_name(self.mode),
            "firewall_enabled": firewall_enabled,
            "desired_count": self.desired.len() + self.desired_networks.len(),
            "uptime_secs": self.started_at.elapsed().as_secs(),
            "lists_revision": self.central_state.lists_revision,
            "policy_revision": self.central_state.policy_revision,
            "protocols": self.sources.status(),
            "recent_events": recent_events,
            "shared_bans": shared_bans,
            "ban_status": {
                "pull_settings": self.central.pull_settings,
                "share_bans": self.central.share_bans,
                "pull_lists": self.central.pull_lists,
                "local_applied": local_applied,
                "cloud_applied": cloud_applied,
            },
            "ban_page": {"after": self.ban_cursor, "through": next_ban, "manual": manual_bans},
        });

        let cfg = self.central.clone();
        let health = self.sync_health;
        let time_sync = self.time_sync.as_ref()
            .filter(|_| cfg.url.trim().starts_with("https://"))
            .map(|task| task.report());
        let job = self.diagnostic_job.clone();
        let log = self.audit_log.clone();
        let debug = self.is_debug();
        let worker = std::thread::Builder::new()
            .name("rustguard-central".into())
            .spawn(move || {
                let mut payload = payload;
                let report = || {
                    let mut data = health.report(cfg.sync_secs);
                    if let Some(task) = &time_sync {
                        data["time_sync"] = task.clone();
                    }
                    data
                };
                if let Some(job) = job
                    && let (Some(id), Some(from), Some(to)) = (
                        job["id"].as_str(), job["from"].as_u64(), job["to"].as_u64()
                    )
                    && id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit())
                    && from < to && to - from <= 168 * 3600 && now.abs_diff(to) <= 3600
                {
                    let diagnostics = crate::diagnostics::collect(log.as_deref(), debug, from, to);
                    if job["gzip"] == true {
                        payload["health"] = report();
                        payload["diagnostic_report"] = json!({"id": id, "report": diagnostics});
                        if let Ok(bytes) = guard_core::diagnostic_wire::gzip_sync(&mut payload) {
                            return crate::central::send_sync(&cfg, bytes, true);
                        }
                        payload.as_object_mut().unwrap().remove("diagnostic_report");
                        payload["health"] = report();
                        return crate::central::post_sync(&cfg, &payload);
                    }
                    let room = (2 * 1024 * 1024_usize).saturating_sub(serde_json::to_vec(&payload)?.len() + 768);
                    if let Some(data) = guard_core::diagnostic_wire::encode(diagnostics, room, job["zlib"] == true) {
                        payload["diagnostic_report"] = json!({"id": id, "report": data});
                    }
                }
                payload["health"] = report();
                crate::central::post_sync(&cfg, &payload)
            })?;
        self.sync_id += 1;
        self.pending_sync = Some(PendingSync {
            worker,
            max_seq,
            pushed_count,
            next_ban,
            obsolete: false,
            manual,
        });
        Ok(json!({"pending": self.sync_id}))
    }

    fn finish_sync(&mut self, m: &mut Monitor, now: u64, sync: PendingSync) -> Result<Value> {
        let (response, sample) = sync
            .worker
            .join()
            .map_err(|_| anyhow::anyhow!("central worker failed"))??;
        if response["ok"] == true {
            self.diagnostic_job = response.get("diagnostic_job").cloned();
        }
        if response["ok"] == true && let Some(updater) = &mut self.updater {
            updater.receive(response["update_job"].as_str());
        }
        let previous = (self.central_state.policy_revision, self.central_state.profile_revision);
        self.apply_central_response(m, &response, sync.max_seq)?;
        if let Err(e) = self.update(m, now, true) {
            (self.central_state.policy_revision, self.central_state.profile_revision) = previous;
            return Err(e);
        }
        self.central_state.last_sync_at = Some(now);
        self.central_state.last_error = None;
        if let Err(e) = m.db.set_central_sync_state(&self.central_state) {
            (self.central_state.policy_revision, self.central_state.profile_revision) = previous;
            return Err(e.into());
        }
        if self.central.pull_settings && response["policy"].is_object()
            && previous.0 != self.central_state.policy_revision
        {
            // Confirm the applied delivery on the next service tick.
            self.last_sync_attempt = None;
        }
        if self.mode == Mode::Enforce {
            self.ban_cursor = sync.next_ban;
            if self.ban_cursor.is_some() {
                self.last_sync_attempt = None;
            }
        }
        self.sync_health.success(sample);
        if response["ok"] == true && self.central.url.trim().starts_with("https://")
            && let Some(task) = &mut self.time_sync {
            let job = response["time_sync_job"].as_str();
            match task.receive(&m.db, job) {
                Ok(true) => {
                    self.last_sync_attempt = None;
                    if job.is_some() { self.audit("time_sync requested"); }
                }
                Ok(false) => {}
                Err(e) => self.audit(&format!("time_sync_error error={e:#}")),
            }
        }
        self.audit(&format!(
            "central_sync ok lists_rev={} policy_rev={} events={}",
            self.central_state.lists_revision,
            self.central_state.policy_revision,
            sync.pushed_count
        ));
        Ok(json!({
            "synced": true,
            "last_sync_at": now,
            "last_error": Value::Null,
            "lists_revision": self.central_state.lists_revision,
            "policy_revision": self.central_state.policy_revision,
        }))
    }

    pub fn discover_services(
        &mut self,
        m: &mut Monitor,
        apply: bool,
        first_start: bool,
    ) -> Result<Value> {
        let detected = crate::discover::detect_system_services();
        self.discover_services_with(m, detected, apply, first_start)
    }

    fn discover_services_with(
        &mut self,
        m: &mut Monitor,
        detected: Vec<crate::discover::DetectedService>,
        apply: bool,
        first_start: bool,
    ) -> Result<Value> {
        let mut items = Vec::with_capacity(detected.len());
        let mut applied_count: usize = 0;
        let mut applied_protocols: Vec<&'static str> = Vec::new();
        let mut detected_protocols: Vec<&'static str> = Vec::new();

        for item in detected {
            let Some(&p) = Protocol::ALL.get(item.index) else {
                continue;
            };
            detected_protocols.push(item.protocol);
            let current = self.sources.config.modules[&p].clone();
            let already_enabled = current.enabled;
            let mut applied = false;
            let mut effective_path = current.path.clone().or_else(|| item.path.clone());

            if apply && !already_enabled {
                let skip_override = first_start && self.sources.is_overridden(p);
                if !skip_override {
                    let mut next = current.clone();
                    next.enabled = true;
                    if let Some(det_path) = &item.path {
                        let is_example_default = !self.sources.is_overridden(p)
                            && default_example_path(p) == current.path.as_deref();
                        if current.path.is_none() || is_example_default {
                            next.path = Some(det_path.clone());
                        }
                    }
                    let next_path = next.path.clone();
                    if self.sources.configure(m, item.index, next).is_ok() {
                        applied = true;
                        applied_count += 1;
                        applied_protocols.push(item.protocol);
                        effective_path = next_path;
                    }
                }
            }

            items.push(json!({
                "protocol": item.protocol,
                "index": item.index,
                "reason": item.reason,
                "path": item.path.or(effective_path),
                "already_enabled": already_enabled,
                "applied": applied,
                "enabled": already_enabled || applied,
            }));
        }

        self.audit(&format!(
            "autodiscovery first_start={first_start} applied={applied_count} protocols=[{}] detected=[{}]",
            applied_protocols.join(", "),
            detected_protocols.join(", ")
        ));
        self.flush_diagnostics();

        Ok(json!({
            "detected": items,
            "applied_count": applied_count,
        }))
    }

    pub fn update(&mut self, m: &mut Monitor, now: u64, rescan: bool) -> Result<()> {
        if self.geoip_cfg.mode != crate::geoip::GeoIpMode::Off {
            let active = m.engine.tracked_attempt_ips();
            for (ip, proto) in active {
                let (should_ban, country) = self.geoip.should_block(ip, &self.geoip_cfg);
                if should_ban
                    && let Ok(crate::Decision::BlockUntil(until)) = m.engine.force_ban(now, proto, ip)
                {
                    let cc = country.as_deref().unwrap_or("??");
                    let _ = m.db.record_stream_with_user(
                        &format!("{}:geoip", crate::storage::label(proto)),
                        now,
                        now,
                        ip,
                        proto,
                        crate::Decision::BlockUntil(until),
                        None,
                    );
                    self.audit(&format!(
                        "geoip_ban protocol={} ip={ip} [{cc}] until={until}",
                        crate::storage::label(proto)
                    ));
                    if self.actions_enabled() {
                        crate::actions::dispatch_async(
                            &self.actions_cfg,
                            crate::actions::ActionEvent {
                                ip,
                                protocol: crate::storage::label(proto).to_owned(),
                                country,
                                username: None,
                                until: Some(until),
                                at: now,
                            },
                        );
                    }
                }
            }
        }
        if let Some(rx) = self.external_ip_rx.as_ref() {
            match rx.try_recv() {
                Ok(ip) => {
                    self.external_ip_rx = None;
                    let _ = self.apply_detected_external_ip(m, ip);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.external_ip_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let lists = m.db.lists(now)?;
        let central_lists = m.db.central_lists(now)?;
        self.central_allow_count = central_lists.allow.len();
        self.central_deny_count = central_lists.deny.len() + central_lists.deny_networks.len();
        let mut trusted = self.trusted.clone();
        trusted.extend(lists.allow);
        // Retain the last good snapshot during transient IP Helper errors.
        if !cfg!(test)
            && (rescan || self.hosts_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)))
        {
            self.hosts_checked = Some(Instant::now());
            match crate::firewall::protected_hosts::discover() {
                Ok(hosts) => self.protected_hosts = hosts,
                Err(e) => self.audit(&format!("protected_hosts_error error={e}")),
            }
        }
        trusted.extend(self.protected_hosts.iter().copied());
        if self.central.enabled && self.central.pull_lists {
            trusted.extend(central_lists.allow);
        }
        let central_deny = if self.central.enabled && self.central.pull_lists {
            Some(central_lists.deny.keys())
        } else {
            None
        };
        self.desired = m
            .engine
            .blocked()
            .iter()
            .chain(lists.deny.keys())
            .chain(central_deny.into_iter().flatten())
            .copied()
            .filter(|ip| !trusted.iter().any(|net| net.contains(*ip)))
            .collect();
        self.desired_networks = if self.central.enabled && self.central.pull_lists {
            central_lists
                .deny_networks
                .keys()
                .copied()
                .filter(|net| !trusted.iter().any(|allow_net| allow_net.overlaps(net)))
                .collect()
        } else {
            BTreeSet::new()
        };
        self.sources.set_blocked_ips(&self.desired);
        m.engine.set_trusted(trusted);
        self.sources.sync_exclusions(&mut m.engine)?;
        // 1. Primary kernel-level blocking via WFP (enforces independently of Windows Firewall & GPO).
        let mut wfp_enforcing = false;
        if self.mode == Mode::Enforce {
            if self.wfp.is_none() && self.wfp_error.is_none() && !cfg!(test) {
                match crate::wfp::WfpBlocker::new() {
                    Ok(blocker) => {
                        self.wfp = Some(blocker);
                        self.wfp_error = None;
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        self.wfp_error = Some(msg);
                    }
                }
            }
            if !self.wfp_logged {
                if self.wfp.is_some() {
                    self.wfp_logged = true;
                    self.audit("wfp_active");
                } else if let Some(err) = self.wfp_error.clone() {
                    self.wfp_logged = true;
                    self.audit(&format!("wfp_init_error err={err}"));
                }
            }
            if let Some(wfp) = &mut self.wfp {
                match wfp.sync(&self.desired, &self.desired_networks) {
                    Ok(()) => {
                        wfp_enforcing = true;
                        for &ip in self.desired.difference(&self.applied_ips) {
                            let _ = crate::firewall::drop_active_tcp_connections(ip);
                        }
                        self.applied_ips = self.desired.clone();
                        self.applied_networks = self.desired_networks.clone();
                        self.reconciler = Reconciler::from_applied(self.applied_ips.clone());
                        self.errors.clear();
                        if !self.last_firewall_errors.is_empty() {
                            self.last_firewall_errors.clear();
                        }
                        if self.wfp_error.is_some() {
                            self.wfp_error = None;
                            self.audit("wfp_sync_error_cleared");
                        }
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        if self.wfp_error.as_deref() != Some(msg.as_str()) {
                            self.audit(&format!("wfp_sync_error err={msg}"));
                            self.wfp_error = Some(msg);
                        }
                    }
                }
            }
        } else if self.wfp.is_some() || self.wfp_error.is_some() {
            self.wfp = None;
            self.wfp_error = None;
            self.wfp_logged = false;
        }

        // 2. When WFP is actively enforcing, remove any leftover RustGuard Windows Firewall rules once
        //    so wf.msc stays clean and mpssvc COM overhead is eliminated. Otherwise (fallback or Cleanup),
        //    reconcile via Windows Firewall batch rules.
        if wfp_enforcing {
            if !self.fw_cleaned_for_wfp {
                if let Some(fw) = &mut self.firewall {
                    let empty = BTreeSet::new();
                    let empty_nets = BTreeSet::new();
                    let mut tmp_ips = BTreeSet::new();
                    let mut tmp_nets = BTreeSet::new();
                    fw.invalidate_batch_cache();
                    let errs = fw.sync_batched(&empty, &empty_nets, &mut tmp_ips, &mut tmp_nets);
                    if errs.is_empty() {
                        self.fw_cleaned_for_wfp = true;
                        self.audit("firewall_rules_cleaned_wfp_primary");
                    }
                } else {
                    self.fw_cleaned_for_wfp = true;
                }
            }
        } else if let Some(fw) = &mut self.firewall {
            self.fw_cleaned_for_wfp = false;
            if rescan {
                let (applied, applied_nets) = if self.mode == Mode::Cleanup {
                    (fw.all_managed_ips()?, fw.all_managed_networks()?)
                } else {
                    (fw.inventory()?, fw.inventory_networks()?)
                };
                self.applied_ips = applied.clone();
                self.applied_networks = applied_nets;
                self.reconciler = Reconciler::from_applied(applied);
                fw.invalidate_batch_cache();
            }
            let empty = BTreeSet::new();
            let empty_nets = BTreeSet::new();
            let target = if self.mode == Mode::Cleanup {
                &empty
            } else {
                &self.desired
            };
            let target_networks = if self.mode == Mode::Cleanup {
                &empty_nets
            } else {
                &self.desired_networks
            };
            self.errors = fw
                .sync_batched(
                    target,
                    target_networks,
                    &mut self.applied_ips,
                    &mut self.applied_networks,
                )
                .into_iter()
                .map(|(entry, e)| format!("{entry}: {e}"))
                .collect();
            self.reconciler = Reconciler::from_applied(self.applied_ips.clone());
            if self.errors != self.last_firewall_errors {
                if !self.errors.is_empty() {
                    self.audit(&format!(
                        "firewall_sync_error errors={}",
                        self.errors.join("; ")
                    ));
                } else if !self.last_firewall_errors.is_empty() {
                    self.audit("firewall_sync_error_cleared");
                }
                self.last_firewall_errors = self.errors.clone();
            }
        }
        self.flush_diagnostics();
        if self.debug && self.last_heartbeat.elapsed() >= Duration::from_secs(300) {
            self.last_heartbeat = Instant::now();
            let running = self.sources.running_protocols();
            self.log_debug(&format!(
                "heartbeat mode={} desired={} traffic_active={} packets={} protocols_running=[{}]",
                mode_name(self.mode),
                self.desired.len(),
                self.sources.traffic.is_active(),
                self.sources.traffic.packets_seen(),
                running.join(", ")
            ));
        }
        Ok(())
    }

    fn status_json(&mut self, m: &Monitor) -> Result<Value> {
        let fw_profiles = self.query_fw_profiles().map(|(d, p, pub_)| {
            json!({
                "domain": d,
                "private": p,
                "public": pub_,
                "any_disabled": !(d && p && pub_),
            })
        });
        Ok(json!({
            "mode": self.mode,
            "mode_overridden": self.mode_overridden,
            "debug": self.debug,
            "uptime_secs": self.started_at.elapsed().as_secs(),
            "version": env!("CARGO_PKG_VERSION"),
            "updater": self.updater.as_ref().map(|u| u.report()),
            "poll_secs": self.poll_secs,
            "retention_secs": self.retention_secs,
            "config_path": self
                .config_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            "database_path": self
                .database_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            "log_path": self
                .audit_log
                .as_ref()
                .map(|p| p.display().to_string()),
            "history_total": m.db.history_count()?,
            "protocols": self.sources.status(),
            "cursor": m.db.cursor()?,
            "desired_count": self.desired.len() + self.desired_networks.len(),
            "firewall_errors": self.errors,
            "firewall_profiles": fw_profiles,
            "wfp_active": self.wfp.is_some(),
            "wfp_entries": self.wfp.as_ref().map_or(0, |w| w.rule_count()),
            "wfp_error": self.wfp_error,
            "geoip_db_ranges": self.geoip.len(),
            "central": {
                "enabled": self.central.enabled,
                "url": self.central.url,
                "has_token": !self.central.token.trim().is_empty(),
                "agent_name": self.central.agent_name,
                "sync_secs": self.central.sync_secs,
                "pull_settings": self.central.pull_settings,
                "pull_lists": self.central.pull_lists,
                "push_events": self.central.push_events,
                "share_bans": self.central.share_bans,
                "server_sharing": self.server_sharing,
                "published_bans": self.published_bans,
                "last_sync_at": self.central_state.last_sync_at,
                "last_error": self.central_state.last_error,
                "lists_revision": self.central_state.lists_revision,
                "policy_revision": self.central_state.profile_revision.unwrap_or(self.central_state.policy_revision),
                "central_allow_count": self.central_allow_count,
                "central_deny_count": self.central_deny_count,
            },
            "advanced": {
                "blocking_rules": self.blocking_rules,
                "geoip": self.geoip_cfg,
                "actions": self.actions_cfg,
            },
        }))
    }

    fn blocked_json(&mut self, m: &Monitor, lists: &Lists, central: &Lists) -> Value {
        let desired_ips: Vec<IpAddr> = self.desired.iter().copied().collect();
        let details: Vec<Value> = desired_ips
            .iter()
            .map(|ip| {
                let country = self.geoip.lookup(*ip);
                let local = lists.deny.get(ip).copied();
                let automatic = m.engine.ban_details().get(ip);
                let cloud = self.central.enabled
                    && self.central.pull_lists
                    && central.deny.contains_key(ip);
                let (source, until, protocol) = if let Some(until) = local {
                    ("deny", until, None)
                } else if let Some(info) = automatic {
                    (
                        "auto",
                        Some(info.until),
                        info.protocol.map(crate::storage::label),
                    )
                } else if cloud {
                    ("central_deny", central.deny[ip], None)
                } else {
                    ("auto", None, None)
                };
                json!({
                    "ip": ip,
                    "country": country,
                    "source": source,
                    "until": until,
                    "protocol": protocol,
                    "cloud": cloud,
                    "applied": self.mode == Mode::Enforce && self.reconciler.is_applied(ip),
                })
            })
            .collect();
        json!({
            "mode": self.mode,
            "desired": self.desired,
            "details": details,
            "firewall_errors": self.errors,
        })
    }

    fn lists_json(&self, lists: &Lists, central: &Lists) -> Value {
        let names = |nets: &[Network]| nets.iter().map(ToString::to_string).collect::<Vec<_>>();
        let central_deny_networks: BTreeMap<String, Option<u64>> = central
            .deny_networks
            .iter()
            .map(|(net, &exp)| (net.to_string(), exp))
            .collect();
        json!({
            "allow": names(&lists.allow),
            "trusted_config": names(&self.trusted),
            "deny": lists.deny,
            "central_allow": names(&central.allow),
            "central_deny": central.deny,
            "central_deny_networks": central_deny_networks,
        })
    }

    fn history_json(
        &mut self,
        m: &Monitor,
        limit: u32,
        offset: u32,
        protocol: Option<&str>,
        decision: Option<&str>,
    ) -> Result<Value> {
        ensure!((1..=1000).contains(&limit), "invalid limit");
        let protocol = protocol.filter(|s| !s.is_empty());
        let decision = decision.filter(|s| !s.is_empty());
        let mut rows = m.db.query_history(limit, offset, protocol, decision)?;
        for row in &mut rows {
            if let Some(ip_str) = row["ip"].as_str()
                && let Ok(ip) = ip_str.parse::<IpAddr>()
                && let Some(cc) = self.geoip.lookup(ip)
            {
                row["country"] = json!(cc);
            }
        }
        Ok(Value::Array(rows))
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
                paths,
                monitor_mode,
                traffic_method,
                ports,
                exclusions,
                server_type,
            } => {
                let monitor_mode = match monitor_mode {
                    Some(raw) => {
                        crate::config::parse_monitor_mode(&raw).map_err(anyhow::Error::msg)?
                    }
                    None => crate::config::MonitorMode::default(),
                };
                let traffic_method = match traffic_method {
                    Some(raw) => {
                        crate::config::parse_traffic_method(&raw).map_err(anyhow::Error::msg)?
                    }
                    None => crate::config::TrafficMethod::default(),
                };
                let settings = crate::config::Settings {
                    enabled,
                    threshold,
                    window,
                    duration,
                    path,
                    pattern,
                    revision,
                    paths,
                    monitor_mode,
                    traffic_method,
                    ports,
                    exclusions,
                    server_type,
                };
                let paths_count = settings.all_paths().len();
                let ports_log = settings.ports.clone();
                let result = self.sources.configure(m, index, settings)?;
                self.retention_secs = self.sources.config.retention_secs;
                let proto_name = Protocol::ALL
                    .get(index)
                    .map(|&p| crate::storage::label(p))
                    .unwrap_or("unknown");
                let cap_err_suffix = self
                    .sources
                    .traffic
                    .capture_error()
                    .map(|e| format!(" capture_error={e}"))
                    .unwrap_or_default();
                self.audit(&format!(
                    "configure protocol={proto_name} enabled={enabled} monitor_mode={} traffic_method={} ports={ports_log:?} paths={paths_count}{cap_err_suffix}",
                    monitor_mode_name(monitor_mode),
                    traffic_method_name(traffic_method),
                ));
                self.flush_diagnostics();
                return Ok(result);
            }
            Request::Status => return self.status_json(m),
            Request::Blocked => {
                let lists = m.db.lists(now)?;
                let central = m.db.central_lists(now)?;
                return Ok(self.blocked_json(m, &lists, &central));
            }
            Request::Lists => {
                let lists = m.db.lists(now)?;
                let central = m.db.central_lists(now)?;
                return Ok(self.lists_json(&lists, &central));
            }
            Request::History {
                limit,
                offset,
                protocol,
                decision,
            } => {
                return self.history_json(
                    m,
                    limit,
                    offset,
                    protocol.as_deref(),
                    decision.as_deref(),
                );
            }
            Request::Snapshot { history_limit } => {
                ensure!((1..=1000).contains(&history_limit), "invalid limit");
                let lists = m.db.lists(now)?;
                let central = m.db.central_lists(now)?;
                return Ok(json!({
                    "status": self.status_json(m)?,
                    "blocked": self.blocked_json(m, &lists, &central),
                    "lists": self.lists_json(&lists, &central),
                    "history": self.history_json(m, history_limit, 0, None, None)?,
                    "service_log": self.read_service_log(200),
                }));
            }
            Request::ObserveAfterCleanup => {
                // Stay in cleanup on failure so the next reconciliation retries
                // removals instead of reporting success with orphaned rules.
                self.apply_mode(m, Mode::Cleanup)?;
                self.update(m, now, true)?;
                ensure!(
                    self.errors.is_empty(),
                    "Не все правила сняты: {:?}",
                    self.errors
                );
                ensure!(
                    !self.firewall
                        .as_ref()
                        .context("Firewall unavailable")?
                        .has_any_managed_rules()?,
                    "В брандмауэре остались правила RustGuard"
                );
                self.apply_mode(m, Mode::Observe)?;
            }
            Request::EnforceWithTrustedIp { ip } => {
                // Never send an independent mode change after a failed allow.
                let ip = guard_core::normalize(ip);
                m.db.change(true, true, &ip.to_string(), None)?;
                ensure!(
                    m.db.lists(now)?.allow.iter().any(|net| net.contains(ip)),
                    "Не удалось добавить адрес RDP в белый список"
                );
                self.audit(&format!("rdp_trusted ip={ip}"));
                self.apply_mode(m, Mode::Enforce)?;
            }
            Request::SetMode { mode } => {
                let next_mode = crate::config::parse_mode(&mode).map_err(anyhow::Error::msg)?;
                self.apply_mode(m, next_mode)?;
            }
            Request::ResetProtocol { index } => {
                let result = self.sources.reset_protocol(m, index)?;
                let proto_name = Protocol::ALL
                    .get(index)
                    .map(|&p| crate::storage::label(p))
                    .unwrap_or("unknown");
                let cap_err_suffix = self
                    .sources
                    .traffic
                    .capture_error()
                    .map(|e| format!(" capture_error={e}"))
                    .unwrap_or_default();
                self.audit(&format!(
                    "reset_protocol protocol={proto_name}{cap_err_suffix}"
                ));
                self.flush_diagnostics();
                return Ok(result);
            }
            Request::TestPattern {
                index,
                path,
                pattern,
                sample,
            } => {
                return self.sources.test_pattern(index, path, pattern, sample);
            }
            Request::FirewallAudit => {
                let (inbound, outbound) = if let Some(fw) = &self.firewall {
                    fw.audit_details()?
                } else {
                    WindowsFirewall::new()?.audit_details()?
                };
                let all_ips: BTreeSet<IpAddr> = inbound.union(&outbound).copied().collect();
                return Ok(json!({
                    "managed_rules": inbound.len() + outbound.len(),
                    "inbound_count": inbound.len(),
                    "outbound_count": outbound.len(),
                    "addresses": all_ips,
                }));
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
                self.last_sync_attempt = None;
                if !allow
                    && !add
                    && let Ok(ip) = value.trim().parse::<IpAddr>()
                {
                    let _ = m
                        .db
                        .record_unblock(now, guard_core::normalize(ip), None, "unblocked");
                }
                self.log_debug(&format!(
                    "ipc_mutation action=change list={} op={} value={value} seconds={seconds:?}",
                    if allow { "allow" } else { "deny" },
                    if add { "add" } else { "remove" }
                ));
            }
            Request::Unblock { ip } => {
                let ip = guard_core::normalize(ip);
                let proto = m.engine.ban_details().get(&ip).and_then(|info| info.protocol);
                let tx = m.db.0.transaction()?;
                tx.execute(
                    "DELETE FROM address_lists WHERE allow=0 AND address=?1",
                    [ip.to_string()],
                )?;
                tx.execute("INSERT OR REPLACE INTO reset_log(ip,through_seq) SELECT ip,MAX(seq) FROM failures WHERE ip=?1 GROUP BY ip",[ip.to_string()])?;
                tx.commit()?;
                m.engine.clear(ip);
                self.last_sync_attempt = None;
                let _ = m.db.record_unblock(now, ip, proto, "unblocked");
                self.log_debug(&format!("ipc_mutation action=unblock ip={ip}"));
            }
            Request::Sync => {
                self.log_debug("ipc_mutation action=sync");
            }
            Request::ImportList {
                allow,
                entries,
                seconds,
            } => {
                ensure!(
                    seconds.is_none_or(|t| (1..=315_360_000).contains(&t)),
                    "invalid duration"
                );
                ensure!(entries.len() <= 10_000, "too many entries (max 10000)");
                ensure!(
                    seconds.is_none() || !allow,
                    "only deny list import supports expiry"
                );
                let until = seconds.map(|s| now.saturating_add(s));
                let mut added: usize = 0;
                let mut invalid: Vec<String> = Vec::new();
                for raw in entries {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                        continue;
                    }
                    match m.db.change(allow, true, trimmed, until) {
                        Ok(()) => added += 1,
                        Err(_) => {
                            if invalid.len() < 50 {
                                invalid.push(trimmed.to_owned());
                            }
                        }
                    }
                }
                self.update(m, now, true)?;
                ensure!(
                    self.errors.is_empty(),
                    "firewall synchronization incomplete: {:?}",
                    self.errors
                );
                self.last_sync_attempt = None;
                self.audit(&format!(
                    "import_list list={} added={} invalid={}",
                    if allow { "allow" } else { "deny" },
                    added,
                    invalid.len()
                ));
                return Ok(json!({
                    "added": added,
                    "invalid": invalid,
                    "mode": self.mode,
                    "desired_count": self.desired.len(),
                    "synchronized": self.mode != Mode::Observe,
                }));
            }
            Request::UnblockAll => {
                let local = m.db.lists(now)?;
                let unblocked_ips: Vec<(IpAddr, Option<Protocol>)> = self
                    .desired
                    .iter()
                    .filter(|ip| {
                        local.deny.contains_key(ip) || m.engine.ban_details().contains_key(ip)
                    })
                    .map(|&ip| {
                        let proto = m.engine.ban_details().get(&ip).and_then(|i| i.protocol);
                        (ip, proto)
                    })
                    .collect();
                let tx = m.db.0.transaction()?;
                let cleared_deny = tx.execute("DELETE FROM address_lists WHERE allow=0", [])?;
                tx.execute(
                    "INSERT OR REPLACE INTO reset_log(ip,through_seq) SELECT ip,MAX(seq) FROM failures GROUP BY ip",
                    [],
                )?;
                tx.commit()?;
                m.engine.clear_all();
                self.last_sync_attempt = None;
                for (ip, proto) in unblocked_ips {
                    let _ = m.db.record_unblock(now, ip, proto, "unblocked");
                }
                self.update(m, now, true)?;
                ensure!(
                    self.errors.is_empty(),
                    "firewall synchronization incomplete: {:?}",
                    self.errors
                );
                self.audit(&format!("unblock_all cleared_deny={cleared_deny}"));
                return Ok(json!({
                    "cleared_deny": cleared_deny,
                    "mode": self.mode,
                    "desired_count": self.desired.len(),
                    "synchronized": self.mode != Mode::Observe,
                }));
            }
            Request::ClearHistory => {
                let cleared = m.db.clear_history()?;
                self.sources.hydrate_stats(&m.db)?;
                self.audit(&format!("clear_history cleared={cleared}"));
                return Ok(json!({
                    "cleared": cleared,
                }));
            }
            Request::ConfigureUpdates { check, install } => {
                let updater = self.updater.as_mut().context("Требуется служба GuardObserver")?;
                updater.configure(&m.db, check, install, now)?;
                self.last_sync_attempt = None;
                return Ok(json!({"saved":true}));
            }
            Request::InstallLatest => {
                self.updater.as_mut().context("Требуется служба GuardObserver")?.request()?;
                return Ok(json!({"queued":true}));
            }
            Request::UpdateGeneral {
                poll_secs,
                retention_secs,
            } => {
                self.apply_general(m, poll_secs, retention_secs)?;
                return Ok(json!({
                    "poll_secs": poll_secs,
                    "retention_secs": self.retention_secs,
                }));
            }
            Request::ConfigureCentral {
                enabled,
                url,
                token,
                agent_name,
                sync_secs,
                pull_settings,
                pull_lists,
                push_events,
                share_bans,
            } => {
                let resolved_token = match token {
                    Some(t) if !t.trim().is_empty() => t.trim().to_owned(),
                    _ if self.central.url == url.trim() => self.central.token.clone(),
                    _ => String::new(),
                };
                let resolved_name = agent_name
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let next = CentralConfig {
                    enabled,
                    url: url.trim().to_owned(),
                    token: resolved_token,
                    agent_name: resolved_name,
                    sync_secs,
                    pull_settings,
                    pull_lists,
                    push_events,
                    share_bans,
                };
                next.validate().map_err(anyhow::Error::msg)?;
                m.db.set_central_override(&next)?;
                let identity_changed =
                    self.central.url != next.url || self.central.token != next.token;
                if self.central != next {
                    if let Some(sync) = &mut self.pending_sync {
                        sync.obsolete = true;
                    }
                    self.ban_cursor = None;
                }
                self.central = next.clone();
                self.diagnostic_job = None;
                self.sources.config.central = next;
                if (identity_changed || !enabled)
                    && let Some(updater) = &mut self.updater
                {
                    updater.receive(None);
                }
                if identity_changed {
                    self.sync_health = Default::default();
                    if let Some(task) = &mut self.time_sync {
                        *task = Default::default();
                    }
                    // A snapshot from the previous tenant must not be used by the new one.
                    m.db.replace_central_lists(&[], &BTreeMap::new(), &BTreeMap::new())?;
                    self.server_sharing = None;
                    self.published_bans = None;
                    self.central_state.last_error = None;
                    self.central_state.last_sync_at = None;
                    self.central_state.lists_revision = 0;
                    self.central_state.policy_revision = 0;
                    self.central_state.profile_revision = None;
                    m.db.set_central_sync_state(&self.central_state)?;
                }
                self.last_sync_attempt = None;
                self.update(m, now, true)?;
                self.audit(&format!(
                    "configure_central enabled={} url={} sync_secs={} pull_settings={} pull_lists={} push_events={} share_bans={}",
                    self.central.enabled,
                    self.central.url,
                    self.central.sync_secs,
                    self.central.pull_settings,
                    self.central.pull_lists,
                    self.central.push_events,
                    self.central.share_bans,
                ));
                return Ok(json!({
                    "saved": true,
                    "enabled": self.central.enabled,
                }));
            }
            Request::CentralSyncNow => {
                return self.start_sync(m, now, true);
            }
            Request::CentralSyncResult { id } => {
                if let Some((completed, result)) = &self.sync_result
                    && *completed == id
                {
                    return Ok(result.clone());
                }
                ensure!(
                    id == self.sync_id && self.pending_sync.is_some(),
                    "Синхронизация прервана"
                );
                return Ok(json!({"pending": id}));
            }
            Request::DiscoverServices { apply } => {
                return self.discover_services(m, apply, false);
            }
            Request::TrafficInfo => {
                return Ok(self.sources.traffic.info());
            }
            Request::ServiceLog { limit } => {
                ensure!((1..=1000).contains(&limit), "invalid limit");
                return Ok(json!({
                    "path": self.audit_log.as_ref().map(|p| p.display().to_string()),
                    "debug": self.debug,
                    "lines": self.read_service_log(limit as usize),
                }));
            }
            Request::SetDebug { enabled } => {
                m.db.set_debug_logging(enabled)?;
                self.debug = enabled;
                self.sources.set_debug(enabled);
                self.audit(&format!("debug_mode enabled={enabled}"));
                return Ok(json!({
                    "debug": enabled,
                }));
            }
            Request::ConfigureAdvanced {
                blocking_rules,
                geoip,
                actions,
            } => {
                let br: guard_core::BlockingRules =
                    serde_json::from_value(blocking_rules).context("invalid blocking_rules")?;
                let geo: crate::geoip::GeoIpConfig =
                    serde_json::from_value(geoip).context("invalid geoip config")?;
                let act: crate::actions::ActionsConfig =
                    serde_json::from_value(actions).context("invalid actions config")?;
                geo.validate().map_err(anyhow::Error::msg)?;
                act.validate().map_err(anyhow::Error::msg)?;
                m.db.set_advanced_settings(&br, &geo, &act)?;
                m.engine.set_blocking_rules(br.clone());
                self.blocking_rules = br;
                self.geoip_cfg = geo.clone();
                self.geoip = crate::geoip::GeoIpResolver::from_config(&geo);
                self.actions_cfg = act;
                self.audit(&format!(
                    "configure_advanced instant_users={} escalate={} subnet_threshold={} geoip_mode={:?} actions_enabled={}",
                    self.blocking_rules.instant_ban_users.len(),
                    self.blocking_rules.escalate_bans,
                    self.blocking_rules.subnet_threshold,
                    self.geoip_cfg.mode,
                    self.actions_cfg.enabled,
                ));
                return Ok(json!({ "saved": true }));
            }
            Request::EnableFirewallPreservePolicy => {
                crate::firewall::enable_profiles()?;
                self.fw_profiles_cache = None;
                let profiles = self.query_fw_profiles();
                self.audit(&format!(
                    "firewall_enable policy=unchanged profiles={profiles:?}"
                ));
                ensure!(
                    profiles == Some((true, true, true)),
                    "Не удалось подтвердить включение всех профилей Windows Firewall"
                );
                self.update(m, now, true)?;
                return Ok(json!({
                    "enabled": true,
                    "firewall_profiles": profiles.map(|(d, p, pub_)| json!({
                        "domain": d,
                        "private": p,
                        "public": pub_,
                        "any_disabled": !(d && p && pub_),
                    })),
                }));
            }
            Request::DownloadGeoIpDb => {
                let target = self
                    .geoip_cfg
                    .db_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| {
                        let dir = self
                            .database_path
                            .as_deref()
                            .and_then(|p| p.parent())
                            .or_else(|| self.config_path.as_deref().and_then(|p| p.parent()))
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\RustGuard"));
                        crate::geoip::default_db_path(&dir)
                    });
                let ranges = crate::geoip::download_offline_db(&target)
                    .map_err(anyhow::Error::msg)?;
                let loaded = self
                    .geoip
                    .load_csv_file(&target)
                    .map_err(anyhow::Error::msg)?;
                let path_str = target.to_string_lossy().into_owned();
                self.geoip_cfg.db_path = Some(path_str.clone());
                let _ = m.db.set_advanced_settings(
                    &self.blocking_rules,
                    &self.geoip_cfg,
                    &self.actions_cfg,
                );
                self.audit(&format!(
                    "geoip_offline_downloaded ranges={loaded} path={path_str}"
                ));
                return Ok(json!({
                    "ok": true,
                    "ranges": ranges.max(loaded),
                    "path": path_str,
                }));
            }
        }
        self.update(m, now, true)?;
        ensure!(
            self.errors.is_empty(),
            "firewall synchronization incomplete: {:?}",
            self.errors
        );
        Ok(json!({
            "mode": self.mode,
            "desired_count": self.desired.len(),
            "synchronized": self.mode != Mode::Observe,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Store, events::Event};
    // Tests must never create live Windows Firewall rules, regardless of the shipping default.
    pub(super) fn observer_config() -> Result<Config> {
        let mut cfg = crate::load(std::path::Path::new("guard.example.toml"))?;
        cfg.firewall = Mode::Observe;
        Ok(cfg)
    }

    #[test]
    fn managed_policy() -> Result<()> {
        let cfg = observer_config()?;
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
                    username: None,
                },
                7,
            )?;
        }
        c.handle(&mut m, 7, Request::Sync)?;
        assert!(c.desired.contains(&ip));
        c.handle(&mut m, 8, Request::Unblock { ip })?;
        let mut m = Monitor::restore(m.db, cfg.clone(), 9)?;
        assert!(m.engine.blocked().is_empty());
        m.db.prune(10, 10)?;
        for record in 4..=6 {
            m.process(
                Event {
                    ip: Some(ip),
                    at: 10,
                    record,
                    username: None,
                },
                10,
            )?;
        }
        let mut m = Monitor::restore(m.db, cfg, 11)?;
        assert!(m.engine.blocked().contains(&ip));
        assert_eq!(
            c.handle(
                &mut m,
                9,
                Request::History {
                    limit: 3,
                    offset: 0,
                    protocol: None,
                    decision: None,
                }
            )?
                .as_array()
                .unwrap()
                .len(),
            3
        );
        Ok(())
    }

    #[test]
    fn snapshot_blocked_details_and_mode_override_persistence() -> Result<()> {
        let mut cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            100,
        )?;
        let auto_ip: IpAddr = "198.51.100.10".parse()?;
        let deny_ip: IpAddr = "198.51.100.20".parse()?;
        for record in 1..=3 {
            m.process(
                Event {
                    ip: Some(auto_ip),
                    at: 100 + record,
                    record,
                    username: None,
                },
                100 + record,
            )?;
        }
        // Restore monitor from DB to verify restore_ban_with_protocol preserves protocol metadata.
        let mut m = Monitor::restore(m.db, cfg.clone(), 105)?;
        let mut c = Control::from_config_and_store(&mut cfg, &m.db)?;
        c.handle(
            &mut m,
            105,
            Request::Change {
                allow: false,
                add: true,
                value: deny_ip.to_string(),
                seconds: Some(600),
            },
        )?;

        let snap = c.handle(&mut m, 105, Request::Snapshot { history_limit: 10 })?;
        assert_eq!(snap["status"]["mode"], "observe");
        assert_eq!(snap["status"]["mode_overridden"], false);
        assert_eq!(snap["status"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(snap["status"]["poll_secs"], cfg.poll_secs);
        assert_eq!(snap["status"]["retention_secs"], cfg.retention_secs);
        assert!(snap["status"]["uptime_secs"].is_u64());
        assert_eq!(snap["status"]["protocols"][0]["events_seen"], 3);
        assert_eq!(snap["status"]["protocols"][0]["blocks_triggered"], 1);
        assert_eq!(snap["history"].as_array().unwrap().len(), 3);

        let details = snap["blocked"]["details"].as_array().unwrap();
        assert_eq!(details.len(), 2);
        let auto_entry = details
            .iter()
            .find(|d| d["ip"] == auto_ip.to_string())
            .unwrap();
        assert_eq!(auto_entry["source"], "auto");
        assert_eq!(auto_entry["protocol"], "rdp");
        assert_eq!(auto_entry["until"], 3703);

        let deny_entry = details
            .iter()
            .find(|d| d["ip"] == deny_ip.to_string())
            .unwrap();
        assert_eq!(deny_entry["source"], "deny");
        assert!(deny_entry["protocol"].is_null());
        assert_eq!(deny_entry["until"], 705);

        // Invalid snapshot limit and invalid mode are rejected.
        assert!(
            c.handle(&mut m, 105, Request::Snapshot { history_limit: 0 })
                .is_err()
        );
        assert!(
            c.handle(
                &mut m,
                105,
                Request::SetMode {
                    mode: "bogus".into()
                }
            )
            .is_err()
        );

        // Persist observe mode override safely without touching Windows Firewall.
        let mode_res = c.handle(
            &mut m,
            106,
            Request::SetMode {
                mode: "observe".into(),
            },
        )?;
        assert_eq!(mode_res["mode"], "observe");
        assert_eq!(mode_res["synchronized"], false);
        assert_eq!(m.db.get_mode_override()?.as_deref(), Some("observe"));
        assert_eq!(c.handle(&mut m, 106, Request::Status)?["mode_overridden"], true);

        // Even if TOML specifies enforce, persisted observe override wins on startup.
        let mut enforce_cfg = crate::load(std::path::Path::new("guard.example.toml"))?;
        assert_eq!(enforce_cfg.firewall, Mode::Enforce);
        let restored = Control::from_config_and_store(&mut enforce_cfg, &m.db)?;
        assert_eq!(enforce_cfg.firewall, Mode::Observe);
        assert_eq!(restored.mode, Mode::Observe);
        assert!(restored.mode_overridden);
        assert!(restored.firewall.is_none());
        Ok(())
    }

    #[test]
    fn reset_protocol_and_test_pattern_direct() -> Result<()> {
        let cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            10,
        )?;
        let mut c = Control::new(&cfg)?;

        let saved = c.handle(
            &mut m,
            10,
            Request::Configure {
                index: 0,
                enabled: true,
                threshold: 7,
                window: 120,
                duration: 900,
                path: None,
                pattern: None,
                revision: 0,
                paths: vec![],
                monitor_mode: None,
                traffic_method: None,
                ports: vec![],
                exclusions: vec![],
                server_type: None,
            },
        )?;
        assert_eq!(saved["revision"], 1);
        assert_eq!(
            c.handle(&mut m, 10, Request::Status)?["protocols"][0]["overridden"],
            true
        );

        let reset = c.handle(&mut m, 10, Request::ResetProtocol { index: 0 })?;
        assert_eq!(reset["reset"], true);
        assert_eq!(reset["revision"], 2);
        let st = c.handle(&mut m, 10, Request::Status)?;
        assert_eq!(st["protocols"][0]["threshold"], 3);
        assert_eq!(st["protocols"][0]["overridden"], false);

        let tested = c.handle(
            &mut m,
            10,
            Request::TestPattern {
                index: 9, // OpenSsh
                path: None,
                pattern: Some(r"from (?P<ip>[0-9.]+) port".into()),
                sample: Some("Failed password for root from 203.0.113.99 port 2222 ssh2".into()),
            },
        )?;
        assert_eq!(tested["matched_ip"], "203.0.113.99");
        Ok(())
    }

    #[test]
    fn import_list_unblock_all_clear_history_update_general_and_status_paths() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "rustguard-control-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let cfg_path = dir.join("guard.toml");
        let db_path = dir.join("guard.sqlite3");
        let log_path = dir.join("guard.log");

        let cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            100,
        )?;
        let mut c = Control::new(&cfg)?.with_paths(
            cfg_path.clone(),
            db_path.clone(),
            log_path.clone(),
        );

        // Record RDP + OpenSSH history for filtered/paginated history & unblock-all testing.
        let ip1: IpAddr = "198.51.100.11".parse()?;
        let ip2: IpAddr = "198.51.100.12".parse()?;
        for record in 1..=3 {
            m.receive(
                guard_core::Protocol::Rdp,
                Event {
                    ip: Some(ip1),
                    at: 100 + record,
                    record,
                    username: None,
                },
                100 + record,
            )?;
        }
        // Enable OpenSSH in engine/config to record an OpenSSH failure too.
        c.handle(
            &mut m,
            105,
            Request::Configure {
                index: 9,
                enabled: true,
                threshold: 3,
                window: 300,
                duration: 3600,
                path: None,
                pattern: None,
                revision: 0,
                paths: vec![],
                monitor_mode: None,
                traffic_method: None,
                ports: vec![],
                exclusions: vec![],
                server_type: None,
            },
        )?;
        m.receive(
            guard_core::Protocol::OpenSsh,
            Event {
                ip: Some(ip2),
                at: 106,
                record: 10,
                username: None,
            },
            106,
        )?;
        c.sources.hydrate_stats(&m.db)?;

        // Status includes config_path, database_path, and history_total.
        let st = c.handle(&mut m, 106, Request::Status)?;
        assert_eq!(st["config_path"], cfg_path.to_string_lossy().as_ref());
        assert_eq!(st["database_path"], db_path.to_string_lossy().as_ref());
        assert_eq!(st["history_total"], 4);
        assert_eq!(st["protocols"][0]["events_seen"], 3);

        // Filtered & paginated History.
        let page1 = c.handle(
            &mut m,
            106,
            Request::History {
                limit: 2,
                offset: 0,
                protocol: None,
                decision: None,
            },
        )?;
        assert_eq!(page1.as_array().unwrap().len(), 2);
        assert_eq!(page1[0]["protocol"], "openssh");
        let page2 = c.handle(
            &mut m,
            106,
            Request::History {
                limit: 2,
                offset: 2,
                protocol: None,
                decision: None,
            },
        )?;
        assert_eq!(page2.as_array().unwrap().len(), 2);
        assert_eq!(page2[0]["protocol"], "rdp");

        let only_blocks = c.handle(
            &mut m,
            106,
            Request::History {
                limit: 10,
                offset: 0,
                protocol: Some("rdp".into()),
                decision: Some("would_block".into()),
            },
        )?;
        assert_eq!(only_blocks.as_array().unwrap().len(), 1);
        assert_eq!(only_blocks[0]["ip"], ip1.to_string());

        // ImportList (deny with valid, comments, blanks, and invalid entries).
        let mut bad_entries: Vec<String> = (0..60).map(|i| format!("not-an-ip-{i}")).collect();
        let mut import_entries = vec![
            "".into(),
            "  # comment line".into(),
            "; semicolon comment".into(),
            " 203.0.113.50 ".into(),
            "203.0.113.51".into(),
        ];
        import_entries.append(&mut bad_entries);
        let imp = c.handle(
            &mut m,
            106,
            Request::ImportList {
                allow: false,
                entries: import_entries,
                seconds: Some(300),
            },
        )?;
        assert_eq!(imp["added"], 2);
        assert_eq!(imp["invalid"].as_array().unwrap().len(), 50);
        assert_eq!(imp["desired_count"], 3); // ip1 (auto) + 2 imported deny IPs

        // Allow import with expiry is rejected; >10000 entries is rejected.
        assert!(
            c.handle(
                &mut m,
                106,
                Request::ImportList {
                    allow: true,
                    entries: vec!["198.51.100.0/24".into()],
                    seconds: Some(60),
                },
            )
            .is_err()
        );
        assert!(
            c.handle(
                &mut m,
                106,
                Request::ImportList {
                    allow: true,
                    entries: vec!["198.51.100.0/24".into(); 10_001],
                    seconds: None,
                },
            )
            .is_err()
        );

        // Allow import works cleanly.
        let imp_allow = c.handle(
            &mut m,
            106,
            Request::ImportList {
                allow: true,
                entries: vec!["10.20.0.0/16".into()],
                seconds: None,
            },
        )?;
        assert_eq!(imp_allow["added"], 1);
        assert!(imp_allow["invalid"].as_array().unwrap().is_empty());

        // UnblockAll clears both manual deny entries and automatic bans (and survives restore).
        let unblocked = c.handle(&mut m, 107, Request::UnblockAll)?;
        assert_eq!(unblocked["cleared_deny"], 2);
        assert_eq!(unblocked["desired_count"], 0);
        assert!(m.engine.blocked().is_empty());
        // Allow list entry must still be intact.
        assert_eq!(m.db.lists(107)?.allow.len(), 1);
        assert!(m.db.lists(107)?.deny.is_empty());

        // Restoring Monitor from DB keeps all previous bans cleared via reset_log.
        let mut m = Monitor::restore(m.db, c.sources.config.clone(), 108)?;
        assert!(m.engine.blocked().is_empty());

        // UpdateGeneral validates bounds, persists to DB, and updates Control + Monitor.
        assert!(
            c.handle(
                &mut m,
                108,
                Request::UpdateGeneral {
                    poll_secs: 0,
                    retention_secs: 86_400,
                },
            )
            .is_err()
        );
        assert!(
            c.handle(
                &mut m,
                108,
                Request::UpdateGeneral {
                    poll_secs: 5,
                    retention_secs: 0,
                },
            )
            .is_err()
        );
        let adjusted = c.handle(
            &mut m,
            108,
            Request::UpdateGeneral { poll_secs: 5, retention_secs: 100 },
        )?;
        let expected = c.sources.config.modules.values()
            .filter(|s| s.enabled)
            .map(|s| s.window.max(s.duration))
            .max().unwrap().max(100);
        assert_eq!(adjusted["retention_secs"], expected);
        assert_eq!(m.retention, expected);
        assert_eq!(m.db.get_general_overrides()?, (Some(5), Some(expected)));
        let updated_general = c.handle(
            &mut m,
            108,
            Request::UpdateGeneral {
                poll_secs: 7,
                retention_secs: 86_400,
            },
        )?;
        assert_eq!(updated_general["poll_secs"], 7);
        assert_eq!(updated_general["retention_secs"], 86_400);
        assert_eq!(c.poll_secs(), 7);
        assert_eq!(m.retention, 86_400);
        assert_eq!(m.db.get_general_overrides()?, (Some(7), Some(86_400)));

        // ClearHistory wipes failures (4 auth events + 3 unblock events) and resets protocol stats.
        let cleared = c.handle(&mut m, 109, Request::ClearHistory)?;
        assert_eq!(cleared["cleared"], 7);
        let st_after = c.handle(&mut m, 109, Request::Status)?;
        assert_eq!(st_after["history_total"], 0);
        assert_eq!(st_after["protocols"][0]["events_seen"], 0);
        assert_eq!(st_after["protocols"][0]["blocks_triggered"], 0);
        assert_eq!(st_after["poll_secs"], 7);
        assert_eq!(st_after["retention_secs"], 86_400);

        // Audit log recorded all operations.
        let audit_text = std::fs::read_to_string(&log_path)?;
        assert!(audit_text.contains("import_list list=deny added=2 invalid=50"));
        assert!(audit_text.contains("unblock_all cleared_deny=2"));
        assert!(audit_text.contains("update_general poll_secs=7 retention_secs=86400"));
        assert!(audit_text.contains("clear_history cleared=7"));

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn external_actions_require_enforcement_and_explicit_opt_in() -> Result<()> {
        let cfg = observer_config()?;
        let mut c = Control::new(&cfg)?;
        for mode in [Mode::Observe, Mode::Cleanup, Mode::Enforce] {
            c.mode = mode;
            c.actions_cfg.enabled = false;
            assert!(!c.actions_enabled());
            c.actions_cfg.enabled = true;
            assert_eq!(c.actions_enabled(), mode == Mode::Enforce);
        }
        Ok(())
    }

    #[test]
    fn discarded_sync_cannot_change_policy_or_advance_events() -> Result<()> {
        let cfg = observer_config()?;
        let mut c = Control::new(&cfg)?;
        let mut m = Monitor::restore(Store::open(std::path::Path::new(":memory:"))?, cfg, 10)?;
        c.central.enabled = true;
        c.central.url = "https://old.example.com".into();
        c.central.token = "old-test-token".into();
        c.sync_health.failure();
        let change_server = |token| Request::ConfigureCentral {
            enabled: true,
            url: "https://new.example.com".into(),
            token,
            agent_name: None,
            sync_secs: 15,
            pull_settings: true,
            pull_lists: true,
            push_events: true,
            share_bans: true,
        };
        assert!(c.handle(&mut m, 10, change_server(None)).is_err());
        let (tx, rx) = std::sync::mpsc::channel();
        c.sync_id = 1;
        c.pending_sync = Some(PendingSync {
            worker: std::thread::spawn(move || {
                rx.recv()?;
                Ok((json!({"ok":true, "policy_revision":75, "lists_revision":90}), Default::default()))
            }),
            max_seq: Some(12),
            pushed_count: 1,
            next_ban: None,
            obsolete: false,
            manual: true,
        });
        c.maybe_sync_central(&mut m, 10);
        assert!(c.handle(&mut m, 10, Request::Status)?.is_object());
        c.handle(&mut m, 10, change_server(Some("new-test-token".into())))?;
        assert_eq!(c.sync_health.report(15)["failures"], 0);
        tx.send(())?;
        let start = Instant::now();
        while !c.central_sync_due() {
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        }
        c.maybe_sync_central(&mut m, 11);
        assert_eq!(c.central_state.last_event_seq, 0);
        assert_eq!(c.central_state.policy_revision, 0);
        assert_eq!(c.central_state.lists_revision, 0);
        assert_eq!(
            c.handle(&mut m, 11, Request::CentralSyncResult { id: 1 })?["synced"],
            false
        );
        Ok(())
    }

    #[test]
    fn shares_only_applied_bans_in_acknowledged_pages() -> Result<()> {
        let mut c = Control::new(&observer_config()?)?;
        let manual = BTreeMap::new();
        c.central.share_bans = true;
        let bans: BTreeMap<_, _> = (1..=503u32)
            .map(|n| {
                (
                    IpAddr::from((0xc0000000 + n).to_be_bytes()),
                    guard_core::BanInfo {
                        until: 200,
                        protocol: None,
                    },
                )
            })
            .collect();
        c.desired = bans.keys().copied().collect();
        let mut applied = c.desired.clone();
        applied.pop_last();
        c.desired.pop_first();
        c.reconciler = Reconciler::from_applied(applied);
        for mode in [Mode::Observe, Mode::Cleanup] {
            c.mode = mode;
            assert!(c.shared_ban_page(&bans, &manual, 100).0.is_empty());
        }
        c.mode = Mode::Enforce;
        let (first, _, cursor) = c.shared_ban_page(&bans, &manual, 100);
        assert_eq!(first.len(), 500);
        assert_eq!(c.shared_ban_page(&bans, &manual, 100).0, first);
        c.ban_cursor = cursor;
        let (second, _, end) = c.shared_ban_page(&bans, &manual, 100);
        assert_eq!(second.len(), 1);
        assert!(!first.contains(&second[0]));
        assert!(end.is_none());
        assert!(c.shared_ban_page(&bans, &manual, 200).0.is_empty());
        c.central.share_bans = false;
        assert!(c.shared_ban_page(&bans, &manual, 100).0.is_empty());
        Ok(())
    }

    #[test]
    fn global_denies_preserve_gateways_and_allow_local_only_enforcement() -> Result<()> {
        let mut cfg = observer_config()?;
        cfg.trusted.clear();
        let mut c = Control::new(&cfg)?;
        let mut m = Monitor::restore(Store::open(std::path::Path::new(":memory:"))?, cfg, 100)?;
        c.central.enabled = true;
        c.central.pull_lists = true;
        c.central.share_bans = true;
        c.protected_hosts = BTreeSet::from([
            Network::from_ip("198.51.100.1".parse()?),
            Network::from_ip("2001:db8::1".parse()?),
        ]);
        m.db.replace_central_lists(
            &[],
            &BTreeMap::from([
                ("198.51.100.1".into(), None),
                ("192.168.90.1".into(), None),
                ("203.0.113.7".into(), None),
            ]),
            &BTreeMap::from([
                ("2001:db8::/64".into(), None),
                ("192.168.0.0/16".into(), None),
            ]),
        )?;
        m.db.change(false, true, "192.168.90.194", None)?;
        c.update(&mut m, 101, false)?;
        assert_eq!(c.desired, BTreeSet::from(["192.168.90.194".parse()?, "203.0.113.7".parse()?]));
        assert!(c.desired_networks.is_empty());
        c.mode = Mode::Enforce;
        c.reconciler = Reconciler::from_applied(c.desired.clone());
        let manual = m.db.lists(101)?.deny;
        assert!(c.shared_ban_page(&BTreeMap::new(), &manual, 101).1.is_empty());
        Ok(())
    }

    #[test]
    fn applies_local_and_cloud_rules_without_republishing_downloads() -> Result<()> {
        #[derive(Default)]
        struct TestFirewall(BTreeSet<IpAddr>);
        impl guard_core::Firewall for TestFirewall {
            type Error = ();
            fn block(&mut self, ip: IpAddr) -> Result<(), ()> {
                self.0.insert(ip);
                Ok(())
            }
            fn unblock(&mut self, ip: IpAddr) -> Result<(), ()> {
                self.0.remove(&ip);
                Ok(())
            }
        }
        let cfg = observer_config()?;
        let mut c = Control::new(&cfg)?;
        let mut m = Monitor::restore(Store::open(std::path::Path::new(":memory:"))?, cfg, 100)?;
        // Simulate acknowledgement without ever constructing the Windows adapter.
        let mut fw = TestFirewall::default();
        c.mode = Mode::Enforce;
        c.central.enabled = true;
        let local: IpAddr = "198.51.100.7".parse()?;
        let auto: IpAddr = "198.51.100.8".parse()?;
        let remote: IpAddr = "2001:db8::1".parse()?;
        m.db.change(false, true, &local.to_string(), None)?;
        m.db.change(true, true, "192.0.2.0/24", None)?;
        for record in 1..=3 {
            m.process(
                Event {
                    ip: Some(auto),
                    at: 100 + record,
                    record,
                    username: None,
                },
                100 + record,
            )?;
        }
        c.apply_central_response(
            &mut m,
            &json!({
                "ok": true, "lists_revision": 5, "share_bans": true,
                "lists": {"allow": [], "origins": {"2001:db8::1":[2,3]}, "deny": {
                    "192.0.2.42": null, "198.51.100.7": 200,
                    "198.51.100.8": null, "2001:db8::1": 150
                }}
            }),
            None,
        )?;
        c.update(&mut m, 104, false)?;
        assert!(c.reconciler.sync(&c.desired, &mut fw).is_empty());
        assert_eq!(fw.0, BTreeSet::from([local, auto, remote]));
        let snapshot = c.handle(&mut m, 104, Request::Blocked)?;
        let entries = snapshot["details"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(
            entries
                .iter()
                .all(|v| v["applied"] == true && v["cloud"] == true)
        );
        assert_eq!(entries[0]["source"], "deny");
        assert_eq!(entries[1]["source"], "auto");
        assert_eq!(entries[2]["source"], "central_deny");
        assert!(entries[2].get("origins").is_none());

        let (automatic, manual, end) =
            c.shared_ban_page(m.engine.ban_details(), &m.db.lists(104)?.deny, 104);
        assert!(end.is_none());
        assert_eq!(manual, BTreeMap::from([(local, None)]));
        assert_eq!(automatic.len(), 1);
        assert_eq!(automatic[0]["ip"], auto.to_string());
        assert_ne!(automatic[0]["until"], Value::Null);

        m.db.change(false, false, &local.to_string(), None)?;
        c.update(&mut m, 150, false)?;
        assert!(c.reconciler.sync(&c.desired, &mut fw).is_empty());
        assert_eq!(fw.0, BTreeSet::from([local, auto]));
        let (_, outgoing, _) =
            c.shared_ban_page(m.engine.ban_details(), &m.db.lists(150)?.deny, 150);
        assert!(outgoing.is_empty());
        c.update(&mut m, 200, false)?;
        assert!(c.reconciler.sync(&c.desired, &mut fw).is_empty());
        assert_eq!(fw.0, BTreeSet::from([auto]));
        Ok(())
    }

    #[test]
    fn configure_central_sync_lists_priority_policy_and_offline_resilience() -> Result<()> {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let mut cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            1_000,
        )?;
        let mut c = Control::from_config_and_store(&mut cfg, &m.db)?;

        // Disabled sync returns clean message without error.
        let disabled = c.handle(&mut m, 1_000, Request::CentralSyncNow)?;
        assert_eq!(disabled["synced"], false);
        assert!(disabled["last_error"].as_str().unwrap().contains("отключён"));

        // Seed 3 RDP events -> triggers local auto ban for 198.51.100.77.
        let auto_ip: IpAddr = "198.51.100.77".parse()?;
        for record in 1..=3 {
            m.process(
                Event {
                    ip: Some(auto_ip),
                    at: 1_000 + record,
                    record,
                    username: None,
                },
                1_000 + record,
            )?;
        }
        c.update(&mut m, 1_005, false)?;

        // Local allow entry that must override central deny!
        let protected_ip: IpAddr = "203.0.113.50".parse()?;
        c.handle(
            &mut m,
            1_005,
            Request::Change {
                allow: true,
                add: true,
                value: "203.0.113.50/32".into(),
                seconds: None,
            },
        )?;

        // Start a one-shot localhost mock HTTP central server.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let server = std::thread::spawn(move || -> Value {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let hdrs = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            assert!(
                hdrs.lines()
                    .any(|l| l.eq_ignore_ascii_case("authorization: bearer super-secret-tok")),
                "missing bearer token in {hdrs}"
            );
            let cl = hdrs
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + cl {
                let n = stream.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
            }
            let req_json: Value = serde_json::from_slice(&buf[header_end..header_end + cl]).unwrap();

            let resp_body = serde_json::to_vec(&json!({
                "ok": true,
                "server_time": 1_010u64,
                "agent_id": 42,
                "lists_revision": 5,
                "lists": {
                    "allow": ["10.77.0.0/16"],
                    "deny": {
                        "203.0.113.50": null,
                        "203.0.113.99": 5_000
                    }
                },
                "policy_revision": 3,
                "policy": {
                    "mode": "observe",
                    "poll_secs": 4,
                    "retention_secs": 31_536_000,
                    "protection": {
                        "blocking_rules": { "subnet_threshold": 11, "instant_ban_users": ["test-admin"] },
                        "geo_mode": "off", "countries": ["DE"], "online_lookup": false,
                        "actions_enabled": false, "timeout_secs": 20
                    },
                    "protocols": [
                        {
                            "index": 0,
                            "enabled": true,
                            "threshold": 5,
                            "window": 3_600,
                            "duration": 31_536_000,
                            "monitor_mode": "logs",
                            "ports": [3389, 3390],
                            "exclusions": ["192.0.2.0/24"],
                            "path": null,
                            "pattern": null
                        }
                    ]
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.write_all(&resp_body).unwrap();
            stream.flush().unwrap();
            req_json
        });

        // Configure central server and verify token is persisted yet never leaked in Status.
        let saved = c.handle(
            &mut m,
            1_006,
            Request::ConfigureCentral {
                enabled: true,
                url: format!("http://{addr}"),
                token: Some("super-secret-tok".into()),
                agent_name: Some("win-edge-01".into()),
                sync_secs: 15,
                pull_settings: true,
                pull_lists: true,
                push_events: true,
                share_bans: true,
            },
        )?;
        assert_eq!(saved["saved"], true);
        assert_eq!(saved["enabled"], true);

        // Updating without token preserves existing secret token.
        c.handle(
            &mut m,
            1_006,
            Request::ConfigureCentral {
                enabled: true,
                url: format!("http://{addr}"),
                token: None,
                agent_name: Some("win-edge-01".into()),
                sync_secs: 20,
                pull_settings: true,
                pull_lists: true,
                push_events: true,
                share_bans: true,
            },
        )?;
        let st_before = c.handle(&mut m, 1_006, Request::Status)?;
        assert_eq!(st_before["central"]["has_token"], true);
        assert!(st_before["central"].get("token").is_none());
        assert!(!st_before.to_string().contains("super-secret-tok"));

        // Both scheduled and manual sync use the same nonblocking worker.
        fn wait_for_sync(
            c: &mut Control,
            m: &mut Monitor,
            now: u64,
            ticket: Value,
        ) -> Result<Value> {
            let id = ticket["pending"].as_u64().unwrap();
            let start = Instant::now();
            while !c.central_sync_due() {
                assert!(start.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(5));
            }
            c.maybe_sync_central(m, now);
            c.handle(m, now, Request::CentralSyncResult { id })
        }
        // Perform live sync against mock server.
        let sync_res = c.handle(&mut m, 1_010, Request::CentralSyncNow)?;
        assert_eq!(sync_res, c.handle(&mut m, 1_010, Request::CentralSyncNow)?);
        assert!(c.handle(&mut m, 1_010, Request::Status)?.is_object());
        let sync_res = wait_for_sync(&mut c, &mut m, 1_010, sync_res)?;
        let req_payload = server.join().unwrap();
        assert_eq!(sync_res["synced"], true);
        assert_eq!(sync_res["lists_revision"], 5);
        assert_eq!(sync_res["policy_revision"], 3);
        assert_eq!(req_payload["agent_name"], "win-edge-01");
        assert_eq!(req_payload["health"]["sync_secs"], 20);
        assert!(req_payload["health"]["sent_ms"].as_u64().unwrap() > 0);
        assert_eq!(c.sync_health.report(20)["successes"], 1);
        assert!(c.sync_health.report(20)["rtt_ms"].is_u64());
        assert_eq!(req_payload["recent_events"].as_array().unwrap().len(), 3);
        assert_eq!(req_payload["mode"], "observe");
        assert_eq!(req_payload["shared_bans"], json!([]));

        // Verify central lists priority: local allow overrides central deny for 203.0.113.50,
        // while 203.0.113.99 is enforced as central_deny.
        let central_blocked_ip: IpAddr = "203.0.113.99".parse()?;
        assert!(!c.desired.contains(&protected_ip));
        assert!(c.desired.contains(&central_blocked_ip));
        assert!(c.desired.contains(&auto_ip));

        let blocked = c.handle(&mut m, 1_010, Request::Blocked)?;
        let details = blocked["details"].as_array().unwrap();
        let central_entry = details
            .iter()
            .find(|d| d["ip"] == central_blocked_ip.to_string())
            .unwrap();
        assert_eq!(central_entry["source"], "central_deny");
        assert_eq!(central_entry["until"], 5_000);
        assert!(central_entry["protocol"].is_null());

        let lists = c.handle(&mut m, 1_010, Request::Lists)?;
        assert_eq!(lists["central_allow"], json!(["10.77.0.0/16"]));
        assert_eq!(lists["central_deny"]["203.0.113.99"], 5_000);

        // Verify pulled policy applied cleanly.
        let st_after = c.handle(&mut m, 1_010, Request::Status)?;
        assert_eq!(st_after["poll_secs"], 4);
        assert_eq!(st_after["retention_secs"], 31_536_000);
        assert_eq!(st_after["protocols"][0]["threshold"], 5);
        assert_eq!(st_after["protocols"][0]["window"], 3_600);
        assert_eq!(st_after["protocols"][0]["duration"], 31_536_000);
        assert_eq!(st_after["protocols"][0]["ports"], json!([3389,3390]));
        assert_eq!(st_after["protocols"][0]["exclusions"], json!(["192.0.2.0/24"]));
        assert_eq!(c.blocking_rules.subnet_threshold, 11);
        assert_eq!(c.geoip_cfg.countries, ["DE"]);
        assert_eq!(c.actions_cfg.timeout_secs, 20);
        assert_eq!(st_after["central"]["lists_revision"], 5);
        assert_eq!(st_after["central"]["policy_revision"], 3);
        assert_eq!(st_after["central"]["central_allow_count"], 1);
        assert_eq!(st_after["central"]["central_deny_count"], 2);
        assert!(st_after["central"]["last_error"].is_null());

        // Offline resilience: mock server is now closed; sync records last_error without crashing
        // and preserves previously cached central lists.
        let offline = c.handle(&mut m, 1_050, Request::CentralSyncNow)?;
        let offline = wait_for_sync(&mut c, &mut m, 1_050, offline)?;
        assert_eq!(offline["synced"], false);
        assert_eq!(c.sync_health.report(20)["failures"], 1);
        assert_eq!(c.sync_health.report(20)["consecutive_failures"], 1);
        assert!(offline["last_error"].as_str().is_some());
        assert_eq!(offline["last_sync_at"], 1_010);
        c.update(&mut m, 1_050, false)?;
        assert!(c.desired.contains(&central_blocked_ip));

        // Startup restore from DB preserves persisted central override and sync state.
        let mut fresh_cfg = observer_config()?;
        let restored = Control::from_config_and_store(&mut fresh_cfg, &m.db)?;
        assert!(restored.central.enabled);
        assert_eq!(restored.central.agent_name.as_deref(), Some("win-edge-01"));
        assert_eq!(restored.central_state.lists_revision, 5);
        assert_eq!(restored.central_state.policy_revision, 3);
        assert_eq!(restored.central_state.last_event_seq, 3);
        Ok(())
    }

    #[test]
    fn discover_services_applies_respects_overrides_and_persists_flag() -> Result<()> {
        use crate::discover::DetectedService;

        let dir = std::env::temp_dir().join(format!(
            "rustguard-discover-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let log_path = dir.join("guard.log");

        let cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            100,
        )?;
        let mut c = Control::new(&cfg)?.with_paths(
            dir.join("guard.toml"),
            dir.join("guard.sqlite3"),
            log_path.clone(),
        );

        // User explicitly disabled OpenSSH (index 9) via manual override.
        c.handle(
            &mut m,
            100,
            Request::Configure {
                index: 9,
                enabled: false,
                threshold: 5,
                window: 300,
                duration: 3600,
                path: None,
                pattern: None,
                revision: 0,
                paths: vec![],
                monitor_mode: None,
                traffic_method: None,
                ports: vec![],
                exclusions: vec![],
                server_type: None,
            },
        )?;
        assert!(c.sources.is_overridden(Protocol::OpenSsh));

        let synthetic = vec![
            DetectedService {
                protocol: "rdp",
                index: 0,
                reason: "TermService".into(),
                path: None,
            },
            DetectedService {
                protocol: "smtp",
                index: 5,
                reason: "hMailServer (SMTP)".into(),
                path: Some(r"C:\Program Files (x86)\hMailServer\Logs\hmailserver_{yyyyMMdd}.log".into()),
            },
            DetectedService {
                protocol: "mssql",
                index: 7,
                reason: "MS-SQL".into(),
                path: None,
            },
            DetectedService {
                protocol: "openssh",
                index: 9,
                reason: "OpenSSH".into(),
                path: None,
            },
            // Invalid path (UNC) must be skipped gracefully without aborting other protocols.
            DetectedService {
                protocol: "ftp",
                index: 1,
                reason: "Bad UNC FTP".into(),
                path: Some(r"\\server\share\ftp.log".into()),
            },
        ];

        // Dry run (apply=false) makes no mutations.
        let dry = c.discover_services_with(&mut m, synthetic.clone(), false, false)?;
        assert_eq!(dry["applied_count"], 0);
        assert_eq!(dry["detected"][0]["already_enabled"], true);
        assert_eq!(dry["detected"][1]["already_enabled"], false);
        assert!(!c.sources.config.modules[&Protocol::MsSql].enabled);
        assert!(!c.sources.config.modules[&Protocol::Smtp].enabled);

        // First-start auto-activation skips overridden OpenSSH & invalid FTP, activates SMTP + MS-SQL.
        assert!(!m.db.is_autodiscovery_done()?);
        let first = c.discover_services_with(&mut m, synthetic.clone(), true, true)?;
        m.db.mark_autodiscovery_done()?;
        assert!(m.db.is_autodiscovery_done()?);
        assert_eq!(first["applied_count"], 2);
        assert!(c.sources.config.modules[&Protocol::MsSql].enabled);
        assert!(c.sources.config.modules[&Protocol::Smtp].enabled);
        assert_eq!(
            c.sources.config.modules[&Protocol::Smtp].path.as_deref(),
            Some(r"C:\Program Files (x86)\hMailServer\Logs\hmailserver_{yyyyMMdd}.log")
        );
        assert!(!c.sources.config.modules[&Protocol::OpenSsh].enabled);
        assert!(!c.sources.config.modules[&Protocol::Ftp].enabled);

        // On-demand discovery (first_start=false) CAN activate previously-overridden OpenSSH.
        let manual = c.discover_services_with(&mut m, synthetic, true, false)?;
        assert_eq!(manual["applied_count"], 1);
        assert!(c.sources.config.modules[&Protocol::OpenSsh].enabled);

        // Audit log recorded both discovery runs.
        let audit_text = std::fs::read_to_string(&log_path)?;
        assert!(audit_text.contains("autodiscovery first_start=true applied=2 protocols=[smtp, mssql]"));
        assert!(audit_text.contains("autodiscovery first_start=false applied=1 protocols=[openssh]"));

        // IPC handler smoke test (read-only).
        let ipc_res = c.handle(&mut m, 105, Request::DiscoverServices { apply: false })?;
        assert_eq!(ipc_res["applied_count"], 0);
        assert!(ipc_res["detected"].is_array());

        // TrafficInfo IPC handler smoke test & extended Configure fields
        let ti = c.handle(&mut m, 105, Request::TrafficInfo)?;
        assert!(ti["rdp_detected_port"].as_u64().unwrap_or(0) > 0);
        assert!(ti["npcap_available"].is_boolean());
        assert_eq!(ti["active_capture"], false);

        let ftp_rev = c.sources.config.modules[&Protocol::Ftp].revision;
        let saved_ext = c.handle(
            &mut m,
            106,
            Request::Configure {
                index: 1, // FTP
                enabled: true,
                threshold: 4,
                window: 300,
                duration: 3600,
                path: Some(r"C:\inetpub\logs\LogFiles\FTPSVC1".into()),
                pattern: None,
                revision: ftp_rev,
                paths: vec![r"C:\inetpub\logs\LogFiles\FTPSVC2".into()],
                monitor_mode: Some("logs".into()),
                traffic_method: Some("raw_sockets".into()),
                ports: vec![21, 2121],
                exclusions: vec!["192.0.2.50/32".into()],
                server_type: Some("iis_ftp".into()),
            },
        )?;
        assert_eq!(saved_ext["saved"], true);
        let st = c.handle(&mut m, 106, Request::Status)?;
        assert_eq!(st["protocols"][1]["ports"], json!([21, 2121]));
        assert_eq!(st["protocols"][1]["exclusions"], json!(["192.0.2.50/32"]));
        assert_eq!(st["protocols"][1]["server_type"], "iis_ftp");

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn debug_logging_service_log_and_snapshot_roundtrip() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "rustguard-debug-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let log_path = dir.join("guard.log");

        let mut cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            100,
        )?;
        let mut c = Control::from_config_and_store(&mut cfg, &m.db)?.with_paths(
            dir.join("guard.toml"),
            dir.join("guard.sqlite3"),
            log_path.clone(),
        );

        let st0 = c.handle(&mut m, 100, Request::Status)?;
        assert_eq!(st0["debug"], false);
        assert_eq!(st0["log_path"], log_path.display().to_string());

        // Invalid limits rejected.
        assert!(c.handle(&mut m, 100, Request::ServiceLog { limit: 0 }).is_err());
        assert!(c.handle(&mut m, 100, Request::ServiceLog { limit: 1001 }).is_err());

        // Enable debug mode -> persists to DB, updates Status, logs audit line.
        let dbg_on = c.handle(&mut m, 101, Request::SetDebug { enabled: true })?;
        assert_eq!(dbg_on["debug"], true);
        assert!(c.is_debug());
        assert!(m.db.get_debug_logging()?);
        assert_eq!(c.handle(&mut m, 101, Request::Status)?["debug"], true);

        // ServiceLog returns written lines, path, and debug state.
        let logs = c.handle(&mut m, 102, Request::ServiceLog { limit: 50 })?;
        assert_eq!(logs["debug"], true);
        assert_eq!(logs["path"], log_path.display().to_string());
        let lines = logs["lines"].as_array().unwrap();
        assert!(lines.iter().any(|l| l.as_str().unwrap_or("").contains("debug_mode enabled=true")));

        // Snapshot includes service_log array and status.debug.
        let snap = c.handle(&mut m, 102, Request::Snapshot { history_limit: 10 })?;
        assert_eq!(snap["status"]["debug"], true);
        let snap_lines = snap["service_log"].as_array().unwrap();
        assert!(snap_lines.iter().any(|l| l.as_str().unwrap_or("").contains("debug_mode enabled=true")));

        // Persisted debug flag survives Control::from_config_and_store restart.
        let mut fresh_cfg = observer_config()?;
        let restored = Control::from_config_and_store(&mut fresh_cfg, &m.db)?;
        assert!(restored.is_debug());

        // Disable debug mode.
        let dbg_off = c.handle(&mut m, 103, Request::SetDebug { enabled: false })?;
        assert_eq!(dbg_off["debug"], false);
        assert!(!c.is_debug());
        assert!(!m.db.get_debug_logging()?);

        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod integration {
    use super::{tests::observer_config, *};
    use crate::{Store, ipc::pipe};
    #[test]
    fn configuration_pipe_roundtrip() -> Result<()> {
        let name = format!(r"\\.\pipe\rustguard-config-{}", std::process::id());
        let mut server = pipe::Server::bind(&name, "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;BA)")?;
        let mut cfg = observer_config()?;
        let mut monitor = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            10,
        )?;
        let mut c = Control::new(&cfg)?;
        let t = std::thread::spawn(move || -> Result<()> {
            for i in 0..14 {
                let q = Request::Configure {
                    index: i,
                    enabled: true,
                    threshold: 4,
                    window: 300,
                    duration: 600,
                    path: Some(format!(r"C:\Logs\sample-{i}.log")),
                    pattern: Some(r"^FAIL (?P<ip>\S+)$".into()),
                    revision: 0,
                    paths: vec![],
                    monitor_mode: None,
                    traffic_method: None,
                    ports: vec![],
                    exclusions: vec![],
                    server_type: None,
                };
                assert_eq!(pipe::call(&name, &q)?["revision"], 1);
                if i == 0 {
                    assert!(pipe::call(&name, &q).is_err());
                }
            }
            let status = pipe::call(&name, &Request::Status)?;
            for i in 0..14 {
                assert_eq!(status["protocols"][i]["threshold"], 4);
                assert_eq!(status["protocols"][i]["revision"], 1);
            }
            let snap = pipe::call(&name, &Request::Snapshot { history_limit: 5 })?;
            assert_eq!(snap["status"]["mode"], "observe");
            assert!(snap["blocked"]["details"].is_array());
            let tested = pipe::call(
                &name,
                &Request::TestPattern {
                    index: 2,
                    path: None,
                    pattern: Some(r"^FAIL (?P<ip>\S+)$".into()),
                    sample: Some("FAIL 192.0.2.77".into()),
                },
            )?;
            assert_eq!(tested["matched_ip"], "192.0.2.77");
            let mode = pipe::call(
                &name,
                &Request::SetMode {
                    mode: "observe".into(),
                },
            )?;
            assert_eq!(mode["mode"], "observe");
            let reset = pipe::call(&name, &Request::ResetProtocol { index: 0 })?;
            assert_eq!(reset["reset"], true);
            Ok(())
        });
        while !t.is_finished() {
            server.pump(|q| c.handle(&mut monitor, 10, q))?;
            std::thread::sleep(std::time::Duration::from_millis(3));
        }
        t.join().unwrap()?;
        cfg.overlays(&monitor.db)?;
        assert_eq!(cfg.policy.rule(guard_core::Protocol::Rdp).unwrap().threshold(), 3);
        for p in guard_core::Protocol::ALL.into_iter().skip(1) {
            assert_eq!(cfg.policy.rule(p).unwrap().threshold(), 4);
        }
        Ok(())
    }

    #[test]
    fn auto_whitelists_detected_external_ip_once_and_updates_on_change() -> Result<()> {
        let mut cfg = observer_config()?;
        let mut m = Monitor::restore(
            Store::open(std::path::Path::new(":memory:"))?,
            cfg.clone(),
            100,
        )?;
        let mut c = Control::from_config_and_store(&mut cfg, &m.db)?;

        let pub1: IpAddr = "203.0.113.10".parse()?;
        assert!(c.apply_detected_external_ip(&mut m, pub1)?);
        let lists = m.db.lists(100)?;
        assert!(lists.allow.iter().any(|n| n.contains(pub1)));

        // If user deletes it manually, same IP is not re-added.
        m.db.change(true, false, "203.0.113.10", None)?;
        assert!(!c.apply_detected_external_ip(&mut m, pub1)?);
        assert!(!m.db.lists(100)?.allow.iter().any(|n| n.contains(pub1)));

        // Private IP is ignored.
        assert!(!c.apply_detected_external_ip(&mut m, "192.168.1.5".parse()?)?);

        // If server's external IP changes, the new IP IS added.
        let pub2: IpAddr = "198.51.100.25".parse()?;
        assert!(c.apply_detected_external_ip(&mut m, pub2)?);
        assert!(m.db.lists(100)?.allow.iter().any(|n| n.contains(pub2)));
        Ok(())
    }
}
