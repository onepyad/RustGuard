#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
mod adapter;
pub mod diagnostic_wire;
pub mod sync_lists;
mod network;
mod policy;
pub use adapter::{Firewall, Reconciler};
pub use network::{Network, normalize};
pub use policy::{Policy, Protocol, Rule};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

/// Page size for new senders. Legacy agents may submit an unsplit ban list.
pub const MAX_SYNC_BATCH: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Disabled,
    Exempt,
    Counted(u32),
    AlreadyBlocked,
    BlockUntil(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    ClockReversed,
    TimeOverflow,
}

/// Details of an active automatic ban tracked by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanInfo {
    pub until: u64,
    pub protocol: Option<Protocol>,
}

/// Active bans have their own deadline in the event log. Recovery needs the
/// longest enabled window or ban, not the sum of those independent intervals.
pub fn effective_retention(
    requested: u64,
    enabled_rules: impl Iterator<Item = (u64, u64)>,
) -> Result<u64, &'static str> {
    if requested == 0 {
        return Err("Укажите положительный срок хранения журнала.");
    }
    let keep = enabled_rules.fold(requested, |keep, (window, ban)| keep.max(window).max(ban));
    if keep > i64::MAX as u64 {
        return Err("Слишком большой срок хранения, период подсчёта или срок блокировки.");
    }
    Ok(keep)
}

/// Escalation may extend a ban up to one year, but never shorten its base duration.
const MAX_ESCALATED_BAN_SECS: u64 = 31_536_000;

/// Smart blocking rules layered on top of per-protocol threshold policies.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct BlockingRules {
    /// Case-insensitive usernames that trigger an immediate ban on the 1st failure
    /// from any non-trusted IP (e.g. `["administrator", "admin", "root", "sa", "guest"]`).
    pub instant_ban_users: Vec<String>,
    /// When `true`, repeat bans of the same IP escalate duration:
    /// 1st ban = `1x`, 2nd ban = `4x`, 3rd+ ban = `24x`, up to one year or the base duration if longer.
    pub escalate_bans: bool,
    /// When `> 0`, tracks failures within the same IPv4 `/24` or IPv6 `/64` inside the
    /// protocol's sliding window. Once a subnet accumulates `>= subnet_threshold` failures
    /// across `>= 2` distinct IPs, the current offending IP is immediately banned.
    pub subnet_threshold: u32,
}

/// Only protection settings, never command lines or webhook secrets, travel in policy responses.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protection {
    pub blocking_rules: BlockingRules,
    pub geo_mode: String,
    pub countries: Vec<String>,
    pub online_lookup: bool,
    pub geo_db_path: Option<String>,
    pub actions_enabled: bool,
    pub timeout_secs: u64,
}

impl Protection {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.blocking_rules.instant_ban_users.len() > 256
            || self.blocking_rules.instant_ban_users.iter().any(|u| u.trim().is_empty() || u.len() > 256)
        {
            return Err("Проверьте список пользователей для мгновенной блокировки.");
        }
        if !matches!(self.geo_mode.as_str(), "off" | "block" | "allow")
            || (self.geo_mode != "off" && self.countries.is_empty())
            || self.countries.len() > 256
            || self.countries.iter().any(|c| c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err("Проверьте режим GeoIP и двухбуквенные коды стран.");
        }
        if self.geo_db_path.as_deref().is_some_and(|p| !windows_local_path(p)) {
            return Err("Для GeoIP укажите локальный путь Windows или оставьте поле пустым.");
        }
        if !(1..=60).contains(&self.timeout_secs) {
            return Err("Таймаут действий должен быть от 1 до 60 секунд.");
        }
        Ok(())
    }
}

pub fn windows_local_path(p: &str) -> bool {
    p.len() <= 1024 && !p.chars().any(char::is_control)
        && matches!(p.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

type Key = (IpAddr, Protocol);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SubnetPrefix {
    V4([u8; 3]),
    V6(u64),
}

type SubnetKey = (Protocol, SubnetPrefix);

fn subnet_prefix(ip: IpAddr) -> SubnetPrefix {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            SubnetPrefix::V4([a, b, c])
        }
        IpAddr::V6(v6) => SubnetPrefix::V6((u128::from(v6) >> 64) as u64),
    }
}

#[derive(Debug)]
pub struct Engine {
    policy: Policy,
    trusted: Vec<Network>,
    protocol_trusted: BTreeMap<Protocol, Vec<Network>>,
    blocking_rules: BlockingRules,
    now: u64,
    attempts: BTreeMap<Key, VecDeque<u64>>,
    // Schedule just the oldest pending expiration per source and module.
    next: BTreeSet<(u64, Key)>,
    subnet_attempts: BTreeMap<SubnetKey, VecDeque<(u64, IpAddr)>>,
    subnet_next: BTreeSet<(u64, SubnetKey)>,
    ban_counts: BTreeMap<IpAddr, u32>,
    blocked: BTreeSet<IpAddr>,
    ban_info: BTreeMap<IpAddr, BanInfo>,
    releases: BTreeSet<(u64, IpAddr)>,
}

impl Engine {
    pub fn new(policy: Policy, trusted: Vec<Network>) -> Self {
        Self {
            policy,
            trusted,
            protocol_trusted: BTreeMap::new(),
            blocking_rules: BlockingRules::default(),
            now: 0,
            attempts: BTreeMap::new(),
            next: BTreeSet::new(),
            subnet_attempts: BTreeMap::new(),
            subnet_next: BTreeSet::new(),
            ban_counts: BTreeMap::new(),
            blocked: BTreeSet::new(),
            ban_info: BTreeMap::new(),
            releases: BTreeSet::new(),
        }
    }

    /// Replace smart blocking rules (instant-ban users, recidivism escalation, subnet threshold).
    pub fn set_blocking_rules(&mut self, rules: BlockingRules) {
        if rules.subnet_threshold == 0 {
            self.subnet_attempts.clear();
            self.subnet_next.clear();
        }
        self.blocking_rules = rules;
    }

    /// Current smart blocking rules.
    pub fn blocking_rules(&self) -> &BlockingRules {
        &self.blocking_rules
    }

    /// Replay a previously decided ban without applying a new threshold or extending it.
    pub fn restore_ban(&mut self, ip: IpAddr, until: u64) {
        self.restore_ban_with_protocol(ip, until, None);
    }

    /// Replay a previously decided ban along with the protocol that triggered it.
    pub fn restore_ban_with_protocol(&mut self, ip: IpAddr, until: u64, protocol: Option<Protocol>) {
        let ip = normalize(ip);
        self.clear(ip);
        if until > self.now && !self.trusted.iter().any(|net| net.contains(ip)) {
            self.releases.insert((until, ip));
            self.blocked.insert(ip);
            self.ban_info.insert(ip, BanInfo { until, protocol });
        }
    }

    /// Apply a rule without disturbing other counters or existing bans.
    pub fn configure(&mut self, p: Protocol, rule: Option<Rule>) {
        self.attempts.retain(|(_, module), _| *module != p);
        self.next.retain(|(_, (_, module))| *module != p);
        self.subnet_attempts.retain(|(module, _), _| *module != p);
        self.subnet_next.retain(|(_, (module, _))| *module != p);
        match rule {
            Some(r) => self.policy.enable(p, r),
            None => self.policy.disable(p),
        }
    }

    /// Replace the combined configuration and runtime exemptions.
    pub fn set_trusted(&mut self, trusted: Vec<Network>) {
        self.trusted = trusted;
    }

    /// Replace per-protocol exclusions (exemptions applied only to `protocol`).
    pub fn set_protocol_trusted(&mut self, protocol: Protocol, trusted: Vec<Network>) {
        if trusted.is_empty() {
            self.protocol_trusted.remove(&protocol);
        } else {
            self.protocol_trusted.insert(protocol, trusted);
        }
    }

    /// Clear a single address and its pending counters.
    pub fn clear(&mut self, ip: IpAddr) {
        let ip = normalize(ip);
        if self.blocked.remove(&ip) {
            self.ban_info.remove(&ip);
            self.releases.retain(|&(_, addr)| addr != ip);
        }
        for module in Protocol::ALL {
            let k = (ip, module);
            if let Some(q) = self.attempts.remove(&k)
                && let Some(&t) = q.front()
            {
                self.next.remove(&(t, k));
            }
        }
    }

    /// Clear pending failed-attempt counters for one IP and protocol (e.g., on verified successful logon).
    /// Does not lift an active ban.
    pub fn reset_attempts(&mut self, ip: IpAddr, protocol: Protocol) {
        let ip = normalize(ip);
        let k = (ip, protocol);
        if let Some(q) = self.attempts.remove(&k)
            && let Some(&t) = q.front()
        {
            self.next.remove(&(t, k));
        }
    }

    /// Clear all active automatic bans and pending failed-attempt counters.
    pub fn clear_all(&mut self) {
        self.blocked.clear();
        self.ban_info.clear();
        self.releases.clear();
        self.attempts.clear();
        self.next.clear();
        self.subnet_attempts.clear();
        self.subnet_next.clear();
        self.ban_counts.clear();
    }

    /// Desired state only. The caller decides whether to enforce it.
    pub fn blocked(&self) -> &BTreeSet<IpAddr> {
        &self.blocked
    }

    /// Detailed metadata (expiration timestamp and triggering protocol) for active automatic bans.
    pub fn ban_details(&self) -> &BTreeMap<IpAddr, BanInfo> {
        &self.ban_info
    }

    /// Number of currently tracked failed attempts across all IPs for a protocol.
    pub fn active_attempts(&self, protocol: Protocol) -> usize {
        self.attempts
            .iter()
            .filter(|((_, p), _)| *p == protocol)
            .map(|(_, q)| q.len())
            .sum()
    }

    /// Returns all `(ip, protocol)` pairs currently having tracked failed attempts.
    pub fn tracked_attempt_ips(&self) -> Vec<(IpAddr, Protocol)> {
        self.attempts
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .map(|(&(ip, p), _)| (ip, p))
            .collect()
    }

    /// Call periodically even when no events arrive. All intervals are half-open.
    pub fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::ClockReversed);
        }
        self.now = now;
        while let Some(&(time, key)) = self.next.first() {
            if time > now {
                break;
            }
            self.next.pop_first();
            let queue = self.attempts.get_mut(&key).expect("scheduled counter");
            while queue.front().is_some_and(|&t| t <= now) {
                queue.pop_front();
            }
            if let Some(&t) = queue.front() {
                self.next.insert((t, key));
            } else {
                self.attempts.remove(&key);
            }
        }
        while let Some(&(time, key)) = self.subnet_next.first() {
            if time > now {
                break;
            }
            self.subnet_next.pop_first();
            let queue = self
                .subnet_attempts
                .get_mut(&key)
                .expect("scheduled subnet counter");
            while queue.front().is_some_and(|&(t, _)| t <= now) {
                queue.pop_front();
            }
            if let Some(&(t, _)) = queue.front() {
                self.subnet_next.insert((t, key));
            } else {
                self.subnet_attempts.remove(&key);
            }
        }
        while let Some(&(time, ip)) = self.releases.first() {
            if time > now {
                break;
            }
            self.releases.pop_first();
            self.blocked.remove(&ip);
            self.ban_info.remove(&ip);
        }
        Ok(())
    }

    fn is_exempt(&self, protocol: Protocol, ip: IpAddr) -> bool {
        ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || self.trusted.iter().any(|net| net.contains(ip))
            || self
                .protocol_trusted
                .get(&protocol)
                .is_some_and(|nets| nets.iter().any(|net| net.contains(ip)))
    }

    fn is_instant_ban_user(&self, username: Option<&str>) -> bool {
        let Some(user) = username.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let user_lower = user.to_lowercase();
        self.blocking_rules.instant_ban_users.iter().any(|pattern| {
            let p = pattern.trim();
            !p.is_empty() && p.to_lowercase() == user_lower
        })
    }

    fn effective_ban_secs(&self, ip: IpAddr, base_ban_secs: u64) -> u64 {
        if !self.blocking_rules.escalate_bans {
            return base_ban_secs;
        }
        let mult: u64 = match self.ban_counts.get(&ip).copied().unwrap_or(0) {
            0 => 1,
            1 => 4,
            _ => 24,
        };
        base_ban_secs
            .saturating_mul(mult)
            .min(MAX_ESCALATED_BAN_SECS.max(base_ban_secs))
    }

    fn apply_ban(&mut self, now: u64, protocol: Protocol, ip: IpAddr, base_ban_secs: u64) -> Decision {
        // A global ban starts a fresh counting cycle for every module on this IP.
        for module in Protocol::ALL {
            let k = (ip, module);
            if let Some(q) = self.attempts.remove(&k)
                && let Some(&t) = q.front()
            {
                self.next.remove(&(t, k));
            }
        }
        let ban_secs = self.effective_ban_secs(ip, base_ban_secs);
        self.ban_counts
            .entry(ip)
            .and_modify(|c| *c = c.saturating_add(1))
            .or_insert(1);
        let until = now + ban_secs;
        self.blocked.insert(ip);
        self.ban_info.insert(
            ip,
            BanInfo {
                until,
                protocol: Some(protocol),
            },
        );
        self.releases.insert((until, ip));
        Decision::BlockUntil(until)
    }

    /// One verified failed authentication. Callers must deduplicate input sources.
    pub fn failure(&mut self, now: u64, protocol: Protocol, ip: IpAddr) -> Result<Decision, Error> {
        self.failure_with_user(now, protocol, ip, None)
    }

    /// One verified failed authentication with an optional targeted username.
    pub fn failure_with_user(
        &mut self,
        at: u64,
        protocol: Protocol,
        ip: IpAddr,
        username: Option<&str>,
    ) -> Result<Decision, Error> {
        let ip = normalize(ip);
        let rule = self.policy.rule(protocol);
        if let Some(r) = rule {
            let ban_secs = self.effective_ban_secs(ip, r.ban_secs());
            at.checked_add(r.window_secs().max(ban_secs))
                .ok_or(Error::TimeOverflow)?;
        }
        self.advance(at)?;
        let Some(rule) = rule else {
            return Ok(Decision::Disabled);
        };
        if self.is_exempt(protocol, ip) {
            return Ok(Decision::Exempt);
        }
        if self.blocked.contains(&ip) {
            return Ok(Decision::AlreadyBlocked);
        }

        // Instant ban on forbidden/honeypot usernames (case-insensitive trimmed).
        if self.is_instant_ban_user(username) {
            return Ok(self.apply_ban(at, protocol, ip, rule.ban_secs()));
        }

        // Distributed password-spraying protection across IPv4 /24 or IPv6 /64 subnets.
        if self.blocking_rules.subnet_threshold > 0 {
            let skey = (protocol, subnet_prefix(ip));
            let expires = at + rule.window_secs();
            let squeue = self.subnet_attempts.entry(skey).or_default();
            if squeue.is_empty() {
                self.subnet_next.insert((expires, skey));
            }
            squeue.push_back((expires, ip));
            if squeue.len() as u32 >= self.blocking_rules.subnet_threshold {
                let mut distinct = BTreeSet::new();
                for &(_, addr) in squeue.iter() {
                    distinct.insert(addr);
                    if distinct.len() >= 2 {
                        break;
                    }
                }
                if distinct.len() >= 2 {
                    return Ok(self.apply_ban(at, protocol, ip, rule.ban_secs()));
                }
            }
        }

        let key = (ip, protocol);
        let queue = self.attempts.entry(key).or_default();
        let count = queue.len() as u32 + 1;
        if count < rule.threshold() {
            let expires = at + rule.window_secs();
            if queue.is_empty() {
                self.next.insert((expires, key));
            }
            queue.push_back(expires);
            return Ok(Decision::Counted(count));
        }
        Ok(self.apply_ban(at, protocol, ip, rule.ban_secs()))
    }

    /// Immediately ban an IP (e.g., GeoIP instant block), respecting disabled/exempt/already-blocked
    /// state and recidivism escalation.
    pub fn force_ban(
        &mut self,
        at: u64,
        protocol: Protocol,
        ip: IpAddr,
    ) -> Result<Decision, Error> {
        let ip = normalize(ip);
        let rule = self.policy.rule(protocol);
        if let Some(r) = rule {
            let ban_secs = self.effective_ban_secs(ip, r.ban_secs());
            at.checked_add(ban_secs).ok_or(Error::TimeOverflow)?;
        }
        self.advance(at)?;
        let Some(rule) = rule else {
            return Ok(Decision::Disabled);
        };
        if self.is_exempt(protocol, ip) {
            return Ok(Decision::Exempt);
        }
        if self.blocked.contains(&ip) {
            return Ok(Decision::AlreadyBlocked);
        }
        Ok(self.apply_ban(at, protocol, ip, rule.ban_secs()))
    }
}

/// An update request is just an opaque receipt. Only the installed service chooses
/// a release, a repository and the code that runs with service privileges.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    #[default]
    Idle,
    Checking,
    Downloading,
    Installing,
    Available,
    Current,
    Updated,
    Failed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UpdateDetails {
    pub stage: Option<String>,
    pub file: Option<String>,
    pub windows_code: Option<String>,
    pub actual: Option<String>,
    pub expected: Option<String>,
    pub failed_at: Option<u64>,
    pub succeeded_at: Option<u64>,
    pub attempts: u32,
    pub next_check: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpdateReport {
    #[serde(default)]
    pub details: UpdateDetails,
    pub auto_check: bool,
    pub auto_install: bool,
    pub phase: UpdatePhase,
    pub job: Option<String>,
    pub target: Option<String>,
    pub error: Option<String>,
    pub checked_at: Option<u64>,
}

impl Default for UpdateReport {
    fn default() -> Self {
        Self {
            details: Default::default(),
            auto_check: true,
            auto_install: true,
            phase: UpdatePhase::Idle,
            job: None,
            target: None,
            error: None,
            checked_at: None,
        }
    }
}

impl UpdateReport {
    pub fn finished(&self, running: &str) -> bool {
        match self.phase {
            UpdatePhase::Current | UpdatePhase::Failed => true,
            UpdatePhase::Updated => self.target.as_deref() == Some(running),
            _ => false,
        }
    }
}
