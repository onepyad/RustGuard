#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
mod adapter;
mod network;
mod policy;
pub use adapter::{Firewall, Reconciler};
pub use network::{Network, normalize};
pub use policy::{Policy, Protocol, Rule};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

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

type Key = (IpAddr, Protocol);

#[derive(Debug)]
pub struct Engine {
    policy: Policy,
    trusted: Vec<Network>,
    protocol_trusted: BTreeMap<Protocol, Vec<Network>>,
    now: u64,
    attempts: BTreeMap<Key, VecDeque<u64>>,
    // Schedule just the oldest pending expiration per source and module.
    next: BTreeSet<(u64, Key)>,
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
            now: 0,
            attempts: BTreeMap::new(),
            next: BTreeSet::new(),
            blocked: BTreeSet::new(),
            ban_info: BTreeMap::new(),
            releases: BTreeSet::new(),
        }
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

    /// One verified failed authentication. Callers must deduplicate input sources.
    pub fn failure(&mut self, now: u64, protocol: Protocol, ip: IpAddr) -> Result<Decision, Error> {
        let ip = normalize(ip);
        let rule = self.policy.rule(protocol);
        if let Some(r) = rule {
            now.checked_add(r.window_secs().max(r.ban_secs()))
                .ok_or(Error::TimeOverflow)?;
        }
        self.advance(now)?;
        let Some(rule) = rule else {
            return Ok(Decision::Disabled);
        };
        if ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || self.trusted.iter().any(|net| net.contains(ip))
            || self
                .protocol_trusted
                .get(&protocol)
                .is_some_and(|nets| nets.iter().any(|net| net.contains(ip)))
        {
            return Ok(Decision::Exempt);
        }
        if self.blocked.contains(&ip) {
            return Ok(Decision::AlreadyBlocked);
        }
        let key = (ip, protocol);
        let queue = self.attempts.entry(key).or_default();
        let count = queue.len() as u32 + 1;
        if count < rule.threshold() {
            let expires = now + rule.window_secs();
            if queue.is_empty() {
                self.next.insert((expires, key));
            }
            queue.push_back(expires);
            return Ok(Decision::Counted(count));
        }
        // A global ban starts a fresh counting cycle for every module on this IP.
        for module in Protocol::ALL {
            let k = (ip, module);
            if let Some(q) = self.attempts.remove(&k)
                && let Some(&t) = q.front()
            {
                self.next.remove(&(t, k));
            }
        }
        let until = now + rule.ban_secs();
        self.blocked.insert(ip);
        self.ban_info.insert(
            ip,
            BanInfo {
                until,
                protocol: Some(protocol),
            },
        );
        self.releases.insert((until, ip));
        Ok(Decision::BlockUntil(until))
    }
}
