//! Versioned, optional fleet extension. No peer identities appear in the client protocol.
use super::*;
use guard_core::sync_lists::{Continuation, FleetReport, Page, Probe, ProbeResult, Snapshot};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

struct Transfer {
    cursor: Continuation,
    total: usize,
    items: Snapshot,
}
#[derive(Default, Serialize, Deserialize)]
struct Clock {
    offset: i64,
    pauses: BTreeMap<IpAddr, u64>,
}
#[derive(Default)]
pub(super) struct LocalFleet {
    clock: Clock,
    anchor: Option<(Instant, u64)>,
    probe: Option<Probe>,
    pub(super) trusted: Vec<Network>,
    transfer: Option<Transfer>,
    bytes: usize,
    kind: String,
    last_change: Option<u64>,
}

impl LocalFleet {
    pub(super) fn load(db: &Store) -> Result<Self> {
        let row: Option<String> =
            db.0.query_row("SELECT value FROM meta WHERE key='centre_clock'", [], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(Self {
            clock: row
                .map(|s| serde_json::from_str(&s))
                .transpose()?
                .unwrap_or_default(),
            ..Default::default()
        })
    }
    pub(super) fn save(&self, db: &Store) -> Result<()> {
        db.0.execute("INSERT INTO meta(key,value) VALUES('centre_clock',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [serde_json::to_string(&self.clock)?])?;
        Ok(())
    }
    pub(super) fn receive(
        &mut self,
        db: &Store,
        resp: &Value,
        pull: bool,
        next: &mut Option<Instant>,
    ) -> Result<()> {
        let data = &resp["fleet"];
        if !data.is_object() {
            self.probe = None;
            return Ok(());
        }
        let time = resp["server_time"]
            .as_u64()
            .context("missing server clock")?;
        let local = crate::sync_health::wall_ms() / 1000;
        ensure!(
            time.abs_diff(local) <= 7 * 86400,
            "Clock difference exceeds 7 days"
        );
        let probe: Option<Probe> = serde_json::from_value(data["probe"].clone())?;
        if let Some(q) = &probe
            && self.probe.as_ref().is_none_or(|old| old.id != q.id)
        {
            *next = None;
        }
        self.probe = probe;
        let offset = time as i64 - local as i64;
        let pauses: BTreeMap<IpAddr, u64> = if pull {
            serde_json::from_value(data["pauses"].clone())?
        } else {
            Default::default()
        };
        if self.clock.offset.abs_diff(offset) > 1 || self.clock.pauses != pauses {
            let previous = std::mem::replace(&mut self.clock, Clock { offset, pauses });
            if let Err(e) = self.save(db) {
                self.clock = previous;
                return Err(e);
            }
        }
        self.anchor = Some((Instant::now(), time));
        let reason = data["reason"].as_str().unwrap_or("unknown");
        if reason != "current" {
            let size = resp["_wire_bytes"].as_u64().unwrap_or_default() as usize;
            if reason == "page" {
                self.bytes = self.bytes.saturating_add(size);
            } else {
                self.kind = reason.chars().take(24).collect();
                self.bytes = size;
            }
        }
        Ok(())
    }
    fn now(&self, local: u64) -> u64 {
        self.anchor
            .map(|(at, time)| time.saturating_add(at.elapsed().as_secs()))
            .unwrap_or_else(|| local.saturating_add_signed(self.clock.offset))
    }
    pub(super) fn pauses(&self, local: u64) -> impl Iterator<Item = Network> + '_ {
        let now = self.now(local);
        self.clock
            .pauses
            .iter()
            .filter_map(move |(&ip, &end)| (end > now).then_some(Network::from_ip(ip)))
    }
    pub(super) fn lists(&self, db: &Store, local: u64) -> Result<Lists> {
        let centre = self.now(local);
        let mut lists = db.central_lists(centre)?;
        // The DB always stores server times. Convert only at the UI boundary.
        for end in lists
            .deny
            .values_mut()
            .chain(lists.deny_networks.values_mut())
            .flatten()
        {
            *end = local.saturating_add(end.saturating_sub(centre));
        }
        Ok(lists)
    }
    pub(super) fn reset_page(&mut self) {
        self.transfer = None;
    }
    fn append(&mut self, db: &mut Store, page: Page, key: &str, revision: u64) -> Result<bool> {
        let n = page.items.count();
        ensure!(
            (1..=8192).contains(&n)
                && page.total <= 1_000_000
                && page.offset.saturating_add(n) <= page.total,
            "invalid list page bounds"
        );
        if page.offset == 0 {
            self.transfer = Some(Transfer {
                cursor: Continuation {
                    key: key.to_owned(),
                    revision,
                    offset: 0,
                },
                total: page.total,
                items: Snapshot::default(),
            });
        }
        let transfer = self.transfer.as_mut().context("unexpected continuation")?;
        ensure!(
            transfer.cursor.key == key
                && transfer.cursor.revision == revision
                && transfer.cursor.offset == page.offset
                && transfer.total == page.total,
            "unexpected list page"
        );
        transfer.items.allow.extend(page.items.allow);
        transfer.items.deny.extend(page.items.deny);
        transfer
            .items
            .deny_networks
            .extend(page.items.deny_networks);
        transfer.cursor.offset += n;
        ensure!(
            transfer.items.count() == transfer.cursor.offset,
            "duplicate list entry"
        );
        if transfer.cursor.offset < page.total {
            return Ok(false);
        }
        let s = &transfer.items;
        ensure!(
            s.allow.windows(2).all(|pair| pair[0] < pair[1]),
            "unsorted allow list"
        );
        db.replace_central_lists(&s.allow, &s.deny, &s.deny_networks)?;
        Ok(true)
    }
}

impl Control {
    fn check_address(&self, probe: &Probe, now: u64) -> ProbeResult {
        let ip = guard_core::normalize(probe.ip);
        let applied_net = self.applied_networks.iter().find(|n| n.contains(ip));
        let trusted = self.fleet.trusted.iter().find(|n| n.contains(ip));
        let state = if self.mode != Mode::Enforce {
            "observe"
        } else if self.applied_ips.contains(&ip) || applied_net.is_some() {
            if trusted.is_some() {
                "error"
            } else {
                "applied"
            }
        } else if self.central.enabled
            && self.central.pull_lists
            && self.fleet.pauses(now).any(|n| n.contains(ip))
        {
            "paused"
        } else if trusted.is_some() {
            "trusted"
        } else if self.desired.contains(&ip)
            || self.desired_networks.iter().any(|n| n.contains(ip))
            || (!self.wfp_active && !self.fallback_active)
        {
            "error"
        } else if !self.central.pull_lists {
            "disabled"
        } else {
            "absent"
        };
        ProbeResult {
            id: probe.id.clone(),
            ip,
            state: state.into(),
            via: applied_net.or(trusted).map(ToString::to_string),
            revision: self.central_state.lists_revision,
        }
    }
    pub(super) fn fleet_report(
        &self,
        bans: &[Value],
        manual: &BTreeMap<IpAddr, Option<u64>>,
        now: u64,
    ) -> FleetReport {
        let leases =
            bans.iter()
                .filter_map(|b| {
                    Some((
                        b["ip"].as_str()?.to_owned(),
                        b["until"].as_u64()?.saturating_sub(now),
                    ))
                })
                .chain(manual.iter().filter_map(|(ip, end)| {
                    Some((ip.to_string(), end.as_ref()?.saturating_sub(now)))
                }))
                .collect();
        let effective = json!({
            "poll_secs":self.poll_secs,"retention_secs":self.retention_secs,
            "protection":{"blocking_rules":self.blocking_rules,"geo_mode":self.geoip_cfg.mode,
                "countries":self.geoip_cfg.countries,"online_lookup":self.geoip_cfg.online_lookup,
                "geo_db_path":self.geoip_cfg.db_path,"actions_enabled":self.actions_cfg.enabled,
                "timeout_secs":self.actions_cfg.timeout_secs}
        });
        FleetReport {
            leases,
            effective,
            start_times: self.start_times,
            filter_latency: self.filter_latency,
            page: self.fleet.transfer.as_ref().map(|t| t.cursor.clone()),
            probe: self
                .fleet
                .probe
                .as_ref()
                .map(|q| self.check_address(q, now)),
            transfer_bytes: self.fleet.bytes,
            transfer_kind: self.fleet.kind.clone(),
            last_change: self.fleet.last_change,
            ..Default::default()
        }
    }

    pub(super) fn apply_remote_lists(&mut self, db: &mut Store, resp: &Value) -> Result<()> {
        let revision = resp["lists_revision"]
            .as_u64()
            .context("missing list revision")?;
        let cursor = resp["list_cursor"].as_str();
        if let Some(key) = cursor {
            ensure!(
                key.len() == 32 && key.bytes().all(|c| c.is_ascii_hexdigit()),
                "invalid list cursor"
            );
        }
        let partial = &resp["fleet"]["page"];
        if !partial.is_null() {
            ensure!(
                resp["lists"].is_null() && resp["list_delta"].is_null(),
                "mixed list response"
            );
            let page: Page = serde_json::from_value(partial.clone())?;
            let key = cursor.context("missing page key")?;
            if !self.fleet.append(db, page, key, revision)? {
                self.last_sync_attempt = None;
                return Ok(());
            }
        } else if !resp["list_delta"].is_null() {
            let change: guard_core::sync_lists::Delta =
                serde_json::from_value(resp["list_delta"].clone())?;
            ensure!(
                resp["lists"].is_null()
                    && cursor.is_some()
                    && self.list_cursor.as_deref() == Some(&change.base)
                    && self.central_state.lists_revision == change.base_revision
                    && revision > change.base_revision,
                "list baseline mismatch"
            );
            db.apply_list_delta(&change)?;
        } else if !resp["lists"].is_null() {
            let full: guard_core::sync_lists::Snapshot =
                serde_json::from_value(resp["lists"].clone())?;
            db.replace_central_lists(&full.allow, &full.deny, &full.deny_networks)?;
        } else {
            ensure!(
                revision == self.central_state.lists_revision
                    && (cursor.is_none() || cursor == self.list_cursor.as_deref()),
                "missing list changes"
            );
        }
        self.fleet.reset_page();
        if self.list_cursor.as_deref() != cursor || self.central_state.lists_revision != revision {
            self.fleet.last_change = resp["server_time"].as_u64();
        }
        self.central_state.lists_revision = revision;
        self.list_cursor = cursor.map(str::to_owned);
        Ok(())
    }
}

pub(super) fn time_status(payload: &mut Value) {
    if cfg!(test) {
        return;
    }
    type ResultCache = std::sync::Mutex<Option<(Instant, Option<(String, Option<String>)>)>>;
    static CACHE: ResultCache = std::sync::Mutex::new(None);
    let Ok(mut cache) = CACHE.try_lock() else {
        return;
    };
    if cache
        .as_ref()
        .is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(120))
    {
        *cache = Some((Instant::now(), crate::time_sync::query_status()));
    }
    if let Some((_, Some((source, last)))) = cache.as_ref() {
        payload["fleet"]["time_source"] = json!(source);
        payload["fleet"]["last_time_sync"] = json!(last);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::observer_config;
    use super::*;
    #[test]
    fn page_disconnect_stale_revision_and_atomic_switch() -> Result<()> {
        let mut c = Control::new(&observer_config()?)?;
        let mut db = Store::open(std::path::Path::new(":memory:"))?;
        let first = "a".repeat(32);
        let cursor = "b".repeat(32);
        c.apply_remote_lists(&mut db,&json!({"lists_revision":1,"list_cursor":first,"lists":{"allow":[],"deny":{"198.51.100.1":null}}}))?;
        let part = |key: &str, rev: u64, offset: usize, ip: &str| {
            json!({"list_cursor":key,"lists_revision":rev,"fleet":{
            "page":{"offset":offset,"total":2,"items":{"allow":[],"deny":{ip:null}}}}})
        };
        c.apply_remote_lists(&mut db, &part(&cursor, 2, 0, "203.0.113.1"))?;
        let token = c.fleet_report(&[], &BTreeMap::new(), 0).page.unwrap();
        assert_eq!(token.offset, 1);
        assert!(
            c.apply_remote_lists(&mut db, &part(&first, 2, 1, "203.0.113.2"))
                .is_err()
        );
        assert!(
            c.apply_remote_lists(&mut db, &part(&cursor, 3, 1, "203.0.113.2"))
                .is_err()
        );
        assert_eq!(c.central_state.lists_revision, 1);
        assert_eq!(c.list_cursor.as_ref(), Some(&first));
        assert!(
            db.central_lists(0)?
                .deny
                .contains_key(&"198.51.100.1".parse::<IpAddr>()?)
        );
        c.apply_remote_lists(&mut db, &part(&cursor, 2, 1, "203.0.113.2"))?;
        assert_eq!(c.central_state.lists_revision, 2);
        assert_eq!(db.central_lists(0)?.deny.len(), 2);
        assert!(c.fleet.transfer.is_none());
        Ok(())
    }

    #[test]
    fn deadlines_and_single_host_exception_survive_offline_restart() -> Result<()> {
        let mut db = Store::open(std::path::Path::new(":memory:"))?;
        let ip: IpAddr = "203.0.113.42".parse()?;
        for offset in [-610, 610] {
            let mut f = LocalFleet::default();
            let now = 5000u64;
            f.clock.offset = offset;
            f.clock.pauses.insert(ip, now + 300);
            f.save(&db)?;
            db.replace_central_lists(
                &[],
                &BTreeMap::from([(ip.to_string(), Some(now + 300))]),
                &BTreeMap::new(),
            )?;
            let saved = LocalFleet::load(&db)?;
            let local = now.saturating_add_signed(-offset);
            assert_eq!(saved.lists(&db, local)?.deny[&ip], Some(local + 300));
            assert_eq!(saved.pauses(local + 299).count(), 1);
            assert_eq!(saved.pauses(local + 300).count(), 0);
            assert!(saved.lists(&db, local + 300)?.deny.is_empty());
        }
        Ok(())
    }
    #[test]
    fn paused_host_only_and_report_individual_filter() -> Result<()> {
        let mut cfg = observer_config()?;
        cfg.trusted.clear();
        let mut c = Control::new(&cfg)?;
        c.central.enabled = true;
        c.central.pull_lists = true;
        let mut m = Monitor::restore(Store::open(std::path::Path::new(":memory:"))?, cfg, 100)?;
        let ip = "203.0.113.42".parse()?;
        let other = "203.0.113.43".parse()?;
        c.fleet.clock.pauses.insert(ip, 200);
        m.db.replace_central_lists(
            &[],
            &BTreeMap::new(),
            &BTreeMap::from([("203.0.113.0/24".into(), None)]),
        )?;
        c.update(&mut m, 199, false)?;
        c.mode = Mode::Enforce;
        c.applied_ips = c.desired.clone();
        c.applied_networks = c.desired_networks.clone();
        let q = |ip| Probe {
            ip,
            id: "0123".into(),
        };
        assert_eq!(c.check_address(&q(ip), 199).state, "paused");
        assert_eq!(c.check_address(&q(other), 199).state, "applied");
        c.mode = Mode::Observe;
        c.update(&mut m, 200, false)?;
        assert_eq!(c.desired_networks.len(), 1);
        assert!(c.desired_networks.iter().any(|net| net.contains(ip)));
        Ok(())
    }
}
