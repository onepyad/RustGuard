//! Durable per-protocol cursors and atomic failure journal.
use crate::Protocol;
use rusqlite::{
    Connection, Error, OptionalExtension, Result, Transaction, TransactionBehavior, params,
    types::Type,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
};

#[allow(dead_code)]
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CentralSyncState {
    pub profile_revision: Option<u64>,
    pub lists_revision: u64,
    pub policy_revision: u64,
    pub last_event_seq: u64,
    pub last_sync_at: Option<u64>,
    pub last_error: Option<String>,
}

pub struct Store(pub(crate) Connection);
type Recovered = (u64, IpAddr, Protocol, Option<u64>);
pub type ProtocolStat = (u64, u64, Option<u64>);

// Persist stable names independently of enum order and Debug output.
pub fn label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Rdp => "rdp",
        Protocol::Ftp => "ftp",
        Protocol::Http => "http",
        Protocol::Imap => "imap",
        Protocol::Pop3 => "pop3",
        Protocol::Smtp => "smtp",
        Protocol::MySql => "mysql",
        Protocol::MsSql => "mssql",
        Protocol::Sip => "sip",
        Protocol::OpenSsh => "openssh",
        Protocol::WebForms => "webforms",
        Protocol::RdWebAccess => "rdweb",
        Protocol::MsVpn => "msvpn",
        Protocol::Smb => "smb",
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS failures (
                seq INTEGER PRIMARY KEY,
                record INTEGER NOT NULL CHECK(record >= 0),
                at INTEGER NOT NULL CHECK(at >= 0),
                ip TEXT NOT NULL,
                protocol TEXT NOT NULL, decision TEXT NOT NULL, until_at INTEGER,
                username TEXT
             ) STRICT;
             CREATE INDEX IF NOT EXISTS failures_time ON failures(at);
             CREATE TABLE IF NOT EXISTS reset_log(ip TEXT PRIMARY KEY, through_seq INTEGER NOT NULL) STRICT;
             CREATE TRIGGER IF NOT EXISTS forget_reset AFTER DELETE ON failures
             BEGIN DELETE FROM reset_log WHERE ip=OLD.ip AND through_seq=OLD.seq; END;
             CREATE TABLE IF NOT EXISTS checkpoint (
                id INTEGER PRIMARY KEY CHECK(id=1),
                last_record INTEGER CHECK(last_record >= 0)
             ) STRICT;

             INSERT OR IGNORE INTO checkpoint(id) VALUES(1);
             CREATE TABLE IF NOT EXISTS sources(
                protocol TEXT PRIMARY KEY, source TEXT NOT NULL DEFAULT '', pos INTEGER,
                header TEXT, CHECK(pos IS NULL OR pos>=0)
             ) STRICT;
             INSERT OR IGNORE INTO sources(protocol,source,pos) SELECT 'rdp','event',last_record FROM checkpoint WHERE id=1;
             CREATE TABLE IF NOT EXISTS overrides(
                protocol TEXT PRIMARY KEY, settings TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS meta(
                key TEXT PRIMARY KEY, value TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS central_lists (
                allow INTEGER NOT NULL CHECK(allow IN (0,1)),
                address TEXT NOT NULL,
                expires INTEGER CHECK(expires IS NULL OR (expires > 0 AND allow=0)),
                PRIMARY KEY(allow, address)
             ) STRICT;
             CREATE INDEX IF NOT EXISTS central_lists_expiry ON central_lists(expires)
             WHERE expires IS NOT NULL;
             CREATE TABLE IF NOT EXISTS counter_reset(protocol TEXT PRIMARY KEY, through_seq INTEGER NOT NULL) STRICT;
             CREATE TRIGGER IF NOT EXISTS forget_module_reset AFTER DELETE ON failures
             BEGIN DELETE FROM counter_reset WHERE protocol=OLD.protocol AND through_seq=OLD.seq; END;
             UPDATE meta SET value=json_remove(value,'$.origins')
               WHERE key='central_state' AND json_valid(value) AND instr(value,'origins')>0;
             UPDATE checkpoint SET last_record=NULL;
             COMMIT;",
        )?;
        let has_username = {
            let mut stmt = db.prepare("PRAGMA table_info(failures)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for col in cols {
                if col? == "username" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_username {
            db.execute("ALTER TABLE failures ADD COLUMN username TEXT", [])?;
        }
        Ok(Self(db))
    }

    pub fn cursor(&self) -> Result<Option<u64>> {
        self.cursor_for(Protocol::Rdp)
    }
    pub fn cursor_for(&self, p: Protocol) -> Result<Option<u64>> {
        self.source_cursor(label(p))
    }
    pub fn source_cursor(&self, key: &str) -> Result<Option<u64>> {
        self.0
            .query_row("SELECT (SELECT pos FROM sources WHERE protocol=?1)", [key], |r| {
                r.get(0)
            })
    }
    pub fn set_source_cursor(&self, key: &str, source: &str, pos: u64) -> Result<()> {
        self.0.execute(
            "INSERT INTO sources(protocol,source,pos) VALUES(?1,?2,?3)
             ON CONFLICT(protocol) DO UPDATE SET source=excluded.source, pos=excluded.pos",
            params![key, source, pos],
        )?;
        Ok(())
    }
    pub fn checkpoint_for(&self, p: Protocol, pos: u64) -> Result<()> {
        self.0.execute(
            "INSERT INTO sources(protocol,pos) VALUES(?1,?2)
        ON CONFLICT(protocol) DO UPDATE SET pos=excluded.pos",
            params![label(p), pos],
        )?;
        Ok(())
    }
    #[allow(dead_code)]
    pub fn get_mode_override(&self) -> Result<Option<String>> {
        self.0
            .query_row(
                "SELECT value FROM meta WHERE key='mode_override'",
                [],
                |r| r.get(0),
            )
            .optional()
    }
    #[allow(dead_code)]
    pub fn set_mode_override(&self, mode: Option<&str>) -> Result<()> {
        match mode {
            Some(m) => {
                self.0.execute(
                    "INSERT INTO meta(key,value) VALUES('mode_override',?1)
                     ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [m],
                )?;
            }
            None => {
                self.0
                    .execute("DELETE FROM meta WHERE key='mode_override'", [])?;
            }
        }
        Ok(())
    }
    #[allow(dead_code)]
    pub fn is_autodiscovery_done(&self) -> Result<bool> {
        Ok(self
            .0
            .query_row(
                "SELECT value FROM meta WHERE key='autodiscovery_done'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")))
    }

    #[allow(dead_code)]
    pub fn mark_autodiscovery_done(&self) -> Result<()> {
        self.0.execute(
            "INSERT INTO meta(key,value) VALUES('autodiscovery_done','1')
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [],
        )?;
        Ok(())
    }

    pub fn get_debug_logging(&self) -> Result<bool> {
        Ok(self
            .0
            .query_row(
                "SELECT value FROM meta WHERE key='debug_logging'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")))
    }

    pub fn set_debug_logging(&self, enabled: bool) -> Result<()> {
        let val = if enabled { "1" } else { "0" };
        self.0.execute(
            "INSERT INTO meta(key,value) VALUES('debug_logging',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [val],
        )?;
        Ok(())
    }

    pub fn get_advanced_settings(
        &self,
    ) -> Result<Option<(guard_core::BlockingRules, crate::geoip::GeoIpConfig, crate::actions::ActionsConfig)>>
    {
        let raw: Option<String> = self
            .0
            .query_row(
                "SELECT value FROM meta WHERE key='advanced_settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let v: Value = serde_json::from_str(&raw)
            .map_err(|e| Error::FromSqlConversionFailure(0, Type::Text, Box::new(e)))?;
        let blocking_rules = serde_json::from_value(v["blocking_rules"].clone()).unwrap_or_default();
        let geoip = serde_json::from_value(v["geoip"].clone()).unwrap_or_default();
        let actions = serde_json::from_value(v["actions"].clone()).unwrap_or_default();
        Ok(Some((blocking_rules, geoip, actions)))
    }

    pub fn set_advanced_settings(
        &self,
        blocking_rules: &guard_core::BlockingRules,
        geoip: &crate::geoip::GeoIpConfig,
        actions: &crate::actions::ActionsConfig,
    ) -> Result<()> {
        let raw = serde_json::to_string(&json!({
            "blocking_rules": blocking_rules,
            "geoip": geoip,
            "actions": actions,
        }))
        .map_err(|e| Error::ToSqlConversionFailure(Box::new(e)))?;
        self.0.execute(
            "INSERT INTO meta(key,value) VALUES('advanced_settings',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [raw],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn clear_override(&self, p: Protocol) -> Result<()> {
        self.0
            .execute("DELETE FROM overrides WHERE protocol=?1", [label(p)])?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn get_general_overrides(&self) -> Result<(Option<u64>, Option<u64>)> {
        let read_u64 = |key: &str| -> Result<Option<u64>> {
            match self
                .0
                .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?
            {
                Some(raw) => raw
                    .parse::<u64>()
                    .map(Some)
                    .map_err(|e| Error::FromSqlConversionFailure(0, Type::Text, Box::new(e))),
                None => Ok(None),
            }
        };
        Ok((read_u64("poll_secs")?, read_u64("retention_secs")?))
    }

    #[allow(dead_code)]
    pub fn set_general_overrides(&self, poll_secs: u64, retention_secs: u64) -> Result<()> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO meta(key,value) VALUES('poll_secs',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [poll_secs.to_string()],
        )?;
        tx.execute(
            "INSERT INTO meta(key,value) VALUES('retention_secs',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [retention_secs.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn history_count(&self) -> Result<u64> {
        self.0
            .query_row("SELECT COUNT(*) FROM failures", [], |r| r.get(0))
    }

    #[allow(dead_code)]
    pub fn clear_history(&self) -> Result<usize> {
        let tx = Transaction::new_unchecked(&self.0, TransactionBehavior::Immediate)?;
        let deleted = tx.execute("DELETE FROM failures", [])?;
        tx.execute("DELETE FROM reset_log", [])?;
        tx.execute("DELETE FROM counter_reset", [])?;
        tx.commit()?;
        Ok(deleted)
    }

    #[allow(dead_code)]
    pub fn query_history(
        &self,
        limit: u32,
        offset: u32,
        protocol: Option<&str>,
        decision: Option<&str>,
    ) -> Result<Vec<Value>> {
        let mut stmt = self.0.prepare(
            "SELECT seq, record, at, ip, protocol, decision, until_at, username
             FROM failures
             WHERE (?1 IS NULL OR protocol = ?1)
               AND (?2 IS NULL OR decision = ?2)
             ORDER BY seq DESC
             LIMIT ?3 OFFSET ?4",
        )?;
        let rows = stmt.query_map(params![protocol, decision, limit, offset], |r| {
            Ok(json!({
                "seq": r.get::<_, u64>(0)?,
                "record": r.get::<_, u64>(1)?,
                "at": r.get::<_, u64>(2)?,
                "ip": r.get::<_, String>(3)?,
                "protocol": r.get::<_, String>(4)?,
                "decision": r.get::<_, String>(5)?,
                "until": r.get::<_, Option<u64>>(6)?,
                "username": r.get::<_, Option<String>>(7)?,
            }))
        })?;
        rows.collect()
    }
    pub fn protocol_stats(&self) -> Result<BTreeMap<Protocol, ProtocolStat>> {
        let mut stmt = self.0.prepare(
            "SELECT protocol, COUNT(*), SUM(CASE WHEN decision='would_block' THEN 1 ELSE 0 END), MAX(at)
             FROM failures
             WHERE decision NOT IN ('unblocked','expired','exempt')
             GROUP BY protocol",
        )?;
        let mut out = BTreeMap::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, Option<u64>>(3)?,
            ))
        })?;
        for row in rows {
            let (name, seen, blocks, last_at) = row?;
            if let Some(p) = Protocol::ALL.into_iter().find(|&p| label(p) == name) {
                out.insert(p, (seen, blocks, last_at));
            }
        }
        Ok(out)
    }
    #[cfg(test)]
    pub fn checkpoint(&self, record: u64) -> Result<()> {
        self.checkpoint_for(Protocol::Rdp, record)
    }
    #[cfg(test)]
    fn append(&mut self, record: u64, at: u64, ip: IpAddr, protocol: Protocol) -> Result<bool> {
        self.record(record, at, ip, protocol, crate::Decision::Counted(1))
    }

    /// False for a replay of the acknowledged prefix, even after pruning.
    pub fn record(
        &mut self,
        record: u64,
        at: u64,
        ip: IpAddr,
        protocol: Protocol,
        decision: crate::Decision,
    ) -> Result<bool> {
        self.record_stream(label(protocol), record, at, ip, protocol, decision)
    }

    /// Records a failure under an explicit cursor stream key (e.g. `"rdp_nla"`)
    /// while attributing the journal entry to `protocol`.
    pub fn record_stream(
        &mut self,
        stream_key: &str,
        record: u64,
        at: u64,
        ip: IpAddr,
        protocol: Protocol,
        decision: crate::Decision,
    ) -> Result<bool> {
        self.record_stream_with_user(stream_key, record, at, ip, protocol, decision, None)
    }

    /// Records a failure under an explicit cursor stream key with an optional username.
    #[allow(clippy::too_many_arguments)]
    pub fn record_stream_with_user(
        &mut self,
        stream_key: &str,
        record: u64,
        at: u64,
        ip: IpAddr,
        protocol: Protocol,
        decision: crate::Decision,
        username: Option<&str>,
    ) -> Result<bool> {
        use crate::Decision::*;
        let (action, until) = match decision {
            Counted(_) => ("counted", None),
            BlockUntil(t) => ("would_block", Some(t)),
            AlreadyBlocked => ("already_blocked", None),
            Exempt => ("exempt", None),
            Disabled => ("disabled", None),
        };
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "INSERT INTO sources(protocol,pos) VALUES(?1,?2)
             ON CONFLICT(protocol) DO UPDATE SET pos=excluded.pos
             WHERE sources.pos IS NULL OR sources.pos<excluded.pos",
            params![stream_key, record],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO failures(record, at, ip, protocol, decision, until_at, username) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![record, at, ip.to_string(), label(protocol), action, until, username],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Records an unblock or ban-expiration event in the history journal.
    pub fn record_unblock(
        &mut self,
        at: u64,
        ip: IpAddr,
        protocol: Option<Protocol>,
        decision: &str,
    ) -> Result<()> {
        let proto_str = protocol.map(label).unwrap_or("—");
        self.0.execute(
            "INSERT INTO failures(record, at, ip, protocol, decision, until_at, username)
             VALUES(0, ?1, ?2, ?3, ?4, NULL, NULL)",
            params![at, ip.to_string(), proto_str, decision],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub fn history(&self, since: u64) -> Result<Vec<(u64, IpAddr, Protocol)>> {
        Ok(self
            .recover(since, i64::MAX as u64)?
            .into_iter()
            .map(|(at, ip, p, _)| (at, ip, p))
            .collect())
    }

    pub fn recover(&self, since: u64, now: u64) -> Result<Vec<Recovered>> {
        let mut stmt = self.0.prepare(
            "SELECT at, ip, protocol, until_at FROM failures WHERE (at >= ?1 OR until_at > ?2)
              AND (decision='would_block' OR NOT EXISTS (SELECT 1 FROM counter_reset c WHERE c.protocol=failures.protocol AND c.through_seq>=failures.seq)) AND NOT EXISTS (SELECT 1 FROM reset_log r WHERE r.ip=failures.ip AND r.through_seq>=failures.seq) AND decision IN ('counted','would_block') ORDER BY seq",
        )?;
        stmt.query_map([since, now], |row| {
            let ip = row
                .get::<_, String>(1)?
                .parse::<IpAddr>()
                .map_err(|e| Error::FromSqlConversionFailure(1, Type::Text, Box::new(e)))?;
            let name: String = row.get(2)?;
            let protocol = Protocol::ALL
                .into_iter()
                .find(|&p| label(p) == name)
                .ok_or_else(|| {
                    Error::FromSqlConversionFailure(2, Type::Text, "unknown protocol".into())
                })?;
            Ok((row.get(0)?, ip, protocol, row.get(3)?))
        })?
        .collect()
    }

    // A previous profile or repeat-offender escalation can leave a ban
    // active beyond the current history horizon. Keep its deadline for restart.
    pub fn prune(&mut self, before: u64, now: u64) -> Result<()> {
        self.0.execute(
            "DELETE FROM failures WHERE at < ?1 AND (until_at IS NULL OR until_at <= ?2
             OR EXISTS (SELECT 1 FROM reset_log r WHERE r.ip=failures.ip AND r.through_seq>=failures.seq))",
            [before, now],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn get_central_override(&self) -> Result<Option<crate::config::CentralConfig>> {
        match self
            .0
            .query_row(
                "SELECT value FROM meta WHERE key='central_config'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map(Some)
                .map_err(|e| Error::FromSqlConversionFailure(0, Type::Text, Box::new(e))),
            None => Ok(None),
        }
    }

    #[allow(dead_code)]
    pub fn set_central_override(&self, cfg: &crate::config::CentralConfig) -> Result<()> {
        let raw = serde_json::to_string(cfg)
            .map_err(|e| Error::ToSqlConversionFailure(Box::new(e)))?;
        self.0.execute(
            "INSERT INTO meta(key,value) VALUES('central_config',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [raw],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn get_central_sync_state(&self) -> Result<CentralSyncState> {
        match self
            .0
            .query_row(
                "SELECT value FROM meta WHERE key='central_state'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| Error::FromSqlConversionFailure(0, Type::Text, Box::new(e))),
            None => Ok(CentralSyncState::default()),
        }
    }

    #[allow(dead_code)]
    pub fn set_central_sync_state(&self, state: &CentralSyncState) -> Result<()> {
        let raw = serde_json::to_string(state)
            .map_err(|e| Error::ToSqlConversionFailure(Box::new(e)))?;
        self.0.execute(
            "INSERT INTO meta(key,value) VALUES('central_state',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [raw],
        )?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn replace_central_lists(
        &mut self,
        allow: &[String],
        deny: &BTreeMap<String, Option<u64>>,
        deny_networks: &BTreeMap<String, Option<u64>>,
    ) -> Result<()> {
        self.write_central_lists(allow, deny, deny_networks, None)
    }

    pub fn apply_list_delta(&mut self, delta: &guard_core::sync_lists::Delta) -> Result<()> {
        self.write_central_lists(
            &delta.set.allow,
            &delta.set.deny,
            &delta.set.deny_networks,
            Some(delta),
        )
    }

    fn write_central_lists(
        &mut self,
        allow: &[String],
        deny: &BTreeMap<String, Option<u64>>,
        deny_networks: &BTreeMap<String, Option<u64>>,
        patch: Option<&guard_core::sync_lists::Delta>,
    ) -> Result<()> {
        let mut valid_allow = BTreeSet::new();
        for entry in allow {
            let net: guard_core::Network = entry
                .parse()
                .map_err(|e: &str| Error::ToSqlConversionFailure(e.into()))?;
            valid_allow.insert(net.to_string());
        }

        let mut valid_deny: BTreeMap<String, Option<u64>> = BTreeMap::new();
        let merge_expiry = |map: &mut BTreeMap<String, Option<u64>>, key: String, expires: Option<u64>| {
            map.entry(key)
                .and_modify(|prev| {
                    *prev = match (*prev, expires) {
                        (None, _) | (_, None) => None,
                        (Some(a), Some(b)) => Some(a.max(b)),
                    };
                })
                .or_insert(expires);
        };

        for (addr, &expires) in deny {
            if expires == Some(0) {
                return Err(Error::ToSqlConversionFailure(
                    format!("invalid central deny expiry 0 for {addr}").into(),
                ));
            }
            let raw_ip: IpAddr = addr.parse().map_err(|e| {
                Error::ToSqlConversionFailure(format!("invalid central deny ip {addr}: {e}").into())
            })?;
            let ip = guard_core::normalize(raw_ip);
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return Err(Error::ToSqlConversionFailure(
                    format!("refusing restricted central deny address: {ip}").into(),
                ));
            }
            merge_expiry(&mut valid_deny, ip.to_string(), expires);
        }

        for (cidr, &expires) in deny_networks {
            if expires == Some(0) {
                return Err(Error::ToSqlConversionFailure(
                    format!("invalid central deny network expiry 0 for {cidr}").into(),
                ));
            }
            let net = validate_central_deny_network(cidr).map_err(|msg| {
                Error::ToSqlConversionFailure(msg.into())
            })?;
            merge_expiry(&mut valid_deny, net.to_string(), expires);
        }

        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(delta) = patch {
            let mut del = tx.prepare("DELETE FROM central_lists WHERE allow=?1 AND address=?2")?;
            for (allow, addresses) in [(true, &delta.remove_allow), (false, &delta.remove_deny)] {
                for address in addresses {
                    let net: guard_core::Network = address
                        .parse()
                        .map_err(|e: &str| Error::ToSqlConversionFailure(e.into()))?;
                    // Expired rows may already have been pruned by the client.
                    del.execute(params![allow, net.to_string()])?;
                }
            }
        } else {
            tx.execute("DELETE FROM central_lists", [])?;
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO central_lists(allow, address, expires) VALUES(?1, ?2, ?3)
                 ON CONFLICT(allow,address) DO UPDATE SET expires=excluded.expires",
            )?;
            for net in &valid_allow {
                stmt.execute(params![1i32, net, Option::<u64>::None])?;
            }
            for (ip, &expires) in &valid_deny {
                stmt.execute(params![0i32, ip, expires])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn central_lists(&self, now: u64) -> Result<crate::lists::Lists> {
        self.0
            .execute("DELETE FROM central_lists WHERE expires <= ?1", [now])?;
        let mut stmt = self.0.prepare(
            "SELECT allow, address, expires FROM central_lists ORDER BY allow, address",
        )?;
        let mut rows = stmt.query([])?;
        let mut lists = crate::lists::Lists::default();
        while let Some(row) = rows.next()? {
            let value: String = row.get(1)?;
            if row.get::<_, bool>(0)? {
                let net: guard_core::Network = value
                    .parse()
                    .map_err(|e: &str| Error::FromSqlConversionFailure(1, Type::Text, e.into()))?;
                lists.allow.push(net);
            } else if value.contains('/') {
                let net = validate_central_deny_network(&value).map_err(|msg| {
                    Error::FromSqlConversionFailure(1, Type::Text, msg.into())
                })?;
                if net.unsafe_for_global_deny() {
                    continue;
                }
                if net.is_host() {
                    lists.deny.insert(net.base(), row.get(2)?);
                } else {
                    lists.deny_networks.insert(net, row.get(2)?);
                }
            } else {
                let raw_ip: IpAddr = value
                    .parse()
                    .map_err(|e| Error::FromSqlConversionFailure(1, Type::Text, Box::new(e)))?;
                let ip = guard_core::normalize(raw_ip);
                if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    return Err(Error::FromSqlConversionFailure(
                        1,
                        Type::Text,
                        format!("invalid central deny address: {ip}").into(),
                    ));
                }
                // Legacy caches can contain private bans. Ignore only those
                // entries, leaving local rules and other cloud bans intact.
                if !guard_core::Network::from_ip(ip).unsafe_for_global_deny() {
                    lists.deny.insert(ip, row.get(2)?);
                }
            }
        }
        Ok(lists)
    }

    #[allow(dead_code)]
    pub fn events_since_seq(&self, after_seq: u64, limit: u32) -> Result<Vec<(u64, Value)>> {
        let mut stmt = self.0.prepare(
            "SELECT seq, at, ip, protocol, decision, until_at, username
             FROM failures
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq, limit], |r| {
            let seq: u64 = r.get(0)?;
            let at: u64 = r.get(1)?;
            let ip: String = r.get(2)?;
            let protocol: String = r.get(3)?;
            let decision: String = r.get(4)?;
            let until: Option<u64> = r.get(5)?;
            let username: Option<String> = r.get(6)?;
            Ok((
                seq,
                json!({
                    "seq": seq,
                    "at": at,
                    "ip": ip,
                    "protocol": protocol,
                    "decision": decision,
                    "until": until,
                    "username": username,
                }),
            ))
        })?;
        rows.collect()
    }
}

fn validate_central_deny_network(raw: &str) -> std::result::Result<guard_core::Network, String> {
    static RESTRICTED_RANGES: std::sync::LazyLock<Vec<guard_core::Network>> =
        std::sync::LazyLock::new(|| {
            [
                "0.0.0.0/8",
                "127.0.0.0/8",
                "224.0.0.0/4",
                "::/128",
                "::1/128",
                "ff00::/8",
            ]
            .into_iter()
            .map(|s| s.parse::<guard_core::Network>().expect("valid static CIDR"))
            .collect()
        });
    let net: guard_core::Network = raw
        .trim()
        .parse()
        .map_err(|e: &str| format!("invalid central deny network {raw}: {e}"))?;
    if net.prefix() == 0 {
        return Err(format!("refusing /0 central deny network: {net}"));
    }
    if RESTRICTED_RANGES.iter().any(|r| net.overlaps(r)) {
        return Err(format!("refusing restricted central deny network: {net}"));
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_old_cache_removes_sender_metadata_without_losing_revision() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("guard-privacy-{}.sqlite", std::process::id()));
        let db = Store::open(&dir)?;
        db.0.execute("INSERT OR REPLACE INTO meta(key,value) VALUES ('central_state',?1)",
            [r#"{"origins":{"192.0.2.1":[12]},"lists_revision":8,"last_event_seq":4}"#])?;
        drop(db);
        let db = Store::open(&dir)?;
        let raw: String = db.0.query_row("SELECT value FROM meta WHERE key='central_state'", [], |r| r.get(0))?;
        assert!(!raw.contains("origins"));
        assert_eq!(db.get_central_sync_state()?.lists_revision, 8);
        assert_eq!(db.get_central_sync_state()?.last_event_seq, 4);
        drop(db);
        std::fs::remove_file(dir).unwrap();
        Ok(())
    }

    #[test]
    fn durable_checkpoint_and_retention() -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "guard-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ip = "2001:db8::1".parse().unwrap();
        let mut db = Store::open(&path)?;
        assert_eq!(db.cursor()?, None);

        db.checkpoint(0)?;
        assert_eq!(db.cursor()?, Some(0));

        assert!(db.append(4, 10, ip, Protocol::OpenSsh)?);
        assert!(db.append(6, 11, ip, Protocol::Rdp)?);
        assert!(!db.append(6, 12, ip, Protocol::Rdp)?);
        drop(db);
        let mut db = Store::open(&path)?;
        assert_eq!(db.cursor()?, Some(6));

        assert_eq!(db.history(11)?, vec![(11, ip, Protocol::Rdp)]);
        db.prune(11, 11)?;
        assert_eq!(db.history(0)?, db.history(11)?);
        db.prune(12, 12)?;
        assert!(!db.append(4, 13, ip, Protocol::Rdp)?);
        assert!(db.history(0)?.is_empty());
        assert_eq!(db.cursor()?, Some(6));
        drop(db);
        std::fs::remove_file(path).unwrap();
        Ok(())
    }

    #[test]
    fn failed_insert_rolls_back_checkpoint_and_preserves_order() -> Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;
        let ip = "192.0.2.1".parse().unwrap();
        assert!(db.append(1, u64::MAX, ip, Protocol::Rdp).is_err());
        assert_eq!(db.cursor()?, None);
        let mut expected = Vec::new();
        for (i, p) in Protocol::ALL.into_iter().enumerate() {
            assert!(db.append(i as u64, 42, ip, p)?);
            expected.push((42, ip, p));
        }
        assert_eq!(db.history(0)?, expected);
        Ok(())
    }

    #[test]
    fn meta_secondary_cursors_stats_and_clear_override() -> Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;
        assert_eq!(db.get_mode_override()?, None);
        db.set_mode_override(Some("enforce"))?;
        assert_eq!(db.get_mode_override()?.as_deref(), Some("enforce"));
        db.set_mode_override(Some("observe"))?;
        assert_eq!(db.get_mode_override()?.as_deref(), Some("observe"));
        db.set_mode_override(None)?;
        assert_eq!(db.get_mode_override()?, None);

        // Secondary stream cursor ("rdp_nla") must not collide with primary ("rdp").
        let ip: IpAddr = "192.0.2.55".parse().unwrap();
        db.set_source_cursor("rdp", "event", 500_000)?;
        db.set_source_cursor("rdp_nla", "event:rdp_nla", 100)?;
        assert_eq!(db.source_cursor("rdp")?, Some(500_000));
        assert_eq!(db.source_cursor("rdp_nla")?, Some(100));

        assert!(db.record_stream(
            "rdp_nla",
            101,
            1000,
            ip,
            Protocol::Rdp,
            crate::Decision::Counted(1)
        )?);
        assert!(!db.record_stream(
            "rdp_nla",
            101,
            1001,
            ip,
            Protocol::Rdp,
            crate::Decision::Counted(2)
        )?);
        assert!(db.record_stream(
            "rdp_nla",
            102,
            1005,
            ip,
            Protocol::Rdp,
            crate::Decision::BlockUntil(4605)
        )?);
        assert_eq!(db.source_cursor("rdp")?, Some(500_000));
        assert_eq!(db.source_cursor("rdp_nla")?, Some(102));

        assert!(db.record_stream(
            "rdp_nla",
            103,
            1006,
            ip,
            Protocol::Rdp,
            crate::Decision::Exempt
        )?);
        let stats = db.protocol_stats()?;
        assert_eq!(stats.get(&Protocol::Rdp), Some(&(2, 1, Some(1005))));
        assert_eq!(stats.get(&Protocol::OpenSsh), None);

        db.0.execute(
            "INSERT INTO overrides(protocol,settings) VALUES('rdp','{}')",
            [],
        )?;
        db.clear_override(Protocol::Rdp)?;
        let count: i64 = db.0.query_row(
            "SELECT COUNT(*) FROM overrides WHERE protocol='rdp'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn general_overrides_history_query_and_clear() -> anyhow::Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;
        db.init_lists()?;

        // General overrides round-trip
        assert_eq!(db.get_general_overrides()?, (None, None));
        db.set_general_overrides(5, 86_400)?;
        assert_eq!(db.get_general_overrides()?, (Some(5), Some(86_400)));
        db.set_general_overrides(15, 172_800)?;
        assert_eq!(db.get_general_overrides()?, (Some(15), Some(172_800)));

        // Seed overrides, address_lists, sources, reset_log, counter_reset, and failures
        db.0.execute(
            "INSERT INTO overrides(protocol,settings) VALUES('rdp','{\"enabled\":true}')",
            [],
        )?;
        db.change(true, true, "10.0.0.0/8", None)?;
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        assert!(db.record(1, 100, ip1, Protocol::Rdp, crate::Decision::Counted(1))?);
        assert!(db.record(
            2,
            101,
            ip1,
            Protocol::Rdp,
            crate::Decision::BlockUntil(3701)
        )?);
        assert!(db.record(10, 102, ip2, Protocol::OpenSsh, crate::Decision::Counted(1))?);
        assert!(db.record(
            11,
            103,
            ip2,
            Protocol::OpenSsh,
            crate::Decision::AlreadyBlocked
        )?);
        db.0.execute(
            "INSERT INTO reset_log(ip,through_seq) VALUES(?1, 999)",
            [ip1.to_string()],
        )?;
        db.0.execute(
            "INSERT INTO counter_reset(protocol,through_seq) VALUES('rdp', 999)",
            [],
        )?;

        assert_eq!(db.history_count()?, 4);

        // Unfiltered pagination (newest first: seq 4, 3, 2, 1)
        let page1 = db.query_history(2, 0, None, None)?;
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0]["seq"], 4);
        assert_eq!(page1[0]["record"], 11);
        assert_eq!(page1[0]["protocol"], "openssh");
        assert_eq!(page1[0]["decision"], "already_blocked");
        assert!(page1[0]["until"].is_null());
        assert_eq!(page1[1]["seq"], 3);
        assert_eq!(page1[1]["record"], 10);

        let page2 = db.query_history(2, 2, None, None)?;
        assert_eq!(page2.len(), 2);
        assert_eq!(page2[0]["seq"], 2);
        assert_eq!(page2[0]["record"], 2);
        assert_eq!(page2[0]["decision"], "would_block");
        assert_eq!(page2[0]["until"], 3701);
        assert_eq!(page2[1]["seq"], 1);
        assert_eq!(page2[1]["record"], 1);

        // Filter by protocol
        let rdp_only = db.query_history(10, 0, Some("rdp"), None)?;
        assert_eq!(rdp_only.len(), 2);
        assert!(rdp_only.iter().all(|r| r["protocol"] == "rdp"));

        // Filter by decision
        let counted_only = db.query_history(10, 0, None, Some("counted"))?;
        assert_eq!(counted_only.len(), 2);
        assert!(counted_only.iter().all(|r| r["decision"] == "counted"));

        // Filter by protocol + decision
        let exact = db.query_history(10, 0, Some("rdp"), Some("would_block"))?;
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0]["record"], 2);
        assert_eq!(exact[0]["at"], 101);
        assert_eq!(exact[0]["ip"], ip1.to_string());
        assert_eq!(exact[0]["until"], 3701);

        // clear_history wipes failures, reset_log, counter_reset but preserves sources, overrides, address_lists, meta
        let deleted = db.clear_history()?;
        assert_eq!(deleted, 4);
        assert_eq!(db.history_count()?, 0);
        assert!(db.query_history(10, 0, None, None)?.is_empty());

        let reset_cnt: i64 = db
            .0
            .query_row("SELECT COUNT(*) FROM reset_log", [], |r| r.get(0))?;
        let counter_cnt: i64 =
            db.0.query_row("SELECT COUNT(*) FROM counter_reset", [], |r| r.get(0))?;
        assert_eq!(reset_cnt, 0);
        assert_eq!(counter_cnt, 0);

        // Preserved tables
        assert_eq!(db.cursor_for(Protocol::Rdp)?, Some(2));
        assert_eq!(db.cursor_for(Protocol::OpenSsh)?, Some(11));
        assert_eq!(db.get_general_overrides()?, (Some(15), Some(172_800)));
        let override_cnt: i64 =
            db.0.query_row("SELECT COUNT(*) FROM overrides", [], |r| r.get(0))?;
        assert_eq!(override_cnt, 1);
        assert_eq!(db.lists(200)?.allow.len(), 1);
        Ok(())
    }

    #[test]
    fn central_overrides_sync_state_lists_cache_and_events_since_seq() -> Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;

        // Central config override round-trip
        assert_eq!(db.get_central_override()?, None);
        let cfg = crate::config::CentralConfig {
            enabled: true,
            url: "https://central.example.local:8443".into(),
            token: "test-token".into(),
            agent_name: Some("win-srv-01".into()),
            sync_secs: 60,
            pull_settings: true,
            pull_lists: true,
            push_events: true,
            share_bans: true,
        };
        db.set_central_override(&cfg)?;
        assert_eq!(db.get_central_override()?, Some(cfg));

        // Central sync state default & round-trip
        assert_eq!(db.get_central_sync_state()?, CentralSyncState::default());
        let state = CentralSyncState {
            profile_revision: None,
            lists_revision: 7,
            policy_revision: 3,
            last_event_seq: 42,
            last_sync_at: Some(1_767_323_000),
            last_error: Some("temporary timeout".into()),
        };
        db.set_central_sync_state(&state)?;
        assert_eq!(db.get_central_sync_state()?, state);

        // Replace central lists: canonicalizes networks/IPs, merges duplicates, prunes expired
        let allow = vec!["192.0.2.9/24".into(), "::ffff:192.0.2.1/120".into()];
        let mut deny = BTreeMap::new();
        deny.insert("::ffff:198.51.100.3".into(), Some(150));
        deny.insert("198.51.100.3".into(), Some(200));
        deny.insert("2001:db8::9".into(), None);
        db.replace_central_lists(&allow, &deny, &BTreeMap::new())?;

        let cached = db.central_lists(199)?;
        assert_eq!(cached.allow, vec!["192.0.2.0/24".parse().unwrap()]);
        assert_eq!(cached.deny.len(), 2);
        assert_eq!(
            cached.deny.get(&"198.51.100.3".parse().unwrap()),
            Some(&Some(200))
        );
        assert_eq!(
            cached.deny.get(&"2001:db8::9".parse().unwrap()),
            Some(&None)
        );

        // Expiry at now=200 prunes the temporary deny entry while keeping permanent entry
        let after_expiry = db.central_lists(200)?;
        assert_eq!(after_expiry.allow.len(), 1);
        assert_eq!(after_expiry.deny.len(), 1);
        assert!(after_expiry.deny.contains_key(&"2001:db8::9".parse().unwrap()));

        // Malformed inputs must fail without corrupting existing cached central_lists
        for bad_ip in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "192.0.2.0/24",
            "not-an-ip",
        ] {
            let mut bad_deny = BTreeMap::new();
            bad_deny.insert(bad_ip.into(), None);
            assert!(
                db.replace_central_lists(&[], &bad_deny, &BTreeMap::new()).is_err(),
                "expected reject for deny={bad_ip}"
            );
        }
        let mut zero_exp = BTreeMap::new();
        zero_exp.insert("198.51.100.4".into(), Some(0));
        assert!(db.replace_central_lists(&[], &zero_exp, &BTreeMap::new()).is_err());
        assert!(
            db.replace_central_lists(&["::1/129".into()], &BTreeMap::new(), &BTreeMap::new())
                .is_err()
        );
        // Existing cache must still be intact after all rejected updates
        let still_intact = db.central_lists(200)?;
        assert_eq!(still_intact.allow.len(), 1);
        assert_eq!(still_intact.deny.len(), 1);

        // events_since_seq ascending pagination
        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();
        assert!(db.record(10, 500, ip1, Protocol::Rdp, crate::Decision::Counted(1))?);
        assert!(db.record(
            11,
            501,
            ip1,
            Protocol::Rdp,
            crate::Decision::BlockUntil(4101)
        )?);
        assert!(db.record(
            20,
            502,
            ip2,
            Protocol::Smtp,
            crate::Decision::Counted(1)
        )?);

        let batch1 = db.events_since_seq(0, 2)?;
        assert_eq!(batch1.len(), 2);
        assert_eq!(batch1[0].0, 1);
        assert_eq!(batch1[0].1["seq"], 1);
        assert_eq!(batch1[0].1["at"], 500);
        assert_eq!(batch1[0].1["ip"], "203.0.113.1");
        assert_eq!(batch1[0].1["protocol"], "rdp");
        assert_eq!(batch1[0].1["decision"], "counted");
        assert!(batch1[0].1["until"].is_null());

        assert_eq!(batch1[1].0, 2);
        assert_eq!(batch1[1].1["decision"], "would_block");
        assert_eq!(batch1[1].1["until"], 4101);

        let batch2 = db.events_since_seq(batch1[1].0, 10)?;
        assert_eq!(batch2.len(), 1);
        assert_eq!(batch2[0].0, 3);
        assert_eq!(batch2[0].1["protocol"], "smtp");
        assert_eq!(batch2[0].1["ip"], "203.0.113.2");

        assert!(db.events_since_seq(3, 10)?.is_empty());
        Ok(())
    }

    #[test]
    fn central_deny_networks_store_read_expire_and_reject_restricted() -> Result<()> {
        let mut db = Store::open(Path::new(":memory:"))?;

        let mut deny = BTreeMap::new();
        deny.insert("203.0.113.10".into(), None);

        let mut deny_nets = BTreeMap::new();
        deny_nets.insert("1.10.16.0/20".into(), Some(500));
        deny_nets.insert("5.188.86.15/24".into(), None); // canonicalizes to 5.188.86.0/24
        deny_nets.insert("2001:db8::/32".into(), Some(600));
        deny_nets.insert("198.51.100.9/32".into(), None); // /32 normalizes to single host

        db.replace_central_lists(&["192.0.2.0/24".into()], &deny, &deny_nets)?;

        let cached = db.central_lists(499)?;
        assert_eq!(cached.deny.len(), 2);
        assert!(cached.deny.contains_key(&"203.0.113.10".parse().unwrap()));
        assert!(cached.deny.contains_key(&"198.51.100.9".parse().unwrap()));
        assert_eq!(cached.deny_networks.len(), 3);
        assert_eq!(
            cached.deny_networks.get(&"1.10.16.0/20".parse().unwrap()),
            Some(&Some(500))
        );
        assert_eq!(
            cached.deny_networks.get(&"5.188.86.0/24".parse().unwrap()),
            Some(&None)
        );
        assert_eq!(
            cached.deny_networks.get(&"2001:db8::/32".parse().unwrap()),
            Some(&Some(600))
        );

        // At now=500, 1.10.16.0/20 expires while permanent 5.188.86.0/24 and 2001:db8::/32 remain
        let after = db.central_lists(500)?;
        assert_eq!(after.deny_networks.len(), 2);
        assert!(!after.deny_networks.contains_key(&"1.10.16.0/20".parse().unwrap()));
        assert!(after.deny_networks.contains_key(&"5.188.86.0/24".parse().unwrap()));
        assert!(after.deny_networks.contains_key(&"2001:db8::/32".parse().unwrap()));

        // Restricted CIDRs must be rejected without corrupting existing cache
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0/8",
            "127.0.0.0/8",
            "224.0.0.0/4",
            "::1/128",
            "ff00::/8",
            "not-a-cidr/24",
        ] {
            let mut bad_nets = BTreeMap::new();
            bad_nets.insert(bad.into(), None);
            assert!(
                db.replace_central_lists(&[], &BTreeMap::new(), &bad_nets)
                    .is_err(),
                "expected reject for deny_network={bad}"
            );
        }
        assert_eq!(db.central_lists(500)?.deny_networks.len(), 2);
        Ok(())
    }

    #[test]
    fn autodiscovery_flag_persists_in_meta() -> Result<()> {
        let db = Store::open(Path::new(":memory:"))?;
        assert!(!db.is_autodiscovery_done()?);
        db.mark_autodiscovery_done()?;
        assert!(db.is_autodiscovery_done()?);
        // Idempotent second call
        db.mark_autodiscovery_done()?;
        assert!(db.is_autodiscovery_done()?);
        Ok(())
    }

    #[test]
    fn migrates_legacy_failures_table_and_stores_username() -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "guard-legacy-user-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let raw = Connection::open(&path)?;
            raw.execute_batch(
                "CREATE TABLE failures (
                    seq INTEGER PRIMARY KEY,
                    record INTEGER NOT NULL CHECK(record >= 0),
                    at INTEGER NOT NULL CHECK(at >= 0),
                    ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    until_at INTEGER
                 ) STRICT;
                 INSERT INTO failures(record, at, ip, protocol, decision, until_at)
                 VALUES(1, 1000, '192.0.2.1', 'rdp', 'counted', NULL);",
            )?;
        }

        let mut db = Store::open(&path)?;
        let ip: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(db.record_stream_with_user(
            "rdp",
            2,
            1005,
            ip,
            Protocol::Rdp,
            crate::Decision::BlockUntil(4605),
            Some("CORP\\Administrator"),
        )?);

        let rows = db.query_history(10, 0, None, None)?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["record"], 2);
        assert_eq!(rows[0]["username"], "CORP\\Administrator");
        assert_eq!(rows[1]["record"], 1);
        assert!(rows[1]["username"].is_null());

        let events = db.events_since_seq(0, 10)?;
        assert_eq!(events.len(), 2);
        assert!(events[0].1["username"].is_null());
        assert_eq!(events[1].1["username"], "CORP\\Administrator");

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
        Ok(())
    }
}
