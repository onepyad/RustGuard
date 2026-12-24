use crate::crypto;
use guard_core::sync_lists::{Delta, Enforcement, Snapshot as AgentListsPayload};
use anyhow::{Context, Result, anyhow, bail, ensure};
use guard_core::{MAX_SYNC_BATCH, Network, Protocol, Rule, normalize};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ONLINE_WINDOW_SECS: u64 = 120;
pub const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
pub const MAX_EVENTS_STORED: i64 = 50_000;

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyProtocol {
    pub index: usize,
    pub enabled: bool,
    pub threshold: u32,
    pub window: u64,
    pub duration: u64,
    pub path: Option<String>,
    pub pattern: Option<String>,
    #[serde(flatten)]
    pub options: ProtocolOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monitor_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProfileView {
    pub id: i64,
    pub name: String,
    pub mode: String,
    pub poll_secs: u64,
    pub retention_secs: u64,
    pub share_bans: bool,
    pub protocols: Vec<PolicyProtocol>,
    pub protection: Option<guard_core::Protection>,
    pub revision: u64,
    pub updated_at: u64,
    pub agent_count: i64,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileInput {
    pub name: String,
    pub mode: String,
    pub poll_secs: u64,
    pub retention_secs: u64,
    #[serde(default = "enabled_by_default")]
    pub share_bans: bool,
    pub protocols: Vec<PolicyProtocol>,
    pub protection: Option<guard_core::Protection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanSyncStatus {
    #[serde(default)]
    pub pull_settings: Option<bool>,
    pub share_bans: bool,
    pub pull_lists: bool,
    pub local_applied: u64,
    pub cloud_applied: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentView {
    pub enforcement: Option<Enforcement>,
    pub id: i64,
    pub name: String,
    pub hostname: String,
    pub os_version: String,
    pub agent_version: String,
    pub group_name: String,
    pub profile_id: Option<i64>,
    pub profile_name: Option<String>,
    pub mode: String,
    pub desired_count: u64,
    pub uptime_secs: u64,
    pub protocols: serde_json::Value,
    pub ban_status: Option<BanSyncStatus>,
    pub published_bans: u64,
    pub profile_revision: Option<u64>,
    pub profile_confirmed: bool,
    pub updater: Option<guard_core::UpdateReport>,
    pub update_requested_at: Option<u64>,
    pub last_seen_at: Option<u64>,
    pub online: bool,
    pub created_at: u64,
    pub firewall_enabled: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct AgentAuthRow {
    pub id: i64,
    pub name: String,
    pub group_name: String,
    pub profile_id: Option<i64>,
}

#[derive(Serialize)]
pub struct ListPage {
    pub revision: u64,
    pub allow_count: u64,
    pub deny_count: u64,
    pub total: u64,
    pub page: u64,
    pub size: u64,
    pub items: Vec<GlobalListItem>,
}

fn map_list_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GlobalListItem> {
    Ok(GlobalListItem {
        id: r.get(0)?,
        allow: r.get::<_, i64>(1)? != 0,
        address: r.get(2)?,
        scope: r.get(3)?,
        expires: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
        source: r.get(5)?,
        comment: r.get(6)?,
        created_at: r.get::<_, i64>(7)? as u64,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalListItem {
    pub id: i64,
    pub allow: bool,
    pub address: String,
    pub scope: String,
    pub expires: Option<u64>,
    pub source: String,
    pub comment: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventRow {
    pub local: bool,
    pub username: Option<String>,
    pub id: i64,
    pub agent_id: i64,
    pub agent_name: String,
    pub at: u64,
    pub ip: String,
    pub protocol: String,
    pub decision: String,
    pub until_at: Option<u64>,
}

#[derive(Debug, Default)]
pub struct EventQuery {
    pub category: Option<String>,
    pub ip: Option<String>,
    pub limit: usize,
    pub q: Option<String>,
    pub agent_id: Option<i64>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopIpStat {
    pub local: bool,
    pub ip: String,
    pub count: i64,
    pub last_seen: u64,
    pub last_protocol: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverviewStats {
    pub total_agents: i64,
    pub online_agents: i64,
    pub offline_agents: i64,
    pub active_bans_fleet: i64,
    pub desired_bans_fleet: i64,
    pub enforcement_reports: i64,
    pub enforcement_errors: i64,
    pub global_allow_count: i64,
    pub global_deny_count: i64,
    pub blocks_24h: i64,
    pub events_24h: i64,
    pub exempt_24h: i64,
    pub total_events: i64,
    pub lists_revision: u64,
    pub top_ips: Vec<TopIpStat>,
    pub recent_events: Vec<EventRow>,
    pub circuit_breaker_tripped: bool,
    pub circuit_breaker_reason: Option<String>,
    pub circuit_breaker_tripped_at: Option<u64>,
}

pub const DEFAULT_FEED_MAX_IPS: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServerSettings {
    pub telegram_bot_token: String,
    pub telegram_chat_id: String,
    pub webhook_url: String,
    pub offline_alert_mins: u64,
    pub spike_threshold_per_min: u32,
    pub alert_on_firewall_off: bool,
    pub alert_on_update_error: bool,
    pub cloud_escalation_min_agents: u32,
    pub cloud_escalation_ban_secs: u64,
    pub circuit_breaker_limit_per_min: u32,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            webhook_url: String::new(),
            offline_alert_mins: 10,
            spike_threshold_per_min: 50,
            alert_on_firewall_off: true,
            alert_on_update_error: true,
            cloud_escalation_min_agents: 2,
            cloud_escalation_ban_secs: 2_592_000,
            circuit_breaker_limit_per_min: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerSettingsView {
    pub telegram_bot_token: String,
    pub telegram_bot_token_set: bool,
    pub telegram_chat_id: String,
    pub webhook_url: String,
    pub offline_alert_mins: u64,
    pub spike_threshold_per_min: u32,
    pub alert_on_firewall_off: bool,
    pub alert_on_update_error: bool,
    pub cloud_escalation_min_agents: u32,
    pub cloud_escalation_ban_secs: u64,
    pub circuit_breaker_limit_per_min: u32,
}

impl ServerSettings {
    pub fn to_view(&self) -> ServerSettingsView {
        ServerSettingsView {
            telegram_bot_token: String::new(),
            telegram_bot_token_set: !self.telegram_bot_token.is_empty(),
            telegram_chat_id: self.telegram_chat_id.clone(),
            webhook_url: self.webhook_url.clone(),
            offline_alert_mins: self.offline_alert_mins,
            spike_threshold_per_min: self.spike_threshold_per_min,
            alert_on_firewall_off: self.alert_on_firewall_off,
            alert_on_update_error: self.alert_on_update_error,
            cloud_escalation_min_agents: self.cloud_escalation_min_agents,
            cloud_escalation_ban_secs: self.cloud_escalation_ban_secs,
            circuit_breaker_limit_per_min: self.circuit_breaker_limit_per_min,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CircuitBreakerState {
    pub tripped: bool,
    pub tripped_at: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HourlyBucket {
    pub hour_ts: u64,
    pub events: i64,
    pub blocks: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryCount {
    pub country: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolCount {
    pub protocol: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsernameCount {
    pub username: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentActivityStat {
    pub agent_id: i64,
    pub agent_name: String,
    pub events: i64,
    pub blocks: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentBlockedIp {
    pub ip: String,
    pub country: Option<String>,
    pub agent_name: String,
    pub protocol: String,
    pub username: Option<String>,
    pub at: u64,
    pub until_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsData {
    pub hourly_24h: Vec<HourlyBucket>,
    pub top_countries: Vec<CountryCount>,
    pub top_protocols: Vec<ProtocolCount>,
    pub top_usernames: Vec<UsernameCount>,
    pub top_agents: Vec<AgentActivityStat>,
    pub recent_blocked: Vec<RecentBlockedIp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreatFeed {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub refresh_mins: u64,
    pub last_fetch_at: Option<u64>,
    pub last_count: i64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ThreatFeedInput {
    pub name: String,
    pub url: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default = "default_feed_refresh_mins")]
    pub refresh_mins: u64,
}

fn default_feed_refresh_mins() -> u64 {
    360
}

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub username: String,
}

// --- Shared Agent Sync Contract structs ---

#[derive(Debug, Clone, Deserialize)]
pub struct AgentSyncEvent {
    pub username: Option<String>,
    #[serde(default)]
    pub seq: Option<i64>,
    pub at: u64,
    pub ip: String,
    pub protocol: String,
    pub decision: String,
    #[serde(default)]
    pub until: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentSharedBan {
    pub ip: String,
    #[serde(default)]
    pub protocol: String,
    pub until: u64,
}

/// A complete interval (after, through] of one agent's locally applied bans.
/// Manual IPs travel separately so older servers still understand shared_bans.
#[derive(Debug, Clone, Deserialize)]
pub struct BanPage {
    pub after: Option<IpAddr>,
    pub through: Option<IpAddr>,
    pub manual: BTreeMap<String, Option<u64>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentSyncRequest {
    pub enforcement: Option<Enforcement>,
    // Absent on legacy clients. An empty string explicitly requests a snapshot.
    pub list_cursor: Option<String>,
    #[serde(default)]
    pub health: serde_json::Value,
    pub updater: Option<guard_core::UpdateReport>,
    #[serde(default)]
    pub agent_name: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub desired_count: u64,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub lists_revision: u64,
    #[serde(default)]
    pub policy_revision: u64,
    #[serde(default)]
    pub protocols: serde_json::Value,
    #[serde(default)]
    pub recent_events: Vec<AgentSyncEvent>,
    #[serde(default)]
    pub shared_bans: Vec<AgentSharedBan>,
    #[serde(default)]
    pub ban_page: Option<BanPage>,
    #[serde(default)]
    pub ban_status: Option<BanSyncStatus>,
    #[serde(default)]
    pub firewall_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPolicyPayload {
    pub mode: String,
    pub poll_secs: u64,
    pub retention_secs: u64,
    pub protocols: Vec<PolicyProtocol>,
    pub protection: Option<guard_core::Protection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSyncResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_delta: Option<Delta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_job: Option<String>,
    pub ok: bool,
    pub server_time: u64,
    pub agent_id: i64,
    pub share_bans: bool,
    pub published_bans: u64,
    pub lists_revision: u64,
    pub lists: Option<AgentListsPayload>,
    pub policy_revision: u64,
    pub profile_revision: Option<u64>,
    pub policy: Option<AgentPolicyPayload>,
}

pub struct ServerDb {
    list_cache: std::cell::RefCell<crate::list_cache::Cache>,
    pub(super) conn: Connection,
}

impl ServerDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create database dir {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open SQLite database {}", path.display()))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            ) STRICT;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            ) STRICT;

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

            CREATE TABLE IF NOT EXISTS policy_profiles (
                id INTEGER PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                mode TEXT NOT NULL DEFAULT 'enforce',
                poll_secs INTEGER NOT NULL DEFAULT 2,
                retention_secs INTEGER NOT NULL DEFAULT 604800,
                share_bans INTEGER NOT NULL DEFAULT 1 CHECK(share_bans IN (0,1)),
                protocols_json TEXT NOT NULL,
                revision INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
            ) STRICT;

            CREATE TABLE IF NOT EXISTS agents (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                hostname TEXT NOT NULL DEFAULT '',
                os_version TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                token_hash TEXT UNIQUE NOT NULL,
                group_name TEXT NOT NULL DEFAULT 'default',
                profile_id INTEGER REFERENCES policy_profiles(id) ON DELETE SET NULL,
                mode TEXT NOT NULL DEFAULT 'observe',
                desired_count INTEGER NOT NULL DEFAULT 0,
                uptime_secs INTEGER NOT NULL DEFAULT 0,
                status_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at INTEGER,
                created_at INTEGER NOT NULL
            ) STRICT;

            CREATE TABLE IF NOT EXISTS pending_updates (
                agent_id INTEGER PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
                receipt TEXT NOT NULL,
                requested_at INTEGER NOT NULL
            ) STRICT;
            CREATE TRIGGER IF NOT EXISTS cancel_update_on_rotation
            AFTER UPDATE OF token_hash ON agents WHEN OLD.token_hash != NEW.token_hash
            BEGIN
                DELETE FROM pending_updates WHERE agent_id=NEW.id;
            END;

            CREATE TABLE IF NOT EXISTS policy_delivery (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_id INTEGER NOT NULL UNIQUE REFERENCES agents(id) ON DELETE CASCADE
            ) STRICT;
            CREATE TRIGGER IF NOT EXISTS deliver_reassignment
            AFTER UPDATE OF profile_id ON agents WHEN OLD.profile_id IS NOT NEW.profile_id
            BEGIN
                DELETE FROM policy_delivery WHERE agent_id=NEW.id;
                INSERT INTO policy_delivery(agent_id) SELECT NEW.id WHERE NEW.profile_id IS NOT NULL;
            END;
            CREATE TRIGGER IF NOT EXISTS deliver_saved_profile
            AFTER UPDATE OF revision ON policy_profiles WHEN OLD.revision != NEW.revision
            BEGIN
                INSERT OR REPLACE INTO policy_delivery(agent_id)
                  SELECT id FROM agents WHERE profile_id=NEW.id;
            END;

            CREATE TABLE IF NOT EXISTS global_lists (
                id INTEGER PRIMARY KEY,
                allow INTEGER NOT NULL CHECK(allow IN (0,1)),
                address TEXT NOT NULL,
                scope TEXT NOT NULL DEFAULT 'global',
                expires INTEGER,
                source TEXT NOT NULL DEFAULT 'manual',
                comment TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                UNIQUE(allow, address, scope)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_global_lists_page
                ON global_lists(allow, created_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_global_lists_scope ON global_lists(scope);
            CREATE INDEX IF NOT EXISTS idx_global_lists_expires
                ON global_lists(expires) WHERE expires IS NOT NULL;

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
                agent_name TEXT NOT NULL,
                at INTEGER NOT NULL,
                ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                decision TEXT NOT NULL,
                until_at INTEGER,
                agent_seq INTEGER
            ) STRICT;
            CREATE INDEX IF NOT EXISTS idx_events_at ON events(at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id, at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_events_agent_seq
                ON events(agent_id, agent_seq) WHERE agent_seq IS NOT NULL;

            CREATE TABLE IF NOT EXISTS server_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            ) STRICT;

            CREATE TABLE IF NOT EXISTS threat_feeds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
                refresh_mins INTEGER NOT NULL DEFAULT 360,
                last_fetch_at INTEGER,
                last_count INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            ) STRICT;",
        )?;

        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES('lists_revision', '1')",
            [],
        )?;

        if !conn.prepare("SELECT * FROM policy_profiles")?.column_names().contains(&"protection_json") {
            conn.execute("ALTER TABLE policy_profiles ADD COLUMN protection_json TEXT", [])?;
        }
        if !conn.prepare("SELECT * FROM events")?.column_names().contains(&"username") {
            conn.execute("ALTER TABLE events ADD COLUMN username TEXT", [])?;
        }
        if !conn.prepare("SELECT * FROM agents")?.column_names().contains(&"firewall_enabled") {
            conn.execute("ALTER TABLE agents ADD COLUMN firewall_enabled INTEGER", [])?;
        }
        crate::health::migrate(&conn)?;
        crate::time_sync::migrate(&conn)?;
        let db = Self {
            conn,
            list_cache: Default::default(),
        };
        // Refresh caches on pre-0.4.10 clients once, even when the IPs did not change.
        let tx = db.conn.unchecked_transaction()?;
        if tx.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('private_lists','1')", [])? > 0 {
            db.bump_lists_revision()?;
        }
        // Invalidate pre-upgrade caches so legacy agents drop unsafe denies.
        if tx.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('safe_global_deny','1')", [])? > 0 {
            db.bump_lists_revision()?;
        }
        tx.commit()?;
        db.seed_default_profile(now_secs())?;
        Ok(db)
    }

    fn seed_default_profile(&self, now: u64) -> Result<()> {
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM policy_profiles", [], |r| r.get(0))?;
        if count > 0 {
            return Ok(());
        }
        let protocols = default_protocols();
        let json = serde_json::to_string(&protocols)?;
        self.conn.execute(
            "INSERT INTO policy_profiles(name, mode, poll_secs, retention_secs, share_bans, protocols_json, revision, updated_at)
             VALUES(?1, 'enforce', 2, 604800, 1, ?2, 1, ?3)",
            params!["Windows Default", json, now as i64],
        )?;
        Ok(())
    }

    /// Ensure an admin account exists. Returns `Some(generated_password)` ONLY when
    /// a random password was auto-generated on first boot.
    pub fn ensure_admin_user(
        &self,
        username: &str,
        provided_password: Option<&str>,
    ) -> Result<Option<String>> {
        let uname = username.trim();
        ensure!(!uname.is_empty(), "admin username must not be empty");
        let existing: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                [uname],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(None);
        }
        let (password, generated) = match provided_password.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(p) => (p.to_string(), None),
            None => {
                let gen_pw = crypto::random_password(16);
                (gen_pw.clone(), Some(gen_pw))
            }
        };
        let hash = crypto::hash_password(&password);
        self.conn.execute(
            "INSERT INTO users(username, password_hash, created_at) VALUES(?1, ?2, ?3)",
            params![uname, hash, now_secs() as i64],
        )?;
        Ok(generated)
    }

    #[cfg(test)]
    pub fn create_user_fast(&self, username: &str, password: &str) -> Result<()> {
        let hash = crypto::hash_password_with_iters(password, 1_000);
        self.conn.execute(
            "INSERT INTO users(username, password_hash, created_at) VALUES(?1, ?2, ?3)",
            params![username, hash, now_secs() as i64],
        )?;
        Ok(())
    }

    pub fn login(&self, username: &str, password: &str, now: u64) -> Result<Option<String>> {
        self.conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            [now as i64],
        )?;
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT id, password_hash FROM users WHERE username = ?1",
                [username.trim()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((user_id, hash)) = row else {
            return Ok(None);
        };
        if !crypto::verify_password(password, &hash) {
            return Ok(None);
        }
        let token = crypto::random_hex(32);
        let token_hash = crypto::hash_token(&token);
        let expires_at = now.saturating_add(SESSION_TTL_SECS) as i64;
        self.conn.execute(
            "INSERT INTO sessions(token_hash, user_id, expires_at) VALUES(?1, ?2, ?3)",
            params![token_hash, user_id, expires_at],
        )?;
        Ok(Some(token))
    }

    pub fn validate_session(&self, token: &str, now: u64) -> Result<Option<SessionUser>> {
        if token.is_empty() {
            return Ok(None);
        }
        let token_hash = crypto::hash_token(token);
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT u.username, s.expires_at
                 FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1",
                [&token_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((username, expires_at)) = row else {
            return Ok(None);
        };
        if expires_at <= now as i64 {
            self.conn
                .execute("DELETE FROM sessions WHERE token_hash = ?1", [&token_hash])?;
            return Ok(None);
        }
        Ok(Some(SessionUser { username }))
    }

    pub fn delete_session(&self, token: &str) -> Result<()> {
        if token.is_empty() {
            return Ok(());
        }
        let token_hash = crypto::hash_token(token);
        self.conn
            .execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
        Ok(())
    }

    pub fn change_password(
        &self,
        username: &str,
        current_password: &str,
        new_password: &str,
        keep_session_token: Option<&str>,
    ) -> Result<bool> {
        ensure!(
            new_password.len() >= 8 && new_password.len() <= 256,
            "Новый пароль должен содержать от 8 до 256 символов"
        );
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT id, password_hash FROM users WHERE username = ?1",
                [username.trim()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((user_id, hash)) = row else {
            return Ok(false);
        };
        if !crypto::verify_password(current_password, &hash) {
            return Ok(false);
        }
        let new_hash = crypto::hash_password(new_password);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![new_hash, user_id],
        )?;
        match keep_session_token.filter(|t| !t.is_empty()) {
            Some(tok) => {
                let keep_hash = crypto::hash_token(tok);
                tx.execute(
                    "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
                    params![user_id, keep_hash],
                )?;
            }
            None => {
                tx.execute("DELETE FROM sessions WHERE user_id = ?1", [user_id])?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    // --- Lists Revision Helpers ---

    pub fn lists_revision(&self) -> Result<u64> {
        let val: String = self.conn.query_row(
            "SELECT value FROM meta WHERE key = 'lists_revision'",
            [],
            |r| r.get(0),
        )?;
        Ok(val.parse().unwrap_or(1))
    }

    fn bump_lists_revision(&self) -> Result<u64> {
        let next = self.lists_revision()?.saturating_add(1);
        self.conn.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'lists_revision'",
            [next.to_string()],
        )?;
        Ok(next)
    }

    pub fn purge_expired_lists(&self, now: u64) -> Result<u64> {
        let deleted = self.conn.execute(
            "DELETE FROM global_lists WHERE expires IS NOT NULL AND expires <= ?1",
            [now as i64],
        )?;
        if deleted > 0 {
            self.bump_lists_revision()
        } else {
            self.lists_revision()
        }
    }

    // --- Agents ---

    pub fn find_agent_by_token(&self, token: &str) -> Result<Option<AgentAuthRow>> {
        if token.is_empty() {
            return Ok(None);
        }
        let token_hash = crypto::hash_token(token);
        self.conn
            .query_row(
                "SELECT id, name, group_name, profile_id FROM agents WHERE token_hash = ?1",
                [token_hash],
                |r| {
                    Ok(AgentAuthRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        group_name: r.get(2)?,
                        profile_id: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_agents(&self, now: u64) -> Result<Vec<AgentView>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.name, a.hostname, a.os_version, a.agent_version,
                    a.group_name, a.profile_id, p.name, a.mode, a.desired_count,
                    a.uptime_secs, a.status_json, a.last_seen_at, a.created_at,
                    (SELECT COUNT(*) FROM global_lists g WHERE g.scope = '@agent:' || a.id
                       AND (g.expires IS NULL OR g.expires > ?1)),
                    p.revision, COALESCE((SELECT 4294967296+id FROM policy_delivery WHERE agent_id=a.id),p.revision),
                    (SELECT requested_at FROM pending_updates WHERE agent_id=a.id),
                    a.firewall_enabled
             FROM agents a
             LEFT JOIN policy_profiles p ON p.id = a.profile_id
             ORDER BY a.id ASC",
        )?;
        let rows = stmt.query_map([now], |r| map_agent_row(r, now))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_agent(&self, id: i64, now: u64) -> Result<Option<AgentView>> {
        self.conn
            .query_row(
                "SELECT a.id, a.name, a.hostname, a.os_version, a.agent_version,
                        a.group_name, a.profile_id, p.name, a.mode, a.desired_count,
                        a.uptime_secs, a.status_json, a.last_seen_at, a.created_at,
                    (SELECT COUNT(*) FROM global_lists g WHERE g.scope = '@agent:' || a.id
                       AND (g.expires IS NULL OR g.expires > ?2)),
                    p.revision, COALESCE((SELECT 4294967296+id FROM policy_delivery WHERE agent_id=a.id),p.revision),
                    (SELECT requested_at FROM pending_updates WHERE agent_id=a.id),
                    a.firewall_enabled
                 FROM agents a
                 LEFT JOIN policy_profiles p ON p.id = a.profile_id
                 WHERE a.id = ?1",
                params![id, now],
                |r| map_agent_row(r, now),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn create_agent(
        &self,
        name: &str,
        group_name: &str,
        profile_id: Option<i64>,
        now: u64,
    ) -> Result<(AgentView, String)> {
        let clean_name = if name.trim().is_empty() { String::new() } else { validate_agent_name(name)? };
        let clean_group = validate_group_name(group_name)?;
        if let Some(pid) = profile_id {
            ensure!(
                self.profile_exists(pid)?,
                "policy profile {pid} does not exist"
            );
        }
        let token = crypto::random_hex(32);
        let token_hash = crypto::hash_token(&token);
        self.conn.execute(
            "INSERT INTO agents(name, token_hash, group_name, profile_id, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![clean_name, token_hash, clean_group, profile_id, now as i64],
        )?;
        let id = self.conn.last_insert_rowid();
        let view = self
            .get_agent(id, now)?
            .ok_or_else(|| anyhow!("failed to load newly created agent"))?;
        Ok((view, token))
    }

    pub fn update_agent(
        &self,
        id: i64,
        name: &str,
        group_name: &str,
        profile_id: Option<i64>,
        now: u64,
    ) -> Result<Option<AgentView>> {
        let clean_name = if name.trim().is_empty() {
            String::new()
        } else {
            validate_agent_name(name)?
        };
        let clean_group = validate_group_name(group_name)?;
        if let Some(pid) = profile_id {
            ensure!(
                self.profile_exists(pid)?,
                "policy profile {pid} does not exist"
            );
        }
        let changed = self.conn.execute(
            "UPDATE agents SET name = CASE WHEN ?1='' THEN substr(hostname,1,80) ELSE ?1 END,
             group_name = ?2, profile_id = ?3 WHERE id = ?4",
            params![clean_name, clean_group, profile_id, id],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        // Effective lists depend on group membership, even if the addresses did not change.
        self.bump_lists_revision()?;
        self.get_agent(id, now)
    }

    /// Queue only agents that advertised service updates. Duplicate clicks keep
    /// the first receipt, including when a device is offline or restarting.
    pub fn queue_updates(&self, agent: Option<i64>, now: u64) -> Result<(usize, usize, usize)> {
        let tx = self.conn.unchecked_transaction()?;
        let agents = self.list_agents(now)?;
        let (mut queued, mut pending, mut legacy) = (0, 0, 0);
        for a in agents.into_iter().filter(|a| agent.is_none_or(|id| id == a.id)) {
            if a.updater.is_none() {
                legacy += 1;
            } else if a.update_requested_at.is_some() {
                pending += 1;
            } else {
                tx.execute(
                    "INSERT INTO pending_updates(agent_id,receipt,requested_at) VALUES(?1,?2,?3)",
                    params![a.id, crypto::random_hex(16), now],
                )?;
                queued += 1;
            }
        }
        ensure!(agent.is_none() || queued + pending + legacy > 0, "Устройство не найдено");
        tx.commit()?;
        Ok((queued, pending, legacy))
    }

    pub fn rotate_agent_token(&self, id: i64, now: u64) -> Result<Option<(AgentView, String)>> {
        let tx = self.conn.unchecked_transaction()?;
        let token = crypto::random_hex(32);
        let token_hash = crypto::hash_token(&token);
        let changed = self.conn.execute(
            "UPDATE agents SET token_hash = ?1 WHERE id = ?2",
            params![token_hash, id],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        tx.execute("DELETE FROM time_sync WHERE agent_id=?1", [id])?;
        tx.commit()?;
        let view = self
            .get_agent(id, now)?
            .ok_or_else(|| anyhow!("agent disappeared after token rotation"))?;
        Ok(Some((view, token)))
    }

    pub fn delete_agent(&self, id: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute("DELETE FROM agents WHERE id = ?1", [id])?;
        if tx.execute(
            "DELETE FROM global_lists WHERE scope = ?1",
            [format!("@agent:{id}")],
        )? > 0
        {
            self.bump_lists_revision()?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    // --- Agent Sync ---

    pub fn process_agent_sync(
        &self,
        agent: &AgentAuthRow,
        req: &AgentSyncRequest,
        now: u64,
    ) -> Result<AgentSyncResponse> {
        let tx = self.conn.unchecked_transaction()?;

        let hostname = truncate(&req.hostname, 128);
        let os_version = truncate(&req.os_version, 128);
        let agent_version = truncate(&req.agent_version, 64);
        let mode = match req.mode.trim().to_ascii_lowercase().as_str() {
            "observe" | "enforce" | "cleanup" => req.mode.trim().to_ascii_lowercase(),
            _ => "observe".to_string(),
        };
        let protocols = req
            .protocols
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let enforcement = req.enforcement.as_ref().filter(|r| {
            r.applied <= req.desired_count
                && r.applied <= i64::MAX as u64
                && r.errors <= u32::MAX as u64
        });
        let status_json = serde_json::to_string(&serde_json::json!({
            "protocols": protocols,
            "ban_status": req.ban_status,
            "enforcement": enforcement,
            "policy_revision": req.policy_revision,
            "updater": req.updater,
        }))?;

        tx.execute(
            "UPDATE agents
             SET name = CASE WHEN name='' THEN substr(?1,1,80) ELSE name END,
                 hostname = ?1, os_version = ?2, agent_version = ?3,
                 mode = ?4, desired_count = ?5, uptime_secs = ?6,
                 status_json = ?7, last_seen_at = ?8,
                 firewall_enabled = ?9
             WHERE id = ?10",
            params![
                hostname,
                os_version,
                agent_version,
                mode,
                req.desired_count as i64,
                req.uptime_secs as i64,
                status_json,
                now as i64,
                req.firewall_enabled.map(i64::from),
                agent.id
            ],
        )?;

        // Insert recent events (deduplicated per agent_seq when provided)
        if !req.recent_events.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO events(agent_id, agent_name, at, ip, protocol, decision, until_at, agent_seq, username)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let display_name = if agent.name.is_empty() {
                truncate(if hostname.is_empty() { &req.agent_name } else { &hostname }, 80)
            } else {
                agent.name.clone()
            };
            for ev in req.recent_events.iter().take(MAX_SYNC_BATCH) {
                let ip = truncate(ev.ip.trim(), 64);
                if ip.is_empty() {
                    continue;
                }
                let proto = truncate(ev.protocol.trim(), 32);
                let decision = truncate(ev.decision.trim(), 32);
                let until_at = ev.until.map(|u| u as i64);
                stmt.execute(params![
                    agent.id,
                    &display_name,
                    ev.at as i64,
                    ip,
                    proto,
                    decision,
                    until_at,
                    ev.seq,
                    ev.username.as_deref().map(|name| truncate(name, 128))
                ])?;
            }
            drop(stmt);

            tx.execute(
                "DELETE FROM events WHERE id <= (
                    SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1
                )",
                [MAX_EVENTS_STORED],
            )?;
        }

        // Purge expired lists first
        let mut list_changed = tx.execute(
            "DELETE FROM global_lists WHERE expires IS NOT NULL AND expires <= ?1",
            [now as i64],
        )? > 0;

        // Fetch assigned policy profile if any
        let profile = match agent.profile_id {
            Some(pid) => load_profile_in_tx(&tx, pid)?,
            None => None,
        };

        let share_bans = profile.as_ref().is_none_or(|p| p.share_bans);
        let scope = format!("@agent:{}", agent.id);
        // This scope cannot be supplied by an admin group or by the client. A
        // removal therefore cannot erase another agent's ban or a manual global rule.
        if !share_bans || (mode != "enforce" && req.ban_page.is_some()) {
            list_changed |= tx.execute("DELETE FROM global_lists WHERE scope=?1", [&scope])? > 0;
        } else if mode == "enforce" {
            list_changed |= reconcile_shared_bans(&tx, agent, req, &scope, now)?;
        }
        let published_bans: u64 = tx.query_row(
            "SELECT COUNT(*) FROM global_lists WHERE scope=?1",
            [&scope],
            |r| r.get(0),
        )?;

        let mut lists_revision: u64 = tx
            .query_row(
                "SELECT value FROM meta WHERE key = 'lists_revision'",
                [],
                |r| r.get::<_, String>(0),
            )?
            .parse()
            .unwrap_or(1);

        if list_changed {
            lists_revision = lists_revision.saturating_add(1);
            tx.execute(
                "UPDATE meta SET value = ?1 WHERE key = 'lists_revision'",
                [lists_revision.to_string()],
            )?;
        }

        let cursor = req
            .list_cursor
            .as_deref()
            .filter(|_| req.ban_page.is_some());
        let resync = cursor.is_some_and(|key| {
            !self
                .list_cache
                .borrow()
                .matches(agent.id, &agent.group_name, req.lists_revision, key)
        });
        let mut lists = if resync || req.lists_revision != lists_revision {
            Some(load_effective_lists_in_tx(
                &tx,
                &agent.group_name,
                if req.ban_page.is_some() { &scope } else { "" },
            )?)
        } else {
            None
        };

        let profile_revision = profile.as_ref().map(|p| p.revision);
        let (policy_revision, policy) = match profile {
            Some(p) => {
                // Ordinary profile revisions and unique per-agent deliveries use
                // separate ranges. A lost response is resent until acknowledged.
                let ticket: u64 = tx.query_row(
                    "SELECT COALESCE((SELECT 4294967296+id FROM policy_delivery WHERE agent_id=?1),?2)",
                    params![agent.id, p.revision],
                    |r| r.get(0),
                )?;
                let supported = p.protection.is_none()
                    || req.ban_status.as_ref().and_then(|b| b.pull_settings).is_some();
                let payload = if req.policy_revision != ticket && supported {
                    Some(AgentPolicyPayload {
                        mode: p.mode,
                        poll_secs: p.poll_secs,
                        retention_secs: p.retention_secs,
                        protocols: p.protocols,
                        protection: p.protection,
                    })
                } else {
                    None
                };
                (if supported { ticket } else { req.policy_revision }, payload)
            }
            None => (0, None),
        };

        let mut update_job = None;
        if let Some(report) = &req.updater {
            if report.finished(&agent_version) && let Some(receipt) = &report.job {
                tx.execute(
                    "DELETE FROM pending_updates WHERE agent_id=?1 AND receipt=?2",
                    params![agent.id, receipt],
                )?;
            }
            update_job = tx.query_row(
                "SELECT receipt FROM pending_updates WHERE agent_id=?1",
                [agent.id], |r| r.get(0),
            ).optional()?;
        }
        tx.commit()?;

        let (list_cursor, list_delta) = match cursor {
            Some(key) => {
                let (next, change) = self.list_cache.borrow_mut().prepare(
                    agent.id,
                    &agent.group_name,
                    lists_revision,
                    req.lists_revision,
                    key,
                    &mut lists,
                );
                (Some(next), change)
            }
            None => (None, None),
        };
        Ok(AgentSyncResponse {
            list_cursor,
            list_delta,
            update_job,
            ok: true,
            server_time: now,
            agent_id: agent.id,
            share_bans,
            published_bans,
            lists_revision,
            lists,
            policy_revision,
            profile_revision,
            policy,
        })
    }

    // --- Centralized Lists ---

    pub fn list_sources(&self, ip: &str, now: u64) -> Result<Vec<GlobalListItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, allow, address, scope, expires, source, comment, created_at
             FROM global_lists WHERE allow=0 AND address=?1 AND (expires IS NULL OR expires>?2)
             ORDER BY created_at DESC, id DESC",
        )?;
        Ok(stmt.query_map(params![ip, now], map_list_row)?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn list_page(&self, now: u64, allow: bool, q: &str, page: u64, size: u64) -> Result<ListPage> {
        let revision = self.purge_expired_lists(now)?;
        let count = |kind: bool| self.conn.query_row(
            "SELECT count(*) FROM global_lists WHERE allow=?1", [kind], |r| r.get::<_, u64>(0),
        );
        let allow_count = count(true)?;
        let deny_count = count(false)?;
        let size = size.clamp(1, 200);
        let mut filter = " FROM global_lists WHERE allow=?1".to_owned();
        let mut args = vec![rusqlite::types::Value::Integer(allow as i64)];
        let total = if q.is_empty() {
            if allow { allow_count } else { deny_count }
        } else {
            filter.push_str(" AND (instr(lower(address),lower(?2)) OR instr(lower(scope),lower(?2))
                OR instr(lower(source),lower(?2)) OR instr(lower(comment),lower(?2)))");
            args.push(q.to_owned().into());
            self.conn.query_row(&format!("SELECT count(*){filter}"),
                rusqlite::params_from_iter(&args), |r| r.get::<_, u64>(0))?
        };
        let page = page.clamp(1, total.div_ceil(size).max(1));
        args.push((size as i64).into());
        args.push((((page - 1) * size) as i64).into());
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT id, allow, address, scope, expires, source, comment, created_at{filter}
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        ))?;
        let items = stmt.query_map(rusqlite::params_from_iter(&args), map_list_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ListPage { revision, allow_count, deny_count, total, page, size, items })
    }

    pub fn list_global_lists(&self, now: u64) -> Result<(u64, Vec<GlobalListItem>)> {
        let rev = self.purge_expired_lists(now)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, allow, address, scope, expires, source, comment, created_at
             FROM global_lists
             ORDER BY allow ASC, created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], map_list_row)?;
        let mut items = Vec::new();
        for item in rows {
            items.push(item?);
        }
        Ok((rev, items))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_global_list(
        &self,
        allow: bool,
        address: &str,
        seconds: Option<u64>,
        scope: &str,
        source: &str,
        comment: &str,
        now: u64,
    ) -> Result<(GlobalListItem, u64)> {
        ensure!(
            !(allow && seconds.is_some()),
            "allow list entries do not support expiration"
        );
        let canonical = if allow {
            validate_allow_address(address)?
        } else {
            validate_deny_address(address)?
        };
        let clean_scope = validate_scope(scope)?;
        let clean_source = truncate(source.trim(), 64);
        let clean_comment = truncate(comment.trim(), 256);
        let expires = match seconds {
            Some(0) => bail!("duration seconds must be positive"),
            Some(secs) => Some(now.checked_add(secs).ok_or_else(|| anyhow!("expiry overflow"))?),
            None => None,
        };

        self.conn.execute(
            "INSERT INTO global_lists(allow, address, scope, expires, source, comment, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(allow, address, scope) DO UPDATE SET
               expires = excluded.expires,
               source = excluded.source,
               comment = excluded.comment,
               created_at = excluded.created_at",
            params![
                if allow { 1i64 } else { 0i64 },
                &canonical,
                &clean_scope,
                expires.map(|v| v as i64),
                &clean_source,
                &clean_comment,
                now as i64
            ],
        )?;

        let rev = self.bump_lists_revision()?;
        let item = self.conn.query_row(
            "SELECT id, allow, address, scope, expires, source, comment, created_at
             FROM global_lists
             WHERE allow = ?1 AND address = ?2 AND scope = ?3",
            params![if allow { 1i64 } else { 0i64 }, &canonical, &clean_scope],
            map_list_row,
        )?;
        Ok((item, rev))
    }

    pub fn delete_global_list(&self, id: i64) -> Result<Option<u64>> {
        let changed = self
            .conn
            .execute("DELETE FROM global_lists WHERE id = ?1", [id])?;
        if changed == 0 {
            return Ok(None);
        }
        Ok(Some(self.bump_lists_revision()?))
    }

    // --- Policy Profiles ---

    fn profile_exists(&self, id: i64) -> Result<bool> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM policy_profiles WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn list_profiles(&self) -> Result<Vec<PolicyProfileView>> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, p.name, p.mode, p.poll_secs, p.retention_secs,
                    p.share_bans, p.protocols_json, p.revision, p.updated_at,
                    (SELECT COUNT(*) FROM agents a WHERE a.profile_id = p.id) AS agent_count, p.protection_json
             FROM policy_profiles p
             ORDER BY p.id ASC",
        )?;
        let rows = stmt.query_map([], map_profile_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_profile(&self, id: i64) -> Result<Option<PolicyProfileView>> {
        self.conn
            .query_row(
                "SELECT p.id, p.name, p.mode, p.poll_secs, p.retention_secs,
                        p.share_bans, p.protocols_json, p.revision, p.updated_at,
                        (SELECT COUNT(*) FROM agents a WHERE a.profile_id = p.id) AS agent_count, p.protection_json
                 FROM policy_profiles p
                 WHERE p.id = ?1",
                [id],
                map_profile_row,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn create_profile(&self, input: &ProfileInput, now: u64) -> Result<PolicyProfileView> {
        let validated = validate_profile_input(input)?;
        let json = serde_json::to_string(&validated.protocols)?;
        self.conn.execute(
            "INSERT INTO policy_profiles(name, mode, poll_secs, retention_secs, share_bans, protocols_json, revision, updated_at, protection_json)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
            params![
                validated.name,
                validated.mode,
                validated.poll_secs as i64,
                validated.retention_secs as i64,
                if validated.share_bans { 1i64 } else { 0i64 },
                json,
                now as i64,
                input.protection.as_ref().map(serde_json::to_string).transpose()?
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        self.get_profile(id)?
            .ok_or_else(|| anyhow!("failed to load newly created profile"))
    }

    pub fn update_profile(
        &self,
        id: i64,
        input: &ProfileInput,
        now: u64,
    ) -> Result<Option<PolicyProfileView>> {
        let validated = validate_profile_input(input)?;
        let json = serde_json::to_string(&validated.protocols)?;
        let changed = self.conn.execute(
            "UPDATE policy_profiles
             SET name = ?1, mode = ?2, poll_secs = ?3, retention_secs = ?4,
                 share_bans = ?5, protocols_json = ?6, revision = revision + 1, updated_at = ?7, protection_json = ?9
             WHERE id = ?8",
            params![
                validated.name,
                validated.mode,
                validated.poll_secs as i64,
                validated.retention_secs as i64,
                if validated.share_bans { 1i64 } else { 0i64 },
                json,
                now as i64,
                id,
                input.protection.as_ref().map(serde_json::to_string).transpose()?
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.get_profile(id)
    }

    pub fn reapply_profile(&self, id: i64, revision: u64, agent_id: Option<i64>) -> Result<usize> {
        let n = self.conn.execute(
            "INSERT OR REPLACE INTO policy_delivery(agent_id)
             SELECT a.id FROM agents a JOIN policy_profiles p ON p.id=a.profile_id
             WHERE p.id=?1 AND p.revision=?2 AND (?3 IS NULL OR a.id=?3)",
            params![id, revision, agent_id],
        )?;
        ensure!(n > 0, "Профиль изменён или нет привязанных устройств. Обновите страницу.");
        Ok(n)
    }

    pub fn delete_profile(&self, id: i64) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM policy_profiles WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    // --- Events & Overview ---

    pub fn query_events(&self, filter: &EventQuery) -> Result<Vec<EventRow>> {
        let limit = filter.limit.clamp(1, 500);
        let category = filter.category.as_deref().unwrap_or("all");
        // Classify addresses using the same Rust parser as the deny list.
        // Stream until we have enough matches, even if the latest rows are all public.
        let local_only = category == "local";
        let sql_limit = if local_only { -1 } else { limit as i64 };
        let q_like = filter
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", s.to_ascii_lowercase()));
        let proto_filter = filter
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let mut stmt = self.conn.prepare(
            "SELECT id, agent_id, agent_name, at, ip, protocol, decision, until_at, username
             FROM events
             WHERE (?1 IS NULL OR agent_id = ?1)
               AND (?5 IS NULL OR ip = ?5)
               AND (?6 != 'attacks' OR LOWER(decision) != 'exempt')
               AND (?6 != 'exempt' OR LOWER(decision) = 'exempt')
               AND (?2 IS NULL OR LOWER(protocol) = ?2)
               AND (?3 IS NULL OR LOWER(ip) LIKE ?3 OR LOWER(agent_name) LIKE ?3 OR LOWER(protocol) LIKE ?3 OR LOWER(decision) LIKE ?3)
             ORDER BY at DESC, id DESC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![filter.agent_id, proto_filter, q_like, sql_limit, filter.ip, category],
            map_event_row,
        )?;
        let mut out = Vec::new();
        for item in rows {
            let row = item?;
            if !local_only || row.local {
                out.push(row);
                if out.len() == limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn overview(&self, now: u64) -> Result<OverviewStats> {
        let lists_revision = self.purge_expired_lists(now)?;
        let online_cutoff = now.saturating_sub(ONLINE_WINDOW_SECS) as i64;
        let day_cutoff = now.saturating_sub(24 * 3600) as i64;

        let total_agents: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM agents", [], |r| r.get(0))?;
        let online_agents: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM agents WHERE last_seen_at IS NOT NULL AND last_seen_at >= ?1",
            [online_cutoff],
            |r| r.get(0),
        )?;
        let (desired_bans_fleet, active_bans_fleet, enforcement_reports, enforcement_errors) =
            self.conn.query_row(
                "SELECT COALESCE(SUM(desired_count), 0),
                        COALESCE(SUM(json_extract(status_json,'$.enforcement.applied')),0),
                        COUNT(json_extract(status_json,'$.enforcement.applied')),
                        COALESCE(SUM(json_extract(status_json,'$.enforcement.errors')),0)
                 FROM agents WHERE last_seen_at >= ?1",
                [online_cutoff],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let global_allow_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM global_lists WHERE allow = 1",
            [],
            |r| r.get(0),
        )?;
        let global_deny_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM global_lists WHERE allow = 0",
            [],
            |r| r.get(0),
        )?;
        let exempt_24h: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM events WHERE at >= ?1 AND LOWER(decision) = 'exempt'",
            [day_cutoff],
            |r| r.get(0),
        )?;
        let events_24h: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM events WHERE at >= ?1 AND LOWER(decision) != 'exempt'",
            [day_cutoff],
            |r| r.get(0),
        )?;
        let blocks_24h: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM events WHERE LOWER(decision) IN ('block', 'would_block') AND at >= ?1",
            [day_cutoff],
            |r| r.get(0),
        )?;
        let total_events: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM events WHERE LOWER(decision) != 'exempt'", [], |r| r.get(0))?;

        let mut top_stmt = self.conn.prepare(
            "SELECT ip, COUNT(*) AS cnt, MAX(at) AS last_at,
                    (SELECT e2.protocol FROM events e2 WHERE e2.ip = e1.ip AND LOWER(e2.decision) != 'exempt' ORDER BY e2.at DESC, e2.id DESC LIMIT 1)
             FROM events e1
             WHERE at >= ?1 AND LOWER(decision) != 'exempt'
             GROUP BY ip
             ORDER BY cnt DESC, last_at DESC
             LIMIT 10",
        )?;
        let top_rows = top_stmt.query_map([day_cutoff], |r| {
            let ip: String = r.get(0)?;
            Ok(TopIpStat {
                local: ip.parse().map(is_private_or_special).unwrap_or(true),
                ip,
                count: r.get(1)?,
                last_seen: r.get::<_, i64>(2)? as u64,
                last_protocol: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            })
        })?;
        let mut top_ips = Vec::new();
        for item in top_rows {
            top_ips.push(item?);
        }

        let recent_events = self.query_events(&EventQuery {
            category: Some("attacks".into()),
            limit: 15,
            ..Default::default()
        })?;
        let cb = self.get_circuit_breaker()?;

        Ok(OverviewStats {
            total_agents,
            online_agents,
            offline_agents: (total_agents - online_agents).max(0),
            active_bans_fleet,
            desired_bans_fleet,
            enforcement_reports,
            enforcement_errors,
            global_allow_count,
            global_deny_count,
            blocks_24h,
            events_24h,
            exempt_24h,
            total_events,
            lists_revision,
            top_ips,
            recent_events,
            circuit_breaker_tripped: cb.tripped,
            circuit_breaker_reason: cb.reason,
            circuit_breaker_tripped_at: cb.tripped_at,
        })
    }

    // --- Settings & Circuit Breaker ---

    pub fn get_settings(&self) -> Result<ServerSettings> {
        load_settings_in_tx(&self.conn)
    }

    pub fn save_settings(&self, settings: &ServerSettings) -> Result<()> {
        validate_settings(settings)?;
        let json = serde_json::to_string(settings)?;
        self.conn.execute(
            "INSERT INTO server_settings(key, value) VALUES('settings', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [json],
        )?;
        Ok(())
    }

    pub fn get_circuit_breaker(&self) -> Result<CircuitBreakerState> {
        load_circuit_breaker_in_tx(&self.conn)
    }

    pub fn reset_circuit_breaker(&self) -> Result<()> {
        save_circuit_breaker_in_tx(&self.conn, &CircuitBreakerState::default())
    }

    pub fn count_blocks_since(&self, since: u64) -> Result<i64> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM events WHERE LOWER(decision) IN ('block', 'would_block') AND at >= ?1",
                [since as i64],
                |r| r.get(0),
            )
            .map_err(Into::into)
    }

    // --- Analytics ---

    pub fn analytics(
        &self,
        now: u64,
        countries: &crate::country::Countries,
    ) -> Result<AnalyticsData> {
        let current_hour = (now / 3600) * 3600;
        let start_hour = current_hour.saturating_sub(23 * 3600);
        let end_ts = current_hour.saturating_add(3599);
        let day_cutoff = now.saturating_sub(24 * 3600) as i64;

        let mut hourly_24h: Vec<HourlyBucket> = (0..24u64)
            .map(|i| HourlyBucket {
                hour_ts: start_hour.saturating_add(i * 3600),
                events: 0,
                blocks: 0,
            })
            .collect();

        {
            let mut stmt = self.conn.prepare(
                "SELECT (at / 3600) * 3600 AS h,
                        COUNT(*) AS ev,
                        SUM(CASE WHEN LOWER(decision) IN ('block', 'would_block') THEN 1 ELSE 0 END) AS blk
                 FROM events
                 WHERE at >= ?1 AND LOWER(decision) != 'exempt' AND at <= ?2
                 GROUP BY h",
            )?;
            let rows = stmt.query_map(params![start_hour as i64, end_ts as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                let (h, ev, blk) = row?;
                if h >= start_hour {
                    let idx = ((h - start_hour) / 3600) as usize;
                    if let Some(bucket) = hourly_24h.get_mut(idx) {
                        bucket.events = ev;
                        bucket.blocks = blk;
                    }
                }
            }
        }

        let top_countries = {
            let mut stmt = self.conn.prepare(
                "SELECT ip, COUNT(*) FROM events WHERE at >= ?1 AND LOWER(decision) != 'exempt' GROUP BY ip",
            )?;
            let rows = stmt.query_map([day_cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut by_country: HashMap<String, i64> = HashMap::new();
            for row in rows {
                let (ip, cnt) = row?;
                if let Some(cc) = countries.lookup(&ip) {
                    *by_country.entry(cc.to_string()).or_insert(0) += cnt;
                }
            }
            let mut list: Vec<CountryCount> = by_country
                .into_iter()
                .map(|(country, count)| CountryCount { country, count })
                .collect();
            list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.country.cmp(&b.country)));
            list.truncate(10);
            list
        };

        let top_protocols = {
            let mut stmt = self.conn.prepare(
                "SELECT protocol, COUNT(*) AS cnt
                 FROM events
                 WHERE at >= ?1 AND LOWER(decision) != 'exempt' AND TRIM(protocol) != ''
                 GROUP BY protocol
                 ORDER BY cnt DESC, protocol ASC
                 LIMIT 10",
            )?;
            let rows = stmt.query_map([day_cutoff], |r| {
                Ok(ProtocolCount {
                    protocol: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let top_usernames = {
            let mut stmt = self.conn.prepare(
                "SELECT username, COUNT(*) AS cnt
                 FROM events
                 WHERE at >= ?1 AND LOWER(decision) != 'exempt' AND username IS NOT NULL AND TRIM(username) != ''
                 GROUP BY username
                 ORDER BY cnt DESC, username ASC
                 LIMIT 10",
            )?;
            let rows = stmt.query_map([day_cutoff], |r| {
                Ok(UsernameCount {
                    username: r.get(0)?,
                    count: r.get(1)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let top_agents = {
            let mut stmt = self.conn.prepare(
                "SELECT agent_id, MAX(agent_name), COUNT(*) AS cnt,
                        SUM(CASE WHEN LOWER(decision) IN ('block', 'would_block') THEN 1 ELSE 0 END) AS blk
                 FROM events
                 WHERE at >= ?1 AND LOWER(decision) != 'exempt'
                 GROUP BY agent_id
                 ORDER BY cnt DESC, agent_id ASC
                 LIMIT 10",
            )?;
            let rows = stmt.query_map([day_cutoff], |r| {
                Ok(AgentActivityStat {
                    agent_id: r.get(0)?,
                    agent_name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    events: r.get(2)?,
                    blocks: r.get(3)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        let recent_blocked = {
            let mut stmt = self.conn.prepare(
                "SELECT ip, agent_name, protocol, username, at, until_at
                 FROM events
                 WHERE LOWER(decision) IN ('block', 'would_block')
                 ORDER BY at DESC, id DESC
                 LIMIT 15",
            )?;
            let rows = stmt.query_map([], |r| {
                let ip: String = r.get(0)?;
                Ok(RecentBlockedIp {
                    country: countries.lookup(&ip).map(str::to_string),
                    ip,
                    agent_name: r.get(1)?,
                    protocol: r.get(2)?,
                    username: r.get(3)?,
                    at: r.get::<_, i64>(4)? as u64,
                    until_at: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        Ok(AnalyticsData {
            hourly_24h,
            top_countries,
            top_protocols,
            top_usernames,
            top_agents,
            recent_blocked,
        })
    }

    // --- Threat Feeds ---

    pub fn list_feeds(&self) -> Result<Vec<ThreatFeed>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, url, enabled, refresh_mins, last_fetch_at, last_count, last_error
             FROM threat_feeds
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], map_feed_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_feed(&self, id: i64) -> Result<Option<ThreatFeed>> {
        self.conn
            .query_row(
                "SELECT id, name, url, enabled, refresh_mins, last_fetch_at, last_count, last_error
                 FROM threat_feeds
                 WHERE id = ?1",
                [id],
                map_feed_row,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_due_feeds(&self, now: u64) -> Result<Vec<ThreatFeed>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, url, enabled, refresh_mins, last_fetch_at, last_count, last_error
             FROM threat_feeds
             WHERE enabled = 1 AND (last_fetch_at IS NULL OR last_fetch_at + refresh_mins * 60 <= ?1)
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([now as i64], map_feed_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn create_feed(&self, input: &ThreatFeedInput) -> Result<ThreatFeed> {
        let (name, url, refresh_mins) = validate_feed_input(input)?;
        self.conn.execute(
            "INSERT INTO threat_feeds(name, url, enabled, refresh_mins)
             VALUES(?1, ?2, ?3, ?4)",
            params![name, url, if input.enabled { 1i64 } else { 0i64 }, refresh_mins as i64],
        )?;
        let id = self.conn.last_insert_rowid();
        self.get_feed(id)?
            .ok_or_else(|| anyhow!("failed to load newly created feed"))
    }

    pub fn update_feed(&self, id: i64, input: &ThreatFeedInput) -> Result<Option<ThreatFeed>> {
        let (name, url, refresh_mins) = validate_feed_input(input)?;
        let changed = self.conn.execute(
            "UPDATE threat_feeds SET name = ?1, url = ?2, enabled = ?3, refresh_mins = ?4 WHERE id = ?5",
            params![name, url, if input.enabled { 1i64 } else { 0i64 }, refresh_mins as i64, id],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        self.get_feed(id)
    }

    pub fn delete_feed(&self, id: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute("DELETE FROM threat_feeds WHERE id = ?1", [id])?;
        if changed > 0 {
            let source = format!("feed:{id}");
            let removed = tx.execute(
                "DELETE FROM global_lists WHERE source = ?1",
                [source],
            )?;
            if removed > 0 {
                let next = self.lists_revision()?.saturating_add(1);
                tx.execute(
                    "UPDATE meta SET value = ?1 WHERE key = 'lists_revision'",
                    [next.to_string()],
                )?;
            }
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    pub fn apply_feed_ips(&self, feed_id: i64, ips: &[String], now: u64) -> Result<usize> {
        let Some(feed) = self.get_feed(feed_id)? else {
            bail!("threat feed {feed_id} not found");
        };
        let tx = self.conn.unchecked_transaction()?;
        let allowed = load_allow_networks_in_tx(&tx, "global")?;
        let source = format!("feed:{feed_id}");
        let comment = format!("Фид: {}", truncate(&feed.name, 120));
        let ttl = feed.refresh_mins.saturating_mul(60).saturating_mul(2).max(86_400);
        let expires = now.saturating_add(ttl) as i64;

        let mut old_addrs = BTreeSet::new();
        let mut renewed = false;
        {
            let mut stmt = tx.prepare(
                "SELECT address,expires FROM global_lists WHERE allow = 0 AND scope = 'global' AND source = ?1",
            )?;
            let rows = stmt.query_map([&source], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
            })?;
            for r in rows {
                let (addr, previous) = r?;
                renewed |= previous != Some(expires);
                old_addrs.insert(addr);
            }
        }

        let mut desired_addrs = BTreeSet::new();
        for raw in ips {
            let Ok(canonical) = validate_deny_entry(raw) else {
                continue;
            };
            let Ok(net) = canonical.parse::<Network>() else {
                continue;
            };
            if is_special_or_private_network(net) {
                continue;
            }
            if allowed.iter().any(|allow_net| allow_net.overlaps(&net)) {
                continue;
            }
            desired_addrs.insert(canonical);
        }

        let mut changed = false;
        {
            let mut del = tx.prepare(
                "DELETE FROM global_lists WHERE allow = 0 AND scope = 'global' AND source = ?1 AND address = ?2",
            )?;
            for addr in old_addrs.difference(&desired_addrs) {
                changed |= del.execute(params![&source, addr])? > 0;
            }
        }

        let mut applied_count = 0usize;
        {
            let mut upsert = tx.prepare(
                "INSERT INTO global_lists(allow, address, scope, expires, source, comment, created_at)
                 VALUES(0, ?1, 'global', ?2, ?3, ?4, ?5)
                 ON CONFLICT(allow, address, scope) DO UPDATE SET
                    expires = excluded.expires,
                    comment = excluded.comment
                 WHERE global_lists.source = excluded.source",
            )?;
            for addr in &desired_addrs {
                let n = upsert.execute(params![addr, expires, &source, &comment, now as i64])?;
                if n > 0 {
                    applied_count += 1;
                    if !old_addrs.contains(addr) {
                        changed = true;
                    }
                }
            }
        }

        tx.execute(
            "UPDATE threat_feeds SET last_fetch_at = ?1, last_count = ?2, last_error = NULL WHERE id = ?3",
            params![now as i64, applied_count as i64, feed_id],
        )?;

        if changed || renewed {
            let next = self.lists_revision()?.saturating_add(1);
            tx.execute(
                "UPDATE meta SET value = ?1 WHERE key = 'lists_revision'",
                [next.to_string()],
            )?;
        }

        tx.commit()?;
        Ok(applied_count)
    }

    pub fn record_feed_error(&self, feed_id: i64, error: &str, now: u64) -> Result<()> {
        let clean_err = truncate(error.trim(), 512);
        self.conn.execute(
            "UPDATE threat_feeds SET last_fetch_at = ?1, last_error = ?2 WHERE id = ?3",
            params![now as i64, clean_err, feed_id],
        )?;
        Ok(())
    }
}

// --- Internal Row Mappers & Tx Helpers ---

fn map_agent_row(r: &rusqlite::Row<'_>, now: u64) -> rusqlite::Result<AgentView> {
    let status_raw: String = r.get(11)?;
    let mut status: serde_json::Value = serde_json::from_str(&status_raw).unwrap_or_default();
    // Existing databases contain just the protocol array.
    let enforcement = serde_json::from_value(status["enforcement"].clone()).ok();
    let ban_status = serde_json::from_value(status["ban_status"].clone()).ok();
    let updater = serde_json::from_value(status["updater"].clone()).ok();
    let ticket: Option<u64> = r.get(16)?;
    let profile_confirmed = ticket.is_some() && ticket == status["policy_revision"].as_u64();
    let protocols = if status.is_array() {
        status
    } else {
        status["protocols"].take()
    };
    let last_seen_at: Option<u64> = r.get::<_, Option<i64>>(12)?.map(|v| v as u64);
    let online = last_seen_at.is_some_and(|ts| now.saturating_sub(ts) <= ONLINE_WINDOW_SECS);
    Ok(AgentView {
        enforcement,
        id: r.get(0)?,
        name: r.get(1)?,
        hostname: r.get(2)?,
        os_version: r.get(3)?,
        agent_version: r.get(4)?,
        group_name: r.get(5)?,
        profile_id: r.get(6)?,
        profile_name: r.get(7)?,
        mode: r.get(8)?,
        desired_count: r.get::<_, i64>(9)?.max(0) as u64,
        uptime_secs: r.get::<_, i64>(10)?.max(0) as u64,
        protocols,
        ban_status,
        published_bans: r.get(14)?,
        profile_revision: r.get(15)?,
        profile_confirmed,
        updater,
        update_requested_at: r.get(17)?,
        last_seen_at,
        online,
        created_at: r.get::<_, i64>(13)? as u64,
        firewall_enabled: r.get::<_, Option<i64>>(18)?.map(|v| v != 0),
    })
}

fn map_feed_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ThreatFeed> {
    Ok(ThreatFeed {
        id: r.get(0)?,
        name: r.get(1)?,
        url: r.get(2)?,
        enabled: r.get::<_, i64>(3)? != 0,
        refresh_mins: r.get::<_, i64>(4)?.max(5) as u64,
        last_fetch_at: r.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        last_count: r.get(6)?,
        last_error: r.get(7)?,
    })
}

fn load_settings_in_tx(tx: &Connection) -> Result<ServerSettings> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT value FROM server_settings WHERE key = 'settings'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(serde_json::from_str(&json).unwrap_or_default()),
        None => Ok(ServerSettings::default()),
    }
}

fn load_circuit_breaker_in_tx(tx: &Connection) -> Result<CircuitBreakerState> {
    let raw: Option<String> = tx
        .query_row(
            "SELECT value FROM server_settings WHERE key = 'circuit_breaker'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    match raw {
        Some(json) => Ok(serde_json::from_str(&json).unwrap_or_default()),
        None => Ok(CircuitBreakerState::default()),
    }
}

fn save_circuit_breaker_in_tx(tx: &Connection, state: &CircuitBreakerState) -> Result<()> {
    let json = serde_json::to_string(state)?;
    tx.execute(
        "INSERT INTO server_settings(key, value) VALUES('circuit_breaker', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [json],
    )?;
    Ok(())
}

fn normalize_profile_protocols(raw: Vec<PolicyProtocol>) -> Vec<PolicyProtocol> {
    let mut by_index: BTreeMap<usize, PolicyProtocol> = default_protocols()
        .into_iter()
        .map(|p| (p.index, p))
        .collect();
    for item in raw {
        if item.index < Protocol::ALL.len() {
            by_index.insert(item.index, item);
        }
    }
    by_index.into_values().collect()
}

fn map_profile_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PolicyProfileView> {
    let raw_proto: String = r.get(6)?;
    let protocols = serde_json::from_str::<Vec<PolicyProtocol>>(&raw_proto)
        .map(normalize_profile_protocols)
        .unwrap_or_else(|_| default_protocols());
    Ok(PolicyProfileView {
        id: r.get(0)?,
        name: r.get(1)?,
        mode: r.get(2)?,
        poll_secs: r.get::<_, i64>(3)?.max(1) as u64,
        retention_secs: r.get::<_, i64>(4)?.max(1) as u64,
        share_bans: r.get::<_, i64>(5)? != 0,
        protocols,
        revision: r.get::<_, i64>(7)?.max(1) as u64,
        updated_at: r.get::<_, i64>(8)? as u64,
        agent_count: r.get(9)?,
        protection: r.get::<_, Option<String>>(10)?
            .map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(10, rusqlite::types::Type::Text, Box::new(e)))?,
    })
}

fn map_event_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<EventRow> {
    let ip: String = r.get(4)?;
    Ok(EventRow {
        local: ip.parse().map(is_private_or_special).unwrap_or(true),
        username: r.get(8)?,
        id: r.get(0)?,
        agent_id: r.get(1)?,
        agent_name: r.get(2)?,
        at: r.get::<_, i64>(3)? as u64,
        ip,
        protocol: r.get(5)?,
        decision: r.get(6)?,
        until_at: r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
    })
}

fn load_profile_in_tx(tx: &Connection, id: i64) -> Result<Option<PolicyProfileView>> {
    tx.query_row(
        "SELECT id, name, mode, poll_secs, retention_secs,
                share_bans, protocols_json, revision, updated_at, 0, protection_json
         FROM policy_profiles WHERE id = ?1",
        [id],
        map_profile_row,
    )
    .optional()
    .map_err(Into::into)
}

fn load_allow_networks_in_tx(tx: &Connection, group_name: &str) -> Result<Vec<Network>> {
    let mut stmt = tx.prepare(
        "SELECT address FROM global_lists
         WHERE allow = 1 AND (scope = 'global' OR scope = ?1)",
    )?;
    let rows = stmt.query_map([group_name], |r| r.get::<_, String>(0))?;
    let mut nets = Vec::new();
    for addr in rows.flatten() {
        if let Ok(net) = addr.parse::<Network>() {
            nets.push(net);
        }
    }
    Ok(nets)
}

fn reconcile_shared_bans(
    tx: &Connection,
    agent: &AgentAuthRow,
    req: &AgentSyncRequest,
    scope: &str,
    now: u64,
) -> Result<bool> {
    let page = req.ban_page.as_ref();
    if let Some(p) = page {
        ensure!(
            req.shared_bans.len() + p.manual.len() <= MAX_SYNC_BATCH,
            "ban page too large"
        );
        ensure!(
            !matches!((p.after, p.through), (Some(a), Some(b)) if a >= b),
            "invalid ban interval"
        );
    } else if req.shared_bans.is_empty() {
        return Ok(false);
    }

    let in_range = |ip: IpAddr| {
        page.is_none_or(|p| p.after.is_none_or(|a| ip > a) && p.through.is_none_or(|b| ip <= b))
    };
    let allowed = load_allow_networks_in_tx(tx, &agent.group_name)?;
    let source = format!("shared:{}", truncate(
        if agent.name.is_empty() { &req.hostname } else { &agent.name }, 48));
    let mut incoming: BTreeMap<String, (Option<u64>, String, bool)> = BTreeMap::new();
    let auto = req.shared_bans.iter().map(|b| {
        (
            b.ip.as_str(),
            Some(b.until),
            format!("Автобан ({})", truncate(&b.protocol, 32)),
            true,
        )
    });
    let manual = page
        .into_iter()
        .flat_map(|p| &p.manual)
        .map(|(ip, until)| (ip.as_str(), *until, "Ручная блокировка".to_owned(), false));
    for (raw, until, comment, is_auto) in auto.chain(manual) {
        if until.is_some_and(|t| t <= now || t > i64::MAX as u64) {
            continue;
        }
        let Ok(address) = validate_deny_address(raw) else {
            continue;
        };
        let ip = address.parse::<IpAddr>()?;
        ensure!(in_range(ip), "IP outside submitted ban interval");
        if !allowed.iter().any(|net| net.contains(ip)) {
            incoming.insert(address, (until, comment, is_auto));
        }
    }

    let mut changed = false;
    // A failed backend may have lost acknowledgements. A partial page is
    // not evidence of operator-requested removals. Expiry is still enforced.
    let incomplete = req.enforcement.as_ref().is_some_and(|r| {
        r.applied < req.desired_count
            || matches!(r.backend, guard_core::sync_lists::Backend::Unavailable)
    });
    if page.is_some() && !incomplete {
        let mut old = tx.prepare("SELECT address FROM global_lists WHERE scope=?1")?;
        let mut remove = tx.prepare("DELETE FROM global_lists WHERE scope=?1 AND address=?2")?;
        for entry in old.query_map([scope], |r| r.get::<_, String>(0))? {
            let addr = entry?;
            if !incoming.contains_key(&addr) && in_range(addr.parse()?) {
                changed |= remove.execute(params![scope, addr])? > 0;
            }
        }
    }

    let settings = load_settings_in_tx(tx)?;
    let mut cb = load_circuit_breaker_in_tx(tx)?;
    let has_auto = incoming.values().any(|(_, _, is_auto)| *is_auto);

    let mut existing_in_scope = HashSet::new();
    let mut recent_auto_bans: i64 = 0;
    if has_auto {
        let mut stmt = tx.prepare("SELECT address FROM global_lists WHERE allow=0 AND scope=?1")?;
        for row in stmt.query_map([scope], |r| r.get::<_, String>(0))? {
            existing_in_scope.insert(row?);
        }
        if !cb.tripped && settings.circuit_breaker_limit_per_min > 0 {
            let cutoff = now.saturating_sub(60) as i64;
            recent_auto_bans = tx.query_row(
                "SELECT COUNT(*) FROM global_lists
                 WHERE allow = 0 AND scope GLOB '@agent:*' AND source LIKE 'shared:%' AND created_at >= ?1",
                [cutoff],
                |r| r.get(0),
            )?;
        }
    }

    let mut upsert = tx.prepare(
        "INSERT INTO global_lists(allow,address,scope,expires,source,comment,created_at)
         VALUES(0,?1,?2,?3,?4,?5,?6)
         ON CONFLICT(allow,address,scope) DO UPDATE SET
            expires=excluded.expires, source=excluded.source, comment=excluded.comment
         WHERE (global_lists.expires IS NOT excluded.expires OR
                global_lists.source != excluded.source OR
                (global_lists.comment != excluded.comment AND
                 instr(global_lists.comment, excluded.comment || ' (эскалация:') != 1))
           AND (?7 OR global_lists.expires < excluded.expires)",
    )?;
    let mut count_agents_stmt = tx.prepare(
        "SELECT COUNT(DISTINCT scope) FROM global_lists
         WHERE allow = 0 AND address = ?1 AND scope GLOB '@agent:*'
           AND (expires IS NULL OR expires > ?2)",
    )?;
    let mut escalate_stmt = tx.prepare(
        "UPDATE global_lists
         SET expires = CASE WHEN expires IS NULL THEN NULL WHEN expires < ?1 THEN ?1 ELSE expires END,
             comment = CASE
                 WHEN instr(comment, '(эскалация:') > 0 THEN substr(comment, 1, instr(comment, '(эскалация:') - 1) || ?2
                 ELSE comment || ' ' || ?2
             END
         WHERE allow = 0 AND address = ?3 AND scope GLOB '@agent:*'
           AND (expires IS NULL OR expires > ?4)
           AND ( (expires IS NOT NULL AND expires < ?5) OR comment NOT LIKE '%' || ?2 || '%' )",
    )?;

    let mut newly_added_auto: i64 = 0;
    for (address, (until, comment, is_auto)) in incoming {
        let already_exists = existing_in_scope.contains(&address);
        if is_auto && !already_exists {
            if cb.tripped {
                continue;
            }
            if settings.circuit_breaker_limit_per_min > 0
                && recent_auto_bans + newly_added_auto >= settings.circuit_breaker_limit_per_min as i64
            {
                cb.tripped = true;
                cb.tripped_at = Some(now);
                cb.reason = Some(format!(
                    "Превышен лимит глобальных автобанов: {} за 60 сек (лимит {})",
                    recent_auto_bans + newly_added_auto,
                    settings.circuit_breaker_limit_per_min
                ));
                save_circuit_breaker_in_tx(tx, &cb)?;
                continue;
            }
        }

        let affected = upsert.execute(params![
            &address,
            scope,
            until,
            &source,
            &comment,
            now,
            page.is_some()
        ])?;
        if affected > 0 {
            changed = true;
            if is_auto && !already_exists {
                newly_added_auto += 1;
                existing_in_scope.insert(address.clone());
            }
        }

        if is_auto
            && settings.cloud_escalation_min_agents > 0
            && settings.cloud_escalation_ban_secs > 0
        {
            let distinct_agents: i64 =
                count_agents_stmt.query_row(params![&address, now as i64], |r| r.get(0))?;
            if distinct_agents >= settings.cloud_escalation_min_agents as i64 {
                let escalated_until = now.saturating_add(settings.cloud_escalation_ban_secs);
                let threshold_until = escalated_until.saturating_sub(3600);
                let esc_note = format!("(эскалация: {distinct_agents} серв.)");
                let esc_updated = escalate_stmt.execute(params![
                    escalated_until as i64,
                    &esc_note,
                    &address,
                    now as i64,
                    threshold_until as i64
                ])?;
                changed |= esc_updated > 0;
            }
        }
    }
    Ok(changed)
}

fn load_effective_lists_in_tx(
    tx: &Connection,
    group_name: &str,
    own_scope: &str,
) -> Result<AgentListsPayload> {
    let mut stmt = tx.prepare(
        "SELECT allow, address, expires
         FROM global_lists
         WHERE scope = 'global' OR scope = ?1 OR (scope GLOB '@agent:*' AND scope != ?2)
         ORDER BY allow DESC, address ASC",
    )?;
    let mut allow_set = BTreeSet::new();
    let mut deny: BTreeMap<String, Option<u64>> = BTreeMap::new();
    let mut deny_networks: BTreeMap<String, Option<u64>> = BTreeMap::new();
    let mut rows = stmt.query([group_name, own_scope])?;
    while let Some(row) = rows.next()? {
        let is_allow = row.get::<_, i64>(0)? != 0;
        let addr: String = row.get(1)?;
        let exp: Option<u64> = row.get::<_, Option<i64>>(2)?.map(|v| v as u64);
        if is_allow {
            allow_set.insert(addr);
        } else {
            // Keep historical entries visible/removable, but never distribute unsafe denies.
            if !addr.parse::<Network>().is_ok_and(|net| !net.unsafe_for_global_deny()) {
                continue;
            }
            let target = if addr.contains('/') {
                &mut deny_networks
            } else {
                &mut deny
            };
            target
                .entry(addr)
                .and_modify(|existing| match (*existing, exp) {
                    (None, _) | (_, None) => *existing = None,
                    (Some(a), Some(b)) => *existing = Some(a.max(b)),
                })
                .or_insert(exp);
        }
    }
    Ok(AgentListsPayload {
        allow: allow_set.into_iter().collect(),
        deny,
        deny_networks,
    })
}

// --- Validation Helpers ---

pub fn validate_http_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 1024,
        "URL должен содержать от 1 до 1024 символов"
    );
    ensure!(
        trimmed.starts_with("http://") || trimmed.starts_with("https://"),
        "URL должен начинаться с http:// или https://"
    );
    ensure!(
        !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()),
        "URL не должен содержать пробелы или управляющие символы"
    );
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or("");
    let host = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    ensure!(!host.is_empty(), "URL должен содержать имя хоста");
    Ok(trimmed.to_string())
}

fn validate_settings(s: &ServerSettings) -> Result<()> {
    if !s.webhook_url.trim().is_empty() {
        validate_http_url(&s.webhook_url)?;
    }
    ensure!(
        s.telegram_bot_token.len() <= 256
            && !s
                .telegram_bot_token
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "Некорректный токен Telegram-бота"
    );
    ensure!(
        s.telegram_chat_id.len() <= 128
            && !s
                .telegram_chat_id
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "Некорректный Chat ID Telegram"
    );
    ensure!(
        s.offline_alert_mins <= 10_080,
        "offline_alert_mins не может превышать 10080 (7 дней)"
    );
    ensure!(
        s.spike_threshold_per_min <= 100_000,
        "spike_threshold_per_min не может превышать 100000"
    );
    ensure!(
        s.cloud_escalation_min_agents <= 1000,
        "cloud_escalation_min_agents не может превышать 1000"
    );
    ensure!(
        s.cloud_escalation_ban_secs <= 315_360_000,
        "cloud_escalation_ban_secs не может превышать 10 лет"
    );
    ensure!(
        s.circuit_breaker_limit_per_min <= 100_000,
        "circuit_breaker_limit_per_min не может превышать 100000"
    );
    Ok(())
}

fn validate_feed_input(input: &ThreatFeedInput) -> Result<(String, String, u64)> {
    let name = input.name.trim();
    ensure!(
        !name.is_empty() && name.chars().count() <= 80,
        "Название фида должно содержать от 1 до 80 символов"
    );
    let url = validate_http_url(&input.url)?;
    ensure!(
        (5..=10_080).contains(&input.refresh_mins),
        "Интервал обновления фида должен быть от 5 до 10080 минут"
    );
    Ok((name.to_string(), url, input.refresh_mins))
}

pub fn is_private_or_special(ip: IpAddr) -> bool {
    Network::from_ip(ip).unsafe_for_global_deny()
}

pub fn is_special_or_private_network(net: Network) -> bool {
    net.unsafe_for_global_deny()
}

pub fn parse_feed_ips(body: &str, max_ips: usize) -> Vec<String> {
    let cap = max_ips.min(100_000);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in body.lines() {
        if out.len() >= cap {
            break;
        }
        let no_comment = line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if no_comment.is_empty() {
            continue;
        }
        let token = no_comment.split_whitespace().next().unwrap_or("");
        if token.is_empty() {
            continue;
        }
        let Ok(net) = token.parse::<Network>() else {
            continue;
        };
        if is_special_or_private_network(net) {
            continue;
        }
        let s = net.to_string();
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

pub fn validate_allow_address(value: &str) -> Result<String> {
    let net = value
        .trim()
        .parse::<Network>()
        .map_err(|e| anyhow!("invalid allow CIDR/IP '{}': {e}", value.trim()))?;
    Ok(net.to_string())
}

pub fn validate_deny_address(value: &str) -> Result<String> {
    let parsed: IpAddr = value
        .trim()
        .parse()
        .map_err(|_| anyhow!("invalid deny IP address '{}'", value.trim()))?;
    let ip = normalize(parsed);
    ensure!(
        !is_private_or_special(ip),
        "forbidden deny address (private/special): {ip}"
    );
    Ok(ip.to_string())
}

pub fn validate_deny_entry(value: &str) -> Result<String> {
    let net = value
        .trim()
        .parse::<Network>()
        .map_err(|e| anyhow!("invalid deny IP/CIDR '{}': {e}", value.trim()))?;
    if net.is_host() {
        validate_deny_address(&net.base().to_string())
    } else {
        ensure!(
            !is_special_or_private_network(net),
            "forbidden deny CIDR subnet (too broad or private/special): {net}"
        );
        Ok(net.to_string())
    }
}

pub fn validate_scope(scope: &str) -> Result<String> {
    let s = scope.trim();
    if s.is_empty() {
        return Ok("global".to_string());
    }
    ensure!(s.len() <= 64, "scope too long (max 64 chars)");
    ensure!(
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "scope may only contain ASCII letters, digits, '-', '_', '.'"
    );
    Ok(s.to_string())
}

fn validate_agent_name(name: &str) -> Result<String> {
    let s = name.trim();
    ensure!(!s.is_empty() && s.chars().count() <= 80, "Имя сервера должно содержать от 1 до 80 символов");
    Ok(s.to_string())
}

fn validate_group_name(group: &str) -> Result<String> {
    let s = group.trim();
    if s.is_empty() {
        return Ok("default".to_string());
    }
    ensure!(s.len() <= 64, "group name too long (max 64 chars)");
    ensure!(
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "group name may only contain ASCII letters, digits, '-', '_', '.'"
    );
    Ok(s.to_string())
}

struct ValidatedProfile {
    name: String,
    mode: String,
    poll_secs: u64,
    retention_secs: u64,
    share_bans: bool,
    protocols: Vec<PolicyProtocol>,
}

fn validate_profile_input(input: &ProfileInput) -> Result<ValidatedProfile> {
    if let Some(protection) = &input.protection {
        protection.validate().map_err(anyhow::Error::msg)?;
    }
    let name = input.name.trim();
    ensure!(
        !name.is_empty() && name.len() <= 80,
        "profile name must be 1..=80 chars"
    );
    let mode = match input.mode.trim().to_ascii_lowercase().as_str() {
        "observe" => "observe".to_string(),
        "enforce" => "enforce".to_string(),
        "cleanup" => "cleanup".to_string(),
        other => bail!("invalid firewall mode '{other}': expected observe, enforce, or cleanup"),
    };
    ensure!(
        (1..=60).contains(&input.poll_secs),
        "poll_secs must be between 1 and 60"
    );

    let mut by_index: BTreeMap<usize, PolicyProtocol> = default_protocols()
        .into_iter()
        .map(|p| (p.index, p))
        .collect();
    let mut seen = BTreeSet::new();
    for raw in &input.protocols {
        ensure!(
            raw.index < Protocol::ALL.len(),
            "protocol index {} out of range (0..{})",
            raw.index,
            Protocol::ALL.len()
        );
        ensure!(
            seen.insert(raw.index),
            "duplicate protocol index {}",
            raw.index
        );
        let mut clean = raw.clone();
        clean.path = clean
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        clean.pattern = clean
            .pattern
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        validate_protocol(&clean)?;
        by_index.insert(clean.index, clean);
    }

    let retention_secs = guard_core::effective_retention(
        input.retention_secs,
        by_index.values().filter(|p| p.enabled).map(|p| (p.window, p.duration)),
    )
    .map_err(anyhow::Error::msg)?;

    Ok(ValidatedProfile {
        name: name.to_string(),
        mode,
        poll_secs: input.poll_secs,
        retention_secs,
        share_bans: input.share_bans,
        protocols: by_index.into_values().collect(),
    })
}

fn validate_protocol(p: &PolicyProtocol) -> Result<()> {
    let proto = Protocol::ALL[p.index];
    Rule::new(p.threshold, p.window, p.duration)
        .map_err(|e| anyhow!("{proto:?}: {e}"))?;

    let opt = &p.options;
    let paths = p.path.iter().chain(opt.paths.iter().flatten());
    let path_count = paths.clone().count();
    ensure!(path_count <= 32 && paths.into_iter().all(|path| guard_core::windows_local_path(path.trim())),
        "{proto:?}: укажите до 32 локальных путей Windows");
    ensure!(opt.ports.as_ref().is_none_or(|v| v.len() <= 16 && !v.contains(&0)),
        "{proto:?}: укажите до 16 портов от 1 до 65535");
    ensure!(opt.exclusions.as_ref().is_none_or(|v| v.len() <= 128 &&
        v.iter().all(|s| s.trim().parse::<Network>().is_ok())),
        "{proto:?}: проверьте исключения IP и CIDR (до 128 записей)");
    ensure!(opt.server_type.as_ref().is_none_or(|v| v.len() <= 64 && !v.chars().any(char::is_control)),
        "{proto:?}: неверный тип сервера");
    let monitor = opt.monitor_mode.as_deref().unwrap_or("logs");
    ensure!(matches!(monitor, "logs" | "traffic" | "both")
        && (monitor == "logs" || matches!(p.index, 0..=5 | 8 | 11))
        && !(proto == Protocol::Rdp && monitor == "traffic")
        && opt.traffic_method.as_deref().is_none_or(|m| matches!(m, "npcap" | "raw_sockets")),
        "{proto:?}: недоступный способ мониторинга");
    if let Some(ref pattern) = p.pattern {
        ensure!(
            pattern.len() <= 1024 && path_count > 0,
            "{proto:?}: pattern requires a log path and at most 1024 bytes"
        );
        let re = regex::RegexBuilder::new(pattern)
            .size_limit(1024 * 1024)
            .build()
            .map_err(|e| anyhow!("{proto:?}: invalid regex: {e}"))?;
        ensure!(
            re.capture_names().flatten().any(|n| n == "ip"),
            "{proto:?}: regex must contain a named (?P<ip>...) capture group"
        );
    }
    if p.enabled && monitor != "traffic" {
        use Protocol::*;
        if path_count == 0 && !matches!(proto, Rdp | MsSql | MySql | OpenSsh | MsVpn | Smb) {
            bail!("{proto:?}: log file path is required when enabled");
        }
        if (proto == WebForms || (matches!(proto, Rdp | MsVpn | Smb) && path_count > 0))
            && p.pattern.is_none()
        {
            bail!("{proto:?}: regex with (?P<ip>...) is required");
        }
    }
    Ok(())
}

pub fn default_protocols() -> Vec<PolicyProtocol> {
    Protocol::ALL
        .iter()
        .enumerate()
        .map(|(index, proto)| {
            use Protocol::*;
            let (enabled, path, pattern) = match proto {
                Rdp => (true, None, None),
                Ftp => (
                    false,
                    Some(r"C:\inetpub\logs\LogFiles\FTPSVC1\u_ex{yyMMdd}.log".into()),
                    None,
                ),
                Http => (
                    false,
                    Some(r"C:\inetpub\logs\LogFiles\W3SVC1\u_ex{yyMMdd}.log".into()),
                    None,
                ),
                Imap => (false, Some(r"C:\Logs\dovecot.log".into()), None),
                Pop3 => (false, Some(r"C:\Logs\dovecot.log".into()), None),
                Smtp => (false, Some(r"C:\Logs\postfix.log".into()), None),
                MySql => (false, None, None),
                MsSql => (false, None, None),
                Sip => (false, Some(r"C:\Logs\asterisk-security.log".into()), None),
                OpenSsh => (false, None, None),
                WebForms => (
                    false,
                    Some(r"C:\Logs\application-auth.log".into()),
                    Some(r"^FAIL (?P<ip>\S+)$".into()),
                ),
                RdWebAccess => (
                    false,
                    Some(r"C:\inetpub\logs\LogFiles\W3SVC2\u_ex{yyMMdd}.log".into()),
                    None,
                ),
                MsVpn => (false, None, None),
                Smb => (false, None, None),
            };
            let threshold = if *proto == Smb { 5 } else { 3 };
            PolicyProtocol {
                index,
                enabled,
                threshold,
                window: 300,
                duration: 3600,
                path,
                pattern,
                options: ProtocolOptions::default(),
            }
        })
        .collect()
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_denies_never_reach_local_ranges() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        for raw in ["192.168.90.1", "::ffff:192.168.90.1", "10.1.1.4", "172.20.0.1",
                    "100.64.10.1", "fe80::1", "fd00::7", "169.254.10.1"] {
            assert!(db.add_global_list(false, raw, None, "global", "manual", "", 100).is_err());
            assert!(validate_deny_entry(raw).is_err());
        }
        assert!(validate_deny_entry("192.168.0.0/15").is_err());
        db.add_global_list(true, "192.168.90.0/24", None, "global", "manual", "", 100)?;
        db.conn.execute(
            "INSERT INTO global_lists(allow,address,scope,source,comment,created_at)
             VALUES(0,'192.168.90.1','global','manual','legacy',100)", [],
        )?;
        let lists = load_effective_lists_in_tx(&db.conn, "default", "@agent:1")?;
        assert!(lists.deny.is_empty());
        assert_eq!(lists.allow, ["192.168.90.0/24"]);
        Ok(())
    }

    #[test]
    fn pages_large_lists_and_clamps_after_deletion() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        db.conn.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10001)
            INSERT INTO global_lists(allow,address,scope,created_at)
            SELECT 0,'10.0.'||(i/256)||'.'||(i%256),'global',1 FROM n;
            INSERT INTO global_lists(allow,address,scope,created_at) VALUES(0,'10.0.0.1','office',2);")?;
        let first = db.list_page(10, false, "", 1, 50)?;
        assert_eq!(first.total, 10002);
        assert_eq!(first.items.len(), 50);
        assert_eq!(first.items[0].id, 10002);
        assert_eq!(db.list_page(10, false, "", 2, 50)?.items[0].id, 9952);
        assert_eq!(db.list_sources("10.0.0.1", 10)?.len(), 2);
        let last = db.list_page(10, false, "", u64::MAX, 50)?;
        assert_eq!(last.items.len(), 2);
        for item in last.items { db.delete_global_list(item.id)?; }
        assert_eq!(db.list_page(10, false, "", 201, 50)?.page, 200);
        assert_eq!(db.list_page(10, false, "OFFICE", 1, 50)?.total, 1);
        assert_eq!(db.list_page(10, false, "%", 1, 50)?.total, 0);
        Ok(())
    }

    #[test]
    fn seeds_default_profile_and_validates_lists() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let profiles = db.list_profiles()?;
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "Windows Default");
        assert_eq!(profiles[0].mode, "enforce");
        assert!(profiles[0].share_bans);
        assert_eq!(profiles[0].protocols.len(), 14);
        assert!(profiles[0].protocols[0].enabled);
        assert!(!profiles[0].protocols[13].enabled);
        assert_eq!(profiles[0].protocols[13].threshold, 5);

        let now = 1_700_000_000;
        let (allow_item, rev1) =
            db.add_global_list(true, "192.0.2.44/24", None, "global", "manual", "office", now)?;
        assert_eq!(allow_item.address, "192.0.2.0/24");
        assert!(rev1 > 1);

        let (deny_item, rev2) = db.add_global_list(
            false,
            "::ffff:198.51.100.7",
            Some(3600),
            "global",
            "manual",
            "brute",
            now,
        )?;
        assert_eq!(deny_item.address, "198.51.100.7");
        assert_eq!(deny_item.expires, Some(now + 3600));
        assert!(rev2 > rev1);

        // Forbidden deny addresses must be rejected
        assert!(
            db.add_global_list(false, "127.0.0.1", None, "global", "manual", "", now)
                .is_err()
        );
        assert!(
            db.add_global_list(false, "::1", None, "global", "manual", "", now)
                .is_err()
        );
        assert!(
            db.add_global_list(false, "0.0.0.0", None, "global", "manual", "", now)
                .is_err()
        );
        assert!(
            db.add_global_list(false, "224.0.0.1", None, "global", "manual", "", now)
                .is_err()
        );
        // Allow entry with expiry must be rejected
        assert!(
            db.add_global_list(true, "10.0.0.0/8", Some(60), "global", "manual", "", now)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn updates_only_target_capable_devices_and_require_matching_receipts() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let (a, ta) = db.create_agent("A", "g", None, 1)?;
        let (b, tb) = db.create_agent("B", "g", None, 1)?;
        let (_old, old) = db.create_agent("Old", "g", None, 1)?;
        let sync = |token: &str, report: Option<guard_core::UpdateReport>| -> Result<_> {
            let req = serde_json::from_value(serde_json::json!({
                "agent_version":"0.4.11","updater":report
            }))?;
            db.process_agent_sync(&db.find_agent_by_token(token)?.unwrap(), &req, 2)
        };
        let report = guard_core::UpdateReport::default();
        for token in [&ta, &tb] {
            assert_eq!(sync(token, Some(report.clone()))?.update_job, None);
        }
        assert!(db.queue_updates(Some(99), 3).is_err());
        assert_eq!(db.queue_updates(Some(a.id), 300)?, (1,0,0));
        assert_eq!(sync(&tb, Some(report.clone()))?.update_job, None);
        let job = sync(&ta, Some(report.clone()))?.update_job.unwrap();
        assert_eq!(db.queue_updates(None, 301)?, (1,1,1));
        assert_eq!(sync(&old, None)?.update_job, None);
        let mut done = guard_core::UpdateReport {
            phase: guard_core::UpdatePhase::Updated,
            target: Some("0.4.12".into()), job: Some(job.clone()), ..report.clone()
        };
        assert_eq!(sync(&ta, Some(done.clone()))?.update_job.as_ref(), Some(&job));
        done.target = Some("0.4.11".into());
        assert_ne!(sync(&tb, Some(done.clone()))?.update_job, done.job);
        assert!(sync(&ta, Some(done))?.update_job.is_none());
        assert!(db.get_agent(a.id, 305)?.unwrap().update_requested_at.is_none());
        assert_eq!(db.get_agent(b.id, 305)?.unwrap().update_requested_at, Some(301));
        db.rotate_agent_token(b.id, 306)?;
        assert!(db.get_agent(b.id, 307)?.unwrap().update_requested_at.is_none());
        Ok(())
    }

    #[test]
    fn changing_profiles_and_reapplying_waits_for_each_agent_ack() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let first = &db.list_profiles()?[0];
        let mut settings = ProfileInput {
            name: "Second".into(), mode: "enforce".into(), poll_secs: 5,
            retention_secs: 604800, share_bans: true, protection: None,
            protocols: default_protocols(),
        };
        let second = db.create_profile(&settings, 10)?;
        assert_eq!(first.revision, second.revision);
        let (a, token) = db.create_agent("", "default", Some(first.id), 10)?;
        let (b, _) = db.create_agent("B", "default", Some(second.id), 10)?;
        let sync = |rev: u64| -> Result<AgentSyncResponse> {
            let req = serde_json::from_value(serde_json::json!({
                "hostname": "A", "mode": "enforce", "policy_revision": rev
            }))?;
            db.process_agent_sync(&db.find_agent_by_token(&token)?.unwrap(), &req, 11)
        };
        let old = sync(0)?.policy_revision;
        assert_eq!(db.get_agent(a.id, 12)?.unwrap().name, "A");
        db.update_agent(a.id, "A", "default", Some(second.id), 13)?;
        let changed = sync(old)?;
        assert_eq!(changed.policy.unwrap().poll_secs, 5);
        assert_ne!(changed.policy_revision, old);
        assert!(sync(changed.policy_revision)?.policy.is_none());
        assert!(db.get_agent(a.id, 14)?.unwrap().profile_confirmed);
        assert!(db.reapply_profile(first.id, first.revision, Some(a.id)).is_err());
        assert!(db.reapply_profile(second.id, 99, None).is_err());
        assert_eq!(db.reapply_profile(second.id, 1, Some(b.id))?, 1);
        assert!(db.get_agent(a.id, 14)?.unwrap().profile_confirmed);
        assert_eq!(db.reapply_profile(second.id, 1, None)?, 2);
        assert!(!db.get_agent(a.id, 14)?.unwrap().profile_confirmed);
        let forced = sync(changed.policy_revision)?;
        assert!(forced.policy.is_some());
        assert_eq!(sync(changed.policy_revision)?.policy_revision, forced.policy_revision);
        assert!(sync(forced.policy_revision)?.policy.is_none());
        settings.poll_secs = 6;
        db.update_profile(second.id, &settings, 15)?;
        assert_eq!(sync(forced.policy_revision)?.policy.unwrap().poll_secs, 6);
        Ok(())
    }

    #[test]
    fn shared_bans_respect_allow_list_and_propagate() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000;

        // Create profile with share_bans = true
        let prof = db.create_profile(
            &ProfileInput {
                name: "Fleet Enforce".into(),
                mode: "enforce".into(),
                poll_secs: 2,
                retention_secs: 604800,
                share_bans: true,
                protection: None,
                protocols: default_protocols(),
            },
            now,
        )?;

        // Allow 203.0.113.0/24
        db.add_global_list(true, "203.0.113.0/24", None, "global", "manual", "trusted", now)?;

        let (agent_a, token_a) = db.create_agent("SRV-A", "prod", Some(prof.id), now)?;
        let (_agent_b, token_b) = db.create_agent("SRV-B", "prod", Some(prof.id), now)?;

        let auth_a = db.find_agent_by_token(&token_a)?.unwrap();
        let auth_b = db.find_agent_by_token(&token_b)?.unwrap();

        let mut request = AgentSyncRequest {
            enforcement: None,
            list_cursor: None,
            health: serde_json::Value::Null,
            updater: None,
            agent_name: agent_a.name,
            hostname: "SRV-A".into(),
            os_version: "Windows Server 2022".into(),
            agent_version: "0.1.0".into(),
            mode: "enforce".into(),
            desired_count: 1,
            uptime_secs: 120,
            lists_revision: 0,
            policy_revision: 0,
            protocols: serde_json::json!([]),
            recent_events: vec![AgentSyncEvent {
                username: None,
                seq: Some(1),
                at: now,
                ip: "198.51.100.99".into(),
                protocol: "rdp".into(),
                decision: "block".into(),
                until: Some(now + 3600),
            }],
            ban_page: None,
            ban_status: None,
            firewall_enabled: None,
            shared_bans: vec![
                // Should be ignored because covered by allow 203.0.113.0/24
                AgentSharedBan {
                    ip: "203.0.113.55".into(),
                    protocol: "rdp".into(),
                    until: now + 3600,
                },
                // Should be imported globally
                AgentSharedBan {
                    ip: "198.51.100.99".into(),
                    protocol: "rdp".into(),
                    until: now + 3600,
                },
            ],
        };
        for mode in ["observe", "cleanup", "invalid"] {
            request.mode = mode.into();
            let response = db.process_agent_sync(&auth_a, &request, now)?;
            assert!(!response.lists.unwrap().deny.contains_key("198.51.100.99"));
        }
        request.mode = "enforce".into();
        let private = db.create_profile(
            &ProfileInput {
                name: "Local only".into(),
                mode: "enforce".into(),
                poll_secs: 2,
                retention_secs: 604800,
                share_bans: false,
                protection: None,
                protocols: default_protocols(),
            },
            now,
        )?;
        let (_, token) = db.create_agent("LOCAL", "prod", Some(private.id), now)?;
        let local = db.find_agent_by_token(&token)?.unwrap();
        let response = db.process_agent_sync(&local, &request, now)?;
        assert!(!response.lists.unwrap().deny.contains_key("198.51.100.99"));
        let mut oversized = request.clone();
        oversized
            .shared_bans
            .resize(MAX_SYNC_BATCH, request.shared_bans[0].clone());
        oversized.shared_bans.push(AgentSharedBan {
            ip: "198.51.100.100".into(),
            protocol: "rdp".into(),
            until: now + 3600,
        });
        let legacy = db.process_agent_sync(&auth_a, &oversized, now)?;
        assert!(legacy.lists.unwrap().deny.contains_key("198.51.100.100"));
        let resp_a = db.process_agent_sync(&auth_a, &request, now)?;
        assert!(resp_a.ok);
        assert!(resp_a.policy.is_some());

        // Agent B syncs with lists_revision=0 and receives 198.51.100.99 (and NOT 203.0.113.55)
        let resp_b = db.process_agent_sync(
            &auth_b,
            &AgentSyncRequest {
                enforcement: None,
                list_cursor: None,
                health: serde_json::Value::Null,
                updater: None,
                agent_name: "SRV-B".into(),
                hostname: "SRV-B".into(),
                os_version: "Windows Server 2022".into(),
                agent_version: "0.1.0".into(),
                mode: "enforce".into(),
                desired_count: 0,
                uptime_secs: 50,
                lists_revision: 0,
                policy_revision: prof.revision,
                protocols: serde_json::json!([]),
                recent_events: vec![],
                ban_page: None,
                ban_status: None,
                firewall_enabled: None,
                shared_bans: vec![],
            },
            now + 5,
        )?;
        assert!(resp_b.policy.is_none()); // revision matched!
        let lists = resp_b.lists.expect("lists should be returned");
        assert!(lists.allow.contains(&"203.0.113.0/24".to_string()));
        assert_eq!(lists.deny.get("198.51.100.99"), Some(&Some(now + 3600)));
        assert!(!lists.deny.contains_key("203.0.113.55"));
        Ok(())
    }

    #[test]
    fn shared_pages_withdraw_only_the_covered_interval_and_expire() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000;
        let (a, token) = db.create_agent("A", "test", None, now)?;
        let sender = db.find_agent_by_token(&token)?.unwrap();
        let (_, token) = db.create_agent("B", "test", None, now)?;
        let receiver = db.find_agent_by_token(&token)?.unwrap();
        let request = |page| {
            serde_json::from_value::<AgentSyncRequest>(serde_json::json!({
                "mode":"enforce", "ban_page":page,
            }))
            .unwrap()
        };
        let initial = request(serde_json::json!({
            "manual":{"198.51.100.1":null,"198.51.100.2":now+90,"2001:db8::1":null}
        }));
        let empty = request(serde_json::json!({"manual":{}}));
        let sent = db.process_agent_sync(&sender, &initial, now)?;
        assert_eq!(sent.published_bans, 3);
        let first = request(serde_json::json!({"through":"198.51.100.1","manual":{}}));
        let second =
            request(serde_json::json!({"after":"198.51.100.1","manual":{"198.51.100.2":now+60}}));
        assert_eq!(
            db.process_agent_sync(&sender, &first, now)?.published_bans,
            2
        );
        let updated = db.process_agent_sync(&sender, &second, now)?;
        assert_eq!(updated.published_bans, 1);
        let got = db.process_agent_sync(&receiver, &empty, now)?;
        let lists = got.lists.unwrap();
        assert_eq!(lists.deny["198.51.100.2"], Some(now + 60));
        let wire = serde_json::to_value(&lists)?;
        assert_eq!(wire.as_object().unwrap().len(), 2);
        assert!(wire.get("origins").is_none());
        assert!(wire.get("deny").is_some() && wire.get("allow").is_some());
        let expired = db.process_agent_sync(&receiver, &empty, now + 60)?;
        assert!(expired.lists.unwrap().deny.is_empty());
        db.process_agent_sync(&sender, &initial, now + 61)?;
        db.delete_agent(a.id)?;
        assert!(
            db.process_agent_sync(&receiver, &empty, now + 62)?
                .lists
                .unwrap()
                .deny
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn group_scoped_lists_and_expiry_bump_revision() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000;

        db.add_global_list(false, "198.51.100.10", Some(60), "global", "manual", "", now)?;
        db.add_global_list(false, "198.51.100.20", None, "dmz", "manual", "", now)?;
        db.add_global_list(true, "10.10.0.0/16", None, "corp", "manual", "", now)?;

        let (_, tok_dmz) = db.create_agent("DMZ-1", "dmz", None, now)?;
        let (_, tok_corp) = db.create_agent("CORP-1", "corp", None, now)?;
        let auth_dmz = db.find_agent_by_token(&tok_dmz)?.unwrap();
        let auth_corp = db.find_agent_by_token(&tok_corp)?.unwrap();

        let sync_dmz = db.process_agent_sync(
            &auth_dmz,
            &AgentSyncRequest {
                enforcement: None,
                list_cursor: None,
                health: serde_json::Value::Null,
                updater: None,
                agent_name: "DMZ-1".into(),
                hostname: String::new(),
                os_version: String::new(),
                agent_version: String::new(),
                mode: "observe".into(),
                desired_count: 0,
                uptime_secs: 1,
                lists_revision: 0,
                policy_revision: 0,
                protocols: serde_json::json!([]),
                recent_events: vec![],
                ban_page: None,
                ban_status: None,
                firewall_enabled: None,
                shared_bans: vec![],
            },
            now + 10,
        )?;
        let dmz_lists = sync_dmz.lists.unwrap();
        assert!(dmz_lists.deny.contains_key("198.51.100.10"));
        assert!(dmz_lists.deny.contains_key("198.51.100.20"));
        assert!(!dmz_lists.allow.contains(&"10.10.0.0/16".to_string()));

        // After 60 seconds, 198.51.100.10 expires and lists_revision bumps automatically
        let sync_corp = db.process_agent_sync(
            &auth_corp,
            &AgentSyncRequest {
                enforcement: None,
                list_cursor: None,
                health: serde_json::Value::Null,
                updater: None,
                agent_name: "CORP-1".into(),
                hostname: String::new(),
                os_version: String::new(),
                agent_version: String::new(),
                mode: "observe".into(),
                desired_count: 0,
                uptime_secs: 1,
                lists_revision: sync_dmz.lists_revision,
                policy_revision: 0,
                protocols: serde_json::json!([]),
                recent_events: vec![],
                ban_page: None,
                ban_status: None,
                firewall_enabled: None,
                shared_bans: vec![],
            },
            now + 61,
        )?;
        assert!(sync_corp.lists_revision > sync_dmz.lists_revision);
        let corp_lists = sync_corp.lists.expect("expired entry must trigger new lists");
        assert!(!corp_lists.deny.contains_key("198.51.100.10"));
        assert!(!corp_lists.deny.contains_key("198.51.100.20"));
        assert!(corp_lists.allow.contains(&"10.10.0.0/16".to_string()));
        Ok(())
    }

    #[test]
    fn profile_retention_tracks_enabled_rules_and_preserves_a_longer_choice() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let mut input = ProfileInput {
            name: "RDP".into(),
            mode: "enforce".into(),
            poll_secs: 2,
            retention_secs: 604_800,
            share_bans: true,
            protection: None,
            protocols: default_protocols(),
        };
        input.protocols[0].window = 3_600;
        input.protocols[0].duration = 31_536_000;
        input.protocols[1].enabled = false;
        input.protocols[1].duration = 63_072_000;
        let created = db.create_profile(&input, 100)?;
        assert_eq!(created.retention_secs, 31_536_000);
        input.protocols[0].window = 2_592_000;
        input.protocols[0].duration = 900;
        let updated = db.update_profile(created.id, &input, 101)?.unwrap();
        assert_eq!(updated.retention_secs, 2_592_000);
        input.retention_secs = 31_536_000;
        assert_eq!(validate_profile_input(&input)?.retention_secs, 31_536_000);
        input.protocols[0].duration = u64::MAX;
        assert!(validate_profile_input(&input).is_err());
        input.protocols[0].enabled = false;
        input.retention_secs = 60;
        assert_eq!(validate_profile_input(&input)?.retention_secs, 60);
        Ok(())
    }

    #[test]
    fn profile_validation_and_revision_bump() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000;

        // Invalid mode
        assert!(
            db.create_profile(
                &ProfileInput {
                    name: "Bad Mode".into(),
                    mode: "block_all".into(),
                    poll_secs: 2,
                    retention_secs: 604800,
                    share_bans: false,
                    protection: None,
                    protocols: default_protocols(),
                },
                now,
            )
            .is_err()
        );

        // Zero is still invalid. A positive duration is extended as needed.
        assert!(
            db.create_profile(
                &ProfileInput {
                    name: "Short Retention".into(),
                    mode: "observe".into(),
                    poll_secs: 2,
                    retention_secs: 0,
                    share_bans: false,
                    protection: None,
                    protocols: default_protocols(),
                },
                now,
            )
            .is_err()
        );

        // Update default profile bumps revision
        let default_prof = &db.list_profiles()?[0];
        let updated = db
            .update_profile(
                default_prof.id,
                &ProfileInput {
                    name: default_prof.name.clone(),
                    mode: "enforce".into(),
                    poll_secs: 5,
                    retention_secs: 86400,
                    share_bans: true,
                    protection: None,
                    protocols: default_protocols(),
                },
                now + 10,
            )?
            .unwrap();
        assert_eq!(updated.revision, default_prof.revision + 1);
        assert_eq!(updated.mode, "enforce");
        assert!(updated.share_bans);
        Ok(())
    }

    #[test]
    fn server_settings_persistence_and_validation() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let def = db.get_settings()?;
        assert_eq!(def, ServerSettings::default());
        assert_eq!(def.offline_alert_mins, 10);
        assert_eq!(def.spike_threshold_per_min, 50);
        assert_eq!(def.cloud_escalation_min_agents, 2);
        assert_eq!(def.cloud_escalation_ban_secs, 2_592_000);
        assert_eq!(def.circuit_breaker_limit_per_min, 100);

        let mut custom = def.clone();
        custom.telegram_bot_token = "123456:ABC-DEF".into();
        custom.telegram_chat_id = "-100123456".into();
        custom.webhook_url = "https://hooks.example.com/alert".into();
        custom.offline_alert_mins = 15;
        custom.spike_threshold_per_min = 25;
        custom.alert_on_firewall_off = false;
        custom.cloud_escalation_min_agents = 3;
        custom.circuit_breaker_limit_per_min = 50;
        db.save_settings(&custom)?;

        let loaded = db.get_settings()?;
        assert_eq!(loaded, custom);
        let view = loaded.to_view();
        assert!(view.telegram_bot_token.is_empty());
        assert!(view.telegram_bot_token_set);

        // Invalid webhook URL rejected
        let mut bad = custom.clone();
        bad.webhook_url = "ftp://example.com/hook".into();
        assert!(db.save_settings(&bad).is_err());

        // Control chars in token rejected
        let mut bad_tok = custom;
        bad_tok.telegram_bot_token = "bad token\n".into();
        assert!(db.save_settings(&bad_tok).is_err());
        Ok(())
    }

    #[test]
    fn analytics_24h_buckets_and_top_breakdowns() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_100_000u64;
        let (_, tok_a) = db.create_agent("SRV-A", "prod", None, now)?;
        let (_, tok_b) = db.create_agent("SRV-B", "prod", None, now)?;
        let auth_a = db.find_agent_by_token(&tok_a)?.unwrap();
        let auth_b = db.find_agent_by_token(&tok_b)?.unwrap();

        let req_a: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "firewall_enabled": false,
            "recent_events": [
                { "seq": 1, "at": now - 100, "ip": "198.51.100.1", "protocol": "rdp", "decision": "block", "username": "Administrator" },
                { "seq": 2, "at": now - 90, "ip": "198.51.100.2", "protocol": "rdp", "decision": "attempt", "username": "Administrator" },
                { "seq": 3, "at": now - 3700, "ip": "198.51.100.3", "protocol": "ssh", "decision": "block", "username": "root" },
                { "seq": 4, "at": now - 90_000, "ip": "198.51.100.4", "protocol": "ftp", "decision": "block", "username": "old" },
                { "seq": 5, "at": now - 80, "ip": "192.168.90.1", "protocol": "rdp", "decision": "exempt", "username": "private" }
            ]
        }))?;
        db.process_agent_sync(&auth_a, &req_a, now)?;
        assert_eq!(db.get_agent(auth_a.id, now)?.unwrap().firewall_enabled, Some(false));

        let req_b: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "firewall_enabled": true,
            "recent_events": [
                { "seq": 1, "at": now - 50, "ip": "198.51.100.1", "protocol": "rdp", "decision": "block", "username": "admin" }
            ]
        }))?;
        db.process_agent_sync(&auth_b, &req_b, now)?;
        assert_eq!(db.get_agent(auth_b.id, now)?.unwrap().firewall_enabled, Some(true));

        let countries = crate::country::Countries::default();
        let data = db.analytics(now, &countries)?;
        assert_eq!(data.hourly_24h.len(), 24);
        let total_events: i64 = data.hourly_24h.iter().map(|b| b.events).sum();
        let total_blocks: i64 = data.hourly_24h.iter().map(|b| b.blocks).sum();
        assert_eq!(total_events, 4);
        assert_eq!(total_blocks, 3);

        assert_eq!(data.top_protocols[0].protocol, "rdp");
        assert_eq!(data.top_protocols[0].count, 3);
        assert_eq!(data.top_protocols[1].protocol, "ssh");
        assert_eq!(data.top_protocols[1].count, 1);

        assert_eq!(data.top_usernames[0].username, "Administrator");
        assert_eq!(data.top_usernames[0].count, 2);

        assert_eq!(data.top_agents[0].agent_name, "SRV-A");
        assert_eq!(data.top_agents[0].events, 3);
        assert_eq!(data.top_agents[0].blocks, 2);
        assert_eq!(data.top_agents[1].agent_name, "SRV-B");
        assert_eq!(data.top_agents[1].events, 1);
        assert_eq!(data.top_agents[1].blocks, 1);
        let overview = db.overview(now)?;
        assert_eq!(overview.events_24h, 4);
        assert_eq!(overview.exempt_24h, 1);
        assert_eq!(overview.total_events, 5);
        assert!(overview.top_ips.iter().all(|ip| !ip.local));
        assert!(overview.recent_events.iter().all(|ev| ev.decision != "exempt"));
        for category in ["exempt", "local"] {
            let rows = db.query_events(&EventQuery {
                category: Some(category.into()),
                limit: 1,
                ..Default::default()
            })?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].ip, "192.168.90.1");
            assert!(rows[0].local);
        }
        Ok(())
    }

    #[test]
    fn threat_feeds_parse_apply_allowlist_and_delete_cleanup() -> Result<()> {
        let raw = "
            # Comment line
            ; Semicolon comment
            198.51.100.10 # inline comment
            198.51.100.10/32 ; duplicate host CIDR
            203.0.113.55
            2001:db8::1/128
            10.0.0.1
            192.168.1.5
            127.0.0.1
            224.0.0.1
            not-an-ip
            198.51.100.0/24
        ";
        let ips = parse_feed_ips(raw, 5000);
        assert_eq!(
            ips,
            vec![
                "198.51.100.10",
                "203.0.113.55",
                "2001:db8::1",
                "198.51.100.0/24",
            ]
        );
        // Max cap respected
        assert_eq!(parse_feed_ips(raw, 2).len(), 2);

        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000u64;
        // Allow 203.0.113.0/24 so 203.0.113.55 must be skipped
        db.add_global_list(true, "203.0.113.0/24", None, "global", "manual", "trusted", now)?;
        let feed = db.create_feed(&ThreatFeedInput {
            name: "Blocklist.de".into(),
            url: "https://lists.example.com/all.txt".into(),
            enabled: true,
            refresh_mins: 360,
        })?;
        let rev_before = db.lists_revision()?;
        let applied = db.apply_feed_ips(feed.id, &ips, now)?;
        assert_eq!(applied, 3);
        let rev_after = db.lists_revision()?;
        assert!(rev_after > rev_before);

        let (_, items) = db.list_global_lists(now)?;
        let feed_source = format!("feed:{}", feed.id);
        let feed_items: Vec<_> = items.iter().filter(|i| i.source == feed_source).collect();
        assert_eq!(feed_items.len(), 3);
        assert!(feed_items.iter().all(|i| i.address != "203.0.113.55"));
        assert!(feed_items.iter().all(|i| i.expires == Some(now + 86_400)));

        let updated_feed = db.get_feed(feed.id)?.unwrap();
        assert_eq!(updated_feed.last_fetch_at, Some(now));
        assert_eq!(updated_feed.last_count, 3);
        assert!(updated_feed.last_error.is_none());

        // Deleting feed removes its global_lists entries and bumps revision
        assert!(db.delete_feed(feed.id)?);
        let rev_del = db.lists_revision()?;
        assert!(rev_del > rev_after);
        let (_, items_after) = db.list_global_lists(now)?;
        assert!(!items_after.iter().any(|i| i.source == feed_source));
        Ok(())
    }

    #[test]
    fn threat_feeds_cidr_firehol_allowlist_overlap_and_agent_sync() -> Result<()> {
        let firehol = "
            # FireHOL Level 1 sample
            0.0.0.0/8
            10.0.0.0/8
            100.64.0.0/10
            127.0.0.0/8
            169.254.0.0/16
            172.16.0.0/12
            192.168.0.0/16
            224.0.0.0/3
            0.0.0.0/0
            1.0.0.0/7
            ::/0
            ::/128
            ::1/128
            fc00::/7
            fe80::/10
            ff00::/8
            2001::/15
            # Public CIDRs & single hosts
            1.10.16.0/20
            5.188.86.0/24 ; trailing comment
            198.51.100.0/24
            203.0.113.42/32
            203.0.113.42
            2001:db8::/32
            2001:db8:1::9/128
        ";
        let parsed = parse_feed_ips(firehol, DEFAULT_FEED_MAX_IPS);
        assert_eq!(
            parsed,
            vec![
                "1.10.16.0/20",
                "5.188.86.0/24",
                "198.51.100.0/24",
                "203.0.113.42",
                "2001:db8::/32",
                "2001:db8:1::9",
            ]
        );

        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000u64;
        // Allow a single IP inside 198.51.100.0/24 -> the whole feed CIDR 198.51.100.0/24 must be skipped!
        db.add_global_list(true, "198.51.100.5", None, "global", "manual", "my-host", now)?;
        let feed = db.create_feed(&ThreatFeedInput {
            name: "FireHOL Level 1".into(),
            url: "https://iplists.firehol.org/files/firehol_level1.netset".into(),
            enabled: true,
            refresh_mins: 360,
        })?;
        let applied = db.apply_feed_ips(feed.id, &parsed, now)?;
        assert_eq!(applied, 5);

        // Agent sync delivers single IPs in `lists.deny` and CIDRs in `lists.deny_networks`
        let (_, tok) = db.create_agent("SRV-CIDR", "prod", None, now)?;
        let auth = db.find_agent_by_token(&tok)?.unwrap();
        let req: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "lists_revision": 0
        }))?;
        let resp = db.process_agent_sync(&auth, &req, now + 1)?;
        let lists = resp.lists.expect("lists payload");
        assert!(lists.deny.contains_key("203.0.113.42"));
        assert!(lists.deny.contains_key("2001:db8:1::9"));
        assert_eq!(lists.deny.len(), 2);
        assert!(lists.deny_networks.contains_key("1.10.16.0/20"));
        assert!(lists.deny_networks.contains_key("5.188.86.0/24"));
        assert!(lists.deny_networks.contains_key("2001:db8::/32"));
        assert!(!lists.deny_networks.contains_key("198.51.100.0/24"));
        assert_eq!(lists.deny_networks.len(), 3);
        Ok(())
    }

    #[test]
    fn cloud_escalation_extends_ban_when_multiple_agents_report_same_ip() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000u64;
        let (_, tok_a) = db.create_agent("SRV-A", "prod", None, now)?;
        let (_, tok_b) = db.create_agent("SRV-B", "prod", None, now)?;
        let (_, tok_c) = db.create_agent("SRV-C", "prod", None, now)?;
        let auth_a = db.find_agent_by_token(&tok_a)?.unwrap();
        let auth_b = db.find_agent_by_token(&tok_b)?.unwrap();
        let auth_c = db.find_agent_by_token(&tok_c)?.unwrap();

        let ban_req: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "shared_bans": [
                { "ip": "198.51.100.77", "protocol": "rdp", "until": now + 3600 }
            ]
        }))?;

        // First agent reports: normal 3600s ban
        db.process_agent_sync(&auth_a, &ban_req, now)?;
        let (_, lists1) = db.list_global_lists(now)?;
        let entry1 = lists1.iter().find(|i| i.address == "198.51.100.77").unwrap();
        assert_eq!(entry1.expires, Some(now + 3600));
        assert!(!entry1.comment.contains("эскалация"));

        // Second agent reports same IP -> escalates to 30 days (2_592_000s)
        db.process_agent_sync(&auth_b, &ban_req, now)?;
        let (_, lists2) = db.list_global_lists(now)?;
        let entries: Vec<_> = lists2.iter().filter(|i| i.address == "198.51.100.77").collect();
        assert_eq!(entries.len(), 2);
        for e in &entries {
            assert_eq!(e.expires, Some(now + 2_592_000));
            assert!(
                e.comment.contains("(эскалация: 2 серв.)"),
                "unexpected comment: {}",
                e.comment
            );
        }

        // Third agent receives the escalated ban expiry
        let empty_req: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce"
        }))?;
        let resp_c = db.process_agent_sync(&auth_c, &empty_req, now + 1)?;
        assert_eq!(
            resp_c.lists.unwrap().deny.get("198.51.100.77"),
            Some(&Some(now + 2_592_000))
        );
        Ok(())
    }

    #[test]
    fn circuit_breaker_trips_pauses_auto_bans_and_resets() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let now = 1_700_000_000u64;
        let mut settings = db.get_settings()?;
        settings.circuit_breaker_limit_per_min = 3;
        db.save_settings(&settings)?;

        let (_, tok_a) = db.create_agent("SRV-A", "prod", None, now)?;
        let auth_a = db.find_agent_by_token(&tok_a)?.unwrap();

        // Submit 5 auto-bans in one batch with limit=3 -> first 3 inserted, 4th trips breaker
        let req: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "shared_bans": [
                { "ip": "198.51.100.1", "protocol": "rdp", "until": now + 3600 },
                { "ip": "198.51.100.2", "protocol": "rdp", "until": now + 3600 },
                { "ip": "198.51.100.3", "protocol": "rdp", "until": now + 3600 },
                { "ip": "198.51.100.4", "protocol": "rdp", "until": now + 3600 },
                { "ip": "198.51.100.5", "protocol": "rdp", "until": now + 3600 }
            ]
        }))?;
        db.process_agent_sync(&auth_a, &req, now)?;

        let cb = db.get_circuit_breaker()?;
        assert!(cb.tripped);
        assert_eq!(cb.tripped_at, Some(now));
        assert!(cb.reason.is_some());

        let (_, items) = db.list_global_lists(now)?;
        assert_eq!(items.len(), 3);

        let ov = db.overview(now)?;
        assert!(ov.circuit_breaker_tripped);

        // Reset circuit breaker and sync again after 61s -> new bans allowed
        db.reset_circuit_breaker()?;
        assert!(!db.get_circuit_breaker()?.tripped);
        let req2: AgentSyncRequest = serde_json::from_value(serde_json::json!({
            "mode": "enforce",
            "shared_bans": [
                { "ip": "198.51.100.6", "protocol": "rdp", "until": now + 3600 }
            ]
        }))?;
        db.process_agent_sync(&auth_a, &req2, now + 61)?;
        let (_, items2) = db.list_global_lists(now + 61)?;
        assert!(items2.iter().any(|i| i.address == "198.51.100.6"));
        Ok(())
    }

    #[test]
    fn legacy_13_protocol_profile_backfills_smb_and_smb_validates() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let legacy: Vec<PolicyProtocol> = default_protocols().into_iter().take(13).collect();
        assert_eq!(legacy.len(), 13);
        let legacy_json = serde_json::to_string(&legacy)?;
        db.conn.execute(
            "UPDATE policy_profiles SET protocols_json = ?1 WHERE id = 1",
            [legacy_json],
        )?;

        let loaded = db.get_profile(1)?.expect("default profile");
        assert_eq!(loaded.protocols.len(), 14);
        assert_eq!(loaded.protocols[13].index, 13);
        assert!(!loaded.protocols[13].enabled);
        assert_eq!(loaded.protocols[13].threshold, 5);
        assert_eq!(loaded.protocols[13].window, 300);
        assert_eq!(loaded.protocols[13].duration, 3600);

        // Enabling SMB (index 13) with no log path validates cleanly
        let mut updated_protos = loaded.protocols.clone();
        updated_protos[13].enabled = true;
        let saved = db.update_profile(
            1,
            &ProfileInput {
                name: loaded.name.clone(),
                mode: loaded.mode.clone(),
                poll_secs: loaded.poll_secs,
                retention_secs: loaded.retention_secs,
                share_bans: loaded.share_bans,
                protocols: updated_protos,
                protection: loaded.protection.clone(),
            },
            now_secs(),
        )?
        .expect("updated profile");
        assert_eq!(saved.protocols.len(), 14);
        assert!(saved.protocols[13].enabled);
        Ok(())
    }
}

#[cfg(test)]
mod incremental_tests {
    use super::*;
    use serde_json::json;
    const NOW: u64 = 1780000000;
    const IP: &str = "198.51.100.17";
    fn feed(db: &ServerDb, label: &str) -> Result<ThreatFeed> {
        db.create_feed(&ThreatFeedInput {
            name: label.into(),
            url: format!("https://example.org/{label}.txt"),
            enabled: true,
            refresh_mins: 360,
        })
    }
    fn agent(db: &ServerDb, label: &str) -> Result<AgentAuthRow> {
        let (_, t) = db.create_agent(label, "default", None, NOW)?;
        Ok(db.find_agent_by_token(&t)?.unwrap())
    }
    fn report(rev: u64, bans: serde_json::Value) -> AgentSyncRequest {
        serde_json::from_value(json!({"mode":"enforce","hostname":"test","agent_version":"0.5.10","lists_revision":rev,"ban_page":{"manual":{}},"shared_bans":bans})).unwrap()
    }
    #[test]
    fn renewal_is_sent_before_initial_expiry() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let source = feed(&db, "source")?;
        let recipient = agent(&db, "recipient")?;
        db.apply_feed_ips(source.id, &[IP.into()], NOW)?;
        let first = db.process_agent_sync(&recipient, &report(0, json!([])), NOW)?;
        let expiry = first.lists.unwrap().deny[IP].unwrap();
        for n in 1..=4 {
            db.apply_feed_ips(source.id, &[IP.into()], NOW + n * 21600)?;
        }
        let second = db.process_agent_sync(
            &recipient,
            &report(first.lists_revision, json!([])),
            expiry + 1,
        )?;
        let (_, live) = db.list_global_lists(expiry + 1)?;
        assert!(live[0].expires.unwrap() > expiry);
        assert!(second.lists.is_some());
        Ok(())
    }
    #[test]
    fn year_bans_do_not_republish_on_same_snapshot() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let a = agent(&db, "first")?;
        let b = agent(&db, "second")?;
        let bans = json!([{"ip":IP,"protocol":"rdp","until":NOW+31536000}]);
        let x = db.process_agent_sync(&a, &report(0, bans.clone()), NOW)?;
        let y = db.process_agent_sync(&b, &report(x.lists_revision, bans.clone()), NOW)?;
        let z = db.process_agent_sync(&a, &report(y.lists_revision, bans), NOW + 30)?;
        assert_eq!(y.lists_revision, z.lists_revision);
        Ok(())
    }
    #[test]
    fn only_confirmed_bases_get_changes_and_legacy_agents_still_get_snapshots() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let a = agent(&db, "recipient")?;
        let b = agent(&db, "another")?;
        let sync = |recipient: &AgentAuthRow, cursor: Option<&str>, rev: u64| {
            let mut req = report(rev, json!([]));
            req.list_cursor = cursor.map(str::to_owned);
            db.process_agent_sync(recipient, &req, NOW)
        };
        let (old, _) = db.add_global_list(
            false,
            IP,
            Some(60),
            "global",
            "manual",
            "secret-source",
            NOW,
        )?;
        db.add_global_list(false, "198.51.100.18", None, "global", "manual", "", NOW)?;
        let first = sync(&a, Some(""), 0)?;
        assert_eq!(first.lists.as_ref().unwrap().deny.len(), 2);
        let cursor = first.list_cursor.as_deref();
        let same = sync(&a, cursor, first.lists_revision)?;
        assert!(same.lists.is_none() && same.list_delta.is_none());
        assert_eq!(same.list_cursor, first.list_cursor);
        let (allow, _) =
            db.add_global_list(true, "192.0.2.0/24", None, "global", "manual", "", NOW)?;
        let net = feed(&db, "cidr")?;
        db.apply_feed_ips(net.id, &["203.0.113.0/24".into()], NOW)?;
        db.add_global_list(
            false,
            IP,
            Some(120),
            "global",
            "manual",
            "secret-source",
            NOW,
        )?;
        let next = sync(&a, cursor, first.lists_revision)?;
        assert!(next.lists.is_none());
        assert!(!serde_json::to_string(&next)?.contains("secret-source"));
        let change = next.list_delta.unwrap();
        assert_eq!(change.set.deny.len(), 1);
        assert_eq!(change.set.deny[IP], Some(NOW + 120));
        assert_eq!(change.set.deny_networks.len(), 1);
        assert_eq!(change.set.allow.len(), 1);
        assert!(
            sync(&b, next.list_cursor.as_deref(), next.lists_revision)?
                .lists
                .is_some()
        );
        db.delete_global_list(old.id)?;
        db.delete_global_list(allow.id)?;
        db.delete_feed(net.id)?;
        let removals = sync(&a, next.list_cursor.as_deref(), next.lists_revision)?
            .list_delta
            .unwrap();
        assert_eq!(removals.remove_allow.len(), 1);
        assert_eq!(removals.remove_deny.len(), 2);
        assert!(removals.set.deny.is_empty());
        let lost = sync(&a, next.list_cursor.as_deref(), next.lists_revision)?;
        assert_eq!(lost.lists.unwrap().deny.len(), 1);
        assert!(lost.list_delta.is_none());
        let legacy = sync(&a, None, first.lists_revision)?;
        assert!(legacy.lists.is_some() && legacy.list_cursor.is_none());
        Ok(())
    }

    #[test]
    fn applied_totals_only_include_online_agents_with_reports() -> Result<()> {
        let db = ServerDb::open_in_memory()?;
        let a = agent(&db, "first")?;
        let b = agent(&db, "legacy")?;
        let mut req = report(0, json!([]));
        req.desired_count = 5;
        db.process_agent_sync(&b, &req, NOW)?;
        req.enforcement = Some(serde_json::from_value(
            json!({"backend":"firewall","applied":3,"errors":1,"last_error":"test"}),
        )?);
        db.process_agent_sync(&a, &req, NOW)?;
        let o = db.overview(NOW)?;
        assert_eq!(
            (
                o.desired_bans_fleet,
                o.active_bans_fleet,
                o.enforcement_reports,
                o.enforcement_errors
            ),
            (10, 3, 1, 1)
        );
        assert_eq!(db.overview(NOW + 3600)?.active_bans_fleet, 0);
        Ok(())
    }
}
