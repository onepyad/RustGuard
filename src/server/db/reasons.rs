//! Independent blocking reasons and normalized deadlines live in the centre.
use super::*;

pub(super) fn migrate(conn: &Connection) -> Result<()> {
    conn.create_scalar_function(
        "rg_covers",
        2,
        rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC
            | rusqlite::functions::FunctionFlags::SQLITE_UTF8,
        |ctx| {
            let query = ctx.get::<String>(1)?;
            let Ok(ip) = query.parse::<IpAddr>() else {
                return Ok(false);
            };
            Ok(ctx
                .get::<String>(0)?
                .parse::<Network>()
                .is_ok_and(|net| net.contains(ip)))
        },
    )?;
    let tx = conn.unchecked_transaction()?;
    if !tx
        .prepare("SELECT * FROM global_lists")?
        .column_names()
        .contains(&"reason")
    {
        tx.execute_batch("ALTER TABLE global_lists RENAME TO old_global_lists;
            CREATE TABLE global_lists(
             id INTEGER PRIMARY KEY AUTOINCREMENT,allow INTEGER NOT NULL CHECK(allow IN (0,1)),
             address TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'global', expires INTEGER,
             source TEXT NOT NULL DEFAULT 'manual', comment TEXT NOT NULL DEFAULT '',
             created_at INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT 'manual',
             UNIQUE(allow,address,scope,reason)) STRICT;
            INSERT INTO global_lists(id,allow,address,scope,expires,source,comment,created_at,reason)
            SELECT id,allow,address,scope,expires,source,comment,created_at,
             CASE WHEN scope GLOB '@agent:*' THEN 'agent' WHEN source GLOB 'feed:[0-9]*' THEN source ELSE 'manual' END
            FROM old_global_lists;
            DROP TABLE old_global_lists;
            CREATE INDEX idx_global_lists_page ON global_lists(allow,created_at DESC,id DESC);
            CREATE INDEX idx_global_lists_scope ON global_lists(scope);
            CREATE INDEX idx_global_lists_expires ON global_lists(expires) WHERE expires IS NOT NULL;
            CREATE INDEX idx_global_lists_reason ON global_lists(reason,address);
            UPDATE meta SET value=CAST(CAST(value AS INTEGER)+1 AS TEXT) WHERE key='lists_revision';")?;
        // Old builds stored an escalation marker on each contributing row.
        // Recover the independent centre deadline without restarting its clock
        // or turning a long source ban into a new equally long centre ban.
        let settings = load_settings_in_tx(&tx)?;
        if settings.cloud_escalation_min_agents > 0 && settings.cloud_escalation_ban_secs > 0 {
            tx.execute("INSERT OR IGNORE INTO global_lists(allow,address,scope,expires,source,comment,created_at,reason)
                SELECT 0,address,'global',min(MAX(expires),MAX(created_at)+?1),'escalation','Продление центром до обновления',MAX(created_at),'escalation'
                FROM global_lists WHERE reason='agent' AND allow=0 AND expires IS NOT NULL AND instr(comment,'(эскалация:')>0
                GROUP BY address HAVING min(MAX(expires),MAX(created_at)+?1)>?2",
                params![settings.cloud_escalation_ban_secs,now_secs()])?;
        }
    }
    tx.execute_batch("CREATE TABLE IF NOT EXISTS ban_deadlines(
        agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        address TEXT NOT NULL, automatic INTEGER NOT NULL, stamp INTEGER NOT NULL, expires INTEGER NOT NULL,
        PRIMARY KEY(agent_id,address,automatic,stamp)) WITHOUT ROWID, STRICT;
        CREATE INDEX IF NOT EXISTS deadline_expiry ON ban_deadlines(expires);
        CREATE TABLE IF NOT EXISTS feed_review(
            feed_id INTEGER PRIMARY KEY REFERENCES threat_feeds(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL, token TEXT NOT NULL, items TEXT NOT NULL, rejected INTEGER NOT NULL) STRICT;")?;
    if !tx
        .prepare("SELECT * FROM threat_feeds")?
        .column_names()
        .contains(&"last_good_at")
    {
        tx.execute_batch(
            "ALTER TABLE threat_feeds ADD COLUMN last_good_at INTEGER;
         ALTER TABLE threat_feeds ADD COLUMN rejected INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE threat_feeds ADD COLUMN removed INTEGER NOT NULL DEFAULT 0;
         UPDATE threat_feeds SET last_good_at=last_fetch_at WHERE last_error IS NULL;",
        )?;
    }
    tx.commit()?;
    Ok(())
}

// The raw decision timestamp, address, kind and authenticated device are its identity.
// A resend cannot extend a deadline even after the service or the centre restarts.
fn decision_expiry(
    tx: &Connection,
    id: i64,
    ip: &str,
    stamp: u64,
    req: &AgentSyncRequest,
    now: u64,
    auto: bool,
) -> Result<u64> {
    let sent = req.health["sent_ms"]
        .as_u64()
        .map(|t| t / 1000)
        .filter(|t| t.abs_diff(now) <= 7 * 86400)
        .unwrap_or(now);
    let remaining = req
        .fleet
        .as_ref()
        .and_then(|v| v.leases.get(ip).copied())
        .unwrap_or_else(|| stamp.saturating_sub(sent));
    let proposed = now.saturating_add(remaining.min(stamp.saturating_sub(sent).saturating_add(2)));
    if proposed > i64::MAX as u64 {
        return Ok(0);
    }
    let existing:Option<u64>=tx.query_row("SELECT expires FROM ban_deadlines WHERE agent_id=?1 AND address=?2 AND automatic=?3 AND stamp=?4",
        params![id,ip,auto,stamp],|r|r.get(0)).optional()?;
    if let Some(deadline) = existing {
        return Ok(deadline);
    }
    tx.execute(
        "INSERT INTO ban_deadlines VALUES(?1,?2,?3,?4,?5)",
        params![id, ip, auto, stamp, proposed],
    )?;
    Ok(proposed)
}

impl ServerDb {
    pub fn list_sources(&self, ip: &str, now: u64) -> Result<Vec<GlobalListItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, allow, address, scope, expires, source, comment, created_at
             FROM global_lists WHERE allow=0 AND (address=?1 OR rg_covers(address,?1)) AND (expires IS NULL OR expires>?2)
             ORDER BY created_at DESC, id DESC",
        )?;
        Ok(stmt
            .query_map(params![ip, now], map_list_row)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn list_page(
        &self,
        now: u64,
        allow: bool,
        q: &str,
        page: u64,
        size: u64,
    ) -> Result<ListPage> {
        let revision = self.purge_expired_lists(now)?;
        let count = |kind: bool| {
            self.conn.query_row(
                "SELECT count(*) FROM global_lists WHERE allow=?1",
                [kind],
                |r| r.get::<_, u64>(0),
            )
        };
        let allow_count = count(true)?;
        let deny_count = count(false)?;
        let size = size.clamp(1, 200);
        let mut filter = " FROM global_lists WHERE allow=?1".to_owned();
        let mut args = vec![rusqlite::types::Value::Integer(allow as i64)];
        let total = if q.is_empty() {
            if allow { allow_count } else { deny_count }
        } else {
            filter.push_str(" AND (instr(lower(address),lower(?2)) OR rg_covers(address,?2) OR instr(lower(scope),lower(?2))
                OR instr(lower(source),lower(?2)) OR instr(lower(comment),lower(?2)))");
            args.push(q.to_owned().into());
            self.conn.query_row(
                &format!("SELECT count(*){filter}"),
                rusqlite::params_from_iter(&args),
                |r| r.get::<_, u64>(0),
            )?
        };
        let page = page.clamp(1, total.div_ceil(size).max(1));
        args.push((size as i64).into());
        args.push((((page - 1) * size) as i64).into());
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT id, allow, address, scope, expires, source, comment, created_at{filter}
             ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        ))?;
        let items = stmt
            .query_map(rusqlite::params_from_iter(&args), map_list_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ListPage {
            revision,
            allow_count,
            deny_count,
            total,
            page,
            size,
            items,
        })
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
        let temporary = allow && seconds.is_some();
        if temporary {
            ensure!(
                address.parse::<IpAddr>().is_ok() && seconds.is_some_and(|t| t <= 31_536_000),
                "Временное исключение доступно для одного IP на срок до года"
            );
        }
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
            Some(secs) => Some(
                now.checked_add(secs)
                    .ok_or_else(|| anyhow!("expiry overflow"))?,
            ),
            None => None,
        };

        let reason = if temporary { "pause" } else { "manual" };
        if temporary {
            let count: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM global_lists WHERE reason='pause' AND expires>?1",
                [now],
                |r| r.get(0),
            )?;
            ensure!(
                count < 512,
                "Достигнут предел одновременных временных исключений"
            );
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO global_lists(allow, address, scope, expires, source, comment, created_at,reason)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7,?8)
             ON CONFLICT(allow, address, scope,reason) DO UPDATE SET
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
                now as i64,reason
            ],
        )?;

        let rev = self.bump_lists_revision()?;
        let item = self.conn.query_row(
            "SELECT id, allow, address, scope, expires, source, comment, created_at
             FROM global_lists
             WHERE allow = ?1 AND address = ?2 AND scope = ?3 AND reason=?4",
            params![
                if allow { 1i64 } else { 0i64 },
                &canonical,
                &clean_scope,
                reason
            ],
            map_list_row,
        )?;
        tx.commit()?;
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
}
pub(super) fn load_allow_networks_in_tx(tx: &Connection, group_name: &str) -> Result<Vec<Network>> {
    let mut stmt = tx.prepare(
        "SELECT address FROM global_lists
         WHERE allow = 1 AND expires IS NULL AND (scope = 'global' OR scope = ?1)",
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

pub(super) fn reconcile_shared_bans(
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
    let source = format!(
        "shared:{}",
        truncate(
            if agent.name.is_empty() {
                &req.hostname
            } else {
                &agent.name
            },
            48
        )
    );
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
        let Ok(address) = validate_deny_address(raw) else {
            continue;
        };
        let ip = address.parse::<IpAddr>()?;
        ensure!(in_range(ip), "IP outside submitted ban interval");
        let until = match until {
            Some(stamp) if stamp <= i64::MAX as u64 => {
                let translated = decision_expiry(tx, agent.id, &address, stamp, req, now, is_auto)?;
                if translated <= now {
                    continue;
                }
                Some(translated)
            }
            Some(_) => continue,
            None => None,
        };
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
        let mut remove = tx.prepare(
            "DELETE FROM global_lists WHERE scope=?1 AND address=?2 AND NOT EXISTS
                  (SELECT 1 FROM global_lists pause WHERE pause.reason='pause' AND pause.address=?2
                  AND pause.scope IN ('global',?3) AND pause.expires>?4)",
        )?;
        for entry in old.query_map([scope], |r| r.get::<_, String>(0))? {
            let addr = entry?;
            if !incoming.contains_key(&addr) && in_range(addr.parse()?) {
                changed |= remove.execute(params![scope, addr, agent.group_name, now])? > 0;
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
        "INSERT INTO global_lists(allow,address,scope,expires,source,comment,created_at,reason)
         VALUES(0,?1,?2,?3,?4,?5,?6,'agent')
         ON CONFLICT(allow,address,scope,reason) DO UPDATE SET
            expires=excluded.expires, source=excluded.source, comment=excluded.comment
         WHERE (global_lists.expires IS NOT excluded.expires OR
                global_lists.source != excluded.source OR
                (global_lists.comment != excluded.comment AND
                 instr(global_lists.comment, excluded.comment || ' (эскалация:') != 1))
           AND (?7 OR global_lists.expires < excluded.expires)",
    )?;
    let mut count_agents_stmt = tx.prepare(
        "SELECT COUNT(DISTINCT scope) FROM global_lists
         WHERE allow = 0 AND address = ?1 AND scope GLOB '@agent:*' AND comment LIKE 'Автобан%'
           AND (expires IS NULL OR expires > ?2)",
    )?;
    let mut escalate_stmt = tx.prepare(
        "INSERT INTO global_lists(allow,address,scope,expires,source,comment,created_at,reason)
         VALUES(0,?1,'global',?2,'escalation',?3,?4,'escalation')
         ON CONFLICT(allow,address,scope,reason) DO NOTHING",
    )?;

    let mut newly_added_auto: i64 = 0;
    for (address, (until, comment, is_auto)) in incoming {
        let already_exists = existing_in_scope.contains(&address);
        if is_auto && !already_exists {
            if cb.tripped {
                continue;
            }
            if settings.circuit_breaker_limit_per_min > 0
                && recent_auto_bans + newly_added_auto
                    >= settings.circuit_breaker_limit_per_min as i64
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
            && !already_exists
            && settings.cloud_escalation_min_agents > 0
            && settings.cloud_escalation_ban_secs > 0
        {
            let distinct_agents: i64 =
                count_agents_stmt.query_row(params![&address, now as i64], |r| r.get(0))?;
            if distinct_agents >= settings.cloud_escalation_min_agents as i64 {
                let escalated_until = now.saturating_add(settings.cloud_escalation_ban_secs);
                let esc_note = format!("Продление центром (эскалация: {distinct_agents} серв.)");
                let esc_updated =
                    escalate_stmt.execute(params![&address, escalated_until, &esc_note, now])?;
                changed |= esc_updated > 0;
            }
        }
    }
    Ok(changed)
}

pub(super) fn load_effective_lists_in_tx(
    tx: &Connection,
    group_name: &str,
    own_scope: &str,
) -> Result<AgentListsPayload> {
    let mut stmt = tx.prepare(
        "SELECT allow, address, expires
         FROM global_lists
         WHERE reason != 'pause' AND (scope = 'global' OR scope = ?1 OR (scope GLOB '@agent:*' AND scope != ?2))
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
            if !addr
                .parse::<Network>()
                .is_ok_and(|net| !net.unsafe_for_global_deny())
            {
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
