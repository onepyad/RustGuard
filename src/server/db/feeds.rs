use super::*;
impl ServerDb {
    pub fn list_feeds(&self) -> Result<Vec<ThreatFeed>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, url, enabled, refresh_mins, last_fetch_at, last_count, last_error, last_good_at,rejected,removed,
                (SELECT token FROM feed_review WHERE feed_id=threat_feeds.id),
                (SELECT json_array_length(items) FROM feed_review WHERE feed_id=threat_feeds.id)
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
                "SELECT id, name, url, enabled, refresh_mins, last_fetch_at, last_count, last_error, last_good_at,rejected,removed,
                (SELECT token FROM feed_review WHERE feed_id=threat_feeds.id),
                (SELECT json_array_length(items) FROM feed_review WHERE feed_id=threat_feeds.id)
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
            "SELECT id, name, url, enabled, refresh_mins, last_fetch_at, last_count, last_error, last_good_at,rejected,removed,
                (SELECT token FROM feed_review WHERE feed_id=threat_feeds.id),
                (SELECT json_array_length(items) FROM feed_review WHERE feed_id=threat_feeds.id)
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
            params![
                name,
                url,
                if input.enabled { 1i64 } else { 0i64 },
                refresh_mins as i64
            ],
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
        self.conn
            .execute("DELETE FROM feed_review WHERE feed_id=?1", [id])?;
        self.get_feed(id)
    }

    pub fn delete_feed(&self, id: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute("DELETE FROM threat_feeds WHERE id = ?1", [id])?;
        if changed > 0 {
            let source = format!("feed:{id}");
            let removed = tx.execute("DELETE FROM global_lists WHERE source = ?1", [source])?;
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

    /// Validate the complete download before replacing the last good set.
    pub fn accept_feed(&self, source: &ThreatFeed, body: &str, now: u64) -> Result<usize> {
        let current = self.get_feed(source.id)?.context("Источник уже удалён")?;
        ensure!(
            current.url == source.url
                && current.enabled == source.enabled
                && current.last_fetch_at == source.last_fetch_at,
            "Источник изменён во время загрузки"
        );
        self.conn
            .execute("DELETE FROM feed_review WHERE feed_id=?1", [source.id])?;
        let result = (|| -> Result<usize> {
            ensure!(
                !body.trim().is_empty()
                    && !body.lines().any(|line| line
                        .split([';', '#'])
                        .next()
                        .unwrap_or("")
                        .contains('<'))
                    && !body.contains(char::REPLACEMENT_CHARACTER),
                "Получен пустой ответ, HTML или некорректный текст. Сохранён прежний список."
            );
            let candidates = body
                .lines()
                .filter(|l| !l.split([';', '#']).next().unwrap_or("").trim().is_empty())
                .count();
            let items = parse_feed_ips(
                body.trim_start_matches('\u{feff}'),
                DEFAULT_FEED_MAX_IPS + 1,
            );
            ensure!(
                items.len() <= DEFAULT_FEED_MAX_IPS,
                "Источник превышает лимит в {DEFAULT_FEED_MAX_IPS} адресов. Замена отменена."
            );
            ensure!(
                candidates == 0 || !items.is_empty(),
                "В ответе нет допустимых адресов. Замена отменена."
            );
            let rejected = candidates.saturating_sub(items.len());
            if items.is_empty()
                || (current.last_count >= 10 && items.len() * 2 < current.last_count as usize)
            {
                self.conn.execute("INSERT OR REPLACE INTO feed_review(feed_id,created_at,token,items,rejected) VALUES(?1,?2,?3,?4,?5)",
                    params![source.id,now,crate::crypto::random_hex(16),serde_json::to_string(&items)?,rejected])?;
                bail!(
                    "Резкое сокращение списка с {} до {}. Требуется подтверждение.",
                    current.last_count,
                    items.len()
                )
            }
            self.replace_feed(source.id, &items, now, rejected)
        })();
        if let Err(e) = &result {
            self.record_feed_error(source.id, &e.to_string(), now)?;
        }
        result
    }

    pub fn approve_feed(&self, id: i64, token: &str, now: u64) -> Result<usize> {
        let (items,rejected):(String,usize)=self.conn.query_row(
            "SELECT items,rejected FROM feed_review WHERE feed_id=?1 AND token=?2 AND created_at>=?3",
            params![id,token,now.saturating_sub(86400)],|r|Ok((r.get(0)?,r.get(1)?))).context("Предложение устарело. Загрузите список повторно.")?;
        let entries: Vec<String> = serde_json::from_str(&items)?;
        self.replace_feed(id, &entries, now, rejected)
    }

    #[cfg(test)]
    pub fn apply_feed_ips(&self, feed_id: i64, ips: &[String], now: u64) -> Result<usize> {
        ensure!(!ips.is_empty(), "empty feed needs explicit review");
        self.replace_feed(feed_id, ips, now, 0)
    }

    fn replace_feed(
        &self,
        feed_id: i64,
        ips: &[String],
        now: u64,
        rejected: usize,
    ) -> Result<usize> {
        let Some(feed) = self.get_feed(feed_id)? else {
            bail!("threat feed {feed_id} not found");
        };
        let tx = self.conn.unchecked_transaction()?;
        let allowed = load_allow_networks_in_tx(&tx, "global")?;
        let source = format!("feed:{feed_id}");
        let comment = format!("Фид: {}", truncate(&feed.name, 120));
        let ttl = feed
            .refresh_mins
            .saturating_mul(60)
            .saturating_mul(2)
            .max(86_400);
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
                "INSERT INTO global_lists(allow, address, scope, expires, source, comment, created_at,reason)
                 VALUES(0, ?1, 'global', ?2, ?3, ?4, ?5,?3)
                 ON CONFLICT(allow, address, scope,reason) DO UPDATE SET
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

        tx.execute("DELETE FROM feed_review WHERE feed_id=?1", [feed_id])?;
        tx.execute(
            "UPDATE threat_feeds SET last_fetch_at = ?1, last_good_at=?1, last_count = ?2,
              last_error = NULL,rejected=?4,removed=?5 WHERE id = ?3",
            params![
                now as i64,
                applied_count as i64,
                feed_id,
                rejected + ips.len().saturating_sub(desired_addrs.len()),
                old_addrs.difference(&desired_addrs).count()
            ],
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
        last_good_at: r.get(8)?,
        rejected: r.get(9)?,
        removed: r.get(10)?,
        review_token: r.get(11)?,
        review_count: r.get(12)?,
    })
}
