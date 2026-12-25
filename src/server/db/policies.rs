use super::*;
impl ServerDb {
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
        let tx = self
            .conn
            .is_autocommit()
            .then(|| self.conn.unchecked_transaction())
            .transpose()?;
        ensure!(
            !self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_trial WHERE profile_id=?1)",
                [id],
                |r| r.get::<_, bool>(0)
            )?,
            "Сначала завершите пробное применение"
        );
        if let Some(old) = self.get_profile(id)? {
            self.conn.execute(
                "INSERT INTO profile_history(profile_id,revision,body,at) VALUES(?1,?2,?3,?4)",
                params![id, old.revision, serde_json::to_string(&old)?, now],
            )?;
            self.conn.execute(
                "DELETE FROM profile_history WHERE profile_id=?1 AND revision<=?2",
                params![id, old.revision.saturating_sub(30)],
            )?;
        }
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
        if let Some(tx) = tx {
            tx.commit()?;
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
        ensure!(
            n > 0,
            "Профиль изменён или нет привязанных устройств. Обновите страницу."
        );
        Ok(n)
    }

    pub fn delete_profile(&self, id: i64) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM policy_profiles WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    // --- Events & Overview ---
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
        protection: r
            .get::<_, Option<String>>(10)?
            .map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    10,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?,
    })
}

pub(super) fn load_profile_in_tx(tx: &Connection, id: i64) -> Result<Option<PolicyProfileView>> {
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
