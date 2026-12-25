//! Profile history, an optional single-device trial, and a bounded audit log.
use super::*;
use serde_json::{Value, json};

pub(super) fn migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS profile_history(
        profile_id INTEGER NOT NULL REFERENCES policy_profiles(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL, body TEXT NOT NULL, at INTEGER NOT NULL,
        PRIMARY KEY(profile_id,revision)) WITHOUT ROWID, STRICT;
        CREATE TABLE IF NOT EXISTS profile_trial(
        profile_id INTEGER PRIMARY KEY REFERENCES policy_profiles(id) ON DELETE CASCADE,
        agent_id INTEGER UNIQUE NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        base_revision INTEGER NOT NULL, body TEXT NOT NULL, started INTEGER NOT NULL) STRICT;
        CREATE TRIGGER IF NOT EXISTS reset_trial AFTER UPDATE OF profile_id,token_hash ON agents
        WHEN OLD.profile_id IS NOT NEW.profile_id OR OLD.token_hash IS NOT NEW.token_hash
        BEGIN
            DELETE FROM profile_trial WHERE agent_id=NEW.id;
            INSERT OR REPLACE INTO policy_delivery(agent_id) SELECT NEW.id WHERE changes() > 0 AND NEW.profile_id IS NOT NULL;
        END;
        CREATE TABLE IF NOT EXISTS admin_audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL,
        action TEXT NOT NULL, status INTEGER NOT NULL, detail TEXT NOT NULL) STRICT;")?;
    Ok(())
}

pub(super) fn effective(tx: &Connection, id: i64, agent: i64) -> Result<Option<PolicyProfileView>> {
    if let Some(body) = tx
        .query_row(
            "SELECT body FROM profile_trial WHERE profile_id=?1 AND agent_id=?2",
            params![id, agent],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(Some(serde_json::from_str(&body)?));
    }
    load_profile_in_tx(tx, id)
}

impl ServerDb {
    pub fn record_admin(
        &self,
        actor: &str,
        action: &str,
        status: u16,
        detail: &str,
        now: u64,
    ) -> Result<()> {
        // Callers supply only whitelisted metadata. Never store headers, URLs or request bodies.
        self.conn.execute(
            "INSERT INTO admin_audit(at,actor,action,status,detail) VALUES(?1,?2,?3,?4,?5)",
            params![
                now,
                truncate(actor, 80),
                truncate(action, 110),
                status,
                truncate(detail, 160)
            ],
        )?;
        self.conn.execute(
            "DELETE FROM admin_audit WHERE id <= (SELECT max(id) FROM admin_audit)-20000",
            [],
        )?;
        Ok(())
    }
    pub fn audit_log(&self, before: Option<i64>) -> Result<Value> {
        let mut st=self.conn.prepare("SELECT id,at,actor,action,status,detail FROM admin_audit WHERE id<?1 ORDER BY id DESC LIMIT 100")?;
        let rows=st.query_map([before.unwrap_or(i64::MAX)],|r|Ok(json!({
            "id":r.get::<_,i64>(0)?,"at":r.get::<_,u64>(1)?,"actor":r.get::<_,String>(2)?,
            "action":r.get::<_,String>(3)?,"status":r.get::<_,u16>(4)?,"detail":r.get::<_,String>(5)?
        })))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"items":rows}))
    }
    pub fn profile_history(&self, id: i64) -> Result<Value> {
        let active = self.get_profile(id)?.context("Профиль не найден")?;
        let mut st = self.conn.prepare(
            "SELECT body FROM profile_history WHERE profile_id=?1 ORDER BY revision DESC LIMIT 30",
        )?;
        let rows = st
            .query_map([id], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let items = rows
            .iter()
            .map(|s| serde_json::from_str::<PolicyProfileView>(s))
            .collect::<serde_json::Result<Vec<_>>>()?;
        let trial=self.conn.query_row("SELECT agent_id,started,body FROM profile_trial WHERE profile_id=?1",[id],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,u64>(1)?,r.get::<_,String>(2)?))).optional()?
            .map(|(agent_id,started,body)|json!({"agent_id":agent_id,"started":started,"profile":serde_json::from_str::<Value>(&body).ok()}));
        Ok(json!({"active":active,"history":items,"trial":trial}))
    }
    pub fn rollback_profile(&self, id: i64, expected: u64, rev: u64, now: u64) -> Result<Value> {
        let tx = self.conn.unchecked_transaction()?;
        ensure!(
            self.get_profile(id)?
                .is_some_and(|p| p.revision == expected),
            "Профиль изменён. Обновите страницу"
        );
        let body: String = tx
            .query_row(
                "SELECT body FROM profile_history WHERE profile_id=?1 AND revision=?2",
                params![id, rev],
                |r| r.get(0),
            )
            .optional()?
            .context("Редакция больше недоступна")?;
        let result = self.update_profile(id, &serde_json::from_str(&body)?, now)?;
        tx.commit()?;
        Ok(json!({"profile":result}))
    }
    pub fn trial_profile(
        &self,
        id: i64,
        expected: u64,
        agent: i64,
        input: &ProfileInput,
        now: u64,
    ) -> Result<Value> {
        let tx = self.conn.unchecked_transaction()?;
        let mut p = self.get_profile(id)?.context("Профиль не найден")?;
        ensure!(p.revision == expected, "Профиль изменён. Обновите страницу");
        let a = self.get_agent(agent, now)?.context("Сервер не найден")?;
        ensure!(
            a.profile_id == Some(id)
                && a.online
                && a.fleet.is_some()
                && a.ban_status.as_ref().and_then(|b| b.pull_settings) == Some(true),
            "Нужен подключённый сервер с этим профилем, отчётом настроек и получением политик"
        );
        let validated = validate_profile_input(input)?;
        p.name = validated.name;
        p.mode = validated.mode;
        p.poll_secs = validated.poll_secs;
        p.retention_secs = validated.retention_secs;
        p.share_bans = validated.share_bans;
        p.protection = input.protection.clone();
        p.protocols = validated.protocols;
        ensure!(
            tx.execute(
                "INSERT OR IGNORE INTO profile_trial VALUES(?1,?2,?3,?4,?5)",
                params![id, agent, expected, serde_json::to_string(&p)?, now]
            )? == 1,
            "Завершите предыдущую проверку"
        );
        self.reapply_profile(id, expected, Some(agent))?;
        tx.commit()?;
        Ok(json!({"agent_id":agent,"profile":p}))
    }
    pub fn end_trial(
        &self,
        id: i64,
        expected: u64,
        agent: i64,
        commit: bool,
        now: u64,
    ) -> Result<Value> {
        let tx = self.conn.unchecked_transaction()?;
        let body:String=tx.query_row("SELECT body FROM profile_trial WHERE profile_id=?1 AND agent_id=?2 AND base_revision=?3",
            params![id,agent,expected],|r|r.get(0)).optional()?.context("Проверка не найдена")?;
        ensure!(
            self.get_profile(id)?
                .is_some_and(|p| p.revision == expected),
            "Профиль изменён"
        );
        tx.execute("DELETE FROM profile_trial WHERE profile_id=?1", [id])?;
        if commit {
            let a = self.get_agent(agent, now)?.context("Сервер не найден")?;
            ensure!(
                a.online
                    && a.profile_confirmed
                    && a.fleet
                        .as_ref()
                        .and_then(|v| v["drift"].as_array())
                        .is_some_and(Vec::is_empty),
                "Дождитесь подтверждения настроек без расхождений"
            );
            ensure!(
                a.enforcement.as_ref().is_some_and(
                    |e| e.errors == 0 && (a.mode != "enforce" || e.applied == a.desired_count)
                ),
                "На пилотном сервере остались ошибки применения"
            );
            self.update_profile(id, &serde_json::from_str(&body)?, now)?;
        } else {
            self.reapply_profile(id, expected, Some(agent))?;
        }
        tx.commit()?;
        self.profile_history(id)
    }
}

#[test]
fn trial_only_changes_one_device_and_rollback_always_increments_revision() -> Result<()> {
    let db = ServerDb::open_in_memory()?;
    let (a, _) = db.create_agent("pilot", "default", Some(1), 1)?;
    let (b, _) = db.create_agent("peer", "default", Some(1), 1)?;
    let status = json!({"fleet":{"drift":[]},"ban_status":{"pull_settings":true,"pull_lists":true,"share_bans":true,"local_applied":0,"cloud_applied":0}});
    db.conn.execute(
        "UPDATE agents SET last_seen_at=9,status_json=?1",
        [status.to_string()],
    )?;
    let p = db.get_profile(1)?.unwrap();
    let mut edit: ProfileInput = serde_json::from_value(json!(p))?;
    edit.poll_secs = 13;
    db.trial_profile(1, p.revision, a.id, &edit, 10)?;
    assert_eq!(effective(&db.conn, 1, a.id)?.unwrap().poll_secs, 13);
    assert_eq!(
        effective(&db.conn, 1, b.id)?.unwrap().poll_secs,
        p.poll_secs
    );
    assert!(db.end_trial(1, p.revision, a.id, true, 15).is_err());
    db.end_trial(1, p.revision, a.id, false, 16)?;
    assert_eq!(
        effective(&db.conn, 1, a.id)?.unwrap().poll_secs,
        p.poll_secs
    );
    let next = db.update_profile(1, &edit, 18)?.unwrap();
    assert!(db.rollback_profile(1, p.revision, p.revision, 20).is_err());
    let restored = db.rollback_profile(1, next.revision, p.revision, 20)?;
    assert_eq!(restored["profile"]["poll_secs"], p.poll_secs);
    assert_eq!(restored["profile"]["revision"], next.revision + 1);
    Ok(())
}
